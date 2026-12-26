"""只读盘点指定目录，对比快照，并提供独立的本地文件校验命令。"""

import argparse
import errno
import json
import plistlib
import re
import stat
import sys
from collections import defaultdict
from pathlib import Path
from typing import NoReturn
from xml.parsers.expat import ExpatError

from macos_verify import Rejected, verify

KINDS = {"apps": "Applications", "bin": "bin", "npm": "node_modules"}
METADATA_LIMIT = 4 * 1024 * 1024
SNAPSHOT_LIMIT = 32 * 1024 * 1024


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse 默认会把错误参数中的完整路径带入日志。
        if "/" in message:
            message = "Invalid arguments. Use --help for usage."
        super().error(message)


class ScanError(ValueError):
    """可直接反馈的盘点错误，避免回显本机路径。"""


def _read(path: Path, limit: int) -> bytes:
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("Expected a regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("File too large")
    return data


def _field(value: object, *, scoped: bool = False) -> str:
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError("Missing or unprintable field")
    if "/" in value and not (scoped and re.fullmatch(r"@[^/]+/[^/]+", value)):
        raise ValueError("Unexpected path in metadata")
    return value.strip()


def _metadata(directory: Path, root: Path, kind: str) -> dict:
    relative = "Contents/Info.plist" if kind == "apps" else "package.json"
    path = (directory / relative).resolve(strict=True)
    if not path.is_relative_to(root):
        raise ValueError("Metadata outside scope")
    data = _read(path, METADATA_LIMIT)
    source = plistlib.loads(data) if kind == "apps" else json.loads(data)
    if not isinstance(source, dict):
        raise TypeError("Invalid metadata")
    if kind == "npm":
        name = _field(source.get("name"), scoped=True)
        return {
            "name": name,
            "identity": name,
            "version": _field(source.get("version")),
        }
    name = (
        source.get("CFBundleDisplayName")
        or source.get("CFBundleName")
        or directory.stem
    )
    version = (
        source.get("CFBundleShortVersionString") or source.get("CFBundleVersion") or "?"
    )
    return {
        "name": _field(name),
        "identity": _field(source.get("CFBundleIdentifier") or name),
        "version": _field(version),
    }


def _entry(path: Path, root: Path, label: str, kind: str) -> dict | None:
    location = f"{label}/{path.relative_to(root)}"
    row = {
        "location": location,
        "name": path.name,
        "link": path.is_symlink(),
        "state": "ok",
    }
    try:
        target = path.resolve(strict=True)
        if not target.is_relative_to(root):
            return {**row, "state": "external-link"}
        info = target.stat()
    except (OSError, RuntimeError) as exc:
        broken = isinstance(exc, RuntimeError) or exc.errno in {
            errno.ENOENT,
            errno.ENOTDIR,
            errno.ELOOP,
        }
        return {
            **row,
            "state": "broken-link" if row["link"] and broken else "unreadable",
        }

    if kind == "npm" and path.parent == root and path.name.startswith("@"):
        return {**row, "state": "skipped-scope-link"}

    if kind == "bin":
        if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
            return None
        # 不运行命令或读取内容，仅通过文件元数据发现常见变动。
        return {
            **row,
            "identity": path.name,
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
        }

    if not stat.S_ISDIR(info.st_mode):
        return None
    try:
        return {**row, **_metadata(target, root, kind)}
    except (
        OSError,
        ValueError,
        ExpatError,
        plistlib.InvalidFileException,
        RuntimeError,
        OverflowError,
        TypeError,
        IndexError,
    ):
        return {**row, "state": "invalid-metadata"}


def _collect(root: Path, label: str, kind: str) -> list[dict]:
    rows = []
    for child in sorted(root.iterdir()):
        if child.name.startswith("."):
            continue
        if kind == "apps" and child.suffix.lower() != ".app":
            continue
        if kind == "npm" and child.name.startswith("@"):
            if child.is_symlink():
                row = _entry(child, root, label, kind)
                if row is not None:
                    rows.append(row)
                continue
            if not child.is_dir():
                continue
            candidates = sorted(child.iterdir())
        else:
            candidates = [child]
        for path in candidates:
            if not path.name.startswith("."):
                row = _entry(path, root, label, kind)
                if row is not None:
                    rows.append(row)
    return rows


def _roots(args: argparse.Namespace) -> dict[str, Path]:
    selected = {kind: getattr(args, kind) for kind in KINDS}
    if args.root is not None:
        if any(selected.values()):
            raise ScanError("Use --root or individual directories, never both")
        base = args.root.resolve(strict=True)
        for kind, name in KINDS.items():
            directory = base / name
            if directory.is_symlink():
                raise ScanError("Fixture directories must not be symlinks")
            if directory.exists():
                selected[kind] = [directory]

    result: dict[str, Path] = {}
    for kind, directories in selected.items():
        for index, directory in enumerate(directories, 1):
            resolved = directory.resolve(strict=True)
            if not resolved.is_dir() or resolved in result.values():
                raise ScanError("Each source must be a distinct directory")
            result[f"{kind}{index}"] = resolved
    if not result:
        raise ScanError(
            "Select a source or a fixture with Applications, bin or node_modules"
        )
    return result


def _compare(previous: Path, sources: list[str], rows: list[dict]) -> dict:
    old = json.loads(_read(previous, SNAPSHOT_LIMIT))
    if (
        not isinstance(old, dict)
        or old.get("schema") != 1
        or not isinstance(old.get("items"), list)
        or old.get("sources") != sources
    ):
        raise ScanError("Incompatible previous snapshot or source selection")
    before = {}
    for row in old["items"]:
        if not isinstance(row, dict) or not isinstance(row.get("location"), str):
            raise ScanError("Invalid previous inventory item")
        key = row["location"]
        parts = key.split("/")
        if (
            parts[0] not in sources
            or len(parts) not in (2, 3)
            or any(p in ("", ".", "..") for p in parts)
            or key in before
            or not isinstance(row.get("name"), str)
            or not isinstance(row.get("link"), bool)
            or not isinstance(row.get("state"), str)
        ):
            raise ScanError("Invalid or duplicate item in previous snapshot")
        before[key] = row
    after = {row["location"]: row for row in rows}
    return {
        "added": sorted(after.keys() - before.keys()),
        "removed": sorted(before.keys() - after.keys()),
        "changed": sorted(
            key for key in before.keys() & after.keys() if before[key] != after[key]
        ),
    }


def inventory(args: argparse.Namespace) -> dict:
    """收集显式选择的来源；相同来源顺序提供稳定的相对位置。"""
    roots = _roots(args)
    rows = []
    groups = defaultdict(list)
    for label, root in roots.items():
        kind = label.rstrip("0123456789")
        for row in _collect(root, label, kind):
            rows.append(row)
            if row["state"] == "ok":
                groups[(kind, row["identity"])].append(row["location"])
    duplicates = [paths for paths in groups.values() if len(paths) > 1]
    result = {
        "schema": 1,
        "sources": list(roots),
        "items": rows,
        "duplicates": duplicates,
    }
    if args.previous:
        result["changes"] = _compare(args.previous, list(roots), rows)
    return result


def _display(report: dict) -> None:
    if report.get("verified"):
        print(
            "Verified", report["team_id"], ", ".join(report["arch"]), report["sha256"]
        )
        return
    print(
        f"Items: {len(report['items'])}    Duplicate groups: {len(report['duplicates'])}"
    )
    for item in report["items"]:
        name = item["name"]
        version = item.get("version", "")
        print(f"{item['location']!r}  {name!r} {version}  [{item['state']}]")
    for group in report["duplicates"]:
        print("duplicate", *map(repr, group))
    for key, locations in report.get("changes", {}).items():
        print(f"{key} ({len(locations)})", *map(repr, locations))


def main(argv: list[str] | None = None) -> int:
    """解析命令行，结果写入标准输出，诊断信息写入标准错误。"""
    parser = _Parser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="Inventory explicitly selected directories")
    scan.add_argument(
        "--root", type=Path, help="Fixture with Applications, bin or node_modules"
    )
    for kind, name in KINDS.items():
        scan.add_argument(
            f"--{kind}",
            action="append",
            type=Path,
            default=[],
            metavar="DIR",
            help=f"{name} directory (repeatable)",
        )
    scan.add_argument(
        "--previous", type=Path, help="Compare against an earlier JSON snapshot"
    )
    check = commands.add_parser(
        "verify", help="Verify a local Mach-O using trusted pins"
    )
    check.add_argument("file", type=Path)
    check.add_argument("--sha256", required=True)
    check.add_argument(
        "--arch", action="append", required=True, help="Required slice (repeatable)"
    )
    check.add_argument("--team-id", required=True)
    for command in (scan, check):
        command.add_argument(
            "--json", action="store_true", help="Output JSON on success"
        )
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            result = inventory(args)
        else:
            result = verify(args.file, args.sha256, args.arch, args.team_id)
    except (ScanError, Rejected) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError):
        print("Error: Check source permissions and snapshot format", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        _display(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
