"""使用临时目录和虚构条目回归盘点、对比和本地文件校验。"""

import hashlib
import io
import json
import plistlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import mac_tool_inventory as cli
import macos_verify as native

SCRIPT = Path(__file__).parent / "mac_tool_inventory.py"


def invoke(*args: str | Path) -> subprocess.CompletedProcess[str]:
    """在子进程中按真实命令行运行，便于检查退出码和输出。"""
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT), *map(str, args)],
        check=False,
        text=True,
        capture_output=True,
        timeout=15,
    )


class InventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.apps = self.root / "Applications"
        self.bin = self.root / "bin"
        self.npm = self.root / "node_modules"
        for directory in (self.apps, self.bin, self.npm):
            directory.mkdir()

    def scan(self, *extra: str | Path) -> dict:
        result = invoke("scan", "--root", self.root, "--json", *extra)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(str(self.root), result.stdout)
        return json.loads(result.stdout)

    def test_metadata_duplicates_and_no_execution(self) -> None:
        for name, fmt in [("Ink", plistlib.FMT_BINARY), ("Ink Copy", plistlib.FMT_XML)]:
            info = self.apps / f"{name}.app" / "Contents" / "Info.plist"
            info.parent.mkdir(parents=True)
            info.write_bytes(
                plistlib.dumps(
                    {
                        "CFBundleIdentifier": "org.example.ink",
                        "CFBundleDisplayName": "Ink",
                        "CFBundleShortVersionString": "1.2",
                    },
                    fmt=fmt,
                )
            )
        for name in ("sample", "@demo/paint"):
            package = self.npm / name / "package.json"
            package.parent.mkdir(parents=True)
            package.write_text(json.dumps({"name": name, "version": "2.0"}))
        marker = self.bin / "unexpected"
        tool = self.bin / "palette"
        tool.write_text(f'#!/bin/sh\ntouch "{marker}"\n')
        tool.chmod(0o755)
        (self.bin / "notes").touch()
        table = self.scan()
        self.assertEqual(table, self.scan())
        self.assertFalse(marker.exists())
        self.assertEqual(len(table["items"]), 5)
        self.assertEqual(len(table["duplicates"]), 1)
        self.assertEqual(
            set(table["duplicates"][0]), {"apps1/Ink.app", "apps1/Ink Copy.app"}
        )
        versions = {i["name"]: i.get("version") for i in table["items"]}
        self.assertEqual(
            versions,
            {"Ink": "1.2", "sample": "2.0", "@demo/paint": "2.0", "palette": None},
        )
        readable = invoke("scan", "--apps", self.apps, "--npm", self.npm)
        self.assertEqual(readable.returncode, 0)
        self.assertIn("Duplicate groups: 1", readable.stdout)
        self.assertNotIn(str(self.root), readable.stdout)
        self.assertNotIn("palette", readable.stdout)

    def test_empty_and_bad_inputs(self) -> None:
        self.assertEqual(self.scan()["items"], [])
        path = self.root / "old.json"
        for content in (
            "[",
            "{}",
            '{"schema":1,"sources":["apps1","bin1","npm1"],"items":[{}]}',
        ):
            path.write_text(content)
            result = invoke("scan", "--root", self.root, "--previous", path)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(str(self.root), result.stderr)
        for args in (
            (),
            ("--apps", self.root / "missing"),
            ("--root", self.root, "--bin", self.bin),
            ("--bin", self.bin, "--bin", self.bin),
        ):
            self.assertEqual(invoke("scan", *args).returncode, 1)

    def test_unknown_option_hides_absolute_path(self) -> None:
        result = invoke("scan", "--bad-option", self.root)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(str(self.root), result.stderr)

    def test_links_and_invalid_metadata(self) -> None:
        (self.bin / "missing").symlink_to("absent")
        (self.bin / "loop").symlink_to("loop")
        (self.npm / "elsewhere").symlink_to(self.apps)
        (self.npm / "local").mkdir()
        (self.npm / "@scope").symlink_to("local")
        (self.npm / "local" / "package.json").write_text(
            json.dumps({"name": str(self.root), "version": "1"})
        )
        info = self.apps / "Bad.app" / "Contents" / "Info.plist"
        info.parent.mkdir(parents=True)
        info.write_text("<plist><dict>")
        rows = {i["location"]: i["state"] for i in self.scan()["items"]}
        self.assertEqual(
            rows,
            {
                "bin1/missing": "broken-link",
                "bin1/loop": "broken-link",
                "apps1/Bad.app": "invalid-metadata",
                "npm1/elsewhere": "external-link",
                "npm1/local": "invalid-metadata",
                "npm1/@scope": "skipped-scope-link",
            },
        )

    def test_comparison_and_duplicate_commands(self) -> None:
        old_command = self.bin / "palette"
        old_command.write_bytes(b"")
        old_command.chmod(0o755)
        pack = self.npm / "paint" / "package.json"
        pack.parent.mkdir()
        pack.write_text('{"name":"paint","version":"1"}')
        previous = self.root / "before.json"
        previous.write_text(json.dumps(self.scan()))
        self.assertEqual(
            self.scan("--previous", previous)["changes"],
            {
                "added": [],
                "removed": [],
                "changed": [],
            },
        )
        old_command.rename(self.bin / "tone")
        pack.write_text('{"name":"paint","version":"2"}')
        self.assertEqual(
            self.scan("--previous", previous)["changes"],
            {
                "added": ["bin1/tone"],
                "removed": ["bin1/palette"],
                "changed": ["npm1/paint"],
            },
        )
        second = self.root / "second"
        second.mkdir()
        (second / "tone").touch(mode=0o755)
        other = invoke("scan", "--bin", self.bin, "--bin", second, "--json")
        self.assertEqual(
            json.loads(other.stdout)["duplicates"], [["bin1/tone", "bin2/tone"]]
        )
        self.assertEqual(
            invoke("scan", "--bin", self.bin, "--previous", previous).returncode, 1
        )


@patch.object(native.sys, "platform", "darwin")
class VerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "candidate file"
        self.path.write_bytes(bytes.fromhex("cffaedfe") + b"synthetic test bytes")
        self.digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.args = (self.path, self.digest, ["arm64"], "EXAMPLE123")

    @patch.object(native, "_check_signature")
    @patch.object(native, "_architectures", return_value=["arm64", "x86_64"])
    def test_cli_success_and_pinned_requirement(self, architectures, signature) -> None:
        output = io.StringIO()
        with redirect_stdout(output):
            status = cli.main(
                [
                    "verify",
                    str(self.path),
                    "--sha256",
                    self.digest.upper(),
                    "--arch",
                    "arm64",
                    "--team-id",
                    "EXAMPLE123",
                    "--json",
                ]
            )
        self.assertEqual(status, 0)
        report = json.loads(output.getvalue())
        self.assertTrue(report["verified"])
        self.assertEqual(report["sha256"], self.digest)
        snapshot, rule = signature.call_args.args
        self.assertNotEqual(snapshot, self.path)
        self.assertFalse(snapshot.exists())
        architectures.assert_called_once_with(snapshot)
        self.assertIn("anchor apple generic", rule)
        self.assertIn("1.2.840.113635.100.6.1.13", rule)
        self.assertIn('leaf[subject.OU] = "EXAMPLE123"', rule)
        self.assertEqual(
            hashlib.sha256(self.path.read_bytes()).hexdigest(), self.digest
        )

    @patch.object(native, "_check_signature")
    @patch.object(native, "_architectures")
    def test_reject_before_system_tools(self, architectures, signature) -> None:
        link = self.path.parent / "link"
        link.symlink_to(self.path)
        cases: list[tuple[Path, str, list[str], str]] = [
            (link, self.digest, ["arm64"], "EXAMPLE123"),
            (self.path.parent, self.digest, ["arm64"], "EXAMPLE123"),
            (self.path, "bad", ["arm64"], "EXAMPLE123"),
            (self.path, "0" * 64, ["arm64"], "EXAMPLE123"),
            (self.path, self.digest, [], "EXAMPLE123"),
            (self.path, self.digest, ["arm64"], '" or true'),
        ]
        for args in cases:
            with self.assertRaises(native.Rejected):
                native.verify(*args)
        self.path.write_bytes(b"plain text")
        digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        with self.assertRaisesRegex(native.Rejected, "Mach-O"):
            native.verify(self.path, digest, ["arm64"], "EXAMPLE123")
        architectures.assert_not_called()
        signature.assert_not_called()

    @patch.object(native, "_check_signature")
    def test_reject_architecture_and_tool_failure(self, signature) -> None:
        for error in (
            FileNotFoundError(),
            subprocess.TimeoutExpired("lipo", 15),
            subprocess.CalledProcessError(1, "lipo"),
        ):
            with (
                patch.object(native.subprocess, "run", side_effect=error),
                self.assertRaises(native.Rejected),
            ):
                native.verify(*self.args)
        with (
            patch.object(native, "_architectures", return_value=["x86_64"]),
            self.assertRaisesRegex(native.Rejected, "architecture"),
        ):
            native.verify(*self.args)
        signature.assert_not_called()

    @patch.object(native, "_architectures", return_value=["arm64"])
    def test_reject_invalid_signature_and_file_change(self, _architecture) -> None:
        for error in (native.Rejected("signature"), OSError("missing library")):
            with (
                patch.object(native, "_check_signature", side_effect=error),
                self.assertRaises(native.Rejected),
            ):
                native.verify(*self.args)
        with (
            patch.object(
                native,
                "_check_signature",
                side_effect=lambda *_: self.path.write_bytes(b"new"),
            ),
            self.assertRaisesRegex(native.Rejected, "changed"),
        ):
            native.verify(*self.args)

    def test_reject_other_platforms(self) -> None:
        with (
            patch.object(native.sys, "platform", "other"),
            self.assertRaisesRegex(native.Rejected, "macOS"),
        ):
            native.verify(*self.args)

    def test_cli_rejection_and_required_pins(self) -> None:
        result = invoke(
            "verify",
            self.path,
            "--sha256",
            "0" * 64,
            "--arch",
            "arm64",
            "--team-id",
            "EXAMPLE123",
        )
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(str(self.path), result.stderr)
        self.assertEqual(invoke("verify", self.path).returncode, 2)


if __name__ == "__main__":
    unittest.main()
