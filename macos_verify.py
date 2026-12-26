"""离线核验本地 Mach-O 的摘要、架构和开发者签名。"""

import ctypes as ct
import hashlib
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


class Rejected(ValueError):
    """无法完成任何一项检查时拒绝通过。"""


# macOS SDK 的 CSCommon.h 和 SecStaticCode.h 中的验证标志。
CHECK_ALL_ARCHITECTURES = 1 << 0
STRICT_VALIDATE = 1 << 4
NO_NETWORK_ACCESS = 1 << 29
CONSIDER_EXPIRATION = 1 << 31
VALIDATION_FLAGS = (
    CHECK_ALL_ARCHITECTURES | STRICT_VALIDATE | NO_NETWORK_ACCESS | CONSIDER_EXPIRATION
)

# 限定 Apple 签发的 Developer ID Application 证书及其中间证书。
DEVELOPER_ID = (
    "anchor apple generic"
    " and certificate 1[field.1.2.840.113635.100.6.2.6] exists"
    " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
)


def _check_signature(path: Path, requirement: str) -> None:
    """用系统原生静态验证接口检查每个切片，禁止联网。"""
    cf = ct.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    sec = ct.CDLL("/System/Library/Frameworks/Security.framework/Security")
    ref, flags, status = ct.c_void_p, ct.c_uint32, ct.c_int32
    out_ref = ct.POINTER(ref)

    cf.CFURLCreateFromFileSystemRepresentation.argtypes = [
        ref,
        ct.c_char_p,
        ct.c_long,
        ct.c_ubyte,
    ]
    cf.CFURLCreateFromFileSystemRepresentation.restype = ref
    cf.CFStringCreateWithCString.argtypes = [ref, ct.c_char_p, ct.c_uint32]
    cf.CFStringCreateWithCString.restype = ref
    cf.CFRelease.argtypes = [ref]
    cf.CFRelease.restype = None
    sec.SecStaticCodeCreateWithPath.argtypes = [ref, flags, out_ref]
    sec.SecStaticCodeCreateWithPath.restype = status
    sec.SecRequirementCreateWithString.argtypes = [ref, flags, out_ref]
    sec.SecRequirementCreateWithString.restype = status
    sec.SecStaticCodeCheckValidity.argtypes = [ref, flags, ref]
    sec.SecStaticCodeCheckValidity.restype = status

    url, text, code, rule = None, None, ref(), ref()
    try:
        raw = os.fsencode(path)
        url = cf.CFURLCreateFromFileSystemRepresentation(None, raw, len(raw), False)
        text = cf.CFStringCreateWithCString(None, requirement.encode(), 0x08000100)
        if not url or not text:
            raise Rejected("Cannot initialize signature verification")
        if sec.SecStaticCodeCreateWithPath(url, 0, ct.byref(code)) or not code:
            raise Rejected("Cannot inspect signed code")
        if sec.SecRequirementCreateWithString(text, 0, ct.byref(rule)) or not rule:
            raise Rejected("Cannot compile signing requirement")
        if sec.SecStaticCodeCheckValidity(code, VALIDATION_FLAGS, rule):
            raise Rejected("Signature or developer identity rejected")
    finally:
        for value in (rule, code, text, url):
            if value:
                cf.CFRelease(value)


def _architectures(path: Path) -> list[str]:
    """仅使用系统工具读取架构，不通过 PATH 搜索可执行文件。"""
    result = subprocess.run(
        ["/usr/bin/lipo", "-archs", str(path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        check=True,
        timeout=15,
    )
    names = result.stdout.decode("ascii").split()
    if not names or any(not re.fullmatch(r"[A-Za-z0-9_.]+", name) for name in names):
        raise Rejected("Invalid architecture report")
    return names


def _snapshot(source: Path, copy: Path, expected: str) -> os.stat_result:
    """只从普通文件读取，摘要与后续系统检查使用同一份私有副本。"""
    if not stat.S_ISREG(source.lstat().st_mode):
        raise Rejected("Expected a regular file without symlinks")
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        original = os.fstat(stream.fileno())
        if not stat.S_ISREG(original.st_mode):
            raise Rejected("Expected a regular file")
        digest = hashlib.sha256()
        with copy.open("xb") as output:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
                output.write(chunk)
        if digest.hexdigest() != expected.lower():
            raise Rejected("SHA-256 mismatch")
    with copy.open("rb") as stream:
        magic = int.from_bytes(stream.read(4), "big")
    if magic not in {
        0xFEEDFACE,
        0xCEFAEDFE,
        0xFEEDFACF,
        0xCFFAEDFE,
        0xCAFEBABE,
        0xBEBAFECA,
        0xCAFEBABF,
        0xBFBAFECA,
    }:
        raise Rejected("Expected a Mach-O file")
    return original


def verify(path: Path, sha256: str, arch: list[str], team_id: str) -> dict:
    """核对调用方独立提供的摘要、所需架构和开发者 Team ID。"""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        raise Rejected("Expected a 64-digit hexadecimal SHA-256")
    if not re.fullmatch(r"[A-Z0-9]{10}", team_id):
        raise Rejected("Expected a ten-character Team ID")
    if not arch or any(not re.fullmatch(r"[A-Za-z0-9_.]+", name) for name in arch):
        raise Rejected("Expected at least one valid architecture")
    if sys.platform != "darwin":
        raise Rejected("Signature verification requires macOS")

    try:
        with tempfile.TemporaryDirectory() as directory:
            copy = Path(directory).absolute() / "candidate"
            original = _snapshot(path, copy, sha256)
            names = _architectures(copy)
            if not set(arch).issubset(names):
                raise Rejected("Required architecture missing")
            rule = f'{DEVELOPER_ID} and certificate leaf[subject.OU] = "{team_id}"'
            _check_signature(copy, rule)
            current = path.lstat()
            if (
                not os.path.samestat(original, current)
                or original.st_ctime_ns != current.st_ctime_ns
                or original.st_mtime_ns != current.st_mtime_ns
                or original.st_size != current.st_size
            ):
                raise Rejected("File changed during verification")
    except (OSError, AttributeError, subprocess.SubprocessError, UnicodeError) as exc:
        raise Rejected("Cannot read file or run local verification tools") from exc
    return {
        "verified": True,
        "sha256": sha256.lower(),
        "arch": names,
        "team_id": team_id,
    }
