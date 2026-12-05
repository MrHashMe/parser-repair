"""Build and independently verify a native, offline pip wheel lock."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import sysconfig
import tempfile
import zipfile
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import url2pathname

# Inputs are the project's exact pins. Markers are deliberately limited to its platform syntax.
_PIN = re.compile(
    r"""[A-Za-z0-9][\w.-]*\s*==\s*[A-Za-z0-9][\w.+!-]*(?:\s*;\s*sys_platform\s*(?:==|!=)\s*(?:"[\w.-]+"|'[\w.-]+'))?"""
)
_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._!+-]*")


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _wheel_files(directory: Path) -> dict[str, Path]:
    """Reject unexpected inputs and remote references before invoking the offline resolver."""
    wheels = {}
    for path in directory.iterdir():
        if path.is_symlink() or not path.is_file() or path.suffix != ".whl":
            raise ValueError(f"Unexpected wheelhouse entry: {path.name}")
        if not re.fullmatch(r"[A-Za-z0-9._!+-]+", path.name):
            raise ValueError("Unsafe wheel filename")
        with zipfile.ZipFile(path) as archive:
            metadata = [item for item in archive.namelist()
                        if item.count("/") == 1 and item.endswith(".dist-info/METADATA")]
            if len(metadata) != 1:
                raise ValueError(f"Expected one distribution metadata file in {path.name}")
            headers = BytesParser().parsebytes(archive.read(metadata[0]), headersonly=True)
            if any("@" in value for value in headers.get_all("Requires-Dist", [])):
                raise ValueError(f"Direct URL dependency in {path.name} is outside the offline policy")
        wheels[path.name] = path.resolve()
    if not wheels:
        raise ValueError("Empty wheelhouse")
    return wheels


def _pins(files: list[Path]) -> str:
    pins = []
    for file in files:
        for index, raw in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
            line = raw.partition("#")[0].strip()
            if line:
                if not _PIN.fullmatch(line):
                    raise ValueError(f"Expected one exact version pin in {file.name}, line {index}")
                pins.append(line)
    if not pins:
        raise ValueError("Empty set of root requirements")
    return "\n".join(pins) + "\n"


def build_lock(wheelhouse: Path, requirements: list[Path]) -> bytes:
    """Use pip's native compatibility, markers and dependency resolution on local wheels."""
    directory = wheelhouse.resolve(strict=True)
    pins = _pins(requirements)
    wheels = _wheel_files(directory)
    with tempfile.TemporaryDirectory(prefix="parser-wheel-lock-") as tmp:
        staged = Path(tmp) / "roots.txt"
        staged.write_text(pins, encoding="utf-8")
        report = Path(tmp) / "report.json"
        environment = {k: v for k, v in os.environ.items() if not k.upper().startswith("PIP_")}
        environment["PIP_CONFIG_FILE"] = os.devnull
        command = [
            sys.executable, "-m", "pip", "--disable-pip-version-check", "--no-cache-dir",
            "install", "--dry-run", "--ignore-installed", "--no-index", "--only-binary=:all:",
            "--find-links", str(directory), "--report", str(report), "-r", str(staged),
        ]
        resolution = subprocess.run(command, env=environment, capture_output=True, text=True)
        if resolution.returncode:
            raise ValueError("Offline pip resolution failed:\n" + resolution.stderr.strip())
        records = json.loads(report.read_bytes())["install"]
    entries = {}
    selected = set()
    for record in records:
        download = record["download_info"]
        url = urlsplit(download["url"])
        path = Path(url2pathname(url.path)).resolve()
        if url.scheme != "file" or url.netloc or wheels.get(path.name) != path:
            raise ValueError("Resolver selected a source outside the supplied wheelhouse")
        digest = sha256(path)
        if digest != download["archive_info"].get("hashes", {}).get("sha256"):
            raise ValueError(f"Wheel hash disagrees with pip report for {path.name}")
        name = re.sub(r"[-_.]+", "-", record["metadata"]["name"]).lower()
        version = record["metadata"]["version"]
        if not _PACKAGE.fullmatch(name) or not _VERSION.fullmatch(version) or name in entries:
            raise ValueError("Non-unique or invalid resolved requirement")
        entries[name] = f"# {path.name}\n{name}=={version} --hash=sha256:{digest}\n"
        selected.add(path.name)
    if extra := wheels.keys() - selected:
        raise ValueError("Unexpected or incompatible wheels: " + ", ".join(sorted(extra)))
    native = f"{sys.implementation.name} {sys.version_info.major}.{sys.version_info.minor} {sysconfig.get_platform()}"
    return ("# parser-repair offline wheel lock v1\n# " + native + "\n"
            + "".join(entries[name] for name in sorted(entries))).encode("ascii")


def verify_lock(lock: Path, expected: str, wheelhouse: Path, requirements: list[Path]) -> int:
    """Accept only the externally identified lock, exact wheel bytes and resolved native closure."""
    if not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("Expected reviewed SHA-256 as 64 lowercase hexadecimal characters")
    trusted = lock.read_bytes()
    if hashlib.sha256(trusted).hexdigest() != expected:
        raise ValueError("Lock digest differs from the reviewed SHA-256")
    if build_lock(wheelhouse, requirements) != trusted:
        raise ValueError("Resolved wheel set or native platform differs from the reviewed lock")
    return sum(bool(line) and not line.startswith(b"#") for line in trusted.splitlines())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["create", "verify"])
    parser.add_argument("--wheelhouse", type=Path, required=True)
    parser.add_argument("-r", "--requirements", type=Path, nargs="+", required=True)
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument("--expected-sha256", help="Independently retained lock digest (verification)")
    args = parser.parse_args()
    try:
        if args.action == "verify":
            if not args.expected_sha256:
                parser.error("verify requires --expected-sha256")
            count = verify_lock(args.lock, args.expected_sha256, args.wheelhouse, args.requirements)
            print(f"Verified {count} native wheels against reviewed lock {args.expected_sha256}")
        else:
            if args.expected_sha256:
                parser.error("--expected-sha256 belongs to verify")
            data = build_lock(args.wheelhouse, args.requirements)
            # Publish a complete candidate without replacing a previously reviewed lock.
            with tempfile.TemporaryDirectory(dir=args.lock.parent) as temp_dir:
                staged = Path(temp_dir) / "candidate"
                staged.write_bytes(data)
                os.link(staged, args.lock)
            print(f"Candidate lock SHA-256 {hashlib.sha256(data).hexdigest()}")
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"Wheel lock failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

