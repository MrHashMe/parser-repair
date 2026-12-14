"""Native wheel closure and digest checks with real pip resolution and installation."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from tools.wheelhouse_lock import build_lock, verify_lock


def _wheel(directory: Path, name: str, requires: str = "") -> Path:
    prefix = f"{name}-1.0.dist-info"
    data = {
        f"{name}/__init__.py": b"VALUE = 42\n",
        f"{name}/_vendor/inner-1.dist-info/METADATA": b"Name: inner\nVersion: 1\n",
        f"{prefix}/METADATA": (
            f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n{requires}\n"
        ).encode(),
        f"{prefix}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    listing = io.StringIO()
    writer = csv.writer(listing)
    for filename, payload in data.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode()
        writer.writerow([filename, "sha256=" + digest, str(len(payload))])
    writer.writerow([f"{prefix}/RECORD", "", ""])
    data[f"{prefix}/RECORD"] = listing.getvalue().encode()
    result = directory / f"{name}-1.0-py3-none-any.whl"
    with zipfile.ZipFile(result, "w") as archive:
        for filename, payload in data.items():
            archive.writestr(filename, payload)
    return result


def test_native_lock_transitive_install_and_digest_guard(tmp_path: Path) -> None:
    wh = tmp_path / "wheels"
    wh.mkdir()
    _wheel(wh, "demo_root", "Requires-Dist: demo-leaf>=1.0\n")
    leaf = _wheel(wh, "demo_leaf")
    roots = tmp_path / "roots.txt"
    roots.write_text('demo-root==1.0\nghost==1.0 ; sys_platform == "unused"\n', encoding="utf-8")
    lock = tmp_path / "sealed.txt"
    lock.write_bytes(build_lock(wh, [roots]))
    digest = hashlib.sha256(lock.read_bytes()).hexdigest()
    assert verify_lock(lock, digest, wh, [roots]) == 2
    with pytest.raises(ValueError, match="reviewed SHA-256"):
        verify_lock(lock, "f" * 64, wh, [roots])
    private = tmp_path / "packages"
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PIP_")}
    env["PIP_CONFIG_FILE"] = os.devnull
    subprocess.run(  # noqa: S603 - private targets, pinned local fixture wheels only
        [sys.executable, "-m", "pip", "--disable-pip-version-check", "--no-cache-dir", "install",
         "--no-index", "--only-binary=:all:", "--ignore-installed", "--require-hashes",
         "--find-links", str(wh), "--target", str(private), "-r", str(lock)],
        check=True, capture_output=True, env=env,
    )
    assert (private / "demo_leaf" / "__init__.py").read_bytes() == b"VALUE = 42\n"
    assert (private / "demo_root" / "__init__.py").is_file()
    with zipfile.ZipFile(leaf, "a") as archive:
        archive.writestr("demo_leaf/changed.txt", b"changed")
    with pytest.raises(ValueError, match="differs from the reviewed lock"):
        verify_lock(lock, digest, wh, [roots])


def test_missing_dependency_and_unselected_wheel(tmp_path: Path) -> None:
    wh = tmp_path / "wheels"
    wh.mkdir()
    _wheel(wh, "demo_root", "Requires-Dist: demo-leaf==1.0\n")
    roots = tmp_path / "roots.txt"
    roots.write_text("demo-root==1.0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Offline pip resolution failed"):
        build_lock(wh, [roots])
    _wheel(wh, "demo_leaf")
    _wheel(wh, "unrequested")
    with pytest.raises(ValueError, match="Unexpected or incompatible wheels"):
        build_lock(wh, [roots])


def test_explicit_remote_reference_is_rejected_before_pip(tmp_path: Path) -> None:
    wh = tmp_path / "wheels"
    wh.mkdir()
    _wheel(wh, "demo_root", "Requires-Dist: leaf @ https://invalid.example/leaf.whl\n")
    roots = tmp_path / "roots.txt"
    roots.write_text("demo-root==1.0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Direct URL dependency"):
        build_lock(wh, [roots])
    roots.write_text("--extra-index-url https://invalid.example/\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Expected one exact version pin"):
        build_lock(wh, [roots])


def test_checked_linux_lock_covers_applicable_project_pins_and_ci_digest() -> None:
    from packaging.requirements import Requirement
    from packaging.tags import compatible_tags, cpython_tags
    from packaging.utils import canonicalize_name, parse_wheel_filename

    repo = Path(__file__).resolve().parents[2]
    lock = repo / "requirements-linux-cp311-x86_64.lock"
    lines = lock.read_bytes().decode("ascii").splitlines()
    assert lines[:2] == ["# parser-repair offline wheel lock v1", "# cpython 3.11 linux-x86_64"]
    platforms = [f"manylinux_2_{n}_x86_64" for n in range(41, 4, -1)]
    platforms.extend(["manylinux2014_x86_64", "manylinux2010_x86_64", "manylinux1_x86_64"])
    valid_tags = set(cpython_tags((3, 11), platforms=platforms))
    valid_tags.update(compatible_tags((3, 11), interpreter="cp311", platforms=platforms))
    packages = {}
    for filename, pin in zip(lines[2::2], lines[3::2], strict=True):
        name, version, _, tags = parse_wheel_filename(filename.removeprefix("# "))
        assert tags.intersection(valid_tags)
        req, digest = pin.split(" --hash=sha256:")
        assert req == f"{name}=={version}" and len(bytes.fromhex(digest)) == 32
        assert name not in packages
        packages[name] = version
    for path in ("requirements.lock", "requirements-transitive.lock", "requirements-tokenizer.lock"):
        for line in (repo / path).read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            req = Requirement(line)
            if req.marker is None or req.marker.evaluate({"sys_platform": "linux"}):
                assert packages[canonicalize_name(req.name)] in req.specifier
    ci = (repo / ".github" / "workflows" / "ci.yml").read_text()
    assert hashlib.sha256(lock.read_bytes()).hexdigest() in ci
