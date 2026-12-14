"""Release and local-deployment evidence must fail closed on unverified inputs."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from packaging.markers import Marker

from infra.terraform import bootstrap_es
from scripts import tag_release
from tools import sbom_and_audit, validate_iac


def test_lock_marker_matches_windows_and_linux(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = tmp_path / "constraints"
    lock.write_text('base==1\ncolorama==0.4.6 ; sys_platform == "win32"\n', encoding="utf-8")
    for platform in ("win32", "linux", "darwin"):
        monkeypatch.setattr(
            sbom_and_audit,
            "_marker_matches",
            lambda marker, _extra, platform=platform: Marker(marker).evaluate(
                {"sys_platform": platform}
            ),
        )
        pins = sbom_and_audit._parse_requirements_lock(lock)
        assert pins["base"] == "1"
        assert ("colorama" in pins) == (platform == "win32")


def test_image_preflight_requires_matching_local_repository_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    image = "docker.elastic.co/elasticsearch/elasticsearch@sha256:" + "a9" * 32
    assert validate_iac.check_local_es_image(image.replace("a9" * 32, "0" * 64))
    monkeypatch.setattr(validate_iac.shutil, "which", lambda _: "docker")
    seen: list[list[str]] = []
    digests = [image]

    def inspect(cmd: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(digests))

    monkeypatch.setattr(validate_iac.subprocess, "run", inspect)
    assert validate_iac.check_local_es_image(image) == []
    assert seen[-1][1:3] == ["image", "inspect"]
    digests.clear()
    assert validate_iac.check_local_es_image(image)


def test_release_requires_trusted_signed_commit_and_verifies_new_tag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    git = shutil.which("git")
    keygen = shutil.which("ssh-keygen")
    if not git or not keygen:
        pytest.skip("Git and OpenSSH required for release signing")
    repo = tmp_path / "repo"
    repo.mkdir()
    key = tmp_path / "ephemeral-ed25519"
    subprocess.run(  # noqa: S603
        [keygen, "-q", "-t", "ed25519", "-f", str(key), "-N", ""],
        check=True,
        capture_output=True,
        timeout=15,
    )
    allowed = tmp_path / "allowed-signers"
    allowed.write_text(
        "tester@example.invalid " + key.with_suffix(".pub").read_text(), encoding="utf-8"
    )

    def git_run(*args: str) -> None:
        subprocess.run([git, *args], cwd=repo, capture_output=True, check=True, timeout=15)  # noqa: S603

    git_run("init", "-q")
    for name, value in {
        "user.name": "Temporary test signer",
        "user.email": "tester@example.invalid",
        "gpg.format": "ssh",
        "gpg.ssh.program": keygen,
        "user.signingkey": str(key),
        "gpg.ssh.allowedSignersFile": str(allowed),
    }.items():
        git_run("config", name, value)
    monkeypatch.setattr(tag_release, "_run_verify_submission", lambda _: (True, []))
    git_run("commit", "--allow-empty", "--no-gpg-sign", "-m", "unsigned")
    args = {"project_root": repo, "tag": "v0.0.1", "apply": True, "message": None}
    refused = tag_release.run_tag_release(**args)
    assert not refused["created"] and any("SSH signature" in err for err in refused["errors"])
    git_run("commit", "--allow-empty", "-S", "-m", "signed test commit")
    result = tag_release.run_tag_release(**args)
    assert result["ok"] and result["created"] and result["signature_verified"], result["errors"]
    git_run("verify-tag", "v0.0.1")


def test_bootstrap_roles_are_node_scoped_and_existing_identity_is_protected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan = bootstrap_es.build_plan("logs-cisco_asa.log-default", "l15-release-test")
    assert set(plan["eval-es"]) == {"l15-read", "l15-g5-sim"}
    assert set(plan["sandbox-es"]) == {"l15-read", "l15-release-test"}
    assert plan["sandbox-es"]["l15-release-test"]["indices"] == []
    assert plan["eval-es"]["l15-g5-sim"]["indices"][0]["names"] == ["logs-cisco_asa.log-default"]
    with pytest.raises(ValueError):
        bootstrap_es.build_plan("*", "l15-release-test")
    monkeypatch.setattr(bootstrap_es.getpass, "getpass", lambda _: "ephemeral-test-password")
    monkeypatch.setattr(bootstrap_es, "request", lambda *_: (200, {"l15-read": {"metadata": {}}}))
    with pytest.raises(RuntimeError, match="ownership check failed"):
        bootstrap_es.apply_node("docker", "eval-es", plan["eval-es"], "/test/ca.crt")


def test_es_bootstrap_secrets_are_only_sent_on_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    received = []

    def call(binary: str, args: list[str], data: bytes) -> bytes:
        received.append((args, data))
        return b"{}\n200"

    monkeypatch.setattr(bootstrap_es, "docker_call", call)
    result = bootstrap_es.request(
        "docker",
        "eval-es",
        "test-encoded-auth",
        "/ca",
        "PUT",
        "/_security/user/l15-read",
        {"password": "test-secret"},
    )
    assert result == (200, {})
    argv, config = received.pop()
    assert "test-encoded-auth" not in " ".join(argv) and "test-secret" not in " ".join(argv)
    assert b"test-encoded-auth" in config and b"test-secret" in config
