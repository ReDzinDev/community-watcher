"""Tests for container packaging and security invariants (Spec section 10 rule 9 & section 12)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import cast

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = REPO_ROOT / "Dockerfile"
COMPOSE_FILE = REPO_ROOT / "docker-compose.yml"
DOCKERIGNORE = REPO_ROOT / ".dockerignore"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
PRESETS_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "presets.yml"
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"
DEPENDABOT = REPO_ROOT / ".github" / "dependabot.yml"

_PINNED_FROM_RE = re.compile(r"^FROM\s+\S+@sha256:[0-9a-f]{64}(\s+AS\s+\S+)?$", re.IGNORECASE)
_PINNED_USES_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}\Z")


def test_dockerfile_meets_security_and_packaging_policy() -> None:
    assert DOCKERFILE.exists(), "Dockerfile is missing"
    text = DOCKERFILE.read_text(encoding="utf-8")
    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

    from_lines = [line for line in lines if line.upper().startswith("FROM ")]
    assert len(from_lines) >= 2, "Dockerfile must use a multi-stage build"
    for line in from_lines:
        assert _PINNED_FROM_RE.fullmatch(line), (
            f"Base image must be pinned by sha256 digest: {line}"
        )

    assert "--require-hashes" in text
    assert "requirements.lock" in text
    assert "requirements-build.lock" in text
    assert "--no-build-isolation" in text
    assert "PYTHONDONTWRITEBYTECODE=1" in text
    assert "PYTHONUNBUFFERED=1" in text
    assert "DATA_DIR=/data" in text

    user_lines = [line for line in lines if line.upper().startswith("USER ")]
    assert user_lines, "Dockerfile must drop privileges with USER"
    final_user = user_lines[-1].split(None, 1)[1].strip()
    assert final_user not in {"0", "root", "0:0", "root:root"}

    assert 'ENTRYPOINT ["community-watcher"]' in text
    assert 'CMD ["run"]' in text
    assert not any(line.upper().startswith("VOLUME ") for line in lines), (
        "Avoid Dockerfile VOLUME instruction (unsupported by Railway; mount /data at runtime)"
    )


def test_docker_compose_enforces_read_only_volume_and_restart_policy() -> None:
    assert COMPOSE_FILE.exists(), "docker-compose.yml is missing"
    raw: object = yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    doc = cast(dict[str, object], raw)

    services = cast(dict[str, object], doc["services"])
    svc = cast(dict[str, object], services["community-watcher"])
    assert svc["restart"] == "unless-stopped"
    assert svc["read_only"] is True
    assert svc["env_file"] == ".env" or svc["env_file"] == [".env"]
    assert "no-new-privileges:true" in cast(list[object], svc["security_opt"])
    assert "ALL" in cast(list[object], svc["cap_drop"])

    volumes = cast(list[object], svc["volumes"])
    assert any(isinstance(v, str) and v.endswith(":/data") for v in volumes)
    bind = next(
        cast(dict[str, object], v)
        for v in volumes
        if isinstance(v, dict) and cast(dict[str, object], v).get("target") == "/app/config.yaml"
    )
    assert bind.get("read_only") is True
    bind_opts = cast(dict[str, object], bind.get("bind") or {})
    assert bind_opts.get("create_host_path") is False

    top_volumes = cast(dict[str, object], doc["volumes"])
    assert top_volumes, "docker-compose.yml must declare a named volume for /data"


def test_dockerignore_excludes_secrets_state_and_dev_artifacts() -> None:
    assert DOCKERIGNORE.exists(), ".dockerignore is missing"
    entries = {
        line.strip()
        for line in DOCKERIGNORE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for required in (".env", ".git", ".venv", "data/", "HANDOFF.md", "**/*.db", "config.yaml"):
        assert required in entries, f".dockerignore missing {required!r}"


def test_gitleaks_config_uses_narrow_and_allowlist_and_discord_webhook_rule() -> None:
    gl_path = REPO_ROOT / ".gitleaks.toml"
    assert gl_path.exists()
    text = gl_path.read_text(encoding="utf-8")
    assert 'condition = "AND"' in text
    assert 'regexTarget = "secret"' in text
    assert "discord-webhook-url" in text


def test_ci_workflow_pins_actions_to_shas_and_uses_minimal_permissions() -> None:
    assert CI_WORKFLOW.exists(), ".github/workflows/ci.yml is missing"
    raw: object = yaml.safe_load(CI_WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    doc = cast(dict[str, object], raw)

    assert doc.get("permissions") in ({}, {"contents": "read"})
    jobs = cast(dict[str, object], doc["jobs"])
    assert {"lint", "test", "security", "container"}.issubset(set(jobs))

    for job_name, job_obj in jobs.items():
        job = cast(dict[str, object], job_obj)
        perms = job.get("permissions")
        assert perms == {"contents": "read"}, f"job {job_name} must use contents: read"
        steps = cast(list[dict[str, object]], job["steps"])
        for step in steps:
            uses = step.get("uses")
            if isinstance(uses, str):
                assert _PINNED_USES_RE.fullmatch(uses), (
                    f"Action in job {job_name} must be pinned to 40-char commit SHA: {uses}"
                )
                if uses.startswith("actions/checkout@"):
                    step_with = cast(dict[str, object], step.get("with") or {})
                    assert step_with.get("persist-credentials") is False


def test_presets_workflow_pins_actions_and_scopes_permissions() -> None:
    assert PRESETS_WORKFLOW.exists(), ".github/workflows/presets.yml is missing"
    raw: object = yaml.safe_load(PRESETS_WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    doc = cast(dict[str, object], raw)

    raw_doc = cast(dict[object, object], raw)
    assert raw_doc.get("permissions") == {}
    triggers = cast(dict[str, object], raw_doc.get("on") or raw_doc.get(True))
    assert "schedule" in triggers
    assert "workflow_dispatch" in triggers

    jobs = cast(dict[str, object], doc["jobs"])
    for job_name, job_obj in jobs.items():
        job = cast(dict[str, object], job_obj)
        assert job.get("permissions") == {"contents": "read", "issues": "write"}
        steps = cast(list[dict[str, object]], job["steps"])
        for step in steps:
            uses = step.get("uses")
            if isinstance(uses, str):
                assert _PINNED_USES_RE.fullmatch(uses), (
                    f"Action in {job_name} must be pinned to 40-char commit SHA: {uses}"
                )
                if uses.startswith("actions/checkout@"):
                    step_with = cast(dict[str, object], step.get("with") or {})
                    assert step_with.get("persist-credentials") is False


def test_release_workflow_pins_actions_verifies_signed_tags_and_scopes_permissions() -> None:
    assert RELEASE_WORKFLOW.exists(), ".github/workflows/release.yml is missing"
    raw: object = yaml.safe_load(RELEASE_WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    raw_doc = cast(dict[object, object], raw)
    assert raw_doc.get("permissions") == {}
    triggers = cast(dict[str, object], raw_doc.get("on") or raw_doc.get(True))
    push_cfg = cast(dict[str, object], triggers["push"])
    assert "v*" in cast(list[object], push_cfg["tags"])

    jobs = cast(dict[str, object], raw_doc["jobs"])
    assert {"verify-tag", "checks", "publish"}.issubset(set(jobs))
    verify_job = cast(dict[str, object], jobs["verify-tag"])
    assert verify_job.get("permissions") == {"contents": "read"}
    verify_steps = cast(list[dict[str, object]], verify_job["steps"])
    verify_run = "\n".join(
        str(step.get("run", "")) for step in verify_steps if isinstance(step.get("run"), str)
    )
    assert "merge-base --is-ancestor" in verify_run
    assert "origin/main" in verify_run
    assert "gh api" in verify_run
    assert "git/ref/tags/" in verify_run
    assert "git/tags/" in verify_run
    assert ".object.type" in verify_run
    assert '"tag"' in verify_run
    assert ".verification.verified" in verify_run
    assert '"true"' in verify_run
    checkout_with = next(
        cast(dict[str, object], step.get("with") or {})
        for step in verify_steps
        if isinstance(step.get("uses"), str) and str(step["uses"]).startswith("actions/checkout@")
    )
    assert checkout_with.get("ref") == "main"
    assert checkout_with.get("fetch-depth") == 0
    assert checkout_with.get("persist-credentials") is False
    checks_job = cast(dict[str, object], jobs["checks"])
    assert checks_job.get("permissions") == {"contents": "read"}
    assert checks_job.get("needs") == "verify-tag"
    checks_text = str(checks_job)
    for command in ("ruff check .", "ruff format --check .", "pyright", "pytest -q"):
        assert command in checks_text

    publish_job = cast(dict[str, object], jobs["publish"])
    assert publish_job.get("needs") == ["verify-tag", "checks"]
    assert publish_job.get("permissions") == {
        "contents": "read",
        "packages": "write",
        "id-token": "write",
        "attestations": "write",
    }

    uses_seen: list[str] = []
    for job_name, job_obj in jobs.items():
        job = cast(dict[str, object], job_obj)
        steps = cast(list[dict[str, object]], job["steps"])
        for step in steps:
            uses = step.get("uses")
            if isinstance(uses, str):
                uses_seen.append(uses)
                assert _PINNED_USES_RE.fullmatch(uses), (
                    f"Action in {job_name} must be pinned to 40-char commit SHA: {uses}"
                )
                if uses.startswith("actions/checkout@"):
                    step_with = cast(dict[str, object], step.get("with") or {})
                    assert step_with.get("persist-credentials") is False

    assert any(u.startswith("docker/build-push-action@") for u in uses_seen)
    assert any(u.startswith("actions/attest-build-provenance@") for u in uses_seen)


def test_dockerfile_avoids_unpinned_external_syntax_frontend_pull() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert not any(line.strip().lower().startswith("# syntax=") for line in text.splitlines()), (
        "Dockerfile must use the built-in frontend, not an external unpinned syntax image"
    )


def test_requirements_lock_includes_python_313_audioop_conditional() -> None:
    text = (REPO_ROOT / "requirements.lock").read_text(encoding="utf-8")
    marker = 'audioop-lts==0.3.1 ; python_version >= "3.13" \\'
    assert marker in text
    block = text.split(marker, 1)[1].split("    # via discord-py", 1)[0]
    assert block.count("--hash=sha256:") >= 17


def test_release_workflow_avoids_dependency_caching_for_cache_poisoning_safety() -> None:
    text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    assert "cache:" not in text, "release.yml must not use dependency caches zizmor flags"


def test_workflows_install_hash_pinned_runtime_and_dev_tools() -> None:
    for path in (CI_WORKFLOW, PRESETS_WORKFLOW, RELEASE_WORKFLOW):
        text = path.read_text(encoding="utf-8")
        assert "--require-hashes" in text, f"{path.name} must install with --require-hashes"
        assert "requirements.lock" in text, f"{path.name} must install runtime from the lock"
        assert "--no-build-isolation --no-deps -e ." in text
        assert "pip install --upgrade pip" not in text
    assert (REPO_ROOT / "requirements-dev.lock").exists()
    for path in (CI_WORKFLOW, RELEASE_WORKFLOW):
        text = path.read_text(encoding="utf-8")
        assert "requirements-dev.lock" in text
        assert "--require-hashes" in text


def test_dependabot_covers_pip_docker_and_github_actions() -> None:
    assert DEPENDABOT.exists(), ".github/dependabot.yml is missing"
    raw: object = yaml.safe_load(DEPENDABOT.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    doc = cast(dict[str, object], raw)
    assert doc["version"] == 2
    updates = cast(list[dict[str, object]], doc["updates"])
    ecosystems = {str(u["package-ecosystem"]) for u in updates}
    assert {"pip", "docker", "github-actions"}.issubset(ecosystems)
    for upd in updates:
        cooldown = cast(dict[str, object], upd.get("cooldown") or {})
        days = cooldown.get("default-days")
        assert isinstance(days, int) and days >= 7
