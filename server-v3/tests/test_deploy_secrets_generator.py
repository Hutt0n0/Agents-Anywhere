"""Guards the self-hosted secrets generator, which assembles the only `.env` a fresh deployment has.

Two defects shipped here before this file existed, and both broke a fresh `docker compose up`
completely while every other test stayed green:

* the generator hand-rolled the router's `MESHCALL_ROUTER_AUTH` digest;
* that digest contains `$`, which Docker Compose interpolates inside `.env` values, so the salt and
  key were expanded to empty strings and `meshcall-router` refused the hash and restart-looped.

These checks run the real script and assert on the file it writes, because the failure mode was in
the generated artefact, not in any Python code path.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKER_DIR = REPO_ROOT / "docker" / "v3"
GENERATOR = DOCKER_DIR / "gen-secrets.sh"

pytestmark = pytest.mark.skipif(
    not GENERATOR.exists(), reason="self-hosted deployment templates are not present"
)

# Keys whose generated values must survive Compose interpolation untouched.
SECRET_KEYS = (
    "POSTGRES_PASSWORD",
    "REDIS_PASSWORD",
    "AA_CONTROL_SECRET",
    "AA_ROUTER_PASSWORD",
    "AA_CONTROL_SETUP_TOKEN",
    "MESHCALL_ROUTER_AUTH",
)


def _run_generator(tmp_path: Path) -> dict[str, str]:
    out = tmp_path / ".env"
    env = dict(os.environ)
    # The generator must not touch the developer's real .env, so always redirect it.
    env.pop("AA_DOMAIN", None)
    completed = subprocess.run(
        ["bash", str(GENERATOR), "--out", str(out)],
        cwd=DOCKER_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert out.exists(), "gen-secrets.sh did not write the requested .env"

    values: dict[str, str] = {}
    for raw in out.read_text(encoding="utf-8").splitlines():
        if not raw or raw.lstrip().startswith("#") or "=" not in raw:
            continue
        key, value = raw.split("=", 1)
        values[key] = value
    return values


@pytest.fixture(scope="module")
def generated(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    return _run_generator(tmp_path_factory.mktemp("gen-secrets"))


def test_every_generated_secret_is_present_and_strong(generated: dict[str, str]) -> None:
    for key in SECRET_KEYS:
        assert key in generated, f"{key} is missing from the generated .env"
        assert generated[key], f"{key} was generated empty"
    # Signing key material must clear the control plane's 32-byte minimum.
    assert len(generated["AA_CONTROL_SECRET"]) >= 32
    assert len(generated["AA_CONTROL_SETUP_TOKEN"]) >= 32


def test_generated_values_never_leave_a_bare_dollar_sign(generated: dict[str, str]) -> None:
    """Compose would expand `$name` inside `.env`, silently emptying part of the value.

    A literal dollar must be written as `$$`; any single `$` that is not part of a `$$` pair means the
    generated file will be corrupted by Compose before the container ever sees it.
    """
    for key, value in generated.items():
        leftover = re.sub(r"\$\$", "", value)
        assert "$" not in leftover, (
            f"{key} contains an unescaped '$', which Compose would interpolate: {value[:80]!r}"
        )


def test_router_auth_json_survives_compose_escaping(generated: dict[str, str]) -> None:
    """Un-escape the way Compose does, then require a digest the router actually accepts."""
    raw = generated["MESHCALL_ROUTER_AUTH"]
    unescaped = raw.replace("$$", "$")
    auth = json.loads(unescaped)

    users = auth["users"]
    assert users, "router auth JSON has no users"
    control = users[0]
    assert control["username"] == "control"
    assert "register" in control and "call" in control

    digest = control["password_hash"]
    # Shape produced by `meshcall-router hash-password`: pbkdf2-sha256$<iters>$<salt hex>$<key hex>.
    parts = digest.split("$")
    assert len(parts) == 4, f"unexpected digest shape: {digest!r}"
    scheme, iterations, salt_hex, key_hex = parts
    assert scheme == "pbkdf2-sha256"
    assert iterations.isdigit() and int(iterations) >= 600_000
    assert re.fullmatch(r"[0-9a-f]{32}", salt_hex), "salt must be 16 random bytes as hex"
    assert re.fullmatch(r"[0-9a-f]{64}", key_hex), "key must be 32 bytes as hex"


def test_compose_renders_with_the_generated_env(generated: dict[str, str], tmp_path: Path) -> None:
    """The whole point of the file is `docker compose up`; prove Compose accepts it.

    Skipped when the Docker CLI is unavailable (CI images without a daemon), because `compose config`
    only needs the client, but we still do not want a hard failure there.
    """
    if not _has_docker_compose():
        pytest.skip("docker compose CLI is unavailable")

    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(f"{key}={value}" for key, value in generated.items()) + "\nAA_DOMAIN=aa.example.test\n",
        encoding="utf-8",
    )
    completed = subprocess.run(
        ["docker", "compose", "--env-file", str(env_file), "-f", str(DOCKER_DIR / "compose.yml"), "config"],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert completed.returncode == 0, completed.stderr[-2000:]
    rendered = completed.stdout
    # Every secret must reach the rendered config; a blank value here means Compose expanded it away.
    assert "AA_CONTROL_SECRET" in rendered
    assert not re.search(r"AA_CONTROL_SECRET:\s*[\"']?[\"']?\s*$", rendered, re.MULTILINE)


def _has_docker_compose() -> bool:
    try:
        completed = subprocess.run(
            ["docker", "compose", "version"], capture_output=True, text=True, timeout=60
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def test_compose_passes_the_single_owner_switch_to_the_control_plane() -> None:
    """The sharing flag is a documented escape hatch, so Compose has to forward it.

    The default (off) hid a bug where `.env` set the variable but no service ever received it, so
    enabling sharing on a Docker deployment silently did nothing.
    """
    for name in ("compose.yml", "compose.cluster.yml"):
        text = (DOCKER_DIR / name).read_text(encoding="utf-8")
        assert "AA_CONTROL_DEVICE_SHARING_ENABLED" in text, f"{name} does not forward the sharing switch"
        assert "AA_CONTROL_REGISTRATION_OPEN" in text, f"{name} does not forward the registration switch"
