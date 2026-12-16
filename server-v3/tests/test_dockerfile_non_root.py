"""M16 — the server-v3 image must not run as root.

Static check only: building the image is slow and needs network access, so this pins the Dockerfile
structure instead. The migrate service in ``docker/v3/compose.yml`` uses the same image, so the
service account has to own ``/app`` (including ``.venv``) and have a writable uv cache.
"""

from __future__ import annotations

from pathlib import Path

SERVER_ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = SERVER_ROOT / "Dockerfile"


def _instructions() -> list[str]:
    """Dockerfile instructions with comments and blank lines removed (line continuations merged)."""
    raw = DOCKERFILE.read_text(encoding="utf-8")
    joined = raw.replace("\\\n", " ")
    return [
        line.strip()
        for line in joined.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def test_server_image_drops_root_before_the_entrypoint() -> None:
    instructions = _instructions()

    assert "USER 10001:10001" in instructions, "server-v3 Dockerfile must switch to uid 10001"

    user_index = instructions.index("USER 10001:10001")
    cmd_index = max(index for index, line in enumerate(instructions) if line.startswith("CMD "))
    assert user_index < cmd_index, "USER must come before CMD"

    # No later stage may switch back to root.
    later_users = [line for line in instructions[user_index + 1 :] if line.startswith("USER ")]
    assert later_users == []


def test_server_image_creates_the_service_account_and_hands_over_the_app_tree() -> None:
    instructions = _instructions()
    user_index = instructions.index("USER 10001:10001")

    useradd_index = next(
        (index for index, line in enumerate(instructions) if "useradd --uid 10001" in line),
        None,
    )
    assert useradd_index is not None, "a uid-10001 service account must be created"
    assert "nologin" in instructions[useradd_index]
    # The account creation and the ownership hand-over are one RUN instruction on purpose: the
    # files created by `uv sync` above are still owned by root otherwise.
    assert "chown -R 10001:10001 /app" in instructions[useradd_index]

    chown_index = next(
        (index for index, line in enumerate(instructions) if "chown -R 10001:10001 /app" in line),
        None,
    )
    assert chown_index is not None, "the app tree (including .venv) must be owned by uid 10001"
    assert chown_index < user_index


def test_server_image_gives_the_service_account_a_writable_home_and_uv_cache() -> None:
    instructions = _instructions()
    env_lines = [line for line in instructions if line.startswith("ENV ")]

    assert any("HOME=/home/aa" in line for line in env_lines), "uv needs a writable HOME"
    assert any("UV_CACHE_DIR=/tmp/uv-cache" in line for line in env_lines), (
        "the uv cache must stay writable for `uv run` (the image never runs as root again)"
    )
