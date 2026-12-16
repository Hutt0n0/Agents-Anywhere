FROM python:3.12-slim

WORKDIR /app

COPY --from=ghcr.io/astral-sh/uv:0.12.3 /uv /usr/local/bin/uv

ARG UV_INDEX_URL

COPY pyproject.toml ./
RUN uv sync --no-dev --no-install-project

COPY alembic.ini ./
COPY aa_control ./aa_control
COPY migrations ./migrations

ENV AA_CONTROL_HOST=0.0.0.0 \
    AA_CONTROL_PORT=8080

EXPOSE 8080

# M16: never run the control plane as root. `uv sync` above runs as root during the build, so the
# app tree (including /app/.venv) is handed to the service account afterwards; the uv cache must
# live somewhere writable because `uv run` still touches it for interpreter resolution.
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin aa \
    && chown -R 10001:10001 /app
ENV HOME=/home/aa \
    UV_CACHE_DIR=/tmp/uv-cache
USER 10001:10001

CMD ["uv", "run", "--no-sync", "python", "-m", "aa_control.main"]
