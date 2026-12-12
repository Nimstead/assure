# Nimstead Assure: the API server with the web UI and agent it serves.
# Base images are pinned by digest (tag kept for reading), so a signed release commit pins what gets built.
# Dependabot proposes new digests and versions (.github/dependabot.yml); scripts/check_pins.py keeps Python and Node
# in step with api/.python-version and web/.nvmrc.
FROM node:26-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# uv as a named stage: Dependabot reads FROM lines, not COPY --from=<image>
FROM ghcr.io/astral-sh/uv:0.13@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 AS uv

FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never PYTHONUNBUFFERED=1
WORKDIR /app/api
COPY api/pyproject.toml api/uv.lock api/README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY api/ ./
RUN uv sync --locked --no-dev
COPY agent/ /app/agent/
COPY --from=web /src/web/dist /app/web/dist
RUN useradd --system --home-dir /data nimstead && mkdir -p /data && chown nimstead /data
USER nimstead
# Keys, checkpoints and (without NIMSTEAD_DB) the SQLite database live in /data: mount a volume there.
ENV PATH=/app/api/.venv/bin:$PATH \
    NIMSTEAD_DB=sqlite:////data/nimstead.db \
    NIMSTEAD_SECRET_KEY_FILE=/data/nimstead-secret.key \
    NIMSTEAD_SIGNING_KEY_FILE=/data/nimstead-signing.pem \
    NIMSTEAD_SLH_KEY_FILE=/data/nimstead-signing-slh.key \
    NIMSTEAD_CHECKPOINT_DIR=/data/checkpoints \
    NIMSTEAD_RELEASE_DIR=/data/release
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --start-period=60s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=5)"
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn --factory nimstead.app:create_app --host 0.0.0.0 --port 8000 --proxy-headers"]
