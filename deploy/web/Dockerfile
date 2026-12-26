# Strix web UI (`strix web`): a long-running, password-protected console that
# launches and controls headless scans. Build from the repository root:
#
#   docker build -f deploy/web/Dockerfile -t strix-web \
#     --build-arg STRIX_WEB_COMMIT=$(git rev-parse HEAD) \
#     --build-arg STRIX_WEB_REPO=$(git remote get-url origin) .
#
# The two build args tell Settings -> Version what this image was built from;
# the UI's "Update now" sets them itself.
#
# Scans start sandbox containers through the host Docker daemon, so the
# container needs the Docker socket, host networking and the data directory
# mounted at the same absolute path as on the host (see docker-compose.yml).

# --- 1. build the SPA bundle -------------------------------------------------
FROM node:22-bookworm-slim AS ui
WORKDIR /ui
COPY strix/interface/viewer/frontend/package.json strix/interface/viewer/frontend/package-lock.json strix/interface/viewer/frontend/.npmrc ./frontend/
# npm installs the build's native parts as optional dependencies and says
# nothing when the download of one of them fails. The check loads them in the
# step that installed them, so such an install fails here, names what is
# missing, and is never cached.
COPY deploy/web/check-ui-tools.mjs ./frontend/
RUN cd frontend && npm ci --no-audit --no-fund && node check-ui-tools.mjs
COPY strix/interface/viewer/frontend ./frontend
RUN mkdir -p static && cd frontend && npm run build -- --outDir /ui/static --emptyOutDir

# --- 2. runtime --------------------------------------------------------------
FROM python:3.12-slim-bookworm

# git clones repository targets; tini reaps the scan processes and forwards
# signals so a container stop interrupts scans cleanly; the ssh client reaches
# lab hosts (strix/interface/web/lab_hosts.py).
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates tini openssh-client \
 && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
# Strix checks for and pulls sandbox images with the docker CLI; it talks to the
# host daemon through the mounted socket.
COPY --from=docker:27-cli /usr/local/bin/docker /usr/local/bin/docker
# The research lab deploys open-source projects with their compose files
# (rendered and sanitized first; see strix/interface/web/lab_deploy.py).
COPY --from=docker/compose-bin:v5.8.1 /docker-compose /usr/libexec/docker/cli-plugins/docker-compose

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/app/.venv
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project
COPY strix ./strix
COPY scripts ./scripts
# Editable install: skips the Go TUI build hook (the web UI runs scans headless).
RUN uv sync --frozen --no-dev
COPY --from=ui /ui/static ./strix/interface/viewer/static

ENV PATH=/app/.venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    STRIX_WEB_HOST=0.0.0.0 \
    STRIX_WEB_PORT=8420 \
    STRIX_NO_UPDATE_CHECK=1

# Last, so a new commit rebuilds only this layer: what the image was built from.
ARG STRIX_WEB_COMMIT=unknown
ARG STRIX_WEB_REPO=
RUN python -m strix.interface.web.versions --write-build-info /app/BUILD_INFO.json \
        "$STRIX_WEB_COMMIT" "$STRIX_WEB_REPO"

EXPOSE 8420
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["strix", "web"]
