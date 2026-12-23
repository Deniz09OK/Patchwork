# Recorder of the terminal demo: VHS plus Patchwork, installed from this repository.
# Started only by demo/scripts/record.sh (Compose profile "record"). See ../README.md.
#
# The build context is the repository root; Dockerfile.dockerignore lets in only what the package
# needs. Every base image is pinned by the digest of its multi-architecture index.
FROM ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af AS uv

FROM ghcr.io/charmbracelet/vhs:v2.0.1@sha256:fa3ee7d3a83ff04336b62cb9071ba81ad6a8ef3f55942d15b3d3cc40252b961c AS build
COPY --from=uv /uv /usr/local/bin/uv
# A standalone Python (VHS ships none), kept with the environment in one folder to copy.
ENV UV_PYTHON_INSTALL_DIR=/opt/patchwork/python \
    UV_PROJECT_ENVIRONMENT=/opt/patchwork/venv \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1
WORKDIR /src
# The dependencies come from uv.lock ("--frozen": the build never changes it).
COPY pyproject.toml uv.lock .python-version README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src/ src/
COPY knowledge/ knowledge/
RUN uv sync --frozen --no-dev --no-editable

FROM ghcr.io/charmbracelet/vhs:v2.0.1@sha256:fa3ee7d3a83ff04336b62cb9071ba81ad6a8ef3f55942d15b3d3cc40252b961c
COPY --from=build /opt/patchwork /opt/patchwork
COPY demo/recorder/demo.tape demo/recorder/check.py /opt/recorder/
COPY demo/recorder/recorder.sh /usr/local/bin/recorder
# - the scripts are normalized to LF (a Windows checkout may have converted them);
# - the cache folder exists, so that its volume belongs to the unprivileged user.
RUN set -eu; \
    sed -i 's/\r$//' /opt/recorder/demo.tape /opt/recorder/check.py /usr/local/bin/recorder; \
    chmod 755 /usr/local/bin/recorder; \
    install -d -o 1976 -g 1976 /home/recorder /home/recorder/.patchwork
ENV HOME=/home/recorder \
    PATH=/opt/patchwork/venv/bin:/usr/local/bin:/usr/bin:/bin
USER 1976:1976
WORKDIR /vhs
# The container only waits: record.sh runs each step with "docker compose exec".
ENTRYPOINT ["sleep"]
CMD ["infinity"]
