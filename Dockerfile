# MalGuard AI -- production image.
#
# Replaces the M10 Dockerfile, which was wrong in five independent ways. Each is
# called out below so the reason survives the next person who finds it tempting
# to "simplify" this file back.
#
#   1. It based the image on python:3.11 while the entire pinned environment is
#      CPython 3.12. The lock has no 3.11 resolution and no 3.11 wheels.
#   2. It ran `pip install -r requirements.lock.txt` with the toolchain step
#      omitted, which is the step the lock file itself says is not optional.
#   3. It ran `COPY . .`, which put the 10 GB corpora, the 1.4 GB of model
#      binaries, data/malguard.db and .env into the image. .dockerignore and the
#      explicit COPYs below both exist to prevent that.
#   4. It ran as root.
#   5. It ran uvicorn with --reload and no health check, which is a development
#      server wearing a production image.
#
# The build is multi-stage so the compiler toolchain, the wheels' build
# dependencies and the pip cache do not exist in the runtime image. The runtime
# stage keeps only the virtualenv and the application source.

# Pinned by digest, not just by tag. A tag is a moving pointer: "3.12-slim-bookworm"
# today is a different set of packages (notably OpenSSL and glibc) the next time
# Debian publishes a point release, and this image ships a patch for OpenSSL 3 that
# depends on the exact runtime it was validated against. Pinning the digest makes
# the base reproducible; bump it deliberately, and re-run the lifecycle and feature
# extraction checks when you do. Digest recorded 2026-10-01.
ARG PYTHON_BASE=python@sha256:392307d22300de8b5986851a12d9176dfc0fc073e65bf6523ebd7dcbeb23564e

# Build the React console separately so Node/npm never enter the production
# runtime image. The lockfile is authoritative and npm ci must stay reproducible.
FROM node:22-bookworm-slim AS frontend_builder
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build


# ---------------------------------------------------------------------------
# stage 1: build the environment
# ---------------------------------------------------------------------------
FROM ${PYTHON_BASE} AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

# Some pinned dependencies have no manylinux wheel for CPython 3.12 on arm64, and
# several (lief, androguard, xgboost) build from source even on x86-64. The
# toolchain is therefore a real requirement of this image, not a convenience.
RUN apt-get update \
    && apt-get upgrade --no-install-recommends -y \
    && apt-get install --no-install-recommends -y \
        build-essential \
        git \
        libmagic1 \
    && rm -rf /var/lib/apt/lists/*

# The pinned installer comes first and on its own, exactly as
# requirements.lock.txt instructs. Without this layer the thrember line fails to
# parse on the image's default pip.
COPY requirements-toolchain.txt ./
RUN python -m pip install --no-cache-dir -r requirements-toolchain.txt

# Dependencies are installed before the application source is copied so that an
# edit to malguard/ does not invalidate the expensive layer.
COPY requirements.lock.txt pyproject.toml README.md ./
COPY artifacts/m9_2/thrember_dist/ artifacts/m9_2/thrember_dist/

# Verify the vendored wheel before it is installed, rather than trusting that the
# file at that path is still the one M9.2 verified. If someone replaces the
# wheel, the build stops here instead of shipping an unreviewed dependency that
# no public registry can vouch for.
RUN set -eu; \
    wheel="artifacts/m9_2/thrember_dist/thrember-0.1.0-py3-none-any.whl"; \
    expected="412109e22110a1a5dbf8aeee5f667dc2a2cb3b1326307f3709321609dcaf3265"; \
    actual="$(sha256sum "$wheel" | cut -d' ' -f1)"; \
    if [ "$actual" != "$expected" ]; then \
        echo "FATAL: thrember wheel hash mismatch" >&2; \
        echo "  expected $expected" >&2; \
        echo "  actual   $actual" >&2; \
        exit 1; \
    fi; \
    echo "thrember wheel verified: $actual"

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
RUN pip install --no-cache-dir -r requirements.lock.txt

# The application is installed editable with --no-deps so the lock file stays
# authoritative: resolving dependencies again here is how an image drifts away
# from the environment the tests ran against. The .pth this leaves behind points
# at /build, which does not exist in the runtime stage; PYTHONPATH=/srv/app is
# what actually puts the application on the path, and it is set explicitly below
# rather than left to depend on the working directory.
COPY malguard/ malguard/
COPY config/ config/
RUN pip install --no-cache-dir --no-deps -e .

# thrember -> signify -> oscrypto 1.3.0 cannot parse OpenSSL 3.0.22's version
# string on Linux, so every PE feature vector came back empty instead of
# raising. oscrypto is unmaintained (1.3.0 is its final release), so there is no
# upstream fix; the patch widens one version regex and refuses to run if the
# file is not the shape it expects. Its rationale is in the script's docstring
# and the limitation is recorded in docs/deployment/SECURITY_LIMITATIONS.md.
COPY patches/oscrypto_openssl3_version.py ./patches/
RUN python patches/oscrypto_openssl3_version.py

# ---------------------------------------------------------------------------
# stage 2: runtime
# ---------------------------------------------------------------------------
FROM ${PYTHON_BASE} AS runtime

# MIT matches pyproject.toml's license field. A container label saying
# "Proprietary" while the package metadata says MIT makes the image metadata
# unusable for automated compliance scanning: neither value can be trusted.
LABEL org.opencontainers.image.title="MalGuard AI" \
      org.opencontainers.image.description="Static malware triage service (FASTAPI + SQLite)" \
      org.opencontainers.image.licenses="MIT"

# These names are the Settings field names with the MALGUARD_ prefix the
# Settings class declares (env_prefix="MALGUARD_"). They are not invented here:
# upload_dir, quarantine_dir, model_dir, dataset_dir and report_dir are the
# fields in config/settings.py, and a name that does not match one is silently
# ignored by pydantic-settings, which is the same "set but did not take effect"
# class of bug that caused the M10.1 database incident.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    PATH="/opt/venv/bin:$PATH" \
    MALGUARD_ENV=production \
    MALGUARD_DEBUG=false \
    MALGUARD_DATA_DIR=/srv/data \
    MALGUARD_UPLOAD_DIR=/srv/data/uploads \
    MALGUARD_QUARANTINE_DIR=/srv/data/quarantine \
    MALGUARD_REPORT_DIR=/srv/data/reports \
    MALGUARD_RETENTION_DIR=/srv/data/retention \
    MALGUARD_MODEL_DIR=/srv/models \
    MALGUARD_DATASET_DIR=/srv/datasets \
    MALGUARD_LOG_FILE=/srv/data/logs/malguard.log \
    MALGUARD_HOST=0.0.0.0 \
    MALGUARD_PORT=8000 \
    MALGUARD_MIGRATE_ON_STARTUP=false \
    MALGUARD_REQUIRE_WORKER_LANDLOCK=true

# libmagic1 at runtime because malguard validates uploads by content sniffing.
# python-magic dlopens libmagic; it is not optional at runtime just because the
# library happened to be present in the builder.
#
# libssl3 is required by signify/oscrypto for Authenticode parsing.
# libgomp1 is required by xgboost/lightgbm (OpenMP runtime).
# libstdc++6 and libgcc-s1 are transitive for compiled C++ extensions.
RUN apt-get update \
    && apt-get upgrade --no-install-recommends -y \
    && apt-get install --no-install-recommends -y \
        libmagic1 \
        libssl3 \
        libgomp1 \
        libstdc++6 \
        libgcc-s1 \
        libseccomp2 \
        curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 malguard \
    && useradd --system --uid 10001 --gid 10001 --home-dir /srv --shell /usr/sbin/nologin malguard

COPY --from=builder /opt/venv /opt/venv

# The application source sits beside config/ and alembic.ini rather than only in
# site-packages, because Settings.alembic_ini_path resolves a relative
# alembic.ini against the parent of config/ and alembic.ini's script_location is
# the relative path malguard/db/migrations. This layout is what those two
# resolutions expect; scattering the same package into site-packages as well
# would give two copies of every module and no way to say which one is live.
WORKDIR /srv/app
COPY --from=builder /build/malguard/ /srv/app/malguard/
COPY --from=builder /build/config/ /srv/app/config/
COPY alembic.ini pyproject.toml ./
# Ship the built React SPA at the path resolved by malguard.frontend.spa._dist_dir().
COPY --from=frontend_builder --chown=10001:10001 /frontend/dist/ /srv/app/frontend/dist/
ENV PYTHONPATH=/srv/app

# The container runs unprivileged. The directories the process writes to are
# created here and chowned once, at build time, rather than at startup by root.
# /srv/datasets is in this list because Settings.dataset_dir defaults to the
# relative "./datasets": under WORKDIR /srv/app that resolved to an unwritable
# path and dataset registration died with PermissionError on every boot, leaving
# the inventory silently incomplete. It is a volume in docker-compose.yml.
RUN mkdir -p /srv/data/uploads /srv/data/reports /srv/models /srv/datasets && \
    chown -R malguard:malguard /srv/data /srv/models /srv/datasets

USER malguard:malguard

# The container is deliberately NOT given a database at build time. The data
# directory is a volume, and whether it holds a disposable or a production
# database is decided by which compose file is used and by the environment --
# see docs/deployment/DATABASE_OPERATIONS.md.
#
# MALGUARD_MIGRATE_ON_STARTUP is false, not a default that happens to be false.
# An image that migrates on boot is an image that can rewrite whatever database
# it was pointed at, which is how the 2026-09-29 incident happened. Schema
# changes go through `python -m malguard.db.migrate_verified --upgrade
# --expect-path <path>`, which prints the target, verifies it, backs up, and
# restores on failure.

EXPOSE 8000

# /api/v1/health/live is the only unauthenticated endpoint and it answers
# whether the process is serving, nothing else. /api/v1/health is the detailed
# check, it discloses paths, versions and model names, and it requires
# authentication, so it is deliberately not the probe target.
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/api/v1/health/live || exit 1

# One worker, no --reload. The application holds a SQLite handle and a thread
# pool; running several Uvicorn workers against one SQLite file is how the
# database ends up locked, and the analysis pool would be duplicated per worker
# instead of bounded. Scale with replicas on separate volumes, not with workers.
#
# --timeout-graceful-shutdown is set above the application's own 30s drain so
# Uvicorn waits for the lifespan shutdown handler -- which finishes in-flight
# analyses and releases the database -- instead of killing the process mid-drain.
ENTRYPOINT ["python", "-m", "malguard.api.server_entry"]