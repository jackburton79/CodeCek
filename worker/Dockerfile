# TODO: pin the base image by digest.
FROM python:3.13-slim-bookworm AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv --without-pip /venv
COPY requirements.txt .
RUN pip --python /venv/bin/python install -r requirements.txt
# semgrep pins old versions of some dependencies with known CVEs (mcp 1.29.0, opentelemetry-api
# 1.37.0, wcmatch 8.5.2). Override them with the fixed releases (pip warns about the conflict,
# which is expected), then smoke-test that semgrep still starts. CI scans the installed packages
# (pip-audit) and runs the real scanner on samples, so a broken override fails the build.
# The opentelemetry-* packages must move together, so upgrade every installed one.
RUN otel="$(/venv/bin/python -c "import importlib.metadata as m; print(' '.join(sorted({d.metadata['Name'] for d in m.distributions() if d.metadata['Name'].startswith('opentelemetry-')})))")" \
 && pip --python /venv/bin/python install --upgrade mcp==1.30.0 wcmatch==11.2 "opentelemetry-api>=1.45.2" $otel \
 && SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off /venv/bin/semgrep --version

# gitleaks: a static Go binary, downloaded once and checked against a pinned checksum (the
# values come from the release's gitleaks_<version>_checksums.txt; update all three together).
FROM python:3.13-slim-bookworm AS gitleaks
ARG TARGETARCH
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256_AMD64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) arch=x64; sha="${GITLEAKS_SHA256_AMD64}" ;; \
      arm64) arch=arm64; sha="${GITLEAKS_SHA256_ARM64}" ;; \
      *) echo "unsupported architecture: '${TARGETARCH}'" >&2; exit 1 ;; \
    esac; \
    python -c "import hashlib,sys,urllib.request as u; data=u.urlopen(sys.argv[1], timeout=60).read(); assert hashlib.sha256(data).hexdigest()==sys.argv[2], 'checksum mismatch'; open('/tmp/gitleaks.tgz','wb').write(data)" \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${arch}.tar.gz" "$sha"; \
    tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks; \
    /usr/local/bin/gitleaks version

FROM python:3.13-slim-bookworm
ENV WORKER_ISOLATED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/venv/bin:$PATH"
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends cppcheck \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10002 --no-create-home --shell /usr/sbin/nologin worker
COPY --from=builder /venv /venv
COPY --from=gitleaks /usr/local/bin/gitleaks /usr/local/bin/gitleaks
# pip/setuptools are not needed at runtime and ship vendored libraries with known CVEs
RUN /usr/local/bin/python -m pip uninstall -y pip setuptools wheel
WORKDIR /srv
COPY worker_app ./worker_app
COPY rules ./rules
COPY gitleaks.toml /srv/gitleaks.toml
USER 10002:10002
CMD ["python", "-m", "worker_app.main"]
