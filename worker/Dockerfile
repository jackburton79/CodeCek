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
 && SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off /venv/bin/semgrep --version \
 && /venv/bin/bandit --version

# gitleaks: built from the release tag instead of using the published binary, which is built with
# an old Go toolchain and old dependencies and fails the image scan (Go standard library, x/crypto,
# x/text, klauspost/compress). Same source, current toolchain, the three modules raised to the
# versions the scan asks for. go.sum still verifies every module. Drop the "go get" line once a
# release ships with fixed dependencies.
FROM --platform=$BUILDPLATFORM golang:1.27.3-alpine AS gitleaks
ARG TARGETARCH
ARG GITLEAKS_VERSION=8.30.1
RUN apk add --no-cache git
RUN git clone --quiet --depth 1 --branch "v${GITLEAKS_VERSION}" https://github.com/gitleaks/gitleaks.git /src
WORKDIR /src
RUN go get golang.org/x/crypto@v0.55.0 golang.org/x/text@v0.41.0 github.com/klauspost/compress@v1.18.7 \
 && go mod tidy \
 && CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH}" go build -trimpath -ldflags "-s -w" -o /out/gitleaks .

FROM python:3.13-slim-bookworm
ENV WORKER_ISOLATED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/venv/bin:$PATH"
# cppcheck comes from the Debian release of the base image, so its version (and with it what our
# library files in cppcheck-rules/ may use, and the ids of its checks) only changes with the base image.
# CI loads worker/cppcheck-rules/haiku.cfg with this cppcheck on a sample, so a change that breaks it
# fails the build.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends cppcheck \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10002 --no-create-home --shell /usr/sbin/nologin worker
COPY --from=builder /venv /venv
COPY --from=gitleaks /out/gitleaks /usr/local/bin/gitleaks
# pip/setuptools are not needed at runtime and ship vendored libraries with known CVEs
RUN /usr/local/bin/python -m pip uninstall -y pip setuptools wheel
WORKDIR /srv
COPY worker_app ./worker_app
COPY rules ./rules
COPY cppcheck-rules ./cppcheck-rules
COPY gitleaks.toml /srv/gitleaks.toml
COPY bandit.yaml /srv/bandit.yaml
USER 10002:10002
CMD ["python", "-m", "worker_app.main"]
