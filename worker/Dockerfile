# TODO: pin the base image by digest.
FROM python:3.13-slim-bookworm AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv --without-pip /venv
COPY requirements.txt .
RUN pip --python /venv/bin/python install -r requirements.txt
RUN /venv/bin/bandit --version

# Opengrep (LGPL-2.1 fork of Semgrep CE): the static binary of the release, pinned by SHA-256.
# To upgrade, change the version and both hashes, after checking the release signatures (cosign).
FROM --platform=$BUILDPLATFORM python:3.13-slim-bookworm AS opengrep
ARG TARGETARCH
ARG OPENGREP_VERSION=2.1.0
ARG OPENGREP_SHA256_AMD64=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974
ARG OPENGREP_SHA256_ARM64=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092
RUN case "$TARGETARCH" in \
      amd64) arch=x86; sum="$OPENGREP_SHA256_AMD64" ;; \
      arm64) arch=aarch64; sum="$OPENGREP_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && python -c "import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], '/opengrep')" \
      "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_${arch}" \
 && echo "$sum  /opengrep" | sha256sum -c - \
 && chmod 0755 /opengrep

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
COPY --from=opengrep /opengrep /usr/local/bin/opengrep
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
