# TODO: pin the base image by digest.
FROM python:3.13-slim-bookworm AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv --without-pip /venv
COPY requirements.txt .
RUN pip --python /venv/bin/python install -r requirements.txt
# semgrep pins mcp==1.29.0 (CVE-2026-115563, fixed in 1.30.0). The MCP feature is unused here,
# so override it, then smoke-test that semgrep still starts.
RUN pip --python /venv/bin/python install mcp==1.30.0 \
 && SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off /venv/bin/semgrep --version

FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/venv/bin:$PATH"
RUN apt-get update \
 && apt-get install -y --no-install-recommends cppcheck \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10002 --no-create-home --shell /usr/sbin/nologin worker
COPY --from=builder /venv /venv
# pip/setuptools are not needed at runtime and ship vendored libraries with known CVEs
RUN /usr/local/bin/python -m pip uninstall -y pip setuptools wheel
WORKDIR /srv
COPY worker_app ./worker_app
COPY rules ./rules
USER 10002:10002
CMD ["python", "-m", "worker_app.main"]
