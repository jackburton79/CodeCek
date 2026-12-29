# TODO: pin the base image by digest (python:3.13-slim-bookworm@sha256:...).
# Dependabot (docker ecosystem) keeps it updated once pinned.
FROM python:3.14-slim-bookworm AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv --without-pip /venv
COPY requirements.txt .
RUN pip --python /venv/bin/python install -r requirements.txt

FROM python:3.14-slim-bookworm
# Debian security fixes published after the base image was built (it is not rebuilt daily).
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/venv/bin:$PATH"
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
 && mkdir /data /uploads && chown 10001:10001 /data /uploads
COPY --from=builder /venv /venv
# pip/setuptools are not needed at runtime and ship vendored libraries with known CVEs
RUN /usr/local/bin/python -m pip uninstall -y pip setuptools wheel
WORKDIR /srv
COPY app ./app
# Shown in the web UI; the release workflow passes the tag (for example v1.2.3).
ARG APP_VERSION=dev
ENV APP_VERSION=$APP_VERSION
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"]
# --no-access-log: one line per request would record the client IP address (the real one, from
# X-Forwarded-For) with no retention limit. Security-relevant events go to the event log, which
# holds no IP addresses (app/events.py).
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--no-access-log"]
