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
# Its own user: the GitHub App key file belongs to it and to nobody else.
RUN useradd --system --uid 10005 --no-create-home --shell /usr/sbin/nologin broker
COPY --from=builder /venv /venv
RUN /usr/local/bin/python -m pip uninstall -y pip setuptools wheel
WORKDIR /srv
COPY broker_app ./broker_app
USER 10005:10005
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2).status == 200 else 1)"]
CMD ["python", "-m", "broker_app.main"]
