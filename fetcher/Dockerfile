# TODO: pin the base image by digest.
FROM python:3.13-slim-bookworm AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv --without-pip /venv
COPY requirements.txt .
RUN pip --python /venv/bin/python install -r requirements.txt

FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/venv/bin:$PATH"
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10003 --no-create-home --shell /usr/sbin/nologin fetcher \
 && mkdir /workspaces && chown 10003:10003 /workspaces \
 && /usr/local/bin/python -m pip uninstall -y pip setuptools wheel
COPY --from=builder /venv /venv
WORKDIR /srv
COPY fetcher_app ./fetcher_app
USER 10003:10003
CMD ["python", "-m", "fetcher_app.main"]
