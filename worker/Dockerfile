# TODO: pin the base image by digest.
FROM python:3.13-slim-bookworm AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv --without-pip /venv
COPY requirements.txt .
RUN pip --python /venv/bin/python install -r requirements.txt

FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/venv/bin:$PATH"
RUN useradd --system --uid 10002 --no-create-home --shell /usr/sbin/nologin worker
COPY --from=builder /venv /venv
# pip/setuptools are not needed at runtime and ship vendored libraries with known CVEs
RUN /usr/local/bin/python -m pip uninstall -y pip setuptools wheel
WORKDIR /srv
COPY worker_app ./worker_app
COPY rules ./rules
USER 10002:10002
CMD ["python", "-m", "worker_app.main"]
