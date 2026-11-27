# TODO: pin the base image by digest.
# No third-party packages: the proxy uses only the standard library.
FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --system --uid 10004 --no-create-home --shell /usr/sbin/nologin egress \
 && /usr/local/bin/python -m pip uninstall -y pip setuptools wheel
WORKDIR /srv
COPY egress_proxy ./egress_proxy
USER 10004:10004
CMD ["python", "-m", "egress_proxy.main"]
