"""Entry point: python -m broker_app.main"""

import logging
import os
import signal
import sys
import threading

from broker_app.github import ConfigError, UrllibClient, config_from_env
from broker_app.server import Broker, make_server

PORT = 8080


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    log = logging.getLogger("broker")
    try:
        config = config_from_env()
    except ConfigError as exc:
        log.error("%s", exc)
        return 1
    if config is None:
        log.info("GITHUB_APP_ID is not set: private repositories are off, nothing will be issued")
    else:
        log.info(
            "ready for App %s; owners: %s",
            config.app_id,
            ", ".join(sorted(config.allowed_owners)) or "any",
        )
    broker = Broker(UrllibClient(os.environ.get("EGRESS_PROXY") or None), config)
    # Listens on every interface of the container, which is attached only to the internal
    # networks shared with the API and with the egress proxy.
    server = make_server(broker, "0.0.0.0", PORT)  # noqa: S104  # nosec B104
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown).start())
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
