"""Entry point: python -m egress_proxy.main"""

import asyncio
import logging
import os
import signal

from egress_proxy.proxy import EgressProxy

DEFAULT_HOSTS = "github.com,gitlab.com,codeberg.org"


async def run() -> None:
    hosts = os.environ.get("EGRESS_ALLOWED_HOSTS", DEFAULT_HOSTS).split(",")
    proxy = EgressProxy(hosts)
    # Listens on every interface of the container, which is attached only to the internal
    # network shared with the fetcher and to the egress network (nothing listens there).
    server = await proxy.serve("0.0.0.0", 3128)  # noqa: S104  # nosec B104
    logging.getLogger("egress").info("egress proxy allows %s", sorted(proxy.allowed_hosts))
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    async with server:
        await stop.wait()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    asyncio.run(run())
