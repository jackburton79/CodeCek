"""Child process of archive.extract(): python -m fetcher_app.unpack <archive> <destination>.

Caps its own address space before it opens anything, so an archive that makes tarfile ask for
too much memory gets a MemoryError here instead of the OOM killer taking the fetcher down.
Exit 0: unpacked. Exit 2: refused, with a one-line reason on stderr. Anything else: crashed.
"""

import resource
import sys
from pathlib import Path

MEMORY_LIMIT_BYTES = 320 * 1024 * 1024  # the fetcher container has 512 MiB in all


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        return 64
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT_BYTES, MEMORY_LIMIT_BYTES))
    from fetcher_app.archive import EXIT_REFUSED, extract_here
    from fetcher_app.git_ops import FetchError

    try:
        extract_here(Path(argv[1]), Path(argv[2]))
    except FetchError as exc:
        print(str(exc)[:100], file=sys.stderr)
        return EXIT_REFUSED
    except MemoryError:
        print("invalid archive (too large to unpack)", file=sys.stderr)
        return EXIT_REFUSED
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
