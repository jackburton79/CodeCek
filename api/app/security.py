"""Password hashing (scrypt, stdlib) and token helpers."""

import base64
import hashlib
import hmac
import os
from functools import lru_cache

# OWASP-recommended scrypt parameters: N=2^16, r=8, p=2 (about 64 MiB per hash).
_N, _R, _P = 2**16, 8, 2
_MAXMEM = 128 * 1024 * 1024
_DKLEN = 32


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        password.encode(), salt=salt, n=_N, r=_R, p=_P, maxmem=_MAXMEM, dklen=_DKLEN
    )
    return f"scrypt${_N}${_R}${_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest_b64)
        digest = hashlib.scrypt(
            password.encode(),
            salt=base64.b64decode(salt_b64),
            n=int(n),
            r=int(r),
            p=int(p),
            maxmem=_MAXMEM,
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, expected)


@lru_cache
def dummy_hash() -> str:
    """Verified against when the user does not exist, so timing does not reveal it."""
    return hash_password("not-a-real-password")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()
