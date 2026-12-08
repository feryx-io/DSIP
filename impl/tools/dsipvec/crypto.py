"""Keys, base64url and base58btc: the 2.0 composite key and `did:dsip` (spec §7.2, §10.2), and bare Ed25519
with `did:key` for what still uses it.

Keys are derived from named seeds so every signed vector is byte-reproducible.
"""
from __future__ import annotations

import base64
import functools
import hashlib
from dataclasses import dataclass

from nacl.signing import SigningKey, VerifyKey
from nacl.exceptions import BadSignatureError

from . import pq

# multicodec ed25519-pub = 0xed, varint-encoded as 0xed 0x01
ED25519_PUB_MULTICODEC = b"\xed\x01"
B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    """Strict base64url decode (no padding accepted on the wire)."""
    if not isinstance(s, str) or s == "":
        raise ValueError("empty")
    for ch in s:
        if not (ch.isalnum() or ch in "-_") or ord(ch) > 127:
            raise ValueError("bad alphabet")
    pad = (-len(s)) % 4
    if pad == 3:
        raise ValueError("bad length")
    return base64.urlsafe_b64decode(s + "=" * pad)


def b58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = bytearray()
    while n > 0:
        n, r = divmod(n, 58)
        out.append(B58_ALPHABET[r])
    # leading zero bytes → '1'
    pad = 0
    for b in data:
        if b == 0:
            pad += 1
        else:
            break
    return (b"1" * pad + bytes(reversed(out))).decode("ascii")


def b58_decode(s: str) -> bytes:
    n = 0
    for ch in s.encode("ascii"):
        idx = B58_ALPHABET.find(bytes([ch]))
        if idx < 0:
            raise ValueError("bad base58 char")
        n = n * 58 + idx
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def did_key_from_public(pub: bytes) -> str:
    """`did:key` for an Ed25519 public key: multibase(base58btc, multicodec(ed25519-pub) || key)."""
    return "did:key:z" + b58_encode(ED25519_PUB_MULTICODEC + pub)


def public_from_did_key(did: str) -> bytes:
    """Inverse of `did_key_from_public`. Raises ValueError for anything that is not an Ed25519 did:key."""
    if not did.startswith("did:key:z"):
        raise ValueError("not a base58btc did:key")
    raw = b58_decode(did[len("did:key:z"):])
    if not raw.startswith(ED25519_PUB_MULTICODEC) or len(raw) != 2 + 32:
        raise ValueError("not an ed25519-pub did:key")
    return raw[2:]


@dataclass(frozen=True)
class EdKeyPair:
    """A bare Ed25519 key. Not a DSIP 2.0 signing key: it serves what keeps its own suite (did:webvh log proofs,
    the alias log, signed syslog), and the vectors that show a 2.0 verifier refusing `did:key`."""
    name: str
    signing_key: SigningKey

    @property
    def public(self) -> bytes:
        return bytes(self.signing_key.verify_key)

    @property
    def did(self) -> str:
        return did_key_from_public(self.public)

    @property
    def kid(self) -> str:
        mb = self.did[len("did:key:"):]
        return f"{self.did}#{mb}"

    def sign(self, data: bytes) -> bytes:
        return bytes(self.signing_key.sign(data).signature)


def ed_keypair_from_seed_name(name: str) -> EdKeyPair:
    seed = hashlib.sha256(f"dsip-vector:{name}".encode()).digest()
    return EdKeyPair(name, SigningKey(seed))


def _seed(name: str, part: str = "") -> bytes:
    return hashlib.sha256(f"dsip-vector:{name}{part}".encode()).digest()


@dataclass(frozen=True)
class KeyPair:
    """A 2.0 identity or device key: the composite signing key (§10.2), an X-Wing key agreement key (§10.4), and
    the `did:dsip` their key record names (§7.2). All from the seed name, so every vector is byte-reproducible:
    Ed25519 from `sha256("dsip-vector:" + name)` as in 1.0, ML-DSA-65 from that string with `:ml-dsa` appended,
    X-Wing with `:x-wing`, the MLS key with `:mls`. `next` is 32 zero octets."""
    name: str

    @functools.cached_property
    def seeds(self) -> pq.SigningSeeds:
        return pq.SigningSeeds(_seed(self.name, ":ml-dsa"), _seed(self.name))

    @functools.cached_property
    def ka_seed(self) -> bytes:
        return _seed(self.name, ":x-wing")

    @functools.cached_property
    def public(self) -> bytes:
        """The 1,984-byte composite public key."""
        return self.seeds.public()

    @functools.cached_property
    def ka_public(self) -> bytes:
        """The 1,216-byte X-Wing encapsulation key."""
        return pq.xwing_public(self.ka_seed)

    @functools.cached_property
    def record(self) -> bytes:
        return pq.key_record(self.public, self.ka_public)

    @functools.cached_property
    def record_b64(self) -> str:
        return b64url_encode(self.record)

    @functools.cached_property
    def did(self) -> str:
        return pq.did_from_record(self.record)

    @functools.cached_property
    def mls_public(self) -> bytes:
        """The device's MLS signature key (§7.4, M§6.2): a 1,312-byte ML-DSA-44 public key, a key of its own, from
        the seed name with `:mls` appended."""
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return mldsa.MLDSA44PrivateKey.from_seed_bytes(_seed(self.name, ":mls")).public_key().public_bytes_raw()

    @property
    def kid(self) -> str:
        """`did:dsip:…#sig`, the one signing method of a `did:dsip` (§7.2)."""
        return f"{self.did}#sig"

    def sign(self, data: bytes) -> bytes:
        return _sign_cached(self.seeds, data)


@functools.lru_cache(maxsize=None)
def _sign_cached(seeds, data: bytes) -> bytes:
    return pq.sign(seeds, data)


@functools.lru_cache(maxsize=None)
def keypair_from_seed_name(name: str) -> KeyPair:
    return KeyPair(name)


def ed25519_verify(pub: bytes, data: bytes, sig: bytes) -> bool:
    try:
        VerifyKey(pub).verify(data, sig)
        return True
    except (BadSignatureError, ValueError):
        return False
