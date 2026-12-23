"""DSIP 2.0 primitives: the composite signature, `did:dsip` and X-Wing sealing (spec §7.2, §10.2, §10.4).

Verifying, opening and key derivation use the `cryptography` library. Signing and sealing use the deterministic
forms (FIPS 204 signing with rnd zero; ML-KEM encapsulation and the X25519 ephemeral from a given seed), from
dilithium-py and kyber-py, because a vector's bytes must be the same on every run.

Spec: §7.2 (key record, `did:dsip`), §10.2 (`ML-DSA-65-Ed25519`), §10.4 (`hpke-base-xwing-sha256-aes256gcm`).
"""
from __future__ import annotations

import base64
import functools
import hashlib
import hmac
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768

ALG = "ML-DSA-65-Ed25519"                       # §10.2: DSIP's own name for the RFC 10073 composite
SEAL_ALG = "hpke-base-xwing-sha256-aes256gcm"   # §10.4
SIG_PREFIX = b"CompositeAlgorithmSignatures2025"    # RFC 10073, 32 octets
SIG_LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"       # RFC 10073, 30 octets; also the ML-DSA context
MLDSA_PUB, ED_PUB, MLDSA_SIG, ED_SIG = 1952, 32, 3309, 64
SIG_PUB_LEN, SIG_LEN = MLDSA_PUB + ED_PUB, MLDSA_SIG + ED_SIG      # 1,984 and 3,373
MLKEM_PUB, MLKEM_CT, X_LEN = 1184, 1088, 32
KA_PUB_LEN, ENC_LEN = MLKEM_PUB + X_LEN, MLKEM_CT + X_LEN          # 1,216 and 1,120
KEY_RECORD_VERSION, NEXT_LEN = b"\x02", 32
KEY_RECORD_LEN = 1 + SIG_PUB_LEN + KA_PUB_LEN + NEXT_LEN           # 3,233
NO_NEXT = bytes(NEXT_LEN)
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")
HPKE_SUITE = b"HPKE" + bytes.fromhex("647a") + bytes.fromhex("0001") + bytes.fromhex("0002")
DID_DSIP = "did:dsip:"


# ---------------------------------------------------------------- composite signature (§10.2)

def signed_message(data: bytes) -> bytes:
    """What both component algorithms sign: `Prefix ‖ Label ‖ 0x00 ‖ SHA-512(data)` (the context is empty)."""
    return SIG_PREFIX + SIG_LABEL + b"\x00" + hashlib.sha512(data).digest()


@dataclass(frozen=True)
class SigningSeeds:
    """The two 32-byte seeds of a composite signing key: ML-DSA-65's ξ (FIPS 204 KeyGen_internal) and Ed25519's."""
    mldsa: bytes
    ed25519: bytes

    def public(self) -> bytes:
        a = mldsa.MLDSA65PrivateKey.from_seed_bytes(self.mldsa).public_key().public_bytes_raw()
        b = ed25519.Ed25519PrivateKey.from_private_bytes(self.ed25519).public_key().public_bytes_raw()
        return a + b


def verify(pub: bytes, data: bytes, sig: bytes) -> bool:
    """Both halves verify over `signed_message(data)`, or the signature is invalid. Lengths are exact."""
    if len(pub) != SIG_PUB_LEN or len(sig) != SIG_LEN:
        return False
    m = signed_message(data)
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(pub[:MLDSA_PUB]).verify(sig[:MLDSA_SIG], m, SIG_LABEL)
        ed25519.Ed25519PublicKey.from_public_bytes(pub[MLDSA_PUB:]).verify(sig[MLDSA_SIG:], m)
        return True
    except Exception:
        return False


def sign(seeds: SigningSeeds, data: bytes) -> bytes:
    """The composite signature, reproducibly: ML-DSA-65 in FIPS 204's deterministic form (rnd of 32 zero octets),
    which is still a signature any verifier accepts, then Ed25519, both over `signed_message(data)`.

    Impl: the generator signs with dilithium-py because the `cryptography` library only makes hedged signatures,
    whose bytes differ on every run; verification above stays with `cryptography`, so the two check each other."""
    m = signed_message(data)
    _, sk = _mldsa65_secret(seeds.mldsa)
    a = ML_DSA_65.sign(sk, m, ctx=SIG_LABEL, deterministic=True)
    b = ed25519.Ed25519PrivateKey.from_private_bytes(seeds.ed25519).sign(m)
    return a + b


@functools.lru_cache(maxsize=None)
def _mldsa65_secret(seed: bytes):
    return ML_DSA_65.key_derive(seed)


# ---------------------------------------------------------------- X-Wing (§10.4)

def _xwing_keys(seed: bytes):
    e = hashlib.shake_256(seed).digest(96)
    return mlkem.MLKEM768PrivateKey.from_seed_bytes(e[:64]), x25519.X25519PrivateKey.from_private_bytes(e[64:])


def xwing_public(seed: bytes) -> bytes:
    """The 1,216-byte encapsulation key of a 32-byte X-Wing seed: `pk_M ‖ pk_X`."""
    m, x = _xwing_keys(seed)
    return m.public_key().public_bytes_raw() + x.public_key().public_bytes_raw()


def xwing_decapsulate(seed: bytes, enc: bytes) -> bytes:
    """The shared secret of a 1,120-byte ciphertext `ct_M ‖ ct_X`. Raises ValueError on a wrong length."""
    if len(enc) != ENC_LEN:
        raise ValueError("X-Wing ciphertext is 1,120 bytes")
    m, x = _xwing_keys(seed)
    ct_x = enc[MLKEM_CT:]
    ss_m = m.decapsulate(enc[:MLKEM_CT])
    ss_x = x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
    return hashlib.sha3_256(ss_m + ss_x + ct_x + x.public_key().public_bytes_raw() + XWING_LABEL).digest()


def xwing_encapsulate(pub: bytes, eseed: bytes) -> tuple[bytes, bytes]:
    """X-Wing EncapsulateDerand: `(shared secret, enc)` for a 64-byte `eseed`, whose first half is ML-KEM's
    message and second half the X25519 ephemeral secret. Only vectors choose `eseed`; a sender uses randomness."""
    if len(pub) != KA_PUB_LEN or len(eseed) != 64:
        raise ValueError("X-Wing key is 1,216 bytes and eseed 64")
    pk_x = pub[MLKEM_PUB:]
    ss_m, ct_m = ML_KEM_768._encaps_internal(pub[:MLKEM_PUB], eseed[:32])
    ek = x25519.X25519PrivateKey.from_private_bytes(eseed[32:])
    ct_x = ek.public_key().public_bytes_raw()
    ss_x = ek.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x))
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest(), ct_m + ct_x


def hpke_seal(pub: bytes, info: bytes, aad: bytes, plaintext: bytes, eseed: bytes) -> tuple[bytes, bytes]:
    """Single-shot seal: `(enc, ct)`."""
    ss, enc = xwing_encapsulate(pub, eseed)
    key, nonce = hpke_key_nonce(ss, info)
    return enc, AESGCM(key).encrypt(nonce, plaintext, aad)


def _extract(salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or bytes(32), b"HPKE-v1" + HPKE_SUITE + label + ikm, "sha256").digest()


def _expand(prk: bytes, label: bytes, info: bytes, n: int) -> bytes:
    info = n.to_bytes(2, "big") + b"HPKE-v1" + HPKE_SUITE + label + info
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), "sha256").digest()
        out, i = out + t, i + 1
    return out[:n]


def hpke_key_nonce(shared_secret: bytes, info: bytes) -> tuple[bytes, bytes]:
    """RFC 9180 base-mode key schedule for the one suite: the AES-256-GCM key and the nonce of sequence 0."""
    ctx = b"\x00" + _extract(b"", b"psk_id_hash", b"") + _extract(b"", b"info_hash", info)
    secret = _extract(shared_secret, b"secret", b"")
    return _expand(secret, b"key", ctx, 32), _expand(secret, b"base_nonce", ctx, 12)


def hpke_open(seed: bytes, enc: bytes, info: bytes, aad: bytes, ct: bytes) -> bytes | None:
    """Open a single-shot sealed value, or None when anything about it is wrong."""
    try:
        key, nonce = hpke_key_nonce(xwing_decapsulate(seed, enc), info)
        return AESGCM(key).decrypt(nonce, ct, aad)
    except Exception:
        return None


# ---------------------------------------------------------------- did:dsip (§7.2)

def key_record(sig_pub: bytes, ka_pub: bytes, next_: bytes = NO_NEXT) -> bytes:
    """`0x02 ‖ sig_pub ‖ ka_pub ‖ next`, exactly 3,233 bytes."""
    if (len(sig_pub), len(ka_pub), len(next_)) != (SIG_PUB_LEN, KA_PUB_LEN, NEXT_LEN):
        raise ValueError("key record parts have fixed lengths")
    return KEY_RECORD_VERSION + sig_pub + ka_pub + next_


def did_from_record(record: bytes) -> str:
    """`did:dsip:` and the unpadded lowercase base32 of SHA-256 of the record: 52 characters."""
    return DID_DSIP + base64.b32encode(hashlib.sha256(record).digest()).decode("ascii").lower().rstrip("=")


def record_keys(did: str, record: bytes) -> tuple[bytes, bytes] | None:
    """`(sig_pub, ka_pub)` when `record` is a key record of `did`, else None. `next` is ignored (2.0 defines no
    succession). The DID is compared as the string it is (§7.2, spec-gap 246)."""
    if len(record) != KEY_RECORD_LEN or record[:1] != KEY_RECORD_VERSION:
        return None
    if not isinstance(did, str) or did != did_from_record(record):
        return None
    return record[1:1 + SIG_PUB_LEN], record[1 + SIG_PUB_LEN:1 + SIG_PUB_LEN + KA_PUB_LEN]
