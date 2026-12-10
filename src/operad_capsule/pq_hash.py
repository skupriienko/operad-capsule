"""BWI-326 (Lamport-Hash-Ratchet): Zero-dependency SHA-256 Winternitz One-Time Signature (w=16)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Any

from .rust_core import sha256_hex, wots_chain_hex

WOTS_W = 16
WOTS_L1 = 64  # 256-bit digest / 4 bits per nibble
WOTS_L2 = 3   # max checksum = 64 * 15 = 960 < 16^3 = 4096
WOTS_LEN = WOTS_L1 + WOTS_L2  # 67 chains


def _digest_to_wots_digits(digest: bytes) -> list[int]:
    """Convert 32-byte digest into 67 base-16 digits (64 message + 3 checksum)."""
    if len(digest) != 32:
        raise ValueError("WOTS requires a 32-byte digest.")
    msg_digits: list[int] = []
    for byte in digest:
        msg_digits.append((byte >> 4) & 0x0F)
        msg_digits.append(byte & 0x0F)
    checksum = sum((WOTS_W - 1) - d for d in msg_digits)
    csum_digits = [
        (checksum >> 8) & 0x0F,
        (checksum >> 4) & 0x0F,
        checksum & 0x0F,
    ]
    return msg_digits + csum_digits


def _normalize_message(message: bytes | str) -> bytes:
    raw = message.encode("utf-8") if isinstance(message, str) else message
    return hashlib.sha256(raw).digest()


@dataclass(frozen=True)
class WotsKeyPair:
    """Winternitz One-Time Signature keypair (w=16, L=67)."""

    secret_key: tuple[str, ...]
    public_key: tuple[str, ...]
    vk_hash: str

    def public_bundle(self) -> dict[str, Any]:
        return {
            "scheme": "wots-sha256-w16",
            "vk_hash": self.vk_hash,
            "public_key": list(self.public_key),
        }


@dataclass(frozen=True)
class WotsSignature:
    """Winternitz One-Time Signature over a message digest."""

    scheme: str
    message_digest_hex: str
    vk_hash: str
    signature: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "message_digest_hex": self.message_digest_hex,
            "vk_hash": self.vk_hash,
            "signature": list(self.signature),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WotsSignature:
        return cls(
            scheme=str(data.get("scheme", "wots-sha256-w16")),
            message_digest_hex=str(data["message_digest_hex"]),
            vk_hash=str(data["vk_hash"]),
            signature=tuple(str(x) for x in data["signature"]),
        )


def wots_keygen(seed: bytes | None = None, *, prefer_rust: bool = False) -> WotsKeyPair:
    """Generate a WOTS (w=16) keypair from an optional 32-byte seed."""
    master = seed if seed is not None else secrets.token_bytes(32)
    sk_list: list[str] = []
    pk_list: list[str] = []
    for i in range(WOTS_LEN):
        sk_i = hashlib.sha256(master + i.to_bytes(4, "big")).digest()
        sk_list.append(sk_i.hex())
        pk_i = wots_chain_hex(sk_i, WOTS_W - 1, prefer_rust=prefer_rust)
        pk_list.append(pk_i)

    pk_concat = b"".join(bytes.fromhex(p) for p in pk_list)
    vk_hash = sha256_hex(pk_concat, prefer_rust=prefer_rust)
    return WotsKeyPair(
        secret_key=tuple(sk_list),
        public_key=tuple(pk_list),
        vk_hash=vk_hash,
    )


def wots_sign(
    keypair: WotsKeyPair,
    message: bytes | str,
    *,
    prefer_rust: bool = False,
) -> WotsSignature:
    """Sign `message` using `keypair` (one-time use per keypair)."""
    if len(keypair.secret_key) != WOTS_LEN:
        raise ValueError(f"Expected {WOTS_LEN} secret key elements.")
    digest = _normalize_message(message)
    digits = _digest_to_wots_digits(digest)
    sig_elems: list[str] = []
    for i, d in enumerate(digits):
        sk_bytes = bytes.fromhex(keypair.secret_key[i])
        sig_elems.append(wots_chain_hex(sk_bytes, d, prefer_rust=prefer_rust))
    return WotsSignature(
        scheme="wots-sha256-w16",
        message_digest_hex=digest.hex(),
        vk_hash=keypair.vk_hash,
        signature=tuple(sig_elems),
    )


def wots_verify(
    sig: WotsSignature,
    message: bytes | str,
    *,
    expected_vk_hash: str | None = None,
    prefer_rust: bool = False,
) -> bool:
    """Verify a WOTS signature against `message` and `vk_hash`."""
    if len(sig.signature) != WOTS_LEN:
        return False
    digest = _normalize_message(message)
    if not hmac.compare_digest(digest.hex(), sig.message_digest_hex):
        return False
    if expected_vk_hash is not None and not hmac.compare_digest(sig.vk_hash, expected_vk_hash):
        return False

    digits = _digest_to_wots_digits(digest)
    recovered_pk: list[bytes] = []
    for i, d in enumerate(digits):
        try:
            elem_bytes = bytes.fromhex(sig.signature[i])
        except ValueError:
            return False
        if len(elem_bytes) != 32:
            return False
        pk_hex = wots_chain_hex(elem_bytes, (WOTS_W - 1) - d, prefer_rust=prefer_rust)
        recovered_pk.append(bytes.fromhex(pk_hex))

    recovered_vk = sha256_hex(b"".join(recovered_pk), prefer_rust=prefer_rust)
    return hmac.compare_digest(recovered_vk, sig.vk_hash)
