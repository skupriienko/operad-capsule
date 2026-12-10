"""BWI-325 (Merkle-Envelope): Salted-leaf Merkle tree .opcap.json capsule & selective redaction."""

from __future__ import annotations

import hmac
import json
import secrets
from dataclasses import dataclass, field
from typing import Any

from .rust_core import merkle_parent_hex, sha256_hex


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize any JSON-compatible value canonically for deterministic hashing."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def compute_leaf_hash(key: str, salt_hex: str, value: Any) -> str:
    """Compute domain-separated salted leaf hash: SHA256(0x00 || key || 0x00 || salt || 0x00 || json)."""
    salt_bytes = bytes.fromhex(salt_hex)
    payload = (
        b"\x00"
        + key.encode("utf-8")
        + b"\x00"
        + salt_bytes
        + b"\x00"
        + canonical_json_bytes(value)
    )
    return sha256_hex(payload, prefer_rust=False)


@dataclass(frozen=True)
class ProofStep:
    """Single sibling step in a Merkle inclusion proof."""

    position: str  # "left" or "right"
    sibling_hash: str

    def to_dict(self) -> dict[str, str]:
        return {"position": self.position, "sibling_hash": self.sibling_hash}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProofStep:
        return cls(position=str(data["position"]), sibling_hash=str(data["sibling_hash"]))


@dataclass(frozen=True)
class CapsuleLeaf:
    """A single salted artifact leaf inside a Merkle capsule."""

    key: str
    value: Any
    salt_hex: str
    leaf_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "value": self.value,
            "salt_hex": self.salt_hex,
            "leaf_hash": self.leaf_hash,
        }


@dataclass(frozen=True)
class MerkleCapsule:
    """Tamper-evident .opcap.json salted-leaf Merkle capsule."""

    format_version: str
    root_hash: str
    leaves: tuple[CapsuleLeaf, ...]
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": "opcap.v1",
            "format_version": self.format_version,
            "root_hash": self.root_hash,
            "metadata": self.metadata,
            "leaves": {
                leaf.key: {
                    "redacted": False,
                    "value": leaf.value,
                    "salt_hex": leaf.salt_hex,
                    "leaf_hash": leaf.leaf_hash,
                    "proof": [s.to_dict() for s in prove_inclusion(self, leaf.key)],
                }
                for leaf in self.leaves
            },
        }


@dataclass(frozen=True)
class CapsuleVerifyResult:
    """Result of verifying a full or selectively redacted .opcap.json envelope."""

    valid: bool
    root_hash: str
    verified_keys: tuple[str, ...]
    redacted_keys: tuple[str, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "root_hash": self.root_hash,
            "verified_keys": list(self.verified_keys),
            "redacted_keys": list(self.redacted_keys),
            "errors": list(self.errors),
        }


def _build_levels(leaf_hashes: list[str], *, prefer_rust: bool = False) -> list[list[str]]:
    if not leaf_hashes:
        empty_root = sha256_hex(b"\x00EMPTY_CAPSULE", prefer_rust=prefer_rust)
        return [[empty_root]]
    levels: list[list[str]] = [list(leaf_hashes)]
    cur = list(leaf_hashes)
    while len(cur) > 1:
        nxt: list[str] = []
        i = 0
        while i < len(cur):
            if i + 1 < len(cur):
                nxt.append(merkle_parent_hex(cur[i], cur[i + 1], prefer_rust=prefer_rust))
                i += 2
            else:
                # Odd trailing node promoted unchanged
                nxt.append(cur[i])
                i += 1
        levels.append(nxt)
        cur = nxt
    return levels


def build_capsule(
    artifacts: dict[str, Any],
    *,
    salts: dict[str, str] | None = None,
    metadata: dict[str, Any] | None = None,
    prefer_rust: bool = False,
) -> MerkleCapsule:
    """Build a salted-leaf Merkle capsule from a dictionary of artifacts."""
    leaves: list[CapsuleLeaf] = []
    for key in sorted(artifacts):
        salt_hex = salts[key] if (salts is not None and key in salts) else secrets.token_hex(16)
        leaf_hash = compute_leaf_hash(key, salt_hex, artifacts[key])
        leaves.append(
            CapsuleLeaf(key=key, value=artifacts[key], salt_hex=salt_hex, leaf_hash=leaf_hash)
        )

    levels = _build_levels([lf.leaf_hash for lf in leaves], prefer_rust=prefer_rust)
    root_hash = levels[-1][0]
    return MerkleCapsule(
        format_version="0.1.0",
        root_hash=root_hash,
        leaves=tuple(leaves),
        metadata=dict(metadata or {}),
    )


def prove_inclusion(
    capsule: MerkleCapsule,
    key: str,
    *,
    prefer_rust: bool = False,
) -> list[ProofStep]:
    """Generate a Merkle inclusion proof for `key` in `capsule`."""
    keys = [lf.key for lf in capsule.leaves]
    if key not in keys:
        raise KeyError(f"Key {key!r} not present in capsule.")
    idx = keys.index(key)
    levels = _build_levels([lf.leaf_hash for lf in capsule.leaves], prefer_rust=prefer_rust)
    proof: list[ProofStep] = []
    for level in levels[:-1]:
        if idx % 2 == 0:
            if idx + 1 < len(level):
                proof.append(ProofStep(position="right", sibling_hash=level[idx + 1]))
        else:
            proof.append(ProofStep(position="left", sibling_hash=level[idx - 1]))
        idx //= 2
    return proof


def verify_inclusion(
    root_hash: str,
    key: str,
    value: Any,
    salt_hex: str,
    proof: list[ProofStep],
    *,
    prefer_rust: bool = False,
) -> bool:
    """Verify a salted-leaf Merkle inclusion proof against `root_hash`."""
    try:
        cur = compute_leaf_hash(key, salt_hex, value)
    except ValueError:
        return False
    for step in proof:
        if step.position == "right":
            cur = merkle_parent_hex(cur, step.sibling_hash, prefer_rust=prefer_rust)
        elif step.position == "left":
            cur = merkle_parent_hex(step.sibling_hash, cur, prefer_rust=prefer_rust)
        else:
            return False
    return hmac.compare_digest(cur, root_hash)


def redact_capsule(capsule: MerkleCapsule, keep_keys: set[str]) -> dict[str, Any]:
    """Produce a selectively redacted .opcap.json envelope retaining proofs for `keep_keys`."""
    envelope = capsule.to_dict()
    leaves_dict: dict[str, Any] = envelope["leaves"]
    for key, entry in list(leaves_dict.items()):
        if key not in keep_keys:
            leaves_dict[key] = {
                "redacted": True,
                "leaf_hash": entry["leaf_hash"],
            }
    return envelope


def verify_capsule_envelope(
    envelope: dict[str, Any],
    *,
    prefer_rust: bool = False,
) -> CapsuleVerifyResult:
    """Verify all unredacted leaves in a .opcap.json envelope against its root_hash."""
    root_hash = str(envelope.get("root_hash", ""))
    leaves = envelope.get("leaves", {})
    if not isinstance(leaves, dict) or not root_hash:
        return CapsuleVerifyResult(
            valid=False,
            root_hash=root_hash,
            verified_keys=(),
            redacted_keys=(),
            errors=("Missing root_hash or leaves dictionary.",),
        )

    verified: list[str] = []
    redacted: list[str] = []
    errors: list[str] = []

    for key in sorted(leaves):
        entry = leaves[key]
        if not isinstance(entry, dict):
            errors.append(f"Leaf {key!r} is not an object.")
            continue
        if entry.get("redacted") is True:
            redacted.append(key)
            continue
        salt_hex = str(entry.get("salt_hex", ""))
        value = entry.get("value")
        raw_proof = entry.get("proof", [])
        try:
            proof = [ProofStep.from_dict(p) for p in raw_proof]
        except (KeyError, TypeError):
            errors.append(f"Malformed proof on leaf {key!r}.")
            continue
        if verify_inclusion(root_hash, key, value, salt_hex, proof, prefer_rust=prefer_rust):
            verified.append(key)
        else:
            errors.append(f"Inclusion proof failed for leaf {key!r}.")

    return CapsuleVerifyResult(
        valid=len(errors) == 0,
        root_hash=root_hash,
        verified_keys=tuple(verified),
        redacted_keys=tuple(redacted),
        errors=tuple(errors),
    )
