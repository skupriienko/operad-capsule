"""BWI-327 (Monotone-Attenuator): Macaroon-style chained-HMAC offline capability tokens."""

from __future__ import annotations

import hmac
import json
import secrets
from dataclasses import dataclass
from typing import Any

from .rust_core import hmac_sha256_hex
from .wiring import trust_rank

CAVEAT_KINDS = frozenset(
    {"max_trust_tier", "allowed_ops", "max_budget", "expires_at", "scope_prefix"}
)


class MonotonicityError(ValueError):
    """Raised when a proposed caveat attenuation would widen an existing restriction."""


@dataclass(frozen=True)
class Caveat:
    """A single narrowing restriction attached to a capability token."""

    kind: str
    value: Any

    def __post_init__(self) -> None:
        if self.kind not in CAVEAT_KINDS:
            raise ValueError(f"Unsupported caveat kind {self.kind!r}.")
        if self.kind == "max_trust_tier":
            trust_rank(str(self.value))
        elif self.kind == "allowed_ops":
            if not isinstance(self.value, (list, tuple, set)) or not self.value:
                raise ValueError("allowed_ops must be a non-empty list of operation names.")
        elif self.kind == "max_budget":
            if float(self.value) < 0:
                raise ValueError("max_budget must be non-negative.")
        elif self.kind == "expires_at":
            if int(self.value) < 0:
                raise ValueError("expires_at must be a non-negative epoch timestamp.")
        elif self.kind == "scope_prefix" and (not isinstance(self.value, str) or not self.value):
            raise ValueError("scope_prefix must be a non-empty string.")

    def canonical_bytes(self) -> bytes:
        norm_val: Any = self.value
        if self.kind == "allowed_ops":
            norm_val = sorted(str(x) for x in self.value)
        elif self.kind == "max_budget":
            norm_val = float(self.value)
        elif self.kind == "expires_at":
            norm_val = int(self.value)
        payload = {"kind": self.kind, "value": norm_val}
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def to_dict(self) -> dict[str, Any]:
        val: Any = sorted(str(x) for x in self.value) if self.kind == "allowed_ops" else self.value
        return {"kind": self.kind, "value": val}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Caveat:
        return cls(kind=str(data["kind"]), value=data["value"])


@dataclass(frozen=True)
class CapabilityToken:
    """Offline-attenuable Macaroon-style chained-HMAC capability token."""

    token_id: str
    root_key_id: str
    caveats: tuple[Caveat, ...]
    signature_hex: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "root_key_id": self.root_key_id,
            "caveats": [c.to_dict() for c in self.caveats],
            "signature_hex": self.signature_hex,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CapabilityToken:
        return cls(
            token_id=str(data["token_id"]),
            root_key_id=str(data["root_key_id"]),
            caveats=tuple(Caveat.from_dict(c) for c in data.get("caveats", ())),
            signature_hex=str(data["signature_hex"]),
        )


@dataclass(frozen=True)
class TokenVerifyResult:
    """Result of verifying a chained-HMAC capability token and its caveats."""

    valid: bool
    signature_valid: bool
    caveats_satisfied: bool
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "signature_valid": self.signature_valid,
            "caveats_satisfied": self.caveats_satisfied,
            "errors": list(self.errors),
        }


def mint_token(
    root_secret: bytes,
    *,
    root_key_id: str = "root-k1",
    token_id: str | None = None,
    initial_caveats: tuple[Caveat, ...] = (),
    prefer_rust: bool = False,
) -> CapabilityToken:
    """Mint a root capability token and optionally chain initial caveats."""
    tid = token_id or secrets.token_hex(12)
    root_msg = f"{tid}|{root_key_id}".encode()
    sig_hex = hmac_sha256_hex(root_secret, root_msg, prefer_rust=prefer_rust)
    token = CapabilityToken(
        token_id=tid,
        root_key_id=root_key_id,
        caveats=(),
        signature_hex=sig_hex,
    )
    for cav in initial_caveats:
        token = attenuate_token(token, cav, prefer_rust=prefer_rust)
    return token


def _check_monotonicity(existing: tuple[Caveat, ...], proposed: Caveat) -> None:
    """Ensure `proposed` does not widen any prior caveat of the same kind."""
    for prev in existing:
        if prev.kind != proposed.kind:
            continue
        if prev.kind == "max_trust_tier":
            if trust_rank(str(proposed.value)) > trust_rank(str(prev.value)):
                raise MonotonicityError(
                    f"Cannot widen max_trust_tier from {prev.value} to {proposed.value}."
                )
        elif prev.kind == "allowed_ops":
            prev_set = {str(x) for x in prev.value}
            new_set = {str(x) for x in proposed.value}
            if not new_set.issubset(prev_set):
                extra = sorted(new_set - prev_set)
                raise MonotonicityError(
                    f"Cannot widen allowed_ops with {extra}; must be subset of {sorted(prev_set)}."
                )
        elif prev.kind == "max_budget":
            if float(proposed.value) > float(prev.value):
                raise MonotonicityError(
                    f"Cannot widen max_budget from {prev.value} to {proposed.value}."
                )
        elif prev.kind == "expires_at":
            if int(proposed.value) > int(prev.value):
                raise MonotonicityError(
                    f"Cannot extend expires_at from {prev.value} to {proposed.value}."
                )
        elif prev.kind == "scope_prefix" and not str(proposed.value).startswith(str(prev.value)):
            raise MonotonicityError(
                f"Cannot widen scope_prefix from {prev.value!r} to {proposed.value!r}."
            )


def attenuate_token(
    token: CapabilityToken,
    caveat: Caveat,
    *,
    prefer_rust: bool = False,
) -> CapabilityToken:
    """Offline-attenuate a capability token with a strictly non-widening caveat."""
    _check_monotonicity(token.caveats, caveat)
    chain_key = bytes.fromhex(token.signature_hex)
    next_sig = hmac_sha256_hex(chain_key, caveat.canonical_bytes(), prefer_rust=prefer_rust)
    return CapabilityToken(
        token_id=token.token_id,
        root_key_id=token.root_key_id,
        caveats=token.caveats + (caveat,),
        signature_hex=next_sig,
    )


def verify_token(
    token: CapabilityToken,
    root_secret: bytes,
    context: dict[str, Any] | None = None,
    *,
    prefer_rust: bool = False,
) -> TokenVerifyResult:
    """Verify the chained HMAC signature and evaluate all caveats against `context`."""
    errors: list[str] = []
    root_msg = f"{token.token_id}|{token.root_key_id}".encode()
    expected_sig = hmac_sha256_hex(root_secret, root_msg, prefer_rust=prefer_rust)
    for cav in token.caveats:
        expected_sig = hmac_sha256_hex(
            bytes.fromhex(expected_sig),
            cav.canonical_bytes(),
            prefer_rust=prefer_rust,
        )

    sig_valid = hmac.compare_digest(expected_sig, token.signature_hex)
    if not sig_valid:
        errors.append("Chained HMAC signature verification failed.")

    ctx = context or {}
    caveat_ok = True
    for cav in token.caveats:
        if cav.kind == "max_trust_tier" and "trust_tier" in ctx:
            if trust_rank(str(ctx["trust_tier"])) > trust_rank(str(cav.value)):
                caveat_ok = False
                errors.append(
                    f"Context trust_tier {ctx['trust_tier']} exceeds max {cav.value}."
                )
        elif cav.kind == "allowed_ops" and "op" in ctx:
            allowed = {str(x) for x in cav.value}
            if str(ctx["op"]) not in allowed:
                caveat_ok = False
                errors.append(f"Operation {ctx['op']!r} not in allowed_ops {sorted(allowed)}.")
        elif cav.kind == "max_budget" and "budget" in ctx:
            if float(ctx["budget"]) > float(cav.value):
                caveat_ok = False
                errors.append(f"Requested budget {ctx['budget']} exceeds max {cav.value}.")
        elif cav.kind == "expires_at" and "now" in ctx:
            if int(ctx["now"]) > int(cav.value):
                caveat_ok = False
                errors.append(f"Token expired at {cav.value} (now={ctx['now']}).")
        elif (
            cav.kind == "scope_prefix"
            and "scope" in ctx
            and not str(ctx["scope"]).startswith(str(cav.value))
        ):
            caveat_ok = False
            errors.append(
                f"Scope {ctx['scope']!r} does not start with {cav.value!r}."
            )

    return TokenVerifyResult(
        valid=sig_valid and caveat_ok,
        signature_valid=sig_valid,
        caveats_satisfied=caveat_ok,
        errors=tuple(errors),
    )
