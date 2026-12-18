"""Property-based tests using Hypothesis."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from operad_capsule import (
    Caveat,
    MonotonicityError,
    attenuate_token,
    build_capsule,
    mint_token,
    redact_capsule,
    verify_capsule_envelope,
    wots_keygen,
    wots_sign,
    wots_verify,
)
from operad_capsule.rust_core import hmac_sha256_hex, sha256_hex


@given(st.binary(min_size=0, max_size=256))
@settings(max_examples=20)
def test_prop_rust_python_sha256_parity(data: bytes) -> None:
    assert sha256_hex(data, prefer_rust=True) == sha256_hex(data, prefer_rust=False)
    assert hmac_sha256_hex(b"k", data, prefer_rust=True) == hmac_sha256_hex(
        b"k", data, prefer_rust=False
    )


@given(
    st.dictionaries(
        keys=st.text(
            min_size=1, max_size=12, alphabet=st.characters(min_codepoint=97, max_codepoint=122)
        ),
        values=st.integers(min_value=-1000, max_value=1000),
        min_size=1,
        max_size=8,
    )
)
@settings(max_examples=20)
def test_prop_merkle_selective_redaction_always_verifies(artifacts: dict[str, int]) -> None:
    cap = build_capsule(artifacts)
    keys = sorted(artifacts)
    keep = {keys[0]}
    redacted = redact_capsule(cap, keep)
    res = verify_capsule_envelope(redacted)
    assert res.valid is True
    assert set(res.verified_keys) == keep


@given(st.binary(min_size=1, max_size=128))
@settings(max_examples=10)
def test_prop_wots_sign_verify_roundtrip(msg: bytes) -> None:
    kp = wots_keygen()
    sig = wots_sign(kp, msg)
    assert wots_verify(sig, msg, expected_vk_hash=kp.vk_hash) is True


@given(st.integers(min_value=1, max_value=1000), st.integers(min_value=1, max_value=1000))
@settings(max_examples=25)
def test_prop_monotone_budget_attenuation(b1: int, b2: int) -> None:
    tok = mint_token(b"secret", initial_caveats=(Caveat("max_budget", b1),))
    if b2 <= b1:
        narrowed = attenuate_token(tok, Caveat("max_budget", b2))
        assert narrowed.caveats[-1].value == float(b2) or narrowed.caveats[-1].value == b2
    else:
        try:
            attenuate_token(tok, Caveat("max_budget", b2))
        except MonotonicityError:
            pass
        else:
            raise AssertionError("Expected MonotonicityError for widening budget")
