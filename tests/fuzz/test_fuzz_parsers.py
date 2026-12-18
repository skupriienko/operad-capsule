"""Adversarial / fuzzing tests for malformed envelopes, signatures, and RPC inputs."""

from __future__ import annotations

from operad_capsule import WotsSignature, verify_capsule_envelope, verify_token, wots_verify
from operad_capsule.attenuate import CapabilityToken
from operad_capsule.mcp_server import handle_jsonrpc_request


def test_fuzz_malformed_capsule_envelopes() -> None:
    for bad in (
        {},
        {"root_hash": "abc", "leaves": []},
        {"root_hash": "00" * 32, "leaves": {"k": "bad"}},
    ):
        res = verify_capsule_envelope(bad)  # type: ignore[arg-type]
        assert res.valid is False


def test_fuzz_malformed_wots_signature() -> None:
    bad_sig = WotsSignature(
        scheme="wots-sha256-w16",
        message_digest_hex="00" * 32,
        vk_hash="11" * 32,
        signature=("zzzz",) * 67,
    )
    assert wots_verify(bad_sig, b"anything") is False

    short_sig = WotsSignature(
        scheme="wots-sha256-w16",
        message_digest_hex="00" * 32,
        vk_hash="11" * 32,
        signature=("00" * 32,) * 10,
    )
    assert wots_verify(short_sig, b"anything") is False


def test_fuzz_tampered_token_and_unknown_rpc() -> None:
    fake_tok = CapabilityToken(
        token_id="t1",
        root_key_id="k1",
        caveats=(),
        signature_hex="00" * 32,
    )
    res = verify_token(fake_tok, b"wrong-secret")
    assert res.valid is False
    assert res.signature_valid is False

    rpc_err = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 99, "method": "unknown/method"})
    assert rpc_err["error"]["code"] == -32601
