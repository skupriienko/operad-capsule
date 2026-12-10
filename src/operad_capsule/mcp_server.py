"""6-tool zero-dependency Stdio JSON-RPC 2.0 MCP server for operad-capsule."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .attenuate import CapabilityToken, Caveat, attenuate_token
from .merkle import build_capsule, redact_capsule, verify_capsule_envelope
from .pq_hash import WotsSignature, wots_keygen, wots_sign, wots_verify
from .wiring import OperadPipeline, verify_wiring

MAX_MCP_CHARS = 8000

MCP_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "operad_wire_verify",
        "description": "Verify colored-operad port types, dimensional units, and trust tiers T0..T3.",
    },
    {
        "name": "operad_capsule_build",
        "description": "Build a salted-leaf Merkle .opcap.json capsule with optional selective redaction.",
    },
    {
        "name": "operad_capsule_verify",
        "description": "Verify all unredacted leaves and inclusion proofs in a .opcap.json envelope.",
    },
    {
        "name": "operad_pq_keygen_sign",
        "description": "Generate a Winternitz SHA-256 one-time keypair and sign a message.",
    },
    {
        "name": "operad_pq_verify",
        "description": "Verify a Winternitz SHA-256 one-time signature against a message.",
    },
    {
        "name": "operad_token_attenuate",
        "description": "Offline-attenuate a chained-HMAC capability token with a narrowing caveat.",
    },
)


def _bound_output(payload: Any) -> str:
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if len(text) <= MAX_MCP_CHARS:
        return text
    return text[: MAX_MCP_CHARS - 20] + "\n... [TRUNCATED]"


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Dispatch one MCP tool call deterministically."""
    if name == "operad_wire_verify":
        pipeline = OperadPipeline.from_dict(dict(arguments.get("pipeline", {})))
        require_closed = bool(arguments.get("require_closed", False))
        return verify_wiring(pipeline, require_closed_inputs=require_closed).to_dict()

    if name == "operad_capsule_build":
        artifacts = dict(arguments.get("artifacts", {}))
        salts = arguments.get("salts")
        capsule = build_capsule(
            artifacts,
            salts=dict(salts) if isinstance(salts, dict) else None,
        )
        keep_keys = arguments.get("keep_keys")
        if isinstance(keep_keys, list):
            return redact_capsule(capsule, {str(k) for k in keep_keys})
        return capsule.to_dict()

    if name == "operad_capsule_verify":
        envelope = dict(arguments.get("envelope", {}))
        return verify_capsule_envelope(envelope).to_dict()

    if name == "operad_pq_keygen_sign":
        msg = str(arguments.get("message", ""))
        seed_hex = arguments.get("seed_hex")
        seed = bytes.fromhex(str(seed_hex)) if seed_hex else None
        kp = wots_keygen(seed=seed)
        sig = wots_sign(kp, msg)
        return sig.to_dict()

    if name == "operad_pq_verify":
        sig = WotsSignature.from_dict(dict(arguments.get("signature", {})))
        msg = str(arguments.get("message", ""))
        expected_vk = arguments.get("expected_vk_hash")
        valid = wots_verify(
            sig,
            msg,
            expected_vk_hash=str(expected_vk) if expected_vk else None,
        )
        return {"valid": valid, "vk_hash": sig.vk_hash}

    if name == "operad_token_attenuate":
        token = CapabilityToken.from_dict(dict(arguments.get("token", {})))
        caveat = Caveat.from_dict(dict(arguments.get("caveat", {})))
        return attenuate_token(token, caveat).to_dict()

    raise ValueError(f"Unknown tool: {name!r}")


def handle_jsonrpc_request(req: dict[str, Any]) -> dict[str, Any]:
    """Handle a single JSON-RPC 2.0 MCP request."""
    req_id = req.get("id")
    method = str(req.get("method", ""))
    params = req.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "operad-capsule-mcp", "version": __version__},
                "capabilities": {"tools": {}},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(MCP_TOOLS)}}

    if method == "tools/call":
        name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        try:
            result = call_tool(name, args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": _bound_output(result)}]},
            }
        except (KeyError, TypeError, ValueError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_self_test() -> dict[str, Any]:
    """Run an end-to-end JSON-RPC 2.0 MCP self-test."""
    init_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    list_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = list_resp["result"]["tools"]
    cap_resp = handle_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "operad_capsule_build",
                "arguments": {"artifacts": {"a": 1, "b": 2}, "keep_keys": ["a"]},
            },
        }
    )
    envelope = json.loads(cap_resp["result"]["content"][0]["text"])
    ver_resp = handle_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "operad_capsule_verify",
                "arguments": {"envelope": envelope},
            },
        }
    )
    ver_data = json.loads(ver_resp["result"]["content"][0]["text"])
    assert init_resp["result"]["serverInfo"]["name"] == "operad-capsule-mcp"
    assert len(tools) == 6
    assert ver_data["valid"] is True
    assert ver_data["verified_keys"] == ["a"]
    assert ver_data["redacted_keys"] == ["b"]
    return {
        "self_test": "passed",
        "server": init_resp["result"]["serverInfo"]["name"],
        "tool_count": len(tools),
        "verified_keys": ver_data["verified_keys"],
        "redacted_keys": ver_data["redacted_keys"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="operad-capsule-mcp")
    parser.add_argument("--self-test", action="store_true", help="Run internal MCP self-test.")
    args = parser.parse_args(argv)

    if args.self_test:
        result = run_self_test()
        print(json.dumps(result, indent=2))
        return 0

    for line in sys.stdin:
        trimmed = line.strip()
        if not trimmed:
            continue
        try:
            req = json.loads(trimmed)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            print(json.dumps(err), flush=True)
            continue
        resp = handle_jsonrpc_request(req)
        print(json.dumps(resp), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
