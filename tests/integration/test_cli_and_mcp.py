"""Integration tests for CLI subcommands and JSON-RPC 2.0 MCP server."""

from __future__ import annotations

import json
from pathlib import Path

from operad_capsule.cli import main as cli_main
from operad_capsule.mcp_server import handle_jsonrpc_request, run_self_test


def test_cli_lineage_and_doctor(capsys: object) -> None:
    assert cli_main(["lineage", "--json"]) == 0
    assert cli_main(["doctor", "--json"]) == 0


def test_cli_wire_capsule_pq_token_roundtrip(tmp_path: Path, capsys: object) -> None:
    pipeline_path = tmp_path / "pipeline.json"
    pipeline_path.write_text(
        json.dumps(
            {
                "name": "ci-pipe",
                "nodes": [
                    {
                        "node_id": "src",
                        "inputs": [],
                        "outputs": [
                            {"name": "out", "dtype": "json", "unit": "tokens", "trust_tier": "T2"}
                        ],
                    },
                    {
                        "node_id": "dst",
                        "inputs": [
                            {"name": "in", "dtype": "json", "unit": "tokens", "trust_tier": "T1"}
                        ],
                        "outputs": [],
                    },
                ],
                "edges": [
                    {"src_node": "src", "src_port": "out", "dst_node": "dst", "dst_port": "in"}
                ],
            }
        ),
        encoding="utf-8",
    )
    assert cli_main(["wire-verify", "--file", str(pipeline_path), "--json"]) == 0

    art_path = tmp_path / "artifacts.json"
    art_path.write_text(json.dumps({"a": 1, "b": 2}), encoding="utf-8")
    assert cli_main(["capsule-build", "--file", str(art_path), "--keep", "a"]) == 0


def test_mcp_self_test_and_tools() -> None:
    res = run_self_test()
    assert res["self_test"] == "passed"
    assert res["tool_count"] == 6

    sig_resp = handle_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "operad_pq_keygen_sign",
                "arguments": {"message": "hello-pq", "seed_hex": "12" * 32},
            },
        }
    )
    sig_obj = json.loads(sig_resp["result"]["content"][0]["text"])
    ver_resp = handle_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "operad_pq_verify",
                "arguments": {"signature": sig_obj, "message": "hello-pq"},
            },
        }
    )
    ver_obj = json.loads(ver_resp["result"]["content"][0]["text"])
    assert ver_obj["valid"] is True
