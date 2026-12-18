#!/usr/bin/env python3
"""Real-world provenance pipeline for operad-capsule."""
from __future__ import annotations

from operad_capsule import (
    Caveat,
    OperadNode,
    OperadPipeline,
    PortSpec,
    WireEdge,
    attenuate_token,
    build_capsule,
    mint_token,
    redact_capsule,
    verify_capsule_envelope,
    verify_token,
    verify_wiring,
)


def main() -> None:
    src_node = OperadNode("collector", outputs=(PortSpec("events", "json", "records", "T1"),))
    dst_node = OperadNode("aggregator", inputs=(PortSpec("in_events", "json", "records", "T1"),))
    wiring = verify_wiring(
        OperadPipeline("telemetry", (src_node, dst_node), (WireEdge("collector", "events", "aggregator", "in_events"),))
    )
    assert wiring.valid

    capsule = build_capsule({"wiring_digest": wiring.wiring_digest, "pii_email": "alice@example.org"})
    redacted = redact_capsule(capsule, {"wiring_digest"})
    assert verify_capsule_envelope(redacted).valid

    secret = b"pipeline-root-key"
    tok = attenuate_token(mint_token(secret, initial_caveats=(Caveat("max_budget", 50),)), Caveat("max_budget", 10))
    assert verify_token(tok, secret, context={"budget": 5}).valid
    print("Operad pipeline verified, capsule root:", capsule.root_hash[:12])


if __name__ == "__main__":
    main()
