"""CLI entry point for operad-capsule (PROTO-V49-04)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import CAPABILITY_LINEAGE, __version__
from .attenuate import CapabilityToken, Caveat, attenuate_token
from .merkle import build_capsule, redact_capsule, verify_capsule_envelope
from .pq_hash import WotsSignature, wots_keygen, wots_sign, wots_verify
from .rust_core import worker_health
from .wiring import OperadPipeline, verify_wiring


def _read_json_input(path_str: str) -> Any:
    if path_str == "-":
        return json.loads(sys.stdin.read())
    return json.loads(Path(path_str).read_text(encoding="utf-8"))


def _emit(payload: Any, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    if isinstance(payload, dict):
        for k, v in payload.items():
            print(f"{k}: {v}")
    else:
        print(payload)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="operad-capsule",
        description="Cryptographic operadic pipeline composition & tamper-evident attestation.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")

    sub = parser.add_subparsers(dest="command", required=True)

    p_lin = sub.add_parser("lineage", help="Show CAP-324..327 -> PROTO-V49-04 lineage.")
    p_lin.add_argument("--json", action="store_true", dest="json_sub", help="Emit JSON.")

    p_doc = sub.add_parser("doctor", help="Check Rust worker and parity health.")
    p_doc.add_argument("--json", action="store_true", dest="json_sub", help="Emit JSON.")

    p_wire = sub.add_parser("wire-verify", help="Verify an operad wiring JSON specification.")
    p_wire.add_argument("--file", default="-", help="Path to wiring JSON or '-' for stdin.")
    p_wire.add_argument("--require-closed", action="store_true", help="Require all inputs bound.")
    p_wire.add_argument("--json", action="store_true", dest="json_sub", help="Emit JSON.")

    p_cbuild = sub.add_parser("capsule-build", help="Build a salted-leaf .opcap.json capsule.")
    p_cbuild.add_argument("--file", default="-", help="Path to artifacts JSON dict or '-'.")
    p_cbuild.add_argument("--keep", default="", help="Comma-separated keys to keep unredacted.")
    p_cbuild.add_argument("--json", action="store_true", dest="json_sub", help="Emit JSON.")

    p_cver = sub.add_parser("capsule-verify", help="Verify a .opcap.json capsule envelope.")
    p_cver.add_argument("--file", default="-", help="Path to .opcap.json or '-' for stdin.")
    p_cver.add_argument("--json", action="store_true", dest="json_sub", help="Emit JSON.")

    p_pqs = sub.add_parser("pq-sign", help="Generate a one-time WOTS keypair and sign a message.")
    p_pqs.add_argument("--message", required=True, help="Message text to sign.")
    p_pqs.add_argument("--seed-hex", default="", help="Optional 32-byte hex seed.")
    p_pqs.add_argument("--json", action="store_true", dest="json_sub", help="Emit JSON.")

    p_pqv = sub.add_parser("pq-verify", help="Verify a WOTS signature JSON file.")
    p_pqv.add_argument("--file", default="-", help="Path to WOTS signature JSON or '-'.")
    p_pqv.add_argument("--message", required=True, help="Original message text.")
    p_pqv.add_argument("--json", action="store_true", dest="json_sub", help="Emit JSON.")

    p_att = sub.add_parser("token-attenuate", help="Offline-attenuate a capability token.")
    p_att.add_argument("--file", default="-", help="Path to token JSON or '-' for stdin.")
    p_att.add_argument("--kind", required=True, help="Caveat kind.")
    p_att.add_argument("--value", required=True, help="Caveat value (JSON or string).")
    p_att.add_argument("--json", action="store_true", dest="json_sub", help="Emit JSON.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False) or getattr(args, "json_sub", False))

    if args.command == "lineage":
        _emit({"version": __version__, "lineage": CAPABILITY_LINEAGE}, as_json=as_json)
        return 0

    if args.command == "doctor":
        health = worker_health()
        health["version"] = __version__
        health["python_version"] = sys.version.split()[0]
        _emit(health, as_json=as_json)
        return 0 if health["rust_python_parity"] else 1

    if args.command == "wire-verify":
        data = _read_json_input(args.file)
        pipeline = OperadPipeline.from_dict(data)
        report = verify_wiring(pipeline, require_closed_inputs=bool(args.require_closed))
        _emit(report.to_dict(), as_json=True)
        return 0 if report.valid else 1

    if args.command == "capsule-build":
        artifacts = _read_json_input(args.file)
        capsule = build_capsule(artifacts)
        if args.keep:
            keep_set = {k.strip() for k in args.keep.split(",") if k.strip()}
            out = redact_capsule(capsule, keep_set)
        else:
            out = capsule.to_dict()
        _emit(out, as_json=True)
        return 0

    if args.command == "capsule-verify":
        envelope = _read_json_input(args.file)
        res = verify_capsule_envelope(envelope)
        _emit(res.to_dict(), as_json=True)
        return 0 if res.valid else 1

    if args.command == "pq-sign":
        seed = bytes.fromhex(args.seed_hex) if args.seed_hex else None
        kp = wots_keygen(seed=seed)
        sig = wots_sign(kp, args.message)
        _emit(sig.to_dict(), as_json=True)
        return 0

    if args.command == "pq-verify":
        sig_data = _read_json_input(args.file)
        sig = WotsSignature.from_dict(sig_data)
        ok = wots_verify(sig, args.message)
        _emit({"valid": ok, "vk_hash": sig.vk_hash}, as_json=True)
        return 0 if ok else 1

    if args.command == "token-attenuate":
        tok_data = _read_json_input(args.file)
        token = CapabilityToken.from_dict(tok_data)
        try:
            parsed_val = json.loads(args.value)
        except json.JSONDecodeError:
            parsed_val = args.value
        new_tok = attenuate_token(token, Caveat(kind=args.kind, value=parsed_val))
        _emit(new_tok.to_dict(), as_json=True)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
