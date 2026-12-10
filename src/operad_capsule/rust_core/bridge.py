"""Rust worker bridge with automatic pure-Python fallback (shell=False)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any


def find_worker_binary() -> Path | None:
    """Locate the compiled operad-capsule-worker binary if available."""
    env_bin = os.environ.get("OPERAD_CAPSULE_WORKER_BIN")
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate

    pkg_root = Path(__file__).resolve().parents[3]
    for profile in ("release", "debug"):
        candidate = pkg_root / "rust" / "target" / profile / "operad-capsule-worker"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate

    which_bin = shutil.which("operad-capsule-worker")
    if which_bin:
        return Path(which_bin)
    return None


def _call_rust_worker(payload: dict[str, Any], worker_bin: Path) -> dict[str, Any] | None:
    """Send a single JSON request to operad-capsule-worker --worker via stdio."""
    req_line = json.dumps(payload, separators=(",", ":")) + "\n"
    quit_line = '{"op":"quit"}\n'
    try:
        proc = subprocess.run(
            [str(worker_bin), "--worker"],
            input=req_line + quit_line,
            text=True,
            capture_output=True,
            timeout=5.0,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        return None
    try:
        parsed = json.loads(lines[0])
    except json.JSONDecodeError:
        return None
    if isinstance(parsed, dict) and parsed.get("ok") is True:
        return parsed
    return None


def _py_sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _py_hmac_sha256_hex(key: bytes, msg: bytes) -> str:
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _py_wots_chain_hex(seed: bytes, steps: int) -> str:
    cur = seed if len(seed) == 32 else hashlib.sha256(seed).digest()
    for _ in range(steps):
        cur = hashlib.sha256(cur).digest()
    return cur.hex()


def _py_merkle_parent_hex(left_hex: str, right_hex: str) -> str:
    left = bytes.fromhex(left_hex)
    right = bytes.fromhex(right_hex)
    if len(left) != 32 or len(right) != 32:
        raise ValueError("Merkle child hashes must be 32-byte (64-hex) digests.")
    return hashlib.sha256(b"\x01" + left + right).hexdigest()


def sha256_hex(data: bytes, *, prefer_rust: bool = True) -> str:
    """Compute SHA-256 hex digest using Rust worker when available, else Python."""
    if prefer_rust:
        worker = find_worker_binary()
        if worker is not None:
            resp = _call_rust_worker({"op": "sha256", "hex": data.hex()}, worker)
            if resp is not None and isinstance(resp.get("digest"), str):
                return str(resp["digest"])
    return _py_sha256_hex(data)


def hmac_sha256_hex(key: bytes, msg: bytes, *, prefer_rust: bool = True) -> str:
    """Compute HMAC-SHA256 hex digest using Rust worker when available, else Python."""
    if prefer_rust:
        worker = find_worker_binary()
        if worker is not None:
            resp = _call_rust_worker(
                {"op": "hmac_sha256", "key_hex": key.hex(), "msg_hex": msg.hex()},
                worker,
            )
            if resp is not None and isinstance(resp.get("mac"), str):
                return str(resp["mac"])
    return _py_hmac_sha256_hex(key, msg)


def wots_chain_hex(seed: bytes, steps: int, *, prefer_rust: bool = True) -> str:
    """Apply SHA-256 `steps` times from `seed` via Rust worker or Python fallback."""
    if steps < 0:
        raise ValueError("steps must be non-negative")
    if prefer_rust:
        worker = find_worker_binary()
        if worker is not None:
            resp = _call_rust_worker(
                {"op": "wots_chain", "seed_hex": seed.hex(), "steps": steps},
                worker,
            )
            if resp is not None and isinstance(resp.get("digest"), str):
                return str(resp["digest"])
    return _py_wots_chain_hex(seed, steps)


def merkle_parent_hex(left_hex: str, right_hex: str, *, prefer_rust: bool = True) -> str:
    """Compute domain-separated Merkle parent hash SHA256(0x01 || left || right)."""
    if prefer_rust:
        worker = find_worker_binary()
        if worker is not None:
            resp = _call_rust_worker(
                {"op": "merkle_parent", "left_hex": left_hex, "right_hex": right_hex},
                worker,
            )
            if resp is not None and isinstance(resp.get("digest"), str):
                return str(resp["digest"])
    return _py_merkle_parent_hex(left_hex, right_hex)


def worker_health() -> dict[str, Any]:
    """Check Rust worker availability and Rust/Python cryptographic parity."""
    worker = find_worker_binary()
    rust_ok = False
    rust_version: str | None = None
    parity_ok = False

    if worker is not None:
        ping = _call_rust_worker({"op": "ping"}, worker)
        if ping is not None:
            rust_ok = True
            rust_version = str(ping.get("version", ""))
            sample = b"operad-capsule-parity-check"
            r_sha = sha256_hex(sample, prefer_rust=True)
            p_sha = sha256_hex(sample, prefer_rust=False)
            r_hmac = hmac_sha256_hex(b"key", sample, prefer_rust=True)
            p_hmac = hmac_sha256_hex(b"key", sample, prefer_rust=False)
            parity_ok = (r_sha == p_sha) and (r_hmac == p_hmac)

    return {
        "rust_worker_available": rust_ok,
        "rust_worker_path": str(worker) if worker is not None else None,
        "rust_worker_version": rust_version,
        "rust_python_parity": parity_ok if rust_ok else True,
        "fallback_active": not rust_ok,
    }
