#!/usr/bin/env python3
"""Edge cases and fallback benchmark for operad-capsule."""
from __future__ import annotations

import time

from operad_capsule.rust_core.fallback import merkle_parent_hex, sha256_hex


def main() -> None:
    leaf_a = sha256_hex(b"leaf-a")
    leaf_b = sha256_hex(b"leaf-b")
    parent = merkle_parent_hex(leaf_a, leaf_b)
    assert len(parent) == 64

    t0 = time.perf_counter()
    for i in range(200):
        sha256_hex(f"item-{i}".encode("utf-8"))
    dt_ms = (time.perf_counter() - t0) * 1000.0
    print(f"Merkle parent={parent[:12]}, 200 sha256_hex calls in {dt_ms:.2f} ms")


if __name__ == "__main__":
    main()
