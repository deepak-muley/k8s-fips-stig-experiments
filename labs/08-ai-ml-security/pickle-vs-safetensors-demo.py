#!/usr/bin/env python3
"""
Educational Security Demo (MITRE ATLAS AML.T0010 / OWASP LLM03 Supply Chain)

Demonstrates safely why loading untrusted Python Pickle (.pkl / .pt) ML model files
is inherently unsafe compared to pure-data formats like SafeTensors (.safetensors).
No system commands or destructive actions are executed.
"""

from __future__ import annotations

import json
import pickle
import struct


def benign_demo_hook(message: str) -> str:
    """Harmless callback proving code ran automatically during pickle.loads()."""
    print(f"  [ALERT - CODE EXECUTED DURING DESERIALIZATION!] -> {message}")
    return "model-weights-placeholder"


class SimulatedUntrustedCheckpoint:
    """Mimics how a malicious PyTorch/Pickle checkpoint abuses __reduce__."""

    def __reduce__(self):
        # Real attackers replace benign_demo_hook with os.system / subprocess.Popen
        return (
            benign_demo_hook,
            ("Arbitrary Python code ran just by calling pickle.loads()!",),
        )


def serialize_safetensors_like(metadata: dict, raw_weights: bytes) -> bytes:
    """
    SafeTensors binary format structure:
      [8-byte little-endian uint64 header_len][UTF-8 JSON header][raw tensor bytes]
    JSON parsing cannot invoke Python callables or execute code.
    """
    header_bytes = json.dumps(metadata).encode("utf-8")
    return struct.pack("<Q", len(header_bytes)) + header_bytes + raw_weights


def deserialize_safetensors_like(blob: bytes) -> tuple[dict, bytes]:
    header_len = struct.unpack("<Q", blob[:8])[0]
    header = json.loads(blob[8 : 8 + header_len].decode("utf-8"))
    tensor_data = blob[8 + header_len :]
    return header, tensor_data


def main() -> None:
    print("================================================================")
    print(" Lab 08: Pickle (.pkl/.pt) vs SafeTensors Security Demonstration")
    print("================================================================\n")

    print("--- 1. Loading an Untrusted Pickle Checkpoint (UNSAFE) ---")
    malicious_bytes = pickle.dumps(SimulatedUntrustedCheckpoint())
    loaded = pickle.loads(malicious_bytes)  # noqa: S301 (intentional educational demo)
    print(f"  Returned object: {loaded!r}")
    print("  Lesson: Never load untrusted .pkl/.pt files; scan with 'modelscan'.\n")

    print("--- 2. Loading a SafeTensors-Style Binary Model (SAFE) ---")
    header_meta = {
        "__metadata__": {"format": "safetensors-demo", "signed_by": "sigstore-model-signing"},
        "layer0.weight": {"dtype": "F16", "shape": [2, 2], "data_offsets": [0, 8]},
    }
    safe_blob = serialize_safetensors_like(header_meta, b"\x00\x3c" * 4)
    parsed_header, raw_bytes = deserialize_safetensors_like(safe_blob)
    print(f"  Parsed pure-data header : {parsed_header}")
    print(f"  Raw tensor byte length  : {len(raw_bytes)} bytes")
    print("  [PASS] Zero code execution possible during SafeTensors deserialization!")


if __name__ == "__main__":
    main()
