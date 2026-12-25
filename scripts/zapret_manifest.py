#!/usr/bin/env python3
"""Prepare, sign and verify the NODUS zapret manifest.

Private signing key is read ONLY from the environment variable
NODUS_ZAPRET_SIGNING_KEY (a 32-byte hex seed). It is never written to disk
by this script and must never be committed.
"""

import argparse
import base64
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature


def load_signing_key() -> Ed25519PrivateKey:
    raw = os.environ.get("NODUS_ZAPRET_SIGNING_KEY", "").strip()
    if not raw:
        print("error: NODUS_ZAPRET_SIGNING_KEY is not set", file=sys.stderr)
        sys.exit(2)
    try:
        seed = bytes.fromhex(raw)
    except ValueError:
        print("error: NODUS_ZAPRET_SIGNING_KEY must be 32 bytes hex", file=sys.stderr)
        sys.exit(2)
    if len(seed) != 32:
        print("error: NODUS_ZAPRET_SIGNING_KEY must be 32 bytes (64 hex chars)", file=sys.stderr)
        sys.exit(2)
    return Ed25519PrivateKey.from_private_bytes(seed)


def cmd_prepare(args):
    manifest = {
        "schema": 1,
        "generated_at": args.generated_at,
        "components": {
            "zapret_windows": [
                {
                    "version": args.version,
                    "url": args.url,
                    "sha256": args.sha256,
                    "size": args.size,
                    "min_nodus_version": args.min_nodus_version,
                    "strategies_schema": args.strategies_schema,
                    "release_notes_url": args.release_notes_url,
                }
            ],
            "zapret_macos": [],
        },
    }
    text = json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    # pretty but deterministic: use indent=2 with sorted keys, LF ending, no BOM
    text = json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    with open(args.output, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"written {args.output}")


def cmd_sign(args):
    sk = load_signing_key()
    with open(args.manifest, "rb") as f:
        data = f.read()
    sig = sk.sign(data)
    sig_b64 = base64.b64encode(sig).decode("ascii")
    sig_path = args.manifest + ".sig"
    with open(sig_path, "w", encoding="ascii", newline="\n") as f:
        f.write(sig_b64 + "\n")
    pk_hex = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    print(f"signed: {sig_path}")
    print(f"public key (hex): {pk_hex}")


def cmd_verify(args):
    pubkey_hex = args.pubkey or os.environ.get("NODUS_ZAPRET_PUBKEY", "")
    if not pubkey_hex:
        print("error: provide --pubkey or set NODUS_ZAPRET_PUBKEY", file=sys.stderr)
        sys.exit(2)
    try:
        pk_bytes = bytes.fromhex(pubkey_hex.strip())
    except ValueError:
        print("error: pubkey must be hex", file=sys.stderr)
        sys.exit(2)
    if len(pk_bytes) != 32:
        print("error: pubkey must be 32 bytes", file=sys.stderr)
        sys.exit(2)
    vk = Ed25519PublicKey.from_public_bytes(pk_bytes)
    with open(args.manifest, "rb") as f:
        data = f.read()
    sig_path = args.manifest + ".sig"
    with open(sig_path, "r", encoding="ascii") as f:
        sig_b64 = f.read().strip()
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except Exception:
        print("error: invalid base64 signature", file=sys.stderr)
        sys.exit(2)
    try:
        vk.verify(sig, data)
    except InvalidSignature:
        print("FAIL: signature invalid", file=sys.stderr)
        sys.exit(1)
    print("OK: signature valid")


def main():
    p = argparse.ArgumentParser(description="NODUS zapret manifest tool")
    sub = p.add_subparsers(dest="cmd", required=True)

    pr = sub.add_parser("prepare")
    pr.add_argument("--version", required=True)
    pr.add_argument("--url", required=True)
    pr.add_argument("--sha256", required=True)
    pr.add_argument("--size", type=int, default=0)
    pr.add_argument("--min-nodus-version", default="0.0.0", dest="min_nodus_version")
    pr.add_argument("--strategies-schema", type=int, default=1, dest="strategies_schema")
    pr.add_argument("--release-notes-url", default="", dest="release_notes_url")
    pr.add_argument("--generated-at", default="", dest="generated_at")
    pr.add_argument("--output", default="zapret-manifest.json")
    pr.set_defaults(func=cmd_prepare)

    sg = sub.add_parser("sign")
    sg.add_argument("manifest")
    sg.set_defaults(func=cmd_sign)

    vf = sub.add_parser("verify")
    vf.add_argument("manifest")
    vf.add_argument("--pubkey", default=None)
    vf.set_defaults(func=cmd_verify)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
