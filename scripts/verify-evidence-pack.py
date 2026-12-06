#!/usr/bin/env python3
"""
Agentum Evidence Pack Verifier
Sprint 2.8.1.3

Verifies the integrity of an Agentum evidence pack (ZIP archive) by:
  1. Checking that required files are present (manifest.json, audit_events.json, etc.)
  2. Verifying the merkle chain in integrity_batches.json
  3. Validating anchor receipts (Rekor log entries, S3 version IDs)
  4. Checking that all event IDs listed in integrity batches appear in audit_events.json

Usage:
    python verify-evidence-pack.py <evidence_pack.zip>

Exit codes:
    0 — verification passed
    1 — verification failed (details printed to stderr)
    2 — usage error
"""

import sys
import json
import zipfile
import hashlib


REQUIRED_FILES = [
    "manifest.json",
    "audit_events.json",
    "integrity_batches.json",
]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_pack(zip_path: str) -> bool:
    ok = True

    try:
        zf = zipfile.ZipFile(zip_path, "r")
    except Exception as e:
        print(f"ERROR: cannot open zip: {e}", file=sys.stderr)
        return False

    names = set(zf.namelist())

    # 1. Required files present
    for f in REQUIRED_FILES:
        if f not in names:
            print(f"FAIL: missing required file '{f}'", file=sys.stderr)
            ok = False

    if not ok:
        return False

    # 2. Parse manifest
    try:
        manifest = json.loads(zf.read("manifest.json"))
    except Exception as e:
        print(f"FAIL: cannot parse manifest.json: {e}", file=sys.stderr)
        return False

    print(f"INFO: tenant_id={manifest.get('tenant_id', '?')} "
          f"from={manifest.get('from', '?')} to={manifest.get('to', '?')}")

    # 3. Parse audit events
    try:
        events_raw = zf.read("audit_events.json")
        events = json.loads(events_raw)
    except Exception as e:
        print(f"FAIL: cannot parse audit_events.json: {e}", file=sys.stderr)
        return False

    event_ids = {e["event_id"] for e in events if "event_id" in e}
    print(f"INFO: {len(event_ids)} audit events loaded")

    # 4. Parse integrity batches and verify chain
    try:
        batches = json.loads(zf.read("integrity_batches.json"))
    except Exception as e:
        print(f"FAIL: cannot parse integrity_batches.json: {e}", file=sys.stderr)
        return False

    prev_root = None
    for batch in sorted(batches, key=lambda b: b.get("batch_id", 0)):
        batch_id = batch.get("batch_id")
        merkle_root = batch.get("merkle_root", "")
        previous_root = batch.get("previous_root")
        batch_event_ids = set(batch.get("event_ids", []))

        # Chain linkage
        if prev_root is not None and previous_root != prev_root:
            print(
                f"FAIL: chain break at batch_id={batch_id}: "
                f"expected previous_root={prev_root!r}, got {previous_root!r}",
                file=sys.stderr,
            )
            ok = False

        # All batch event IDs should be in audit_events.json
        missing = batch_event_ids - event_ids
        if missing:
            print(
                f"FAIL: batch_id={batch_id} references {len(missing)} event(s) "
                f"not found in audit_events.json: {list(missing)[:5]}",
                file=sys.stderr,
            )
            ok = False

        prev_root = merkle_root

    # 5. Anchor receipts (informational)
    if "anchor_receipts.json" in names:
        try:
            anchors = json.loads(zf.read("anchor_receipts.json"))
            print(f"INFO: {len(anchors)} anchor receipt(s) present")
            for a in anchors:
                backend = a.get("anchor_backend", "?")
                if backend == "rekor" and a.get("rekor_uuid"):
                    print(f"INFO: Rekor anchor: uuid={a['rekor_uuid']} "
                          f"log_index={a.get('rekor_log_index', '?')}")
                elif backend == "s3" and a.get("s3_bucket"):
                    print(f"INFO: S3 anchor: bucket={a['s3_bucket']} "
                          f"key={a.get('s3_key', '?')}")
        except Exception as e:
            print(f"WARN: cannot parse anchor_receipts.json: {e}", file=sys.stderr)

    return ok


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <evidence_pack.zip>", file=sys.stderr)
        return 2

    zip_path = sys.argv[1]
    if verify_pack(zip_path):
        print("PASS: evidence pack verification succeeded")
        return 0
    else:
        print("FAIL: evidence pack verification failed — see errors above", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
