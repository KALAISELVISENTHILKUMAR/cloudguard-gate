"""Evaluate a normalized, local S3 configuration snapshot without AWS credentials."""
import argparse
import json
from pathlib import Path
import sys

PUBLIC = ("block_public_acls", "ignore_public_acls", "block_public_policy",
          "restrict_public_buckets")
FLAGS = ("tls_only", "versioning", "access_logging")
KEYS = {"name", "public_access_block", "default_encryption", *FLAGS}
ENCRYPTION = {"SSE-S3", "SSE-KMS", "DSSE-KMS", "UNKNOWN"}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON property: {key}")
        result[key] = value
    return result


def evaluate(snapshot):
    if not isinstance(snapshot, dict) or set(snapshot) != {"buckets"}:
        raise ValueError("Expected one object with a 'buckets' property")
    buckets = snapshot["buckets"]
    if not isinstance(buckets, list) or not buckets:
        raise ValueError("'buckets' must be a nonempty array")
    findings, seen = [], set()
    for index, bucket in enumerate(buckets):
        if not isinstance(bucket, dict) or set(bucket) != KEYS:
            raise ValueError(f"Bucket entry {index}: wrong or missing fields")
        name = bucket["name"]
        if not isinstance(name, str) or not name.strip() or name in seen:
            raise ValueError(f"Bucket entry {index}: name must be nonempty and unique")
        seen.add(name)
        block = bucket["public_access_block"]
        if not isinstance(block, dict) or set(block) != set(PUBLIC):
            raise ValueError(f"{name}: expected all four Block Public Access flags")
        if any(type(value) is not bool for value in block.values()) or any(
            type(bucket[key]) is not bool for key in FLAGS
        ):
            raise ValueError(f"{name}: flag values must be JSON booleans")
        enc = bucket["default_encryption"]
        if not isinstance(enc, str) or enc not in ENCRYPTION:
            raise ValueError(f"{name}: invalid default_encryption")

        def add(rule, severity, message):
            findings.append({"bucket": name, "rule": rule, "severity": severity,
                             "message": message})

        missing = [flag for flag in PUBLIC if not block[flag]]
        if missing:
            add("CG-001", "high", "Enable bucket-level public access blocks: " + ", ".join(missing))
        if not bucket["tls_only"]:
            add("CG-002", "high", "Require HTTPS for bucket access.")
        if enc not in {"SSE-KMS", "DSSE-KMS"}:
            add("CG-003", "medium", "Verify default encryption with AWS KMS meets this baseline.")
        if not bucket["versioning"]:
            add("CG-004", "medium", "Enable object versioning where recovery is required.")
        if not bucket["access_logging"]:
            add("CG-005", "medium", "Enable server access logging using an approved destination.")
    findings.sort(key=lambda finding: (finding["bucket"], finding["rule"]))
    return {"bucket_count": len(seen), "finding_count": len(findings), "findings": findings}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args(argv)
    try:
        snapshot = json.loads(args.snapshot.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        report = evaluate(snapshot)
    except (OSError, ValueError) as error:
        print(f"Invalid input: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 1 if report["finding_count"] else 0


if __name__ == "__main__":
    sys.exit(main())
