"""Review one proposed snapshot from an actual CI job's stdin or local file."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from cloudguard import evaluate, unique_object

MAX_BYTES = 4 * 1024 * 1024


def read_bounded(stream):
    data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("snapshot exceeds 4 MiB")
    return data


def opened(path):
    with Path(path).open("rb") as stream:
        return read_bounded(stream)


def snapshot(data):
    return evaluate(json.loads(data.decode("utf-8"), object_pairs_hook=unique_object))


def diff(base, candidate):
    old = {(r["bucket"], r["rule"]): r for r in base["findings"]}
    new = {(r["bucket"], r["rule"]): r for r in candidate["findings"]}
    return {
        "added": [new[key] for key in sorted(new.keys() - old.keys())],
        "resolved": [old[key] for key in sorted(old.keys() - new.keys())],
        "changed": [{"before": old[key], "after": new[key]} for key in sorted(old.keys() & new.keys())
                    if new[key] != old[key]],
        "unchanged_count": sum(new[key] == old[key] for key in new.keys() & old.keys()),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("candidate", help="local file or - for stdin")
    p.add_argument("--baseline", help="trusted comparison snapshot")
    p.add_argument("--gate", choices=("any", "new"), default="any")
    args = p.parse_args()
    if args.gate == "new" and not args.baseline:
        p.error("--gate new requires --baseline")
    try:
        raw = read_bounded(sys.stdin.buffer) if args.candidate == "-" else opened(args.candidate)
        candidate = snapshot(raw)
        baseline = opened(args.baseline) if args.baseline else None
        delta = diff(snapshot(baseline), candidate) if baseline is not None else None
        blocked = bool(candidate["finding_count"]) if args.gate == "any" else bool(delta["added"] or delta["changed"])
    except (OSError, ValueError, RecursionError) as exc:
        print(f"Cannot review CI snapshot: {exc}", file=sys.stderr)
        return 2
    result = {"candidate_sha256": sha256(raw).hexdigest(), "report": candidate, "diff": delta,
              "baseline_sha256": sha256(baseline).hexdigest() if baseline is not None else None,
              "gate": args.gate, "blocked": blocked}
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(blocked)


if __name__ == "__main__":
    sys.exit(main())
