# CloudGuard Gate

[Open the browser tool](https://kalaiselvisenthilkumar.github.io/cloudguard-gate/). Choose or paste a normalized S3 bucket snapshot and evaluate five guardrails. This does not connect to AWS; data stays in the tab.

Checks proposed S3 settings on GitHub Actions without connecting to AWS.

## Run online

Open the [verified GitHub Actions run](https://github.com/KALAISELVISENTHILKUMAR/cloudguard-gate/actions/runs/48583290371) for the decision summary and 13 passing tests. This workflow runs on pushes to `main` or when started manually. It evaluates `ci-input/candidate.json`. Use the normalized schema in `pass.json`; compare changes against the reviewed baseline. Commit only a sanitized or fictional snapshot, not private account data.

This is event-driven CI, not an always-on service.

A DevSecOps policy gate that checks proposed S3 bucket settings before merging a cloud configuration change. It takes a normalized JSON snapshot, reports which guardrails are missing, and returns an exit code a CI job can enforce. It does not connect to AWS, deploy changes, or test live targets.

## Browser workbench

The responsive workbench in `docs/` checks the same normalized input and five policy rules. It accepts UTF-8 JSON by local file or paste, refreshes when the text changes, and exports the decision as JSON. Files are not uploaded or stored. It does not connect to AWS, import raw AWS exports, or run with the tab closed. The browser enforces a 4 MiB limit and rejects duplicates and excessive nesting.

To try the workbench from a checkout, run:

```bash
python3 -m http.server --bind 127.0.0.1 --directory docs 8000
```

Open `http://127.0.0.1:8000`. Use **Passing example** for zero findings or **Review example** for CG-001, CG-003, and CG-005. With Node.js 20+ and Python 3 available, run `node test_browser.mjs` to compare reports with the Python evaluator and exercise browser control logic.

## Run it

Requires Python 3.10+ and no third-party packages. Use `py -3` in place of `python3` on Windows if needed.

```bash
python3 -m unittest discover -v
python3 cloudguard.py pass.json
python3 cloudguard.py review.json
```

| Exit | Result |
| --- | --- |
| 0 | Valid snapshot, no findings |
| 1 | Valid snapshot, one or more guardrails unmet |
| 2 | Missing, malformed, or incomplete input |

The review fixture reports three findings: one missing bucket-level public-access block flag, encryption configured as SSE-S3 rather than the lab's KMS baseline, and access logging disabled. The JSON output is deterministic so a reviewer or pipeline can compare runs.

## Design

**Snapshot → schema validation → policy evaluation → JSON findings and CI exit code**

- `CG-001` checks all four bucket-level Block Public Access flags. A missing flag in the input is invalid; a flag explicitly set to false raises a finding.
- `CG-002` checks that the normalized snapshot records HTTPS-only access.
- `CG-003` checks the lab's KMS default-encryption requirement. SSE-S3 is encryption; it simply does not meet this particular baseline.
- `CG-004` checks object versioning and `CG-005` checks server access logging.

Use the complete keys in [the pass fixture](pass.json) when preparing a snapshot. This purposely does **not** infer TLS enforcement from actual policy JSON, validate KMS key policies or log delivery, or calculate effective account-wide access. The findings are not evidence of compliance or live exposure. Both fixtures are synthetic. The checks run in CI without AWS credentials.

Reference: [AWS S3 access management](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-management.html) · [AWS Security Hub S3 controls](https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html)

## Make it your own

Change one guardrail in a fixture, predict the CLI output, run it, and explain why an incomplete snapshot must not pass. A useful next feature is a read-only importer for authorized infrastructure plans, with fixtures proving how the importer represents unknown values. Build and verify that feature before listing this lab as your own project.

Status: AI-assisted starter. No cloud deployment is claimed.

## Gate a snapshot from a running CI job

The original evaluator and CLI are unchanged. Import the existing normalized JSON from your own infrastructure exporter; piping bytes over stdin works without a temporary file or network access:

```sh
python3 ci_gate.py - --baseline pass.json --gate new < review.json
python3 -m unittest discover -v
```

This intentionally exits 1 because the candidate introduces findings. Default `--gate any` blocks any finding. With a trusted `--baseline`, `--gate new` reports added, resolved, changed and unchanged rules; it blocks both added rules and rule detail changes (conservative even when a change makes a rule less severe). Baselines need independent review; otherwise replacing a baseline could hide a regression. Invalid or oversized inputs exit 2 without a report. SHA-256 fields identify exactly which input bytes were audited, not the provenance of those bytes. The command neither deploys nor fetches cloud state; choose a snapshot produced by a trusted authorized exporter.
