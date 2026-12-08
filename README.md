# Artwork Signoff Audit

Read-only packaging artwork preflight for print coordinators. A shared filename or an approval for an older proof does not mean the actual bytes going to press are approved. This tool checks each planned print job against a revision register, ordered signoff records, and the bytes on disk, with reasons for each blocked job.

## Run the demo

Python 3.11+, standard library only:

```sh
python3 audit.py demo/manifest.json
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v
```

The demo intentionally exits **1**: one job is ready, one uses an approved but superseded revision, and one has altered bytes. Exit **0** means every listed job is ready; **2** means the input is invalid or could not be read.

## Prepare a manifest

- **`required_roles`**: the exact role names required for every job.
- **`revisions`**: one object per exact `sku`, `market`, `line`, positive integer `revision`, and lowercase hex `sha256`. Include applicable current revisions, not just the print plan. The highest registered revision for each combination supersedes earlier ones.
- **`decisions`**: ordered records with the same scope and digest, plus `role`, `actor`, and `status` (`approved` or `revoked`). The last event for the exact scope, revision, digest and role wins. Old-revision approvals do not carry over.
- **`print_plan`**: one row per unique `job`, with the same scope and revision and an `artifact` path relative to the manifest folder. The tool computes the artifact SHA-256 itself. It reports approved/revoked evidence, actual and expected digests, and specific blockers per job.

For real use, export records from your existing proofing system. Treat the report as a secondary check, not proof of who signed or of regulatory compliance: this tool trusts record provenance and order, does not inspect design content, and does not submit jobs to a printer. The fixtures are synthetic text rather than printable artwork.
