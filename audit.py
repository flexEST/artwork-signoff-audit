"""Read-only preflight for revision-bound packaging artwork approvals."""
import argparse
import hashlib
import json
from pathlib import Path
import re


KEY = ("sku", "market", "line")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def token(row, field):
    value = row.get(field)
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"{field} must be nonempty text without outer whitespace")
    return value


def identity(row):
    if not isinstance(row, dict):
        raise ValueError("each record must be an object")
    key = tuple(token(row, f) for f in KEY)
    revision = row.get("revision")
    if type(revision) is not int or revision < 1:
        raise ValueError("revision must be a positive integer")
    return key, revision


def digest(row):
    value = token(row, "sha256")
    if not DIGEST.fullmatch(value):
        raise ValueError("sha256 must contain exactly 64 lowercase hex digits")
    return value


def records(data, name):
    entries = data.get(name)
    if not isinstance(entries, list):
        raise ValueError(f"{name} must be an array")
    return entries


def hash_artifact(root, name):
    relative = Path(name)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("artifact path must be relative and cannot contain '..'")
    path = (root / relative).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        return None
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def audit(data, root):
    if not isinstance(data, dict):
        raise ValueError("manifest must be an object")
    policy = records(data, "required_roles")
    if not policy or not all(isinstance(role, str) and role.strip() and role == role.strip()
                             for role in policy) or len(set(policy)) != len(policy):
        raise ValueError("required_roles must be a nonempty array of unique role names")
    revisions, latest, decisions = {}, {}, {}
    for row in records(data, "revisions"):
        key, version = identity(row)
        if (key, version) in revisions:
            raise ValueError(f"duplicate revision: {key} r{version}")
        revisions[key, version] = digest(row)
        latest[key] = max(latest.get(key, 0), version)
    for row in records(data, "decisions"):
        key, version = identity(row)
        role, actor, status = (token(row, field) for field in ("role", "actor", "status"))
        if role not in policy or status not in {"approved", "revoked"}:
            raise ValueError("decision has unknown role or status")
        sha = digest(row)
        if (key, version) not in revisions:
            raise ValueError(f"decision references unknown revision: {key} r{version}")
        # The journal is ordered; a later decision for the exact scope replaces it.
        decisions[key, version, sha, role] = (status, actor)
    plan = records(data, "print_plan")
    if not plan:
        raise ValueError("print_plan must contain at least one job")
    seen, results = set(), []
    for row in plan:
        key, version = identity(row)
        job, name = token(row, "job"), token(row, "artifact")
        if job in seen:
            raise ValueError(f"duplicate print job: {job}")
        seen.add(job)
        findings, proof = [], {}
        expected = revisions.get((key, version))
        actual = hash_artifact(root, name)
        if expected is None:
            findings.append("unknown_revision")
        elif latest[key] != version:
            findings.append(f"superseded_by_r{latest[key]}")
        if actual is None:
            findings.append("artifact_unavailable")
        elif expected is not None and actual != expected:
            findings.append("artifact_digest_mismatch")
        if expected is not None:
            for role in policy:
                result = decisions.get((key, version, expected, role))
                if result is None:
                    findings.append(f"missing_approval:{role}")
                elif result[0] == "revoked":
                    findings.append(f"revoked_approval:{role}")
                    proof[role] = {"status": "revoked", "actor": result[1]}
                else:
                    proof[role] = {"status": "approved", "actor": result[1]}
        results.append({"job": job, **dict(zip(KEY, key)), "revision": version,
                        "artifact": name, "expected_sha256": expected, "actual_sha256": actual,
                        "status": "blocked" if findings else "ready",
                        "findings": findings, "decisions": proof})
    return {"ready": sum(row["status"] == "ready" for row in results),
            "blocked": sum(row["status"] == "blocked" for row in results), "jobs": results}


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        data = json.loads(args.manifest.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)
        report = audit(data, args.manifest.parent.resolve())
    except (ValueError, OSError, OverflowError) as exc:
        parser.exit(2, f"Invalid input: {exc}\n")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return int(bool(report["blocked"]))


if __name__ == "__main__":
    raise SystemExit(main())
