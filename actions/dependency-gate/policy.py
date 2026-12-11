"""Judge an OSV-Scanner JSON report: python3 policy.py <osv.json>.

Run from the repo root. CVSS 7.0 or more, or a malicious package, fails.
osv-scanner.toml may only hold IgnoredVulns entries, and each one needs
a reason and an ignoreUntil date at most 90 days ahead.
"""

import datetime, json, os, sys, tomllib

BLOCK_AT = 7.0
MAX_EXCEPTION_DAYS = 90
errors = []

if os.path.exists("osv-scanner.toml"):
    with open("osv-scanner.toml", "rb") as f:
        config = tomllib.load(f)
    limit = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=MAX_EXCEPTION_DAYS)
    # Other OSV settings, such as PackageOverrides or effectiveUntil, can hide advisories
    # with no expiry, so only dated IgnoredVulns entries are allowed.
    for key in sorted(set(config) - {"IgnoredVulns"}):
        errors.append(f"osv-scanner.toml may only hold IgnoredVulns entries, not {key}.")
    for entry in config.get("IgnoredVulns", []):
        vid = entry.get("id", "?")
        for key in sorted(set(entry) - {"id", "ignoreUntil", "reason"}):
            errors.append(f"Exception {vid} in osv-scanner.toml may not set {key}.")
        until = entry.get("ignoreUntil")
        if not str(entry.get("reason", "")).strip():
            errors.append(f"Exception {vid} in osv-scanner.toml has no reason.")
        if not isinstance(until, datetime.datetime):
            errors.append(f"Exception {vid} in osv-scanner.toml needs an ignoreUntil date.")
        elif until.astimezone(datetime.timezone.utc) > limit:
            errors.append(f"Exception {vid} ends after {limit:%Y-%m-%d}. Exceptions last at most {MAX_EXCEPTION_DAYS} days.")

with open(sys.argv[1]) as f:
    report = json.load(f)

rows, blocking = [], 0
for result in report.get("results") or []:
    source = os.path.relpath(result["source"]["path"])
    for pkg in result.get("packages") or []:
        info = pkg["package"]
        for group in pkg.get("groups") or []:
            ids = group.get("ids") or []
            try:
                score = float(group.get("max_severity") or "")
            except ValueError:
                score = None
            malicious = any(i.startswith("MAL-") for i in ids)
            blocks = malicious or (score is not None and score >= BLOCK_AT)
            blocking += blocks
            main_id = next((i for i in ids if i.startswith("GHSA-")), ids[0] if ids else "?")
            label = "malicious" if malicious else ("unknown" if score is None else f"{score:.1f}")
            rows.append((blocks, score or 0, f"| {'blocks' if blocks else 'reported'} | {label} | `{info['name']}@{info['version']}` | {info.get('ecosystem', '')} | `{source}` | [{main_id}](https://osv.dev/{main_id}) |"))
            if blocks:
                print(f"::error file={source}::{info['name']}@{info['version']} has {main_id} ({label}).")

rows.sort(key=lambda r: (not r[0], -r[1]))
lines = ["## Dependency audit", ""]
if rows:
    lines += [f"{blocking} blocking, {len(rows) - blocking} reported.", "",
              "| Result | Severity | Package | Ecosystem | Lockfile | Advisory |",
              "| --- | --- | --- | --- | --- | --- |"] + [r[2] for r in rows]
else:
    lines.append("No known advisories.")
lines += [""] + [f"- {e}" for e in errors]
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a") as f:
        f.write("\n".join(lines) + "\n")
print("\n".join(lines))

for e in errors:
    print(f"::error file=osv-scanner.toml::{e}")
if blocking or errors:
    sys.exit(1)
