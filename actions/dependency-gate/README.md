# Dependency gate

Scans every lockfile in a repo with OSV-Scanner. High and critical advisories (CVSS 7.0 or more) and known malicious packages fail the step. Lower severities show in the job summary.

```yaml
dependency-audit:
  name: Dependency audit
  runs-on: ubuntu-24.04
  permissions:
    contents: read
  steps:
    - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      with:
        persist-credentials: false
    - uses: pickforge/.github/actions/dependency-gate@<commit-sha>
```

To accept an advisory for a while, add it to `osv-scanner.toml` at the repo root. Each exception needs a reason and an `ignoreUntil` date at most 90 days ahead. When the date passes, the gate fails again. The file may hold only `IgnoredVulns` entries, and the gate ignores `osv-scanner.toml` files in subfolders.

```toml
[[IgnoredVulns]]
id = "GHSA-xxxx-xxxx-xxxx"
ignoreUntil = 2027-03-01T00:00:00Z
reason = "Not reachable: the app does not use X. Upgrade tracked in #123."
```

