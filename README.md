# vuln-scan.sh — Node.js Dependency Vulnerability Scanner

A self-contained bash script that scans `package.json`, `package-lock.json`, or `yarn.lock` files for security vulnerabilities, deprecated packages, unmaintained projects, and outdated dependencies.

## Features

- **CVE Detection** — Queries [OSV.dev](https://osv.dev) (Google's open vulnerability database) for known CVEs affecting your dependencies
- **Deprecated Packages** — Flags packages marked as deprecated on the npm registry
- **Unmaintained Packages** — Detects packages with no release activity in a configurable time window
- **Outdated Dependencies** — Compares installed versions against the latest available on npm
- **Native Audit Integration** — Optionally runs `npm audit` or `yarn audit` for additional coverage
- **Multiple Output Formats** — Export results as JSON, CSV, or colored TXT
- **Severity Filtering** — Only report findings at or above a chosen severity level
- **Proxy & Auth Support** — Works behind corporate proxies and with private registries
- **Enterprise Registry Support** — Use any custom npm registry (Nexus, Artifactory, Verdaccio, etc.) with automatic `.npmrc` configuration detection

## Requirements

- **bash** (macOS/Linux — compatible with bash 3+)
- **python3** (3.7+, uses only the standard library)
- **curl** (for API requests)
- **npm** or **yarn** (optional, for native audit only)

## Installation

```bash
# Clone or copy the script
chmod +x vuln-scan.sh
```

No external Python packages or additional tools are needed.

## Quick Start

```bash
# Auto-detect package file in current directory and output JSON
./vuln-scan.sh

# Scan a specific file
./vuln-scan.sh -f /path/to/package.json

# Output as CSV, only high/critical severity
./vuln-scan.sh -f package-lock.json -F csv -s high -o report.csv

# Quick scan — skip native audit, just check OSV + npm registry
./vuln-scan.sh --no-audit

# Full verbose scan with 24-month unmaintained threshold
./vuln-scan.sh -v -m 24
```

## Options

| Flag | Description | Default |
|---|---|---|
| `-f, --file <path>` | Path to `package.json`, `package-lock.json`, or `yarn.lock` | Auto-detect in current directory |
| `-o, --output <file>` | Output file path | `vuln-report.<format>` |
| `-F, --format <fmt>` | Output format: `json`, `csv`, or `txt` | `json` |
| `-s, --severity <level>` | Minimum severity to report: `low`, `moderate`, `high`, `critical` | `low` (report all) |
| `-t, --timeout <sec>` | HTTP request timeout in seconds | `10` |
| `-d, --depth <n>` | Max dependency depth (`0` = direct only, `-1` = all) | `-1` (all) |
| `-m, --months <n>` | Flag packages with no release in the last N months | `12` |
| `--no-audit` | Skip `npm audit` / `yarn audit` step | — |
| `--no-osv` | Skip OSV vulnerability lookup | — |
| `--no-outdated` | Skip outdated version check | — |
| `--no-unmaintained` | Skip unmaintained/deprecated check | — |
| `--registry <url>` | Custom npm registry URL (e.g. Nexus, Artifactory) | `https://registry.npmjs.org` |
| `--proxy <url>` | HTTP/HTTPS proxy URL for all API requests | — |
| `--token <tok>` | npm auth token for private registries | — |
| `--npmrc <path>` | Path to `.npmrc` file (overrides auto-detection) | Auto-detect (project → user → global) |
| `--cafile <path>` | Path to CA certificate bundle for SSL verification | — |
| `--no-strict-ssl` | Disable SSL certificate verification | — |
| `-q, --quiet` | Suppress progress output (findings still printed) | — |
| `-v, --verbose` | Print debug-level output | — |
| `-h, --help` | Show help message and exit | — |

## Data Sources

| Source | What it checks | API |
|---|---|---|
| [OSV.dev](https://osv.dev) | Known CVEs and security advisories (GHSA, etc.) | `https://api.osv.dev/v1/query` |
| [npm Registry](https://registry.npmjs.org) | Latest versions, deprecation flags, last modified date | `https://registry.npmjs.org/<pkg>` (or custom `--registry`) |
| npm audit / yarn audit | Native package manager vulnerability database | Local CLI |

## Output Formats

### JSON

Structured report with scan metadata and findings array:

```json
{
  "scan_info": {
    "scanner": "vuln-scan.sh",
    "scanned_file": "package.json",
    "date": "2026-03-10T12:00:00+00:00",
    "min_severity": "low",
    "total_findings": 12,
    "summary": {
      "critical": 1,
      "high": 3,
      "moderate": 2,
      "low": 6
    }
  },
  "findings": [
    {
      "source": "osv",
      "package": "axios",
      "version": "0.19.0",
      "severity": "high",
      "cvss_score": "",
      "title": "axios Requests Vulnerable To Possible SSRF...",
      "vuln_id": "GHSA-jr5f-v2jv-69x6",
      "cve": ["CVE-2025-27152"],
      "url": "https://osv.dev/vulnerability/GHSA-jr5f-v2jv-69x6",
      "patched_in": ""
    }
  ]
}
```

### CSV

Flat table suitable for spreadsheets and data pipelines:

```
package,version,severity,cvss_score,vuln_id,cve,title,source,url,patched_in
axios,0.19.0,high,,GHSA-jr5f-v2jv-69x6,CVE-2025-27152,axios Requests Vulnerable...,osv,https://osv.dev/...,
express,4.16.0,high,,OUTDATED,,"Outdated: current=4.16.0, latest=5.2.1",npm-registry,https://...,5.2.1
```

### TXT

Human-readable colored report for terminal viewing:

```
========================================================================
  vuln-scan.sh — Vulnerability Report
  Scanned : package.json
  Date    : 2026-03-10 12:00 UTC
  Total   : 12 findings
  HIGH    : 3
  MODERATE: 2
  LOW     : 6
========================================================================

[001] HIGH       axios@0.19.0
      ID      : GHSA-jr5f-v2jv-69x6
      CVE     : CVE-2025-27152
      Title   : axios Requests Vulnerable To Possible SSRF...
      Source  : osv
      URL     : https://osv.dev/vulnerability/GHSA-jr5f-v2jv-69x6
      ------------------------------------------------------------------
```

## Finding Types

| `vuln_id` | Source | Meaning |
|---|---|---|
| `GHSA-*` / `CVE-*` | OSV / audit | Known security vulnerability |
| `OUTDATED` | npm registry | Package version is behind latest |
| `DEPRECATED` | npm registry | Package is deprecated upstream |
| `UNMAINTAINED` | npm registry | No releases in the last N months |

## Severity Levels

Findings are classified into four severity levels:

| Level | Meaning |
|---|---|
| **critical** | CVSS >= 9.0 or critical-rated advisory |
| **high** | CVSS >= 7.0, major version outdated, or deprecated |
| **moderate** | CVSS >= 4.0, minor version outdated, or unmaintained |
| **low** | CVSS < 4.0 or patch-level outdated |

Use `-s <level>` to filter. For example, `-s high` only reports high and critical findings.

## Usage Examples

### CI/CD Pipeline

```bash
# Fail the build if any high/critical vulnerabilities are found
./vuln-scan.sh -f package-lock.json -s high -q -o report.json --no-audit
count=$(python3 -c "import json; print(json.load(open('report.json'))['scan_info']['total_findings'])")
if [ "$count" -gt 0 ]; then
  echo "Found $count high/critical findings — failing build."
  exit 1
fi
```

### Enterprise registry (Nexus, Artifactory, etc.)

```bash
# Point directly at your corporate registry
./vuln-scan.sh --registry https://nexus.corp.com/repository/npm-group/

# Let the script read registry, proxy, and token from your .npmrc
./vuln-scan.sh --npmrc ~/.npmrc

# Or rely on auto-detection — the script checks project, user, and global .npmrc
./vuln-scan.sh
```

### Scan behind a corporate proxy

```bash
./vuln-scan.sh --proxy http://proxy.corp:8080 -f package.json
```

### Self-signed / internal CA certificates

```bash
# Provide your corporate CA bundle
./vuln-scan.sh --cafile /etc/pki/tls/certs/corp-ca-bundle.pem

# Or disable SSL verification entirely (dev/test only)
./vuln-scan.sh --no-strict-ssl
```

### Private npm registry with auth token

```bash
./vuln-scan.sh --token "$NPM_TOKEN" -f package-lock.json
```

### Full enterprise example (proxy + registry + CA)

```bash
./vuln-scan.sh \
  --registry https://artifactory.corp.com/api/npm/npm-remote/ \
  --proxy http://proxy.corp:8080 \
  --cafile /etc/pki/corp-ca.pem \
  --token "$NPM_TOKEN" \
  -s high -F csv -o report.csv
```

### Only check for known CVEs (skip outdated/unmaintained)

```bash
./vuln-scan.sh --no-outdated --no-unmaintained --no-audit
```

### Generate a spreadsheet-friendly report

```bash
./vuln-scan.sh -f yarn.lock -F csv -o vulnerabilities.csv
```

## Enterprise / `.npmrc` Configuration

The script automatically reads `.npmrc` files to pick up enterprise settings. The lookup order is:

1. **Project** — `.npmrc` in the current working directory
2. **User** — `~/.npmrc`
3. **Global** — `$PREFIX/etc/npmrc` (typically `/usr/local/etc/npmrc`)

Supported `.npmrc` keys:

| Key | Maps to CLI flag |
|---|---|
| `registry` | `--registry` |
| `proxy` / `https-proxy` | `--proxy` |
| `//<host>/:_authToken` | `--token` |
| `cafile` | `--cafile` |
| `strict-ssl` | `--no-strict-ssl` (when set to `false`) |

CLI flags always take precedence over `.npmrc` values. Use `--npmrc <path>` to point at a specific file instead of auto-detecting.

## How It Works

1. **Load configuration** — reads CLI flags, then fills gaps from `.npmrc` files
2. **Parse** the input file to extract package name + version pairs
3. **Native audit** (optional) — runs `npm audit` or `yarn audit` (with enterprise flags forwarded) and collects findings
4. **Per-package analysis** — for each dependency:
   - Queries OSV.dev for known vulnerabilities
   - Queries the configured npm registry for latest version, deprecation status, and last publish date
5. **Deduplicate & sort** findings by severity (critical → low), then by package name
6. **Write** the report in the chosen format

## License

MIT
