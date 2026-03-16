#!/usr/bin/env bash
# =============================================================================
# vuln-scan.sh — Node.js Dependency Vulnerability Scanner
# =============================================================================
# Scans package.json / package-lock.json / yarn.lock for:
#   - Known CVEs (via OSV.dev — Google's open vulnerability database)
#   - Unmaintained / deprecated packages
#   - Outdated packages (behind latest semver)
#   - Packages with no recent releases
#
# Sources:
#   - https://osv.dev/          (Google OSV — open vulnerability DB)
#   - https://registry.npmjs.org (npm registry metadata)
#   - npm audit / yarn audit    (native package manager audits)
#
# Usage:
#   ./vuln-scan.sh [OPTIONS]
#
# Options:
#   -f, --file <path>         Path to package.json / package-lock.json / yarn.lock
#                             (default: auto-detect in current directory)
#   -o, --output <file>       Output file path (default: vuln-report.<format>)
#   -F, --format <fmt>        Output format: json | csv | txt (default: json)
#   -s, --severity <level>    Minimum severity: low|moderate|high|critical (default: low)
#   -t, --timeout <sec>       HTTP request timeout in seconds (default: 10)
#   -d, --depth <n>           Max dependency depth: 0=direct only (default: -1=all)
#   -m, --months <n>          Flag unmaintained after N months (default: 12)
#   --no-audit                Skip npm/yarn audit step
#   --no-osv                  Skip OSV vulnerability lookup
#   --no-outdated             Skip outdated version check
#   --no-unmaintained         Skip unmaintained/deprecated check
#   --registry <url>          Custom npm registry URL (e.g. https://registry.mycompany.com/npm)
#   --proxy <url>             HTTP/HTTPS proxy for API requests
#   --token <tok>             npm auth token (for private registries)
#   --npmrc <path>            Path to .npmrc file (default: auto-detect)
#   --cafile <path>           Path to CA certificate bundle for SSL verification
#   --no-strict-ssl           Disable SSL certificate verification
#   -q, --quiet               Suppress progress output
#   -v, --verbose             Verbose debug output
#   -h, --help                Show this help message
#
# Examples:
#   ./vuln-scan.sh -f package.json -F csv -o report.csv
#   ./vuln-scan.sh --no-audit -s high -m 24
#   ./vuln-scan.sh -f yarn.lock -F txt --no-outdated
#   ./vuln-scan.sh --registry https://nexus.corp.com/repository/npm-group/
#   ./vuln-scan.sh --npmrc ~/.npmrc --no-strict-ssl
# =============================================================================

set -euo pipefail

# ── Defaults ────────────────────────────────────────────────────────────────
INPUT_FILE=""
OUTPUT_FILE=""
FORMAT="json"
MIN_SEVERITY="low"
TIMEOUT=10
MAX_DEPTH=-1
MONTHS_UNMAINTAINED=12
DO_AUDIT=true
DO_OSV=true
DO_OUTDATED=true
DO_UNMAINTAINED=true
REGISTRY=""
PROXY=""
NPM_TOKEN=""
NPMRC_FILE=""
CAFILE=""
STRICT_SSL=true
QUIET=false
VERBOSE=false

# ── Colours ─────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

# ── Helpers ─────────────────────────────────────────────────────────────────
log()   { "$QUIET" || printf "${CYAN}[INFO]${RESET}  %s\n" "$*"; }
warn()  { printf "${YELLOW}[WARN]${RESET}  %s\n" "$*" >&2; }
err()   { printf "${RED}[ERROR]${RESET} %s\n" "$*" >&2; }
debug() { "$VERBOSE" && printf "[DEBUG] %s\n" "$*" >&2 || true; }

# ── Usage ───────────────────────────────────────────────────────────────────
usage() {
    sed -n '2,/^[^#]/{ /^#/s/^# \{0,1\}//p; }' "$0"
    exit 0
}

# ── Argument parsing ────────────────────────────────────────────────────────
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -f|--file)           INPUT_FILE="$2";          shift 2 ;;
            -o|--output)         OUTPUT_FILE="$2";         shift 2 ;;
            -F|--format)         FORMAT="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
            -s|--severity)       MIN_SEVERITY="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
            -t|--timeout)        TIMEOUT="$2";             shift 2 ;;
            -d|--depth)          MAX_DEPTH="$2";           shift 2 ;;
            -m|--months)         MONTHS_UNMAINTAINED="$2"; shift 2 ;;
            --no-audit)          DO_AUDIT=false;            shift ;;
            --no-osv)            DO_OSV=false;              shift ;;
            --no-outdated)       DO_OUTDATED=false;         shift ;;
            --no-unmaintained)   DO_UNMAINTAINED=false;     shift ;;
            --registry)          REGISTRY="$2";            shift 2 ;;
            --proxy)             PROXY="$2";               shift 2 ;;
            --token)             NPM_TOKEN="$2";           shift 2 ;;
            --npmrc)             NPMRC_FILE="$2";          shift 2 ;;
            --cafile)            CAFILE="$2";              shift 2 ;;
            --no-strict-ssl)     STRICT_SSL=false;          shift ;;
            -q|--quiet)          QUIET=true;                shift ;;
            -v|--verbose)        VERBOSE=true;              shift ;;
            -h|--help)           usage ;;
            *) err "Unknown option: $1"; usage ;;
        esac
    done
    case "$FORMAT" in
        json|csv|txt) ;;
        *) err "Invalid format '$FORMAT'. Use: json, csv, txt"; exit 1 ;;
    esac
    if [[ -z "$OUTPUT_FILE" ]]; then
        OUTPUT_FILE="vuln-report.${FORMAT}"
    fi
}

# ── Auto-detect input file ──────────────────────────────────────────────────
detect_input_file() {
    if [[ -n "$INPUT_FILE" ]]; then
        [[ -f "$INPUT_FILE" ]] || { err "File not found: $INPUT_FILE"; exit 1; }
        return
    fi
    for candidate in package-lock.json yarn.lock package.json; do
        if [[ -f "$candidate" ]]; then
            INPUT_FILE="$candidate"
            log "Auto-detected: $INPUT_FILE"
            return
        fi
    done
    err "No package.json / package-lock.json / yarn.lock in $(pwd). Use -f <path>."
    exit 1
}

# ── Main ────────────────────────────────────────────────────────────────────
main() {
    parse_args "$@"
    command -v python3 &>/dev/null || { err "python3 is required"; exit 1; }

    detect_input_file

    log "Scanning: ${BOLD}$INPUT_FILE${RESET}"
    log "Output:   ${BOLD}$OUTPUT_FILE${RESET} (format: $FORMAT)"
    log "Severity: $MIN_SEVERITY  |  Unmaintained threshold: ${MONTHS_UNMAINTAINED} months"

    # Run native audit if requested (before the Python scanner)
    local native_audit_file=""
    if "$DO_AUDIT"; then
        native_audit_file="$(mktemp)"
        local file_dir file_base
        file_dir="$(cd "$(dirname "$INPUT_FILE")" && pwd)"
        file_base="$(basename "$INPUT_FILE")"

        # Build extra flags for enterprise config
        local audit_extra_args=()
        if [[ -n "$REGISTRY" ]]; then
            audit_extra_args+=("--registry" "$REGISTRY")
        fi
        if [[ -n "$PROXY" ]]; then
            audit_extra_args+=("--proxy" "$PROXY")
        fi
        if [[ -n "$CAFILE" ]]; then
            audit_extra_args+=("--cafile" "$CAFILE")
        fi
        if ! "$STRICT_SSL"; then
            audit_extra_args+=("--strict-ssl" "false")
        fi

        if [[ "$file_base" == "yarn.lock" ]] && command -v yarn &>/dev/null; then
            log "Running yarn audit …"
            (cd "$file_dir" && yarn audit --json "${audit_extra_args[@]:-}" 2>/dev/null > "$native_audit_file") || true
        elif command -v npm &>/dev/null; then
            log "Running npm audit …"
            (cd "$file_dir" && npm audit --json "${audit_extra_args[@]:-}" 2>/dev/null > "$native_audit_file") || true
        else
            warn "Neither npm nor yarn found — skipping native audit."
        fi
    fi

    # Build args for the embedded Python scanner
    local py_args=(
        "--input"       "$INPUT_FILE"
        "--output"      "$OUTPUT_FILE"
        "--format"      "$FORMAT"
        "--severity"    "$MIN_SEVERITY"
        "--timeout"     "$TIMEOUT"
        "--max-depth"   "$MAX_DEPTH"
        "--months"      "$MONTHS_UNMAINTAINED"
    )
    if ! "$DO_OSV";          then py_args+=("--no-osv");          fi
    if ! "$DO_OUTDATED";     then py_args+=("--no-outdated");     fi
    if ! "$DO_UNMAINTAINED"; then py_args+=("--no-unmaintained"); fi
    if "$QUIET";             then py_args+=("--quiet");           fi
    if "$VERBOSE";           then py_args+=("--verbose");         fi
    if [[ -n "$REGISTRY" ]];    then py_args+=("--registry" "$REGISTRY");          fi
    if [[ -n "$PROXY" ]];       then py_args+=("--proxy" "$PROXY");                fi
    if [[ -n "$NPM_TOKEN" ]];   then py_args+=("--token" "$NPM_TOKEN");            fi
    if [[ -n "$NPMRC_FILE" ]];  then py_args+=("--npmrc" "$NPMRC_FILE");            fi
    if [[ -n "$CAFILE" ]];      then py_args+=("--cafile" "$CAFILE");               fi
    if ! "$STRICT_SSL";         then py_args+=("--no-strict-ssl");                  fi
    if [[ -n "$native_audit_file" ]]; then py_args+=("--native-audit" "$native_audit_file"); fi

    # ── All network + analysis logic is in this single-quoted heredoc ────
    # Using <<'EOF' ensures ZERO bash interpolation — completely safe.
    python3 - "${py_args[@]}" <<'PYTHON_SCANNER'
import argparse, csv, json, os, re, sys, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone

# ─── CLI ─────────────────────────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--input", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--format", default="json")
    p.add_argument("--severity", default="low")
    p.add_argument("--timeout", type=int, default=10)
    p.add_argument("--max-depth", type=int, default=-1)
    p.add_argument("--months", type=int, default=12)
    p.add_argument("--no-osv", action="store_true")
    p.add_argument("--no-outdated", action="store_true")
    p.add_argument("--no-unmaintained", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--registry", default="")
    p.add_argument("--proxy", default="")
    p.add_argument("--token", default="")
    p.add_argument("--npmrc", default="")
    p.add_argument("--cafile", default="")
    p.add_argument("--no-strict-ssl", action="store_true")
    p.add_argument("--native-audit", default="")
    return p.parse_args()

# ─── Severity ────────────────────────────────────────────────────────────
SEV = {"critical": 4, "high": 3, "moderate": 2, "medium": 2, "low": 1}
def sev_num(s): return SEV.get((s or "").lower(), 0)
def meets_sev(s, m): return sev_num(s) >= sev_num(m)

# ─── Logging ─────────────────────────────────────────────────────────────
Q = V = False
CC = "\033[0;36m"; CY = "\033[1;33m"; CR = "\033[0;31m"
CG = "\033[0;32m"; CB = "\033[1m"; C0 = "\033[0m"
def log(m):
    if not Q: sys.stderr.write(f"{CC}[INFO]{C0}  {m}\n")
def warn(m): sys.stderr.write(f"{CY}[WARN]{C0}  {m}\n")
def dbg(m):
    if V: sys.stderr.write(f"[DEBUG] {m}\n")

# ─── .npmrc parser ───────────────────────────────────────────────────────
def load_npmrc(explicit_path=""):
    """Read .npmrc files and return a dict of keys we care about."""
    import ssl
    paths = []
    if explicit_path:
        paths = [explicit_path]
    else:
        # Standard lookup order: project, user, global
        for candidate in [
            os.path.join(os.getcwd(), ".npmrc"),
            os.path.expanduser("~/.npmrc"),
            os.path.join(os.environ.get("PREFIX", "/usr/local"), "etc", "npmrc"),
        ]:
            if os.path.isfile(candidate):
                paths.append(candidate)
    cfg = {}
    for p in paths:
        try:
            for line in open(p, encoding="utf-8", errors="replace"):
                line = line.strip()
                if not line or line.startswith("#") or line.startswith(";"):
                    continue
                if "=" not in line:
                    continue
                key, _, val = line.partition("=")
                key = key.strip()
                val = val.strip()
                # Only set if not already set (earlier files take precedence)
                if key not in cfg:
                    cfg[key] = val
        except OSError:
            pass
    return cfg

def apply_npmrc_defaults(args):
    """Fill in registry/proxy/token/cafile/strict-ssl from .npmrc when not
    explicitly provided via CLI flags."""
    rc = load_npmrc(args.npmrc)
    if not args.registry:
        args.registry = rc.get("registry", "").rstrip("/")
    if not args.proxy:
        args.proxy = rc.get("https-proxy", rc.get("proxy", ""))
    if not args.token:
        # //registry.example.com/:_authToken=xxx
        for k, v in rc.items():
            if k.endswith(":_authToken"):
                args.token = v
                break
    if not args.cafile:
        args.cafile = rc.get("cafile", "")
    if not args.no_strict_ssl:
        val = rc.get("strict-ssl", "true").lower()
        if val in ("false", "0", "no"):
            args.no_strict_ssl = True
    if args.registry:
        dbg(f"Registry: {args.registry}")
    if args.proxy:
        dbg(f"Proxy: {args.proxy}")
    if args.cafile:
        dbg(f"CA file: {args.cafile}")
    if args.no_strict_ssl:
        dbg("SSL verification disabled")

# ─── HTTP ────────────────────────────────────────────────────────────────
def _build_ssl_context(cafile="", no_strict_ssl=False):
    import ssl
    if no_strict_ssl:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if cafile and os.path.isfile(cafile):
        return ssl.create_default_context(cafile=cafile)
    return None   # use system defaults

def http_get(url, timeout=10, proxy="", token="", data=None,
            cafile="", no_strict_ssl=False):
    hdrs = {}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=hdrs)
    handlers = []
    if proxy:
        handlers.append(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    ctx = _build_ssl_context(cafile, no_strict_ssl)
    if ctx:
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        dbg(f"HTTP {e.code}: {url}")
    except Exception as e:
        dbg(f"Req fail: {url} — {e}")
    return None

# ─── Extract packages ───────────────────────────────────────────────────
def detect_file_type(name, raw):
    """Detect file type from filename or content."""
    if name == "package-lock.json":
        return "package-lock"
    if name == "yarn.lock":
        return "yarn-lock"
    if name == "package.json":
        return "package-json"
    # Fallback: detect by content
    stripped = raw.lstrip()
    if stripped.startswith("{"):
        try:
            d = json.loads(raw)
            if "lockfileVersion" in d or "packages" in d:
                return "package-lock"
            return "package-json"
        except json.JSONDecodeError:
            pass
    if "# yarn lockfile" in raw[:200].lower() or re.search(r'^\S.*:\s*$\n\s+version\s', raw[:500], re.M):
        return "yarn-lock"
    return "package-json"  # default guess

def extract_packages(path, max_depth):
    name = os.path.basename(path)
    with open(path, encoding="utf-8", errors="replace") as f:
        raw = f.read()
    pkgs, seen = [], set()
    def add(n, v):
        if n and v and (n, v) not in seen:
            seen.add((n, v)); pkgs.append((n, v))

    ftype = detect_file_type(name, raw)

    if ftype == "package-lock":
        d = json.loads(raw)
        if "packages" in d:
            for p, m in d["packages"].items():
                if not p: continue
                depth = p.count("node_modules") - 1
                if max_depth >= 0 and depth > max_depth: continue
                n = m.get("name") or re.sub(r".*node_modules/", "", p)
                add(n, m.get("version", ""))
        elif "dependencies" in d:
            def walk(deps, dep=0):
                for n, m in deps.items():
                    if max_depth >= 0 and dep > max_depth: continue
                    add(n, m.get("version", ""))
                    if "dependencies" in m: walk(m["dependencies"], dep+1)
            walk(d["dependencies"])

    elif ftype == "yarn-lock":
        for block in re.split(r"\n{2,}", raw):
            lines = block.strip().splitlines()
            if not lines: continue
            hdr = lines[0].strip()
            if hdr.startswith("#") or not hdr.endswith(":"): continue
            spec = hdr.split(",")[0].strip().strip('"').rstrip(":")
            m = re.match(r"^(@?[^@]+)@", spec)
            if not m: continue
            pkg_name = m.group(1)
            ver = ""
            for l in lines[1:]:
                vm = re.match(r'\s+version\s+"?([^"]+)"?', l)
                if vm: ver = vm.group(1); break
            add(pkg_name, ver)

    elif ftype == "package-json":
        d = json.loads(raw)
        for k in ("dependencies","devDependencies","peerDependencies","optionalDependencies"):
            for n, vr in d.get(k, {}).items():
                v = re.sub(r"^[\^~>=<v\s]+", "", vr.split(" ")[0]) or vr
                add(n, v)
    return pkgs

# ─── OSV ─────────────────────────────────────────────────────────────────
def osv_scan(name, ver, timeout, proxy, cafile="", no_strict_ssl=False):
    return http_get("https://api.osv.dev/v1/query",
                    timeout=timeout, proxy=proxy,
                    cafile=cafile, no_strict_ssl=no_strict_ssl,
                    data={"version": ver, "package": {"name": name, "ecosystem": "npm"}})

def parse_osv(name, ver, data, min_s):
    out = []
    if not data or "vulns" not in data: return out
    for v in data["vulns"]:
        sev, score = "low", ""
        for s in v.get("severity", []):
            if s.get("type") == "CVSS_V3":
                m = re.search(r"(\d+\.?\d*)$", s.get("score", ""))
                sc = float(m.group(1)) if m else 0.0
                sev = "critical" if sc>=9 else "high" if sc>=7 else "moderate" if sc>=4 else "low"
                score = str(sc); break
        if sev == "low" and not score:
            ds = v.get("database_specific", {}).get("severity", "")
            if ds: sev = ds.lower()
        if not meets_sev(sev, min_s): continue
        aliases = v.get("aliases", [])
        vid = v.get("id", "")
        out.append({
            "source": "osv", "package": name, "version": ver,
            "severity": sev, "cvss_score": score,
            "title": v.get("summary", v.get("details", "")[:120]),
            "vuln_id": vid,
            "cve": [a for a in aliases if a.startswith("CVE-")],
            "url": f"https://osv.dev/vulnerability/{vid}",
            "patched_in": ""
        })
    return out

# ─── npm registry ────────────────────────────────────────────────────────
NPM_REGISTRY = "https://registry.npmjs.org"   # overridden by --registry / .npmrc

def npm_meta(name, timeout, proxy, token, cafile="", no_strict_ssl=False):
    enc = urllib.parse.quote(name, safe="")
    return http_get(f"{NPM_REGISTRY}/{enc}",
                    timeout=timeout, proxy=proxy, token=token,
                    cafile=cafile, no_strict_ssl=no_strict_ssl)

def check_outdated(name, ver, data, min_s):
    latest = data.get("dist-tags", {}).get("latest", "")
    if not latest or not ver or latest == ver: return None
    def vt(v):
        return tuple(int(p) if p.isdigit() else 0 for p in re.split(r"[.\-]", v)[:3])
    try:
        lv, cv = vt(latest), vt(ver)
        if lv <= cv: return None
        sev = "high" if lv[0]>cv[0] else "moderate" if lv[1]>cv[1] else "low"
        if not meets_sev(sev, min_s): return None
        return {"source":"npm-registry","package":name,"version":ver,
                "severity":sev,"cvss_score":"",
                "title":f"Outdated: current={ver}, latest={latest}",
                "vuln_id":"OUTDATED","cve":[],
                "url":f"https://www.npmjs.com/package/{name}",
                "patched_in":latest}
    except: return None

def check_unmaintained(name, ver, data, months, min_s):
    out = []
    dep = data.get("versions", {}).get(ver, {}).get("deprecated", "")
    if dep and meets_sev("high", min_s):
        out.append({"source":"npm-registry","package":name,"version":ver,
                     "severity":"high","cvss_score":"",
                     "title":f"Deprecated: {dep}","vuln_id":"DEPRECATED",
                     "cve":[],"url":f"https://www.npmjs.com/package/{name}",
                     "patched_in":""})
    mod = data.get("time", {}).get("modified", "")
    if mod:
        try:
            lp = datetime.fromisoformat(mod.replace("Z","+00:00"))
            now = datetime.now(timezone.utc)
            dm = (now.year-lp.year)*12 + (now.month-lp.month)
            if dm >= months and meets_sev("moderate", min_s):
                out.append({"source":"npm-registry","package":name,"version":ver,
                             "severity":"moderate","cvss_score":"",
                             "title":f"No release in {dm} months (last: {lp.date()})",
                             "vuln_id":"UNMAINTAINED","cve":[],
                             "url":f"https://www.npmjs.com/package/{name}",
                             "patched_in":""})
        except: pass
    return out

# ─── Native audit parse ─────────────────────────────────────────────────
def parse_audit(path, min_s):
    if not path or not os.path.isfile(path): return []
    try:
        raw = open(path, encoding="utf-8", errors="replace").read().strip()
    except: return []
    if not raw: return []
    out = []
    # npm format
    try:
        d = json.loads(raw)
        for pkg, info in d.get("vulnerabilities", d.get("advisories", {})).items():
            if "via" in info:
                for v in info.get("via", []):
                    if isinstance(v, dict):
                        s = v.get("severity", info.get("severity","low"))
                        if not meets_sev(s, min_s): continue
                        url = v.get("url","")
                        out.append({"source":"npm-audit","package":info.get("name",pkg),
                                     "version":"","severity":s,"cvss_score":"",
                                     "title":v.get("title",""),
                                     "vuln_id":url.split("/")[-1] if "GHSA" in url else "",
                                     "cve":[],"url":url,
                                     "patched_in":str(info.get("fixAvailable",""))})
            else:
                s = info.get("severity","low")
                if not meets_sev(s, min_s): continue
                out.append({"source":"npm-audit","package":info.get("module_name",pkg),
                             "version":"","severity":s,"cvss_score":"",
                             "title":info.get("title",""),"vuln_id":"",
                             "cve":info.get("cves",[]),
                             "url":info.get("url",""),
                             "patched_in":info.get("patched_versions","")})
        return out
    except json.JSONDecodeError: pass
    # yarn NDJSON
    for line in raw.splitlines():
        try:
            obj = json.loads(line.strip())
            if obj.get("type") == "auditAdvisory":
                a = obj["data"]["advisory"]
                s = a.get("severity","low")
                if not meets_sev(s, min_s): continue
                out.append({"source":"yarn-audit",
                             "package":a.get("module_name",""),
                             "version":(a.get("findings") or [{}])[0].get("version",""),
                             "severity":s,"cvss_score":"",
                             "title":a.get("title",""),"vuln_id":"",
                             "cve":a.get("cves",[]),"url":a.get("url",""),
                             "patched_in":a.get("patched_versions","")})
        except: continue
    return out

# ─── Output writers ──────────────────────────────────────────────────────
def write_json(findings, ofile, ifile, sev):
    report = {
        "scan_info": {
            "scanner": "vuln-scan.sh",
            "scanned_file": ifile,
            "date": datetime.now(timezone.utc).isoformat(),
            "min_severity": sev,
            "total_findings": len(findings),
            "summary": {s: sum(1 for x in findings if x["severity"]==s)
                        for s in ("critical","high","moderate","low")}
        },
        "findings": findings
    }
    with open(ofile, "w") as f: json.dump(report, f, indent=2)

def write_csv(findings, ofile):
    cols = ["package","version","severity","cvss_score","vuln_id","cve",
            "title","source","url","patched_in"]
    with open(ofile, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in findings:
            rc = dict(r); rc["cve"] = ", ".join(rc.get("cve") or [])
            w.writerow(rc)

def write_txt(findings, ofile, ifile):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sc = {"critical":"\033[1;31m","high":"\033[0;31m",
          "moderate":"\033[1;33m","low":"\033[0;36m"}
    R, B = "\033[0m", "\033[1m"
    ln = ["="*72, "  vuln-scan.sh — Vulnerability Report",
          f"  Scanned : {ifile}", f"  Date    : {now}",
          f"  Total   : {len(findings)} findings"]
    sm = {}
    for x in findings: s=x.get("severity","low"); sm[s]=sm.get(s,0)+1
    for s in ("critical","high","moderate","low"):
        if s in sm: ln.append(f"  {s.upper():10s}: {sm[s]}")
    ln.append("="*72)
    for i, f in enumerate(findings, 1):
        sv = f.get("severity","low")
        ln.append(f"\n[{i:03d}] {sc.get(sv,'')}{sv.upper():10s}{R} "
                  f"{B}{f.get('package','')}@{f.get('version','')}{R}")
        ln.append(f"      ID      : {f.get('vuln_id','')}")
        ln.append(f"      CVE     : {', '.join(f.get('cve') or []) or 'N/A'}")
        ln.append(f"      Title   : {f.get('title','')}")
        ln.append(f"      Source  : {f.get('source','')}")
        ln.append(f"      URL     : {f.get('url','')}")
        if f.get("patched_in"):
            ln.append(f"      Fix     : Update to {f['patched_in']}")
        ln.append("      " + "-"*66)
    ln.append("\n" + "="*72)
    txt = "\n".join(ln) + "\n"
    with open(ofile, "w") as out: out.write(txt)
    print(txt)

# ─── Main ────────────────────────────────────────────────────────────────
def main():
    global Q, V, NPM_REGISTRY
    args = parse_args()
    Q, V = args.quiet, args.verbose

    # Apply enterprise config from .npmrc (fills in missing CLI flags)
    apply_npmrc_defaults(args)
    if args.registry:
        NPM_REGISTRY = args.registry.rstrip("/")
        log(f"Using registry: {NPM_REGISTRY}")

    pkgs = extract_packages(args.input, args.max_depth)
    log(f"Found {CB}{len(pkgs)}{C0} packages to analyse.")
    if not pkgs:
        warn("No packages found."); sys.exit(0)

    findings = []

    # Native audit
    if args.native_audit:
        na = parse_audit(args.native_audit, args.severity)
        findings.extend(na)
        log(f"Native audit: {len(na)} findings")
        try: os.unlink(args.native_audit)
        except: pass

    # Per-package scan
    total = len(pkgs)
    npm_cache = {}
    for idx, (name, ver) in enumerate(pkgs, 1):
        if not Q:
            sys.stderr.write(f"\r{CC}[{idx}/{total}]{C0} Checking {name:40s}")
            sys.stderr.flush()

        # OSV
        if not args.no_osv:
            od = osv_scan(name, ver, args.timeout, args.proxy,
                          args.cafile, args.no_strict_ssl)
            if od: findings.extend(parse_osv(name, ver, od, args.severity))

        # npm registry
        if not args.no_outdated or not args.no_unmaintained:
            nd = npm_cache.get(name)
            if nd is None:
                nd = npm_meta(name, args.timeout, args.proxy, args.token,
                              args.cafile, args.no_strict_ssl)
                npm_cache[name] = nd
            if nd:
                if not args.no_outdated:
                    r = check_outdated(name, ver, nd, args.severity)
                    if r: findings.append(r)
                if not args.no_unmaintained:
                    findings.extend(check_unmaintained(name, ver, nd,
                                                       args.months, args.severity))
    if not Q: sys.stderr.write("\n")

    # Deduplicate & sort
    seen, deduped = set(), []
    for f in findings:
        k = (f.get("package",""), f.get("vuln_id","") or f.get("title",""))
        if k not in seen: seen.add(k); deduped.append(f)
    deduped.sort(key=lambda x: (-sev_num(x.get("severity","low")), x.get("package","")))

    # Write output
    fmt = args.format
    if fmt == "json":   write_json(deduped, args.output, args.input, args.severity)
    elif fmt == "csv":  write_csv(deduped, args.output)
    elif fmt == "txt":  write_txt(deduped, args.output, args.input)

    # Summary
    scol = {"critical":"\033[1;31m","high":"\033[0;31m",
            "moderate":"\033[1;33m","low":"\033[0;36m"}
    print(f"\n{CB}{'='*55}")
    print(f"  SCAN COMPLETE")
    print(f"{'='*55}{C0}")
    print(f"  Scanned  : {args.input}")
    print(f"  Packages : {total}")
    print(f"  Findings : {len(deduped)}")
    print(f"  Report   : {args.output}")
    for s in ("critical","high","moderate","low"):
        n = sum(1 for x in deduped if x.get("severity")==s)
        if n: print(f"  {scol[s]}{s.upper():10s}{C0} : {n}")
    print(f"{CB}{'='*55}{C0}\n")
    if not deduped:
        print(f"{CG}[OK]{C0}    No vulnerabilities found above threshold '{args.severity}'.")

if __name__ == "__main__":
    main()
PYTHON_SCANNER

    # Clean up
    [[ -n "${native_audit_file:-}" && -f "${native_audit_file:-}" ]] && rm -f "$native_audit_file" || true
}

main "$@"