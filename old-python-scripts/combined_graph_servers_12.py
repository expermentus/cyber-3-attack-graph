#!/usr/bin/env python3
"""
v6.3: NETWORK-LAYER attack graph over Qualys-style asset data.

Changes from v6.2
-----------------
* LOCAL/Security Policy findings are now classified by title keywords as either
  a specific service (web, ssh, etc) or a library bug (not a network service).
* Unknown-service detections are confidence-weighted: unconfirmed steps cost
  more (p *= UNCONFIRMED_P_FACTOR) and carry a [?] label.
* Entry from unknown services can be what-if tested with --entry-unknown-reachable.
* externalAttack flag validation: warns if no asset has externalPorts.
* High-value target diagnostics: reports why each target is unreachable.
* Sensitivity analysis now tracks both path changes and reachability changes.
* Profile default changed to strict (was v55).

Everything else from v6.2 stays.

      gate                                   v55     strict
      -------------------------------------  ------  ------
      listening-service check                off     on
      drop Fixed/Ignored/Disabled/Info       off     on
      entry needs PR:N (unauthenticated)     off     on
      rollup QIDs may be an entry            yes     no
      entry needs a score on the detection   no      yes
      v2 vector/score preferred over v3      yes     no (v3/v4 first)
      cost model                             10-score   -ln(p), noisy-OR
      exploitable threshold                  0.1     4.0
      segment hop cost                       0.1     0.05

Inputs
------
  --input            JSON list of assets
  --reachability     {"routes": [{"from": "10.0.1.0/24", "to": "10.0.2.0/24",
                        "bidirectional": true, "ports": [443], "scope": "siteA"}]}
  --service-overrides {"<qid>": "smb"|"web"|"ssh"|"rdp"|"rpc"|"not_network" |
                        {"ports": [1234], "names": ["foo"], "proto": "tcp"}}
  --audit-csv        path for the per-detection audit table
  --entry-unknown-reachable  what-if: treat unknown-service AV:N as internet-reachable
"""

import argparse
import csv
import heapq
import ipaddress
import itertools
import json
import math
import re
from collections import Counter, defaultdict, namedtuple
from types import SimpleNamespace

# ---------------------------------------------------------------------------
# Configuration (defaults = "strict"; --profile v55 overrides, see PROFILES)
# ---------------------------------------------------------------------------

C = SimpleNamespace(
    INPUT_PATH="json-files/api-combined-network-assessment-servers-test-4.json",
    OUTPUT_PATH="api-attack-graph-servers-11-test.dot",
    REACHABILITY_PATH=None,

    HIGH_VALUE_ACS_THRESHOLD=4,
    EXPLOITABLE_SCORE_THRESHOLD=4.0,
    MAX_SEGMENT_LABELS_IN_TITLE=3,
    MAX_CVES_IN_LABEL=2,
    MAX_PATHS_PRINTED=5,
    MAX_DIAG_HOSTS=25,
    PATH_COST_EPS=1e-9,

    # Entry gating
    EXTERNAL_FLAG_FIELD="externalAttack",
    REQUIRE_EXTERNAL_ATTACK=True,
    EXTERNAL_PORTS_FIELD="externalPorts",
    ENTRY_VECTORS={"N"},
    LATERAL_VECTORS={"N", "A"},
    UNKNOWN_VECTOR_IS_REACHABLE=True,
    ENTRY_REQUIRES_UNAUTH=True,        # PR must be N (or unknown)
    ENTRY_REQUIRES_SCORE=True,         # detection must carry a score

    # Listening-service check
    REQUIRE_LISTENING_SERVICE=True,
    UNKNOWN_SERVICE_IS_REACHABLE_LATERAL=True,
    UNKNOWN_SERVICE_IS_REACHABLE_ENTRY=False,
    CLIENT_SIDE_IS_REACHABLE=False,
    EMPTY_PORT_LIST_MEANS_CLOSED=False,
    MAX_EXPOSURE_EXAMPLES=10,
    UNCONFIRMED_P_FACTOR=0.3,          # p multiplier when service not confirmed listening

    # Qualys semantics
    FILTER_DETECTIONS=True,
    INACTIVE_STATUSES={"fixed", "ignored", "disabled"},
    EXCLUDED_TYPES={"info", "information gathered", "information_gathered", "ig", "practice"},
    POTENTIAL_WEIGHT=0.6,
    ROLLUP_CVE_THRESHOLD=10,
    ROLLUP_TITLE_KEYWORDS=("cumulative update", "security update", "monthly rollup",
                           "security only quality update", "security rollup"),
    ROLLUP_SCORE_FACTOR=0.85,
    ROLLUP_ALLOWS_ENTRY=False,
    PREFER_V2=False,                   # True = v5.5 field order (v2 first, temporal read)

    # Cost model
    COST_MODEL="likelihood",           # "likelihood" | "cvss_legacy"
    MIN_EXPLOIT_COST=0.05,
    LEGACY_MIN_EXPLOIT_COST=0.5,
    P_FLOOR=0.02, P_CEIL=0.60, P_PUBLIC_EXPLOIT=0.50, P_KEV=0.90,
    AC_HIGH_FACTOR=0.5, PR_LOW_FACTOR=0.7, PR_HIGH_FACTOR=0.5,
    EXPLOIT_MATURITY_BONUS=2.0,        # legacy model only
    SEGMENT_HOP_COST=0.05,

    # Noisy-OR combination of detections on one host (likelihood model only)
    NOISY_OR_TOP_K=3,                  # best K distinct QIDs are combined; 1 = old behaviour
    P_HOST_CAP=0.95,                   # detections are not fully independent

    # Network model
    ASSUME_ROUTED_SEGMENTS=False,
    ROUTED_HOP_COST=0.1,
    ROUTED_ASSUMED_HOP_COST=1.0,
    SCOPE_FIELDS=("segmentScope", "site", "siteName", "location", "tenantId",
                  "subscriptionId", "vmNetwork.vnet", "vmNetwork.subscriptionId"),
    PLACEHOLDER_SUBNETS={"DEALLOCATED"},
    ALLOW_SLASH24_FALLBACK=True,
)

PROFILES = {
    "strict": {},
    "v55": dict(
        REQUIRE_LISTENING_SERVICE=False,
        FILTER_DETECTIONS=False,
        ENTRY_REQUIRES_UNAUTH=False,
        ENTRY_REQUIRES_SCORE=False,
        ROLLUP_ALLOWS_ENTRY=True,
        ROLLUP_SCORE_FACTOR=1.0,
        POTENTIAL_WEIGHT=1.0,
        PREFER_V2=True,
        COST_MODEL="cvss_legacy",
        EXPLOITABLE_SCORE_THRESHOLD=0.1,
        SEGMENT_HOP_COST=0.1,
    ),
}


def apply_profile(name):
    for k, v in PROFILES[name].items():
        setattr(C, k, v)


GATEWAY_FILL = "#87ceeb"
HEURISTIC_FILL = "#fff2cc"
SOURCE = "__INTERNET__"
ROUTED_CORE = "__ROUTED_CORE__"

# ---------------------------------------------------------------------------
# Service tables (used when REQUIRE_LISTENING_SERVICE is on)
# ---------------------------------------------------------------------------

Svc = namedtuple("Svc", "ports names proto hint")


def svc(ports, names, proto="tcp", hint=None):
    return Svc(frozenset(ports), tuple(names), proto, hint)


NOT_NETWORK = Svc(frozenset(), (), None, None)
WEB = svc({80, 443, 8000, 8008, 8009, 8080, 8081, 8443, 8888}, ("http", "www", "ajp"))
SMB = svc({139, 445}, ("microsoft-ds", "netbios", "smb", "cifs"))
SSH = svc({22}, ("ssh",))
RDP = svc({3389}, ("ms-wbt-server", "rdp", "terminal"))
RPC = svc({135}, ("msrpc", "epmap"))
WINDOWS_FAMILY = svc(SMB.ports | RPC.ports | RDP.ports | {5985, 5986},
                     SMB.names + RPC.names + RDP.names + ("winrm",))

# Sentinel service for library/runtime bugs (not a network service, needs a consumer)
LIBRARY = "library_bug"

def _web(hint):
    return svc(WEB.ports, WEB.names, "tcp", hint)


CATEGORY_SERVICES = {
    "web server": WEB, "web application": WEB, "cgi": WEB,
    "smb / netbios": SMB, "rpc": RPC,
    "sun rpc": svc({111}, ("rpcbind", "sunrpc", "portmap"), None),
    "snmp": svc({161, 162}, ("snmp",), "udp"),
    "mail services": svc({25, 110, 143, 465, 587, 993, 995},
                         ("smtp", "pop3", "imap", "submission")),
    "dns and bind": svc({53}, ("domain", "dns"), None),
    "file transfer protocol": svc({20, 21}, ("ftp",)),
    "database": svc({1433, 1521, 3306, 5432, 6379, 9200, 27017},
                    ("ms-sql", "mssql", "oracle", "mysql", "postgres", "redis",
                     "elastic", "mongo")),
    "proxy": svc({3128, 8080}, ("proxy", "squid")),
    "nfs": svc({2049}, ("nfs",), None),
    "x-window": svc({6000}, ("x11",)),
    "finger": svc({79}, ("finger",)),
    "telnet": svc({23}, ("telnet",)),
    "ssh": SSH,
    "general remote services": svc({22, 23, 3389, 5900}, ("ssh", "telnet", "rdp", "vnc")),
    "ldap": svc({389, 636, 3268, 3269}, ("ldap",)),
    "windows": WINDOWS_FAMILY,
    # "local" is deliberately NOT mapped: authenticated-scan findings live there and
    # many are AV:N; their service is detected by title keywords or marked as library.
    "security policy": NOT_NETWORK,
}
CLIENT_SIDE_CATEGORIES = {"internet explorer", "office application"}
SOFTWARE_SERVICES = {
    "http_server": _web("apache"), "nginx": _web("nginx"), "tomcat": _web("tomcat"),
    "iis": _web("iis"), "internet_information_services": _web("iis"),
    "jboss": _web("jboss"), "weblogic_server": _web("weblogic"),
    "openssh": SSH, "remote_desktop_services": RDP, "remote_desktop_protocol": RDP,
    "samba": SMB,
    "sql_server": svc({1433}, ("ms-sql", "mssql")),
    "mysql": svc({3306}, ("mysql",)), "postgresql": svc({5432}, ("postgres",)),
    "exchange_server": svc({25, 443, 587}, ("smtp", "http")),
    "vsftpd": svc({21}, ("ftp",)), "proftpd": svc({21}, ("ftp",)),
}

# Title keywords -> service mapping
TITLE_SERVICE_HINTS = (
    ("openssh", SSH), ("apache http", WEB), ("nginx", WEB), ("tomcat", WEB),
    ("iis", WEB), ("jboss", WEB), ("weblogic", WEB),
    ("samba", SMB), ("remote desktop", RDP), ("rdp", RDP),
    ("ms-sql", svc({1433}, ("ms-sql", "mssql"))),
    ("mysql", svc({3306}, ("mysql",))),
    ("postgresql", svc({5432}, ("postgres",))),
)

# Title keywords indicating a library/runtime bug (not a network service)
LIBRARY_TITLE_KEYWORDS = ("python", "openssl", "expat", "zlib", "libxml", "sqlite",
                          "glibc", "gnutls", "libcurl", "libpng", "libjpeg")

QID_SERVICE_OVERRIDES = {"90043": SMB, "90044": SMB, "90007": NOT_NETWORK}
_NAMED_SPECS = {"web": WEB, "smb": SMB, "ssh": SSH, "rdp": RDP, "rpc": RPC,
                "not_network": NOT_NETWORK}


def load_service_overrides(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    n = 0
    for qid, spec in data.items():
        if isinstance(spec, str) and spec in _NAMED_SPECS:
            QID_SERVICE_OVERRIDES[str(qid)] = _NAMED_SPECS[spec]
        elif isinstance(spec, dict):
            QID_SERVICE_OVERRIDES[str(qid)] = svc(spec.get("ports", ()), spec.get("names", ()),
                                                  spec.get("proto", "tcp"), spec.get("hint"))
        else:
            print(f"WARNING: bad service override for QID {qid}; skipped")
            continue
        n += 1
    print(f"Loaded {n} service override(s) from {path}")


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

_SCORE_FIELDS_V3_FIRST = (
    "CVSS3_BASE", "cvss3Score", "cvssV3BaseScore", "cvss3BaseScore",
    "CVSS_BASE", "CVSS_TEMPORAL", "cvssBaseScore", "cvssBase", "cvss",
)
_SCORE_FIELDS_V55 = (   # v5.5 order, including temporal
    "CVSS_BASE", "CVSS_TEMPORAL", "CVSS3_BASE", "CVSS3_TEMPORAL",
    "cvss3Score", "cvssV3BaseScore", "cvss3BaseScore", "cvssBaseScore", "cvssBase", "cvss",
)
_VECTOR_FIELDS_V3_FIRST = (
    "CVSS3_VECTOR", "cvss3Vector", "cvssV3Vector", "cvss3AttackVector",
    "CVSS_VECTOR", "cvssVector", "attackVector",
)
_VECTOR_FIELDS_V55 = (
    "CVSS_VECTOR", "CVSS3_VECTOR", "cvssVector", "cvss3Vector",
    "attackVector", "cvss3AttackVector",
)
_QID_SEVERITY_FIELDS = ("SEVERITY", "severity", "qualysSeverity")
_QDS_FIELDS = ("qds", "QDS")
_EPSS_FIELDS = ("epss", "EPSS", "epssScore")
_EXPLOIT_MATURITY_FIELDS = ("exploitAvailable", "exploitCodeMaturity", "malware", "weaponized")
_MATURE_CTI_LABELS = {"exploit_public", "active_attacks", "malware", "ransomware",
                      "cisa_known_exploited_vulns", "exploit_kit", "wormable"}
_KEV_CTI_LABELS = {"cisa_known_exploited_vulns", "active_attacks", "ransomware"}
_FALSE_STRINGS = {"", "none", "null", "false", "no", "n", "0", "x", "u", "nd", "unknown",
                  "unproven", "unreported", "not defined", "not_defined", "notdefined"}
_MATURE_E_VALUES = {"P", "POC", "F", "H", "A"}
_AV_CODES = {"N", "A", "L", "P"}
_AV_WORDS = {"NETWORK": "N", "ADJACENT_NETWORK": "A", "ADJACENT": "A",
             "LOCAL": "L", "PHYSICAL": "P"}

_ALL_CANDIDATE_FIELDS = tuple(dict.fromkeys(   # de-duplicated, order kept
    _SCORE_FIELDS_V55 + _SCORE_FIELDS_V3_FIRST + _QID_SEVERITY_FIELDS +
    _QDS_FIELDS + _EPSS_FIELDS + _EXPLOIT_MATURITY_FIELDS +
    _VECTOR_FIELDS_V55 + _VECTOR_FIELDS_V3_FIRST +
    ("cti", "TYPE", "type", "detectionType", "STATUS", "status",
     "CATEGORY", "SOFTWARE", "PORT", "PROTOCOL", "CVE", "TITLE", "QID")))

_warned_no_severity_fields = False


def score_fields():
    return _SCORE_FIELDS_V55 if C.PREFER_V2 else _SCORE_FIELDS_V3_FIRST


def vector_fields():
    return _VECTOR_FIELDS_V55 if C.PREFER_V2 else _VECTOR_FIELDS_V3_FIRST


def _to_float(v):
    if isinstance(v, dict):
        v = v.get("#text", v.get("value"))
    if v is None or v == "" or isinstance(v, bool):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _to_int(v):
    f = _to_float(v)
    return int(f) if f is not None else None


def _norm(text):
    return re.sub(r"\s+", " ", str(text or "")).strip().lower()


def _qid(d):
    return str(d.get("QID") or d.get("qid") or "")


def _title(d):
    return _norm(d.get("TITLE") or d.get("title"))


def _vector_texts(d, fields=None):
    for key in (fields or vector_fields()):
        v = d.get(key)
        if isinstance(v, str) and v.strip():
            yield v.strip().strip("()").strip().upper()


def _parse_metrics(text):
    out = {}
    for part in text.split("/"):
        name, sep, val = part.partition(":")
        if sep:
            out[name.strip()] = val.strip()
    return out


def metrics_of(d):
    for text in _vector_texts(d):
        m = _parse_metrics(text)
        if "AV" in m:
            return m
    return {}


def attack_vector(d, fields=None):
    for text in _vector_texts(d, fields):
        av = _parse_metrics(text).get("AV")
        if av in _AV_CODES:
            return av
        word = re.sub(r"[\s\-]+", "_", text)
        if word in _AV_WORDS:
            return _AV_WORDS[word]
    return None


def pr_of(m):
    pr = m.get("PR")
    return pr if pr else {"N": "N", "S": "L", "M": "H"}.get(m.get("AU"))


def requires_user_interaction(d):
    for text in _vector_texts(d):
        ui = _parse_metrics(text).get("UI")
        if ui is not None:
            return ui in ("R", "P", "A")
    return None


def _cti_labels(v):
    for t in (v if isinstance(v, list) else [v]):
        if isinstance(t, dict):
            t = t.get("#text") or t.get("TEXT")
        if t:
            yield str(t).strip().lower()


def _cve_list(d):
    cve = d.get("CVE") or d.get("cveId") or d.get("cve")
    if cve is None:
        return []
    return [str(c) for c in cve] if isinstance(cve, list) else [str(cve)]


def _detection_label(d):
    """'QID 91234: CVE-A, CVE-B +56' (or just the QID / title when no CVEs)."""
    qid = _qid(d)
    cves = _cve_list(d)
    if cves:
        shown = ", ".join(cves[:C.MAX_CVES_IN_LABEL])
        more = f" +{len(cves) - C.MAX_CVES_IN_LABEL}" if len(cves) > C.MAX_CVES_IN_LABEL else ""
        return f"QID {qid}: {shown}{more}" if qid else shown + more
    if qid:
        return f"QID {qid}"
    return d.get("title") or d.get("TITLE")


# ---------------------------------------------------------------------------
# Detection status / type / rollups
# ---------------------------------------------------------------------------

def detection_active(d):
    if not C.FILTER_DETECTIONS:
        return True
    status = _norm(d.get("STATUS") or d.get("status"))
    if status in C.INACTIVE_STATUSES:
        return False
    for flag in ("IGNORED", "ignored", "DISABLED", "disabled"):
        v = d.get(flag)
        if v is True or _norm(v) in ("1", "true", "yes"):
            return False
    dtype = _norm(d.get("TYPE") or d.get("type") or d.get("detectionType"))
    return dtype not in C.EXCLUDED_TYPES


def detection_weight(d):
    if not C.FILTER_DETECTIONS:
        return 1.0
    dtype = _norm(d.get("TYPE") or d.get("type") or d.get("detectionType"))
    return C.POTENTIAL_WEIGHT if dtype == "potential" else 1.0


def is_rollup(d):
    return (len(_cve_list(d)) >= C.ROLLUP_CVE_THRESHOLD
            or any(k in _title(d) for k in C.ROLLUP_TITLE_KEYWORDS))


def active_detections(asset):
    return [d for d in (asset.get("detections") or [])
            if isinstance(d, dict) and detection_active(d)]


# ---------------------------------------------------------------------------
# Listening-service check
# ---------------------------------------------------------------------------

def open_ports_of(asset, field="ports"):
    raw = asset.get(field)
    if isinstance(raw, dict):
        raw = raw.get("openPort", raw)
    if raw is None:
        return None
    if not isinstance(raw, list):
        raw = [raw]
    if not raw and not C.EMPTY_PORT_LIST_MEANS_CLOSED:
        return None
    out = []
    for p in raw:
        if not isinstance(p, dict):
            continue
        port = _to_int(p.get("port"))
        if port is None:
            continue
        out.append((port, str(p.get("protocol") or "tcp").lower(),
                    str(p.get("service") or p.get("detectedService") or "").lower(),
                    str(p.get("product") or p.get("banner") or "").lower()))
    return out


def _software_products(d):
    for sw in d.get("SOFTWARE") or []:
        if isinstance(sw, dict):
            yield str(sw.get("PRODUCT") or "").lower()
        else:
            yield str(sw).split(":")[-1].lower()


def service_spec(d):
    qid = _qid(d)
    if qid in QID_SERVICE_OVERRIDES:
        return QID_SERVICE_OVERRIDES[qid]
    for product in _software_products(d):
        if product in SOFTWARE_SERVICES:
            return SOFTWARE_SERVICES[product]
    spec = CATEGORY_SERVICES.get(_norm(d.get("CATEGORY")))
    if spec is not None:
        return spec
    # Try to infer from title
    t = _title(d)
    for kw, s in TITLE_SERVICE_HINTS:
        if kw in t:
            return s
    # Check if it's a library/runtime bug
    if any(k in t for k in LIBRARY_TITLE_KEYWORDS):
        return LIBRARY
    return None


def _port_matches(spec, p, proto, svc_name, product):
    if spec.proto and proto != spec.proto:
        return False
    if not (p in spec.ports or any(n in svc_name for n in spec.names)):
        return False
    if spec.hint and product and spec.hint not in product:
        return False
    return True


def network_exposure(d, open_ports):
    """(reachable True/False/None, reason, port_text)."""
    if requires_user_interaction(d) or _norm(d.get("CATEGORY")) in CLIENT_SIDE_CATEGORIES:
        return C.CLIENT_SIDE_IS_REACHABLE, "client-side (user interaction)", None
    port = _to_int(d.get("PORT"))
    if port:
        return True, "found by scanner on a port", f"{port}/{str(d.get('PROTOCOL') or 'tcp').lower()}"
    spec = service_spec(d)
    if spec == LIBRARY:
        return None, "library/runtime (needs a listening consumer)", None
    if spec is None:
        return None, "service unknown", None
    if not spec.ports and not spec.names:
        return False, "not a network service", None
    if open_ports is None:
        return None, "no port inventory", None
    for p, proto, svc_name, product in open_ports:
        if _port_matches(spec, p, proto, svc_name, product):
            return True, "service port open", f"{p}/{proto}"
    return False, "service port not open", None


def allows_lateral(av, reachable=True):
    vector_ok = C.UNKNOWN_VECTOR_IS_REACHABLE if av is None else av in C.LATERAL_VECTORS
    if not vector_ok or not C.REQUIRE_LISTENING_SERVICE:
        return vector_ok
    if reachable is None:
        return C.UNKNOWN_SERVICE_IS_REACHABLE_LATERAL
    return bool(reachable)


def allows_entry(av, reachable=True):
    if av not in C.ENTRY_VECTORS:
        return False
    if not C.REQUIRE_LISTENING_SERVICE:
        return True
    if reachable is None:
        return C.UNKNOWN_SERVICE_IS_REACHABLE_ENTRY
    return bool(reachable)


def entry_auth_ok(d, m):
    if C.ENTRY_REQUIRES_UNAUTH and pr_of(m) not in (None, "N"):
        return False
    if is_rollup(d) and not C.ROLLUP_ALLOWS_ENTRY:
        return False
    return True


# ---------------------------------------------------------------------------
# Scoring and cost
# ---------------------------------------------------------------------------

def detection_score(d):
    for key in score_fields():
        s = _to_float(d.get(key))
        if s is not None:
            return min(10.0, max(0.0, s))
    for key in _QID_SEVERITY_FIELDS:
        s = _to_float(d.get(key))
        if s is not None:
            return min(10.0, max(0.0, s * 2.0))
    for key in _QDS_FIELDS:
        s = _to_float(d.get(key))
        if s is not None:
            return min(10.0, max(0.0, s / 10.0))
    return None


def has_exploit_maturity(d):
    if any(label in _MATURE_CTI_LABELS for label in _cti_labels(d.get("cti"))):
        return True
    for key in _EXPLOIT_MATURITY_FIELDS:
        v = d.get(key)
        if isinstance(v, bool):
            if v:
                return True
        elif isinstance(v, (list, tuple, dict)):
            if v:
                return True
        elif isinstance(v, (int, float)):
            if v > 0:
                return True
        elif isinstance(v, str):
            if v.strip().lower() not in _FALSE_STRINGS:
                return True
    for text in _vector_texts(d):
        if _parse_metrics(text).get("E") in _MATURE_E_VALUES:
            return True
    return False


def adjust_score(d, score):
    score *= detection_weight(d)
    if is_rollup(d):
        score *= C.ROLLUP_SCORE_FACTOR
    if C.COST_MODEL == "cvss_legacy" and has_exploit_maturity(d):
        score += C.EXPLOIT_MATURITY_BONUS
    return min(10.0, max(0.0, score))


def step_probability(d, score):
    for key in _EPSS_FIELDS:
        e = _to_float(d.get(key))
        if e is not None:
            e = e / 100.0 if e > 1.0 else e
            return max(C.P_FLOOR, min(1.0, e))
    if any(label in _KEV_CTI_LABELS for label in _cti_labels(d.get("cti"))):
        return C.P_KEV
    p = C.P_FLOOR + (C.P_CEIL - C.P_FLOOR) * (score / 10.0) ** 2
    if has_exploit_maturity(d):
        p = max(p, C.P_PUBLIC_EXPLOIT)
    return p


def step_cost(d, score, m=None, conf=1.0):
    """Cost of exploiting a detection. conf scales the probability when service is unconfirmed."""
    d = d or {}
    m = m if m is not None else metrics_of(d)
    if C.COST_MODEL == "cvss_legacy":
        return max(C.LEGACY_MIN_EXPLOIT_COST, 10.0 - score)
    p = step_probability(d, score)
    if m.get("AC") == "H":
        p *= C.AC_HIGH_FACTOR
    pr = pr_of(m)
    if pr == "L":
        p *= C.PR_LOW_FACTOR
    elif pr == "H":
        p *= C.PR_HIGH_FACTOR
    p *= conf
    return max(C.MIN_EXPLOIT_COST, -math.log(min(0.99, max(1e-4, p))))


def combine_costs(costs):
    """Noisy-OR over independent step costs (cost = -ln p). Best K only."""
    costs = sorted(costs)
    if C.COST_MODEL != "likelihood" or len(costs) <= 1 or C.NOISY_OR_TOP_K <= 1:
        return costs[0]
    miss = 1.0
    for c in costs[:C.NOISY_OR_TOP_K]:
        miss *= 1.0 - math.exp(-c)
    p = min(C.P_HOST_CAP, 1.0 - miss)
    # never let the combined cost be worse than the best single step
    return min(costs[0], max(C.MIN_EXPLOIT_COST, -math.log(max(1e-4, p))))


# ---------------------------------------------------------------------------
# Per-asset exposure
# ---------------------------------------------------------------------------

def _entry_ports(asset):
    field = C.EXTERNAL_PORTS_FIELD
    has_ext = bool(field) and field in asset
    return (open_ports_of(asset, field) if has_ext else open_ports_of(asset)), has_ext


def evaluate_asset(asset):
    """slots 'lat' (attacker already on the segment) and 'entry' (from the
    internet): each None or (cost, score, label). Every reachable detection
    contributes (noisy-OR); the label shows the deciding one + how many others."""
    global _warned_no_severity_fields
    dets = active_detections(asset)
    internal = open_ports_of(asset)
    entry_ports, has_ext_ports = _entry_ports(asset)

    # per slot: qid -> (cost, score, label)  (one entry per distinct QID)
    offers = {"lat": {}, "entry": {}}

    def offer(slot, cost, score, label, qid):
        key = qid or str(label)
        cur = offers[slot].get(key)
        if cur is None or (cost, -score) < (cur[0], -cur[1]):
            offers[slot][key] = (cost, score, str(label))

    saw_score, n_lateral, color_score = False, 0, 0.0
    for d in dets:
        av, m = attack_vector(d), metrics_of(d)
        reach_l, _r, port_text = network_exposure(d, internal)
        reach_e = network_exposure(d, entry_ports)[0] if has_ext_ports else reach_l
        lateral_ok = allows_lateral(av, reach_l)
        entry_ok = allows_entry(av, reach_e) and entry_auth_ok(d, m)
        if lateral_ok:
            n_lateral += 1
        label = _detection_label(d)
        if label is not None and port_text:
            label = f"{label} @{port_text}"
        qid = _qid(d)
        raw = detection_score(d)
        if raw is None:
            if entry_ok and not C.ENTRY_REQUIRES_SCORE:
                offer("entry", step_cost(d, 0.0, m), 0.0, label, qid)
            continue
        saw_score = True
        if not (lateral_ok or entry_ok):
            continue
        score = adjust_score(d, raw)
        # Confidence-weight unconfirmed steps
        conf_l = 1.0 if reach_l is True else (C.UNCONFIRMED_P_FACTOR if reach_l is None else 0.0)
        conf_e = 1.0 if reach_e is True else (C.UNCONFIRMED_P_FACTOR if reach_e is None else 0.0)
        tag_l = "" if conf_l == 1.0 else " [?]"
        tag_e = "" if conf_e == 1.0 else " [?]"
        if lateral_ok and score >= C.EXPLOITABLE_SCORE_THRESHOLD:
            cost_l = step_cost(d, score, m, conf_l)
            offer("lat", cost_l, score, f"{label or ''}{tag_l}", qid)
            color_score = max(color_score, score)
        if entry_ok:
            cost_e = step_cost(d, score, m, conf_e)
            offer("entry", cost_e, score, f"{label or ''}{tag_e}", qid)

    if not saw_score and dets:
        if not _warned_no_severity_fields:
            print("WARNING: no recognized CVSS/severity field found on any detection -- "
                  "falling back to a count-based proxy score (see schema report).")
            _warned_no_severity_fields = True
        if n_lateral:
            score = min(10.0, n_lateral * 1.5)
            if score >= C.EXPLOITABLE_SCORE_THRESHOLD:
                offer("lat", step_cost(None, score, {}), score,
                      f"{n_lateral} unscored detection(s)", "__unscored__")
                color_score = score

    def finalize(slot):
        items = sorted(offers[slot].values(), key=lambda t: (t[0], -t[1], t[2]))
        if not items:
            return None
        _c, best_score, best_label = items[0]
        extra = len(items) - 1
        label = best_label + (f"  (+{extra} more)" if extra else "")
        return (combine_costs([i[0] for i in items]), best_score, label)

    slots = {"lat": finalize("lat"), "entry": finalize("entry")}
    return SimpleNamespace(slots=slots, color_score=color_score, n_detections=len(dets),
                           entry_from_internal_only=not has_ext_ports)


# ---------------------------------------------------------------------------
# Audit CSV: every detection, its verdict and cost
# ---------------------------------------------------------------------------

def write_audit_csv(assets, path):
    cols = ["host_ip", "asset_key", "external_attack", "qid", "title", "cves", "attack_vector",
            "exposure_reason", "lateral_ok", "entry_ok", "raw_score", "adj_score", "step_cost",
            "step_p", "exploit_maturity", "rollup", "AC", "PR"]
    n = 0
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for i, a in enumerate(assets):
            key = asset_identity(a, i)
            internal = open_ports_of(a)
            entry_ports, has_ext = _entry_ports(a)
            for d in active_detections(a):
                av, m = attack_vector(d), metrics_of(d)
                reach_l, reason, _pt = network_exposure(d, internal)
                reach_e = network_exposure(d, entry_ports)[0] if has_ext else reach_l
                lat = allows_lateral(av, reach_l)
                ent = allows_entry(av, reach_e) and entry_auth_ok(d, m)
                raw = detection_score(d)
                adj = cost = p = None
                if raw is not None:
                    adj = adjust_score(d, raw)
                    cost = step_cost(d, adj, m)
                    p = math.exp(-cost)
                cves = _cve_list(d)
                w.writerow([
                    a.get("ip"), key, bool(a.get(C.EXTERNAL_FLAG_FIELD)), _qid(d),
                    d.get("TITLE") or d.get("title") or "",
                    ";".join(cves[:5]) + (f";+{len(cves) - 5}" if len(cves) > 5 else ""),
                    av or "", reason, lat, ent,
                    "" if raw is None else f"{raw:.2f}",
                    "" if adj is None else f"{adj:.2f}",
                    "" if cost is None else f"{cost:.3f}",
                    "" if p is None else f"{p:.3f}",
                    has_exploit_maturity(d), is_rollup(d), m.get("AC", ""), pr_of(m) or "",
                ])
                n += 1
    print(f"Audit CSV: {n} detection row(s) -> {path}")


# ---------------------------------------------------------------------------
# Entry diagnostics: compare with the v5.5 rule
# ---------------------------------------------------------------------------

def v55_has_entry(asset):
    """v5.5 rule: ANY detection with AV:N, v5.5 vector field order, no other gate."""
    return any(isinstance(d, dict) and attack_vector(d, _VECTOR_FIELDS_V55) == "N"
               for d in asset.get("detections") or [])


def entry_block_reason(asset, d):
    """First gate that stops AV:N detection d (by the v5.5 reading) from being
    an entry in the current profile, or None if it passes."""
    if not detection_active(d):
        return "detection dropped (status/type: fixed, ignored, disabled or info)"
    av = attack_vector(d)
    if av not in C.ENTRY_VECTORS:
        return f"vector differs: v5.5 reads AV:N, this profile reads AV:{av or '?'} (v3/v4 preferred)"
    m = metrics_of(d)
    if C.REQUIRE_LISTENING_SERVICE:
        ports, has_ext = _entry_ports(asset)
        reach, reason, _p = network_exposure(d, ports)
        if not allows_entry(av, reach):
            src = "external" if has_ext else "internal"
            return (f"service not confirmed listening ({reason}; {src} ports; "
                    f"category {d.get('CATEGORY') or '?'})")
    if C.ENTRY_REQUIRES_UNAUTH and pr_of(m) not in (None, "N"):
        return f"needs privileges (PR:{pr_of(m)})"
    if is_rollup(d) and not C.ROLLUP_ALLOWS_ENTRY:
        return "patch-rollup QID (weak AV signal)"
    if C.ENTRY_REQUIRES_SCORE and detection_score(d) is None:
        return "detection carries no score"
    return None


def entry_report(assets, R, log=print):
    keys = R.keys
    placed = set(R.node_labels)
    ext_flag = {k: bool(a.get(C.EXTERNAL_FLAG_FIELD)) for k, a in zip(keys, assets)}
    gate = (lambda k: ext_flag[k]) if C.REQUIRE_EXTERNAL_ATTACK else (lambda k: True)
    by_key = dict(zip(keys, assets))
    v55 = {k for k in keys if gate(k) and v55_has_entry(by_key[k])}
    here = set(R.ext_attack_set)
    v55_placed, unplaced = v55 & placed, v55 - placed

    log("\n--- Entry points vs the v5.5 rule (externalAttack AND any AV:N detection) ---")
    log(f"  v5.5 rule: {len(v55_placed)} placed host(s)"
        + (f" (+{len(unplaced)} not placed on any segment)" if unplaced else "")
        + f"; this run: {len(here)}")
    only_old, only_new = sorted(v55_placed - here), sorted(here - v55_placed)
    if not only_old and not only_new:
        log("  IDENTICAL entry sets.")
    if only_old:
        tally = Counter()
        rows = []
        for k in only_old:
            reasons = Counter()
            for d in by_key[k].get("detections") or []:
                if isinstance(d, dict) and attack_vector(d, _VECTOR_FIELDS_V55) == "N":
                    r = entry_block_reason(by_key[k], d)
                    if r:
                        reasons[r] += 1
            top = reasons.most_common(1)[0][0] if reasons else "unknown"
            tally[top] += 1
            rows.append((k, top))
        log(f"  Only in v5.5 ({len(only_old)}): first blocking gate per host")
        for r, n in tally.most_common():
            log(f"      {n:5d}  {r}")
        for k, top in rows[:C.MAX_DIAG_HOSTS]:
            log(f"      {R.node_labels[k]} ({k}): {top}")
        if len(rows) > C.MAX_DIAG_HOSTS:
            log(f"      ... +{len(rows) - C.MAX_DIAG_HOSTS} more")
        log("  Re-run with --profile v55 to restore these.")
    if only_new:
        log(f"  Only in this run ({len(only_new)}): the v5.5 vector order reads no AV:N there")
        for k in only_new[:C.MAX_DIAG_HOSTS]:
            log(f"      {R.node_labels[k]} ({k})")
    if unplaced:
        log(f"  Not placed (no segment data / placeholder subnet), so no entry in either script: "
            f"{len(unplaced)}")
        for k in sorted(unplaced)[:C.MAX_DIAG_HOSTS]:
            log(f"      {k} (ip={R.ip_of[k]})")
    no_vec = [k for k in keys if k in placed and gate(k) and k not in here]
    if C.REQUIRE_EXTERNAL_ATTACK and no_vec:
        log(f"  externalAttack hosts placed but NOT entries here: {len(no_vec)}")


# ---------------------------------------------------------------------------
# Segments
# ---------------------------------------------------------------------------

def _try_network(text):
    try:
        return ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None


def segment_scope(asset):
    for field in C.SCOPE_FIELDS:
        cur = asset
        for part in field.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        if cur not in (None, ""):
            return str(cur)
    return ""


def raw_segment_claims(asset):
    """[(kind, value, scope, is_heuristic, is_vm)] or None if unplaced."""
    scope = segment_scope(asset)
    vm = asset.get("vmNetwork") if isinstance(asset.get("vmNetwork"), dict) else {}
    subnet = vm.get("subnet")
    if str(subnet or "").strip().upper() in C.PLACEHOLDER_SUBNETS:
        return None
    claims = []
    if vm.get("state") is not None and subnet:
        net = _try_network(subnet)
        claims.append(("net", str(net), scope, False, True) if net
                      else ("gw", str(subnet), scope, False, True))
    ifaces = asset.get("network") or []
    if isinstance(ifaces, dict):
        ifaces = [ifaces]
    for iface in ifaces:
        gw = iface.get("gatewayAddress") or iface.get("gateway")
        if gw:
            claims.append(("gw", str(gw), scope, False, False))
            continue
        ip = iface.get("addressIpV4") or iface.get("address") or iface.get("ip")
        netmask = iface.get("netmask") or iface.get("subnet") or iface.get("prefix")
        if ip and netmask:
            try:
                net = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
                claims.append(("net", str(net), scope, False, False))
            except ValueError:
                continue
    if not claims and C.ALLOW_SLASH24_FALLBACK and asset.get("ip"):
        try:
            net = ipaddress.ip_network(f"{asset['ip']}/24", strict=False)
            claims.append(("net24", str(net), scope, True, False))
        except ValueError:
            pass
    return claims


def resolve_segments(claims_by_asset):
    """Fold gateways inside a known same-scope CIDR into that CIDR's segment."""
    nets = defaultdict(list)
    for claims in claims_by_asset.values():
        for kind, val, scope, _h, _vm in claims or ():
            if kind == "net":
                nets[scope].append(ipaddress.ip_network(val))
    out = {}
    for key, claims in claims_by_asset.items():
        segs = {}
        for kind, val, scope, heur, vm in claims or ():
            label = val
            if kind == "gw":
                try:
                    gw = ipaddress.ip_address(val)
                except ValueError:
                    gw = None
                if gw is not None:
                    cands = [n for n in nets[scope] if n.version == gw.version and gw in n]
                    if cands:
                        kind, val = "net", str(max(cands, key=lambda n: n.prefixlen))
                        label = val
            sid = f"{kind}:{scope}|{val}" if scope else f"{kind}:{val}"
            if scope:
                label = f"{label} [{scope}]"
            prev = segs.get(sid)
            segs[sid] = (label, heur, vm or (prev[2] if prev else False))
        out[key] = [(sid, *v) for sid, v in segs.items()]
    return out


def _seg_parts(seg_id):
    rest = seg_id.split(":", 1)[1]
    scope, sep, value = rest.partition("|")
    return (scope, value) if sep else ("", rest)


def load_routes(path, segment_nodes, quiet=False):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    routes = data.get("routes", []) if isinstance(data, dict) else data

    def match(name, scope):
        hits = []
        for sid in segment_nodes:
            s_scope, s_val = _seg_parts(sid)
            if (sid == name or s_val == name) and (not scope or s_scope == scope):
                hits.append(sid)
        return hits

    out, unmatched = [], 0
    for r in routes:
        src, dst = match(str(r.get("from")), r.get("scope")), match(str(r.get("to")), r.get("scope"))
        if not src or not dst:
            unmatched += 1
            continue
        for a in src:
            for b in dst:
                if a != b:
                    out.append((a, b, r.get("ports")))
                    if r.get("bidirectional", True):
                        out.append((b, a, r.get("ports")))
    if not quiet:
        print(f"Loaded {len(out)} directed route(s) from {path}"
              + (f" ({unmatched} rule(s) matched no segment)" if unmatched else ""))
    return out


# ---------------------------------------------------------------------------
# Misc graph helpers
# ---------------------------------------------------------------------------

def asset_identity(asset, index):
    for field in ("assetId", "qwebHostId", "id", "hostId", "assetUuid"):
        val = asset.get(field)
        if val not in (None, ""):
            return f"{field}:{val}"
    return f"idx:{index}"


def is_deleted(asset):
    vm = asset.get("vmNetwork")
    return isinstance(vm, dict) and str(vm.get("state") or "").strip().upper() == "DELETED"


def severity_color(score, max_score=10.0):
    if score <= 0 or max_score <= 0:
        return "#ffffff"
    channel = max(0, min(255, round(255 - min(1.0, score / max_score) * 163)))
    return f"#ff{channel:02x}{channel:02x}"


def escape_label(text):
    return str(text).replace("\\", "\\\\").replace('"', '\\"')


class UnionFind:
    def __init__(self):
        self.parent = {}

    def find(self, x):
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[ra] = rb


def dijkstra(adj, source):
    dist = {source: 0.0}
    preds = defaultdict(set)
    pq = [(0.0, source)]
    seen = set()
    while pq:
        d, u = heapq.heappop(pq)
        if u in seen:
            continue
        seen.add(u)
        for v, w in adj.get(u, ()):
            nd = d + w
            best = dist.get(v, float("inf"))
            if nd < best - C.PATH_COST_EPS:
                dist[v] = nd
                preds[v] = {u}
                heapq.heappush(pq, (nd, v))
            elif abs(nd - best) <= C.PATH_COST_EPS:
                preds[v].add(u)
    return dist, preds


def shortest_path_edges(preds, target):
    edges, stack, visited = set(), [target], {target}
    while stack:
        v = stack.pop()
        for u in preds.get(v, ()):
            edges.add((u, v))
            if u not in visited:
                visited.add(u)
                stack.append(u)
    return edges


def count_shortest_paths(preds, source, target):
    memo = {source: 1}

    def count(v):
        if v not in memo:
            memo[v] = sum(count(u) for u in preds.get(v, ()))
        return memo[v]

    return count(target)


def enumerate_shortest_paths(preds, source, target, limit):
    out = []

    def walk(v, rev_path):
        if len(out) >= limit:
            return
        if v == source:
            out.append(rev_path[::-1])
            return
        for u in sorted(preds.get(v, ())):
            walk(u, rev_path + [u])

    walk(target, [target])
    return out


# ---------------------------------------------------------------------------
# Data-quality reports
# ---------------------------------------------------------------------------

def schema_report(assets):
    seen, total = Counter(), 0
    for a in assets:
        for d in a.get("detections") or []:
            if not isinstance(d, dict):
                continue
            total += 1
            for f in _ALL_CANDIDATE_FIELDS:
                if d.get(f) not in (None, "", [], {}):
                    seen[f] += 1
    print(f"Detection field coverage ({total} detections):")
    groups = (("score", tuple(dict.fromkeys(_SCORE_FIELDS_V55 + _SCORE_FIELDS_V3_FIRST))
               + _QID_SEVERITY_FIELDS + _QDS_FIELDS),
              ("vector", tuple(dict.fromkeys(_VECTOR_FIELDS_V55 + _VECTOR_FIELDS_V3_FIRST))),
              ("epss", _EPSS_FIELDS), ("exploit maturity", _EXPLOIT_MATURITY_FIELDS + ("cti",)),
              ("type/status", ("TYPE", "type", "detectionType", "STATUS", "status")))
    for name, fields in groups:
        print(f"  {name:17s} present: "
              f"{', '.join(f'{f}={seen[f]}' for f in fields if seen[f]) or 'NONE'}")
    if total and not any(seen[f] for f in _SCORE_FIELDS_V55 + _SCORE_FIELDS_V3_FIRST
                         + _QID_SEVERITY_FIELDS + _QDS_FIELDS):
        print("  WARNING: no score field matched; scores fall back to a count proxy.")


def print_exposure_report(assets):
    if not C.REQUIRE_LISTENING_SERVICE:
        print("Listening-service check is OFF (profile v55): AV:N/AV:A detections are "
              "assumed reachable regardless of open ports.")
        return
    reasons, unknown_qids = Counter(), Counter()
    cats = defaultdict(Counter)
    qids = defaultdict(Counter)
    for a in assets:
        open_ports = open_ports_of(a)
        for d in active_detections(a):
            if attack_vector(d) not in C.LATERAL_VECTORS:
                continue
            reachable, reason, _p = network_exposure(d, open_ports)
            reasons[(reason, reachable)] += 1
            cats[(reason, reachable)][d.get("CATEGORY") or "?"] += 1
            qids[(reason, reachable)][_qid(d) or "?"] += 1
            if reason == "service unknown":
                unknown_qids[(_qid(d), d.get("CATEGORY") or "?")] += 1
    total = sum(reasons.values())
    print("AV:N/AV:A detections by service exposure:")
    for (reason, reachable), n in sorted(reasons.items(), key=lambda e: -e[1]):
        verdict = {True: "reachable", False: "NOT reachable", None: "unknown"}[reachable]
        top = ", ".join(f"{c} x{k}" for c, k in cats[(reason, reachable)].most_common(3))
        print(f"    {n:6d}  {reason}  -> {verdict}   [{top}]")
        if reason in ("not a network service", "service port not open", "found by scanner on a port"):
            tq = ", ".join(f"QID {q} x{k}" for q, k in qids[(reason, reachable)].most_common(5))
            print(f"            top QIDs: {tq}")
    unknown = sum(n for (_r, rc), n in reasons.items() if rc is None)
    if total and unknown / total > 0.3:
        print(f"  WARNING: {unknown / total:.0%} of network detections have unknown exposure.")
    if unknown_qids:
        print(f"  QIDs with unknown service (top {C.MAX_EXPOSURE_EXAMPLES}; "
              f"add to --service-overrides):")
        for (qid, cat), n in unknown_qids.most_common(C.MAX_EXPOSURE_EXAMPLES):
            print(f"    QID {qid} [{cat}] x{n}")


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def analyze(assets, verbose=True, routes_path=None):
    log = print if verbose else (lambda *a, **k: None)
    routes_path = routes_path if routes_path is not None else C.REACHABILITY_PATH

    keys = [asset_identity(a, i) for i, a in enumerate(assets)]
    ip_of = {k: a.get("ip") for k, a in zip(keys, assets)}
    acs_scores = {k: (_to_float(a.get("acs")) or 0) for k, a in zip(keys, assets)}
    external_attack = {k: bool(a.get(C.EXTERNAL_FLAG_FIELD)) for k, a in zip(keys, assets)}
    expo = {k: evaluate_asset(a) for k, a in zip(keys, assets)}

    ip_key_counts = Counter(ip_of[k] for k in keys)
    dup_ip_seen = {}

    def display_label(key):
        ip = ip_of[key]
        if ip_key_counts[ip] <= 1:
            return ip
        n = dup_ip_seen.get(ip, 0)
        dup_ip_seen[ip] = n + 1
        return f"{ip} [{chr(ord('a') + n) if n < 26 else n}]"

    # ---- segments ----------------------------------------------------------
    claims = {k: raw_segment_claims(a) for k, a in zip(keys, assets)}
    if verbose and not any(segment_scope(a) for a in assets):
        gw_seen = Counter(v for cl in claims.values() for kind, v, *_ in (cl or ()) if kind == "gw")
        if any(n > 1 for n in gw_seen.values()):
            log("NOTE: no scope field (site/subscription/vnet) on any asset; private ranges "
                "reused across sites will merge into one segment (see C.SCOPE_FIELDS).")
    resolved = resolve_segments({k: v for k, v in claims.items() if v is not None})

    node_labels, segment_nodes, host_edges = {}, {}, []
    uf = UnionFind()
    n_unplaced = n_multihomed = n_heur = 0
    for key in keys:
        segs = resolved.get(key) or []
        if not segs:
            n_unplaced += 1
            continue
        if len(segs) > 1:
            n_multihomed += 1
        node_labels[key] = display_label(key)
        for seg_id, label, is_heur, is_vm in segs:
            n_heur += bool(is_heur)
            prev = segment_nodes.get(seg_id)
            segment_nodes[seg_id] = (label, is_heur, is_vm or (prev[2] if prev else False))
            host_edges.append((key, seg_id))
            uf.union(key, seg_id)
    placed = set(node_labels)

    # ---- roles -------------------------------------------------------------
    all_high_value = {k for k, v in acs_scores.items() if v >= C.HIGH_VALUE_ACS_THRESHOLD}
    all_ext = ({k for k, v in external_attack.items() if v}
               if C.REQUIRE_EXTERNAL_ATTACK else set(keys))
    all_entry = {k for k in all_ext if expo[k].slots["entry"]}
    high_value = all_high_value & placed
    ext_attack_set = all_entry & placed
    exploitable_network = {k for k in placed if expo[k].slots["lat"]}

    log(f"Segment placement: {len(segment_nodes)} segments, {n_heur} via /24 heuristic, "
        f"{n_unplaced} unplaced, {n_multihomed} multi-homed")
    log(f"High-value targets (ACS >= {C.HIGH_VALUE_ACS_THRESHOLD}): {len(high_value)}")
    log(f"Entry points: {len(ext_attack_set)}  "
        f"('{C.EXTERNAL_FLAG_FIELD}' decides the top of the graph -- confirm what it means)")
    dropped = (all_entry | all_high_value) - placed
    if dropped:
        log(f"WARNING: {len(dropped)} entry/high-value host(s) could not be placed on any segment.")
    log(f"Exploitable-network hosts (score >= {C.EXPLOITABLE_SCORE_THRESHOLD}): "
        f"{len(exploitable_network)}")
    
    if not any(C.EXTERNAL_PORTS_FIELD in a for a in assets):
        log(f"NOTE: no {C.EXTERNAL_PORTS_FIELD} on any asset; entry checks use internal ports.")

    component_members = {}
    for key in node_labels:
        component_members.setdefault(uf.find(key), {"hosts": set(), "segments": set()})["hosts"].add(key)
    for seg_id in segment_nodes:
        component_members.setdefault(uf.find(seg_id), {"hosts": set(), "segments": set()})["segments"].add(seg_id)
    structured_roots, noise_roots = set(), set()
    for root, mem in component_members.items():
        if (len(mem["hosts"]) > 1 or any(h in exploitable_network for h in mem["hosts"])
                or any(h in high_value for h in mem["hosts"])):
            structured_roots.add(root)
        else:
            noise_roots.add(root)

    # ---- graph -------------------------------------------------------------
    adj = {}

    def add_edge(u, v, w):
        adj.setdefault(u, []).append((v, w))

    entry_edges, attack_edges, route_edges, assumed_edges = [], [], [], []

    for k in sorted(ext_attack_set):
        cost, _sc, lbl = expo[k].slots["entry"]
        add_edge(SOURCE, k, cost)
        entry_edges.append((k, cost, lbl))
    for host_key, seg_id in host_edges:
        add_edge(host_key, seg_id, C.SEGMENT_HOP_COST)
        if host_key in exploitable_network:
            cost, sc, lbl = expo[host_key].slots["lat"]
            add_edge(seg_id, host_key, cost)
            attack_edges.append((seg_id, host_key, cost, lbl, sc))

    have_routing = False
    if routes_path:
        for a, b, ports in load_routes(routes_path, segment_nodes, quiet=not verbose):
            add_edge(a, b, C.ROUTED_HOP_COST)
            route_edges.append((a, b, C.ROUTED_HOP_COST,
                                "routed" + (f" ports {','.join(map(str, ports))}" if ports else "")))
            have_routing = True
    if C.ASSUME_ROUTED_SEGMENTS:
        have_routing = True
        half = C.ROUTED_ASSUMED_HOP_COST / 2.0
        for seg_id in segment_nodes:
            add_edge(seg_id, ROUTED_CORE, half)
            add_edge(ROUTED_CORE, seg_id, half)
            assumed_edges += [(seg_id, ROUTED_CORE, half), (ROUTED_CORE, seg_id, half)]

    dist, preds = dijkstra(adj, SOURCE)

    path_edges_to_highlight, target_reports = set(), []
    for hv in sorted(high_value, key=lambda k: (dist.get(k, float("inf")), node_labels[k])):
        if hv not in dist:
            target_reports.append((hv, None, 0, []))
            continue
        path_edges_to_highlight |= shortest_path_edges(preds, hv)
        target_reports.append((hv, dist[hv], count_shortest_paths(preds, SOURCE, hv),
                               enumerate_shortest_paths(preds, SOURCE, hv, C.MAX_PATHS_PRINTED)))

    target_value = {hv: (None if cost is None
                         else acs_scores.get(hv, 0) / max(cost, C.PATH_COST_EPS))
                    for hv, cost, _n, _p in target_reports}

    def hop_name(p):
        if p == SOURCE:
            return "INTERNET"
        if p == ROUTED_CORE:
            return "ROUTED-CORE (assumed)"
        return node_labels.get(p, segment_nodes.get(p, (p,))[0])

    if verbose:
        model = ("10 - score" if C.COST_MODEL == "cvss_legacy"
                 else f"-ln(p), noisy-OR top {C.NOISY_OR_TOP_K} per host")
        print(f"\n--- Shortest attack paths to high-value targets (step cost = {model}; "
              f"{C.SEGMENT_HOP_COST} per segment hop; path value = ACS / cost) ---")
        if not have_routing:
            print("NOTE: no routing data; segments are isolated islands joined only by "
                  "multi-homed hosts.")
        for hv, cost, n_paths, paths in target_reports:
            label = node_labels[hv]
            if cost is None:
                why = []
                if not ext_attack_set:
                    why.append("no entry points")
                if expo[hv].slots["lat"] is None:
                    why.append(f"host has {expo[hv].n_detections} detection(s), "
                               "none usable as a lateral step")
                print(f"  {label}: NO PATH IN MODEL"
                      + (f" ({'; '.join(why)})" if why else "")
                      + ("" if have_routing else " (no pivot in the data -- NOT proof of unreachable)"))
                continue
            print(f"  {label}: cost={cost:.2f}  ACS={acs_scores.get(hv, 0):g}  "
                  f"path value={target_value[hv]:.2f}  "
                  f"({n_paths} equal-cost shortest path{'s' if n_paths != 1 else ''})")
            for path in paths:
                print("      " + " -> ".join(hop_name(p) for p in path))
            if n_paths > len(paths):
                print(f"      ... +{n_paths - len(paths)} more (all highlighted in the graph)")

    return SimpleNamespace(
        keys=keys, ip_of=ip_of, acs_scores=acs_scores, expo=expo,
        node_labels=node_labels, segment_nodes=segment_nodes, host_edges=host_edges,
        uf=uf, component_members=component_members,
        structured_roots=structured_roots, noise_roots=noise_roots,
        high_value=high_value, ext_attack_set=ext_attack_set,
        exploitable_network=exploitable_network,
        entry_edges=entry_edges, attack_edges=attack_edges,
        route_edges=route_edges, assumed_edges=assumed_edges,
        dist=dist, preds=preds, target_reports=target_reports, target_value=target_value,
        path_edges_to_highlight=path_edges_to_highlight, have_routing=have_routing,
        hop_name=hop_name,
    )


# ---------------------------------------------------------------------------
# DOT output
# ---------------------------------------------------------------------------

def write_dot(R, output_path, style="default"):
    node_labels, segment_nodes, expo, uf = R.node_labels, R.segment_nodes, R.expo, R.uf
    hl_edges = R.path_edges_to_highlight

    # ---- which nodes are drawn ---------------------------------------------
    if style == "clean":
        interesting = R.high_value | R.exploitable_network | R.ext_attack_set
        seg_hosts = defaultdict(set)
        for h, s in R.host_edges:
            seg_hosts[s].add(h)
        keep_segs = {s for s, hs in seg_hosts.items() if hs & interesting}
        for u, v in hl_edges:                      # never break a highlighted path
            for n in (u, v):
                if n in segment_nodes:
                    keep_segs.add(n)
        # every host on a kept segment is drawn, vulnerable or not
        keep_hosts = {h for s in keep_segs for h in seg_hosts[s]}
    else:
        keep_segs = set(segment_nodes)
        keep_hosts = set(node_labels)

    lines = [
        "digraph attack_graph {", "  rankdir=LR;", "  compound=true;",
        "  node [shape=ellipse, fontsize=10];", "  edge [fontsize=8];", "",
        f'  "{SOURCE}" [label="INTERNET", shape=doubleoctagon, style=filled, '
        f'fillcolor="#333333", fontcolor=white];', "",
    ]

    def host_node_line(key, indent="  "):
        score = expo[key].color_score
        color = severity_color(score)
        acs = R.acs_scores.get(key, 0)
        display = escape_label(node_labels[key])
        label = f"{display}\\nexploit {score:.1f}"
        attrs = [f'label="{label}"', 'style="filled"', f'fillcolor="{color}"']
        if key in R.ext_attack_set:
            attrs += ['color="green"', 'penwidth=2']
        if key in R.high_value:
            label = f"{display}\\nexploit {score:.1f}  ACS {acs:g}"
            val = R.target_value.get(key)
            label += f"\\npath value {val:.2f}" if val is not None else "\\nno path in model"
            attrs = [f'label="{label}"', 'style="filled,bold"', f'fillcolor="{color}"',
                     'color="gold"', 'penwidth=4', 'peripheries=2', 'fontsize=11']
        elif uf.find(key) in R.noise_roots:
            attrs = [f'label="{label}"', 'style="filled"', f'fillcolor="{color}"',
                     'color="gray70"', 'fontsize=8', 'width=0.3', 'height=0.2']
        return f'{indent}"{key}" [{", ".join(attrs)}];'

    def segment_node_line(seg_id, indent="  "):
        label, is_heur, _vm = segment_nodes[seg_id]
        attrs = [f'label="{escape_label(label)}"', "shape=box", 'style="filled"',
                 f'fillcolor="{HEURISTIC_FILL if is_heur else GATEWAY_FILL}"']
        if uf.find(seg_id) in R.noise_roots:
            attrs += ['color="gray70"', 'fontsize=8']
        return f'{indent}"{seg_id}" [{", ".join(attrs)}];'

    def component_title(segs):
        seg_ids = sorted(segs)
        if not seg_ids:
            return "no shared segment on record"
        labels = [segment_nodes[s][0] for s in seg_ids]
        shown = labels[:C.MAX_SEGMENT_LABELS_IN_TITLE]
        text = ", ".join(shown)
        return text + (f", +{len(labels) - len(shown)} more" if len(labels) > len(shown) else "")

    cluster_i = 0
    for root in sorted(R.structured_roots, key=lambda r: (-max(
            (R.acs_scores.get(h, 0) for h in R.component_members[r]["hosts"]), default=0), str(r))):
        members = R.component_members[root]
        hosts = members["hosts"] & keep_hosts
        segs = members["segments"] & keep_segs
        if not hosts and not segs:
            continue
        has_hv = any(h in R.high_value for h in hosts)
        cluster_i += 1
        kind = "Subnet" if any(segment_nodes[s][2] for s in segs) else "Component"
        title = f"{kind} {cluster_i}: {component_title(segs)}" + \
                ("  [HIGH-VALUE TARGET INSIDE]" if has_hv else "")
        lines += [f"  subgraph cluster_{cluster_i} {{", f'    label="{escape_label(title)}";',
                  "    fontsize=12;", f'    color="{"gold" if has_hv else "black"}";']
        for key in sorted(hosts, key=lambda k: node_labels[k]):
            lines.append(host_node_line(key, "    "))
        for seg_id in sorted(segs):
            lines.append(segment_node_line(seg_id, "    "))
        lines += ["  }", ""]
    for root in sorted(R.noise_roots):
        members = R.component_members[root]
        for key in sorted(members["hosts"] & keep_hosts, key=lambda k: node_labels[k]):
            lines.append(host_node_line(key))
        for seg_id in sorted(members["segments"] & keep_segs):
            lines.append(segment_node_line(seg_id))

    if any(ROUTED_CORE in e for e in hl_edges):
        lines.append(f'  "{ROUTED_CORE}" [label="assumed routing", shape=box, style=dashed];')

    lines += ["", "  // -- entry edges --"]
    for host, cost, lbl in sorted(R.entry_edges, key=lambda e: node_labels[e[0]]):
        if host not in keep_hosts:
            continue
        hl = (SOURCE, host) in hl_edges
        attrs = ['color="orange"', 'penwidth=4'] if hl else ['color="green"', 'style=bold']
        attrs.append(f'label="{escape_label(lbl)}\\ncost {cost:.2f}"')
        lines.append(f'  "{SOURCE}" -> "{host}" [{", ".join(attrs)}];')

    lines += ["", "  // -- membership edges --"]
    for host_key, seg_id in sorted(R.host_edges, key=lambda e: (node_labels[e[0]], e[1])):
        if host_key not in keep_hosts or seg_id not in keep_segs:
            continue
        color = "gray85" if uf.find(host_key) in R.noise_roots else "gray50"
        lines.append(f'  "{host_key}" -> "{seg_id}" [color="{color}", penwidth=1, dir=none, style=dashed];')

    lines += ["", "  // -- bridge edges (multi-homed host) --"]
    host_to_segs = defaultdict(list)
    for host_key, seg_id in R.host_edges:
        if host_key in keep_hosts and seg_id in keep_segs:
            host_to_segs[host_key].append(seg_id)
    seen_pairs = set()
    for host_key, segs in sorted(host_to_segs.items(), key=lambda e: node_labels[e[0]]):
        for a, b in itertools.combinations(sorted(set(segs)), 2):
            if (a, b) in seen_pairs:
                continue
            seen_pairs.add((a, b))
            lines.append(f'  "{a}" -> "{b}" [dir=both, color="purple", style=dotted, penwidth=2, '
                         f'label="via {escape_label(node_labels[host_key])}"];')

    lines += ["", "  // -- routed edges (--reachability; assumed routing only when on a path) --"]
    for a, b, _cost, lbl in sorted(R.route_edges):
        if a not in keep_segs or b not in keep_segs:
            continue
        hl = (a, b) in hl_edges
        lines.append(f'  "{a}" -> "{b}" [label="{escape_label(lbl)}", '
                     f'color="{"orange" if hl else "steelblue"}", penwidth={4 if hl else 1.5}, style=dotted];')
    for u, v, _cost in R.assumed_edges:
        if (u, v) in hl_edges:
            lines.append(f'  "{u}" -> "{v}" [label="assumed routing", color="orange", '
                         f'penwidth=4, style=dotted];')

    lines += ["", "  // -- attack edges (segment -> host via reachable AV:N/AV:A detections) --"]
    for seg_id, host, cost, lbl, score in sorted(R.attack_edges,
                                                 key=lambda e: (node_labels[e[1]], e[0])):
        if seg_id not in keep_segs or host not in keep_hosts:
            continue
        hl = (seg_id, host) in hl_edges
        pen = 2 + score / 3.0 + (2 if hl else 0)
        lines.append(f'  "{seg_id}" -> "{host}" [label="{escape_label(lbl)}\\ncost {cost:.2f}", '
                     f'color="{"orange" if hl else "red"}", penwidth={pen:.2f}];')

    lines += [
        "", "  subgraph cluster_legend {",
        '    label="Legend"; fontsize=12; color="black"; style=dashed;',
        '    legend_internet [label="INTERNET", shape=doubleoctagon, style=filled, fillcolor="#333333", fontcolor=white];',
        '    legend_entry [label="Entry-point host\\n(externalAttack + AV:N detection)", style=filled, fillcolor="#ffffff", color="green", penwidth=2];',
        '    legend_hv [label="High-value target\\n(path value = ACS / cost)", style="filled,bold", fillcolor="#ffffff", color="gold", penwidth=4, peripheries=2];',
        f'    legend_seg [label="Segment / subnet", shape=box, style=filled, fillcolor="{GATEWAY_FILL}"];',
        f'    legend_bridge [label="Multi-homed bridge", shape=box, style=filled, fillcolor="{GATEWAY_FILL}"];',
        f'    legend_route [label="Routed segment\\n(from --reachability)", shape=box, style=filled, fillcolor="{GATEWAY_FILL}"];',
        '    legend_internet -> legend_entry [label="exploit AV:N detection\\n(cost = noisy-OR of all reachable QIDs)", color="green"];',
        '    legend_entry -> legend_seg [label="on same wire", dir=none, style=dashed, color="gray50"];',
        '    legend_seg -> legend_hv [label="exploit AV:N/AV:A (orange = shortest path)", color="red"];',
        '    legend_seg -> legend_bridge [label="via multi-homed host", dir=both, color="purple", style=dotted];',
        '    legend_seg -> legend_route [label="routed / ACL allowed", color="steelblue", style=dotted];',
        "  }", "}",
    ]
    with open(output_path, "w", encoding="utf-8") as w:
        w.write("\n".join(lines) + "\n")
    print(f"\nStyle: {style}")
    if style == "clean":
        print(f"Drawn (clean): {len(keep_hosts)}/{len(node_labels)} hosts, "
              f"{len(keep_segs)}/{len(segment_nodes)} segments")
    print(f"Nodes: {len(keep_hosts)} hosts + {len(keep_segs)} segments + 1 INTERNET")
    print(f"Output: {output_path}")


# ---------------------------------------------------------------------------
# Sensitivity analysis
# ---------------------------------------------------------------------------

_BOOL_PARAMS = (
    "REQUIRE_LISTENING_SERVICE", "UNKNOWN_SERVICE_IS_REACHABLE_LATERAL",
    "UNKNOWN_SERVICE_IS_REACHABLE_ENTRY", "CLIENT_SIDE_IS_REACHABLE",
    "EMPTY_PORT_LIST_MEANS_CLOSED", "ASSUME_ROUTED_SEGMENTS", "ROLLUP_ALLOWS_ENTRY",
    "REQUIRE_EXTERNAL_ATTACK", "FILTER_DETECTIONS", "ENTRY_REQUIRES_UNAUTH",
    "ENTRY_REQUIRES_SCORE", "PREFER_V2",
)
_SCALE_PARAMS = (
    "SEGMENT_HOP_COST", "ROUTED_HOP_COST", "ROUTED_ASSUMED_HOP_COST", "MIN_EXPLOIT_COST",
    "EXPLOITABLE_SCORE_THRESHOLD", "P_FLOOR", "P_CEIL", "P_PUBLIC_EXPLOIT", "P_KEV",
    "AC_HIGH_FACTOR", "PR_LOW_FACTOR", "PR_HIGH_FACTOR", "NOISY_OR_TOP_K", "P_HOST_CAP",
    "UNCONFIRMED_P_FACTOR",
)


def _signature(R):
    per_target = {R.node_labels[hv]: (tuple(R.hop_name(p) for p in paths[0]) if paths else None)
                  for hv, _c, _n, paths in R.target_reports}
    reached = sum(1 for k in R.node_labels if k in R.dist)
    return per_target, reached


def run_sensitivity(assets, routes_path=None):
    base_sig, base_reach = _signature(analyze(assets, verbose=False, routes_path=routes_path))
    n = len(base_sig)
    print(f"\n--- Sensitivity analysis over {n} high-value target(s) ---")
    if not n:
        print("  no high-value targets; nothing to compare")
        return
    scenarios = [("COST_MODEL", "cvss_legacy" if C.COST_MODEL == "likelihood" else "likelihood")]
    scenarios += [(p, not getattr(C, p)) for p in _BOOL_PARAMS]
    for p in _SCALE_PARAMS:
        cur = getattr(C, p)
        if p == "NOISY_OR_TOP_K":
            scenarios += [(p, 1), (p, max(2, int(cur) * 2))]
        elif p == "P_HOST_CAP":
            scenarios += [(p, 0.8), (p, 0.99)]
        else:
            scenarios += [(p, cur * 0.5), (p, cur * 2.0)]
    rows = []
    for name, value in scenarios:
        old = getattr(C, name)
        setattr(C, name, value)
        try:
            sig, reach = _signature(analyze(assets, verbose=False, routes_path=routes_path))
        finally:
            setattr(C, name, old)
        changed = sum(1 for t in base_sig if sig.get(t) != base_sig[t])
        flipped = sum(1 for t in base_sig if (sig.get(t) is None) != (base_sig[t] is None))
        reach_delta = reach - base_reach
        rows.append((changed, flipped, reach_delta, name, value, old))
    fmt = lambda v: f"{v:g}" if isinstance(v, float) else str(v)
    for changed, flipped, reach_delta, name, value, old in sorted(rows, key=lambda r: (-r[0], -r[1], -abs(r[2]), r[3])):
        print(f"  {name:38s} {fmt(old):>12s} -> {fmt(value):<12s} "
              f"path changed: {changed:3d}/{n}   reachability flipped: {flipped:3d}   "
              f"hosts reachable: {reach_delta:+d}")
    print(f"  Worst case: {max(r[0] for r in rows)}/{n} target paths change; "
          f"reachability range: {min(r[2] for r in rows):+d} to {max(r[2] for r in rows):+d}.")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description="Network-layer attack graph")
    ap.add_argument("--input", default=C.INPUT_PATH)
    ap.add_argument("--output", default=C.OUTPUT_PATH)
    ap.add_argument("--profile", choices=sorted(PROFILES), default="strict",
        help="strict = listening-service check + likelihood costs (default); "
             "v55 = legacy unfiltered entry rules")
    ap.add_argument("--reachability", help="segment reachability / routing JSON")
    ap.add_argument("--service-overrides", help="QID -> service JSON (strict profile)")
    ap.add_argument("--sensitivity", action="store_true")
    ap.add_argument("--audit-csv", help="write every detection with verdict, score and cost to CSV")
    ap.add_argument("--noisy-or-k", type=int, help="override NOISY_OR_TOP_K (1 = cheapest detection only)")
    ap.add_argument("--entry-unknown-reachable", action="store_true",
        help="what-if: treat unknown-service AV:N detections as reachable from the internet")
    ap.add_argument("--style", choices=["default", "clean"], default="default",
        help="default = draw every segment; clean = only segments containing a vulnerable, entry-point or high-value host")
    args = ap.parse_args(argv)

    apply_profile(args.profile)
    if args.noisy_or_k is not None:
        C.NOISY_OR_TOP_K = args.noisy_or_k
    if args.entry_unknown_reachable:
        C.UNKNOWN_SERVICE_IS_REACHABLE_ENTRY = True
    print(f"Profile: {args.profile}")
    C.INPUT_PATH, C.OUTPUT_PATH, C.REACHABILITY_PATH = args.input, args.output, args.reachability
    if args.service_overrides:
        load_service_overrides(args.service_overrides)

    with open(C.INPUT_PATH, encoding="utf-8") as f:
        raw_assets = json.load(f)
    assets = [a for a in raw_assets if not is_deleted(a)]
    print(f"Excluded {len(raw_assets) - len(assets)} asset(s) with vmNetwork state DELETED "
          f"({len(assets)} remaining)")

    n_all = n_dropped = 0
    av_counts = Counter()
    for a in assets:
        for d in a.get("detections") or []:
            if isinstance(d, dict):
                n_all += 1
                if detection_active(d):
                    av_counts[attack_vector(d) or "unknown"] += 1
                else:
                    n_dropped += 1
    if C.FILTER_DETECTIONS:
        print(f"Dropped {n_dropped}/{n_all} detections by STATUS/TYPE")
    print("Detections by attack vector: " + ", ".join(
        f"AV:{v}={av_counts[v]}" for v in ("N", "A", "L", "P")) + f", no vector={av_counts['unknown']}")
    schema_report(assets)
    print_exposure_report(assets)

    R = analyze(assets, verbose=True)
    entry_report(assets, R)
    write_dot(R, C.OUTPUT_PATH, style=args.style)
    if args.audit_csv:
        write_audit_csv(assets, args.audit_csv)
    if args.sensitivity:
        run_sensitivity(assets, routes_path=C.REACHABILITY_PATH)


if __name__ == "__main__":
    main()