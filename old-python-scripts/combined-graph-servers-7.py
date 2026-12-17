#!/usr/bin/env python3
"""
v6.0: attack-graph triage model over Qualys-style asset data.

Rewrite of v5.7 in response to the validity review. The output is a TRIAGE
AID ("these hosts and chains deserve a closer look"), not a statement that
a path is real or that a target is unreachable.

WHAT CHANGED IN v6.0
--------------------
1. Network model
   - Optional ROUTING / ACL DATA (--reachability routes.json): a list of
     "segment X can reach segment Y" rules. Without it the model only knows
     multi-homed pivots, and the console says so: "NO PATH IN MODEL" is
     NOT "unreachable".
   - ASSUME_ROUTED_SEGMENTS (default False): pessimistic switch that lets
     every segment reach every other one at ROUTED_ASSUMED_HOP_COST.
   - Internet entry no longer guesses from internal port scans when
     external data exists: if an asset has EXTERNAL_PORTS_FIELD
     ("externalPorts") the entry service check uses it. The
     asset["externalAttack"] flag is still the gate; the console reports how
     many entries rest on internal-scan evidence only.
   - Segment identity: keys are scoped (site / subscription / vnet fields,
     see SCOPE_FIELDS) so reused private ranges do not merge, and gateway
     addresses that fall inside a known CIDR (e.g. vmNetwork.subnet) are
     folded into that CIDR's segment, so one network no longer gets two IDs.
     Placeholder subnets (PLACEHOLDER_SUBNETS, e.g. Azure "DEALLOCATED") and
     the /24 fallback (ALLOW_SLASH24_FALLBACK) are configurable.
2. Service mapping
   - Protocol-aware (SNMP/UDP no longer matches TCP 161) and product-aware
     (a Tomcat QID needs a port whose product is not something else, so IIS
     on 443 no longer satisfies it).
   - Bigger tables, plus --service-overrides file so they can be extended
     without editing code.
   - EMPTY_PORT_LIST_MEANS_CLOSED now defaults to False ([] = "not collected").
   - CVSS v3/v4 is preferred over v2 for score AND vector. Temporal scores
     are no longer read (exploit maturity is handled separately).
   - schema_report() prints which candidate field names actually occur in
     the data, so guessed names that never match are visible.
3. Qualys semantics
   - Detection STATUS (Fixed/Ignored/Disabled dropped) and TYPE
     (Info dropped, Potential down-weighted by POTENTIAL_WEIGHT).
   - Rollup QIDs (many CVEs, or "cumulative update" style titles) are
     score-discounted and never an internet entry on their own.
   - PR and AC are used: PR != N is never an entry; PR:L/PR:H and AC:H
     lower the success probability of a step.
   - Cost model (COST_MODEL = "likelihood", default): step cost is
     -ln(p), where p comes from EPSS if present, CISA KEV / active attacks,
     public exploit maturity, else a prior from the score. The v5.x
     "cvss_legacy" cost (10 - score) is still available for comparison.
     EXPLOITABLE_SCORE_THRESHOLD is now 4.0 rather than 0.1.
4. Post-compromise layer
   - Privesc is derived from how attacks work (local, PR:L, no UI, high
     C+I impact) as well as tags/keywords/seed QIDs. The console shows how
     many privesc findings came from each source.
   - Remote code execution can land as ADMIN directly (SMB / RPC / RDP class
     services, or QIDs in DIRECT_ADMIN_QIDS); those hosts can start
     credential reuse.
   - LOCAL_PRIVESC_MISSING_COST is now used, behind
     ASSUME_PRIVESC_WITHOUT_FINDING (default False).
   - Credential reuse consults optional identity data (--identity: admin
     groups, LAPS). Verified = cheap, refuted = no edge, unknown =
     "unverified" edge at a higher cost (CRED_REUSE_UNVERIFIED_ALLOWED).
   - Credential reuse works across segments that the routing data connects.
5. Bugs
   - Admin nodes use one id scheme ("<key>::admin") everywhere, so they
     get proper node lines inside their cluster.
   - Legend and docs cover privesc, credential, admin and route edges.
6. Validation
   - --sensitivity flips each boolean default and scales cost constants by
     0.5x / 2x, then reports how many target paths change.
   - test_attack_graph.py has synthetic unit tests with known answers.

Inputs
------
  --input          JSON list of assets (as produced by prepare_network_assessment.py)
  --reachability   {"routes": [{"from": "10.0.1.0/24", "to": "10.0.2.0/24",
                       "bidirectional": true, "ports": [443], "scope": "siteA"}]}
                   (ports are shown on the edge label; they are not enforced)
  --identity       {"<ip or asset key>": {"admin_groups": ["Domain Admins"], "laps": false}}
  --service-overrides
                   {"<qid>": "smb" | "web" | "ssh" | "rdp" | "not_network" |
                    {"ports": [1234], "names": ["foo"], "proto": "tcp"}}
"""

import argparse
import heapq
import ipaddress
import itertools
import json
import math
import re
from collections import Counter, defaultdict, namedtuple
from types import SimpleNamespace

# ---------------------------------------------------------------------------
# Configuration. Every tunable lives on C so --sensitivity can perturb it.
# ---------------------------------------------------------------------------

C = SimpleNamespace(
    INPUT_PATH="json-files/api-combined-network-assessment-servers-test-3.json",
    OUTPUT_PATH="api-attack-graph-servers-7.dot",
    REACHABILITY_PATH=None,
    IDENTITY_PATH=None,
    SERVICE_OVERRIDES_PATH=None,

    HIGH_VALUE_ACS_THRESHOLD=4,        # Qualys ACS 1-5
    EXPLOITABLE_SCORE_THRESHOLD=4.0,   # 0-10, lateral edges only
    MAX_SEGMENT_LABELS_IN_TITLE=3,
    MAX_CVES_IN_LABEL=2,
    MAX_PATHS_PRINTED=5,
    PATH_COST_EPS=1e-9,

    # Entry gating
    EXTERNAL_FLAG_FIELD="externalAttack",   # CONFIRM what your prepare script puts here
    REQUIRE_EXTERNAL_ATTACK=True,
    EXTERNAL_PORTS_FIELD="externalPorts",   # ports seen FROM OUTSIDE, if you have them
    ENTRY_VECTORS={"N"},
    LATERAL_VECTORS={"N", "A"},
    UNKNOWN_VECTOR_IS_REACHABLE=True,

    # Listening-service check
    REQUIRE_LISTENING_SERVICE=True,
    UNKNOWN_SERVICE_IS_REACHABLE_LATERAL=True,
    UNKNOWN_SERVICE_IS_REACHABLE_ENTRY=False,
    CLIENT_SIDE_IS_REACHABLE=False,
    EMPTY_PORT_LIST_MEANS_CLOSED=False,     # [] usually = "not collected"
    MAX_EXPOSURE_EXAMPLES=10,

    # Qualys semantics
    INACTIVE_STATUSES={"fixed", "ignored", "disabled"},
    EXCLUDED_TYPES={"info", "information gathered", "information_gathered", "ig", "practice"},
    POTENTIAL_WEIGHT=0.6,
    ROLLUP_CVE_THRESHOLD=10,
    ROLLUP_TITLE_KEYWORDS=("cumulative update", "security update", "monthly rollup",
                           "security only quality update", "security rollup"),
    ROLLUP_SCORE_FACTOR=0.85,
    ROLLUP_ALLOWS_ENTRY=False,

    # Cost model
    COST_MODEL="likelihood",           # "likelihood" | "cvss_legacy"
    MIN_EXPLOIT_COST=0.05,             # likelihood model floor
    LEGACY_MIN_EXPLOIT_COST=0.5,
    P_FLOOR=0.02, P_CEIL=0.60,         # prior success probability range from score
    P_PUBLIC_EXPLOIT=0.50,             # at least this if exploit code is public
    P_KEV=0.90,                        # CISA KEV / active attacks / ransomware
    AC_HIGH_FACTOR=0.5,
    PR_LOW_FACTOR=0.7,
    PR_HIGH_FACTOR=0.5,
    EXPLOIT_MATURITY_BONUS=2.0,        # legacy model only
    SEGMENT_HOP_COST=0.05,

    # Network model
    ASSUME_ROUTED_SEGMENTS=False,
    ROUTED_HOP_COST=0.1,               # segment -> segment from routing data
    ROUTED_ASSUMED_HOP_COST=1.0,       # assumed routing (per direction, via core node)
    SCOPE_FIELDS=("segmentScope", "site", "siteName", "location", "tenantId",
                  "subscriptionId", "vmNetwork.vnet", "vmNetwork.subscriptionId"),
    PLACEHOLDER_SUBNETS={"DEALLOCATED"},   # Azure-specific; extend for other clouds
    ALLOW_SLASH24_FALLBACK=True,

    # Post-compromise
    ENABLE_POST_COMPROMISE=True,
    ASSUME_PRIVESC_WITHOUT_FINDING=False,
    LOCAL_PRIVESC_MISSING_COST=2.0,
    CRED_REUSE_COST_VERIFIED=0.1,
    CRED_REUSE_COST_UNVERIFIED=0.9,
    CRED_REUSE_UNVERIFIED_ALLOWED=True,
    ADMIN_IS_HIGH_VALUE_LEVEL=False,
)

GATEWAY_FILL = "#87ceeb"
HEURISTIC_FILL = "#fff2cc"
ADMIN_SUFFIX = "::admin"
SOURCE = "__INTERNET__"
ROUTED_CORE = "__ROUTED_CORE__"

# Dataset-specific seeds. These are YOUR findings; the vector-derived and
# tag/keyword rules below are the generalizing part. Extend from your data.
DATASET_PRIVESC_QIDS = {"87383"}
DATASET_CRED_QIDS = {"90007"}
PRIVESC_TAGS = {"privilege_escalation"}
PRIVESC_TITLE_KEYWORDS = ("privilege escalation", "local privilege", "gain privilege")
CRED_TAGS = {"high_lateral_movement"}
CRED_TITLE_KEYWORDS = ("cached logon", "credential", "lsass", "password hash",
                       "sam database", "kerberos ticket")
ADMIN_PORTS = {22, 445, 3389, 5985, 5986, 135, 5900}

# Remote code execution that typically lands as SYSTEM/root.
DIRECT_ADMIN_QIDS = set()
SYSTEM_LEVEL_CATEGORIES = {"smb / netbios", "rpc", "sun rpc"}
SYSTEM_LEVEL_TITLE_RE = re.compile(r"\b(smb|smbv\d|rdp|remote desktop|msrpc|rpc)\b")

# ---------------------------------------------------------------------------
# Service tables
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


def _web(hint):
    return svc(WEB.ports, WEB.names, "tcp", hint)


CATEGORY_SERVICES = {
    "web server": WEB, "web application": WEB, "cgi": WEB,
    "smb / netbios": SMB,
    "rpc": RPC,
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
    "windows": WINDOWS_FAMILY,           # mixed category: a weak but useful guess
    "local": NOT_NETWORK,                # local configuration checks
    # "security policy" is deliberately unmapped: too mixed to guess.
}

CLIENT_SIDE_CATEGORIES = {"internet explorer", "office application"}

SOFTWARE_SERVICES = {
    "http_server": _web("apache"), "nginx": _web("nginx"), "tomcat": _web("tomcat"),
    "iis": _web("iis"), "internet_information_services": _web("iis"),
    "jboss": _web("jboss"), "weblogic_server": _web("weblogic"),
    "openssh": SSH,
    "remote_desktop_services": RDP, "remote_desktop_protocol": RDP,
    "samba": SMB,
    "sql_server": svc({1433}, ("ms-sql", "mssql")),
    "mysql": svc({3306}, ("mysql",)),
    "postgresql": svc({5432}, ("postgres",)),
    "exchange_server": svc({25, 443, 587}, ("smtp", "http")),
    "vsftpd": svc({21}, ("ftp",)), "proftpd": svc({21}, ("ftp",)),
}

QID_SERVICE_OVERRIDES = {
    "90043": SMB,          # SMB signing not required
    "90044": SMB,          # allowed null session
    "90007": NOT_NETWORK,  # cached logon credentials: needs local access
}

_NAMED_SPECS = {"web": WEB, "smb": SMB, "ssh": SSH, "rdp": RDP, "rpc": RPC,
                "not_network": NOT_NETWORK}


def load_service_overrides(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    n = 0
    for qid, spec in data.items():
        if isinstance(spec, str):
            if spec not in _NAMED_SPECS:
                print(f"WARNING: unknown service name {spec!r} for QID {qid}; skipped")
                continue
            QID_SERVICE_OVERRIDES[str(qid)] = _NAMED_SPECS[spec]
        elif isinstance(spec, dict):
            QID_SERVICE_OVERRIDES[str(qid)] = svc(spec.get("ports", ()), spec.get("names", ()),
                                                  spec.get("proto", "tcp"), spec.get("hint"))
        else:
            continue
        n += 1
    print(f"Loaded {n} service override(s) from {path}")


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

# Scores, in order of preference: v3/v4 first, then v2. Temporal scores are NOT
# read: exploit maturity is applied separately, so reading them double counts.
_CVSS_SCORE_FIELDS = (
    "CVSS3_BASE", "cvss3Score", "cvssV3BaseScore", "cvss3BaseScore",
    "CVSS_BASE", "cvssBaseScore", "cvssBase", "cvss",
)
_QID_SEVERITY_FIELDS = ("SEVERITY", "severity", "qualysSeverity")
_QDS_FIELDS = ("qds", "QDS")
_EPSS_FIELDS = ("epss", "EPSS", "epssScore")
_EXPLOIT_MATURITY_FIELDS = ("exploitAvailable", "exploitCodeMaturity", "malware", "weaponized")
_MATURE_CTI_LABELS = {
    "exploit_public", "active_attacks", "malware", "ransomware",
    "cisa_known_exploited_vulns", "exploit_kit", "wormable",
}
_KEV_CTI_LABELS = {"cisa_known_exploited_vulns", "active_attacks", "ransomware"}
_FALSE_STRINGS = {
    "", "none", "null", "false", "no", "n", "0", "x", "u", "nd",
    "unknown", "unproven", "unreported", "not defined", "not_defined", "notdefined",
}
_MATURE_E_VALUES = {"P", "POC", "F", "H", "A"}

# v3/v4 first so they win when both exist.
_VECTOR_FIELDS = (
    "CVSS3_VECTOR", "cvss3Vector", "cvssV3Vector", "cvss3AttackVector",
    "CVSS_VECTOR", "cvssVector", "attackVector",
)
_AV_CODES = {"N", "A", "L", "P"}
_AV_WORDS = {"NETWORK": "N", "ADJACENT_NETWORK": "A", "ADJACENT": "A",
             "LOCAL": "L", "PHYSICAL": "P"}

_ALL_CANDIDATE_FIELDS = (_CVSS_SCORE_FIELDS + _QID_SEVERITY_FIELDS + _QDS_FIELDS +
                         _EPSS_FIELDS + _EXPLOIT_MATURITY_FIELDS + _VECTOR_FIELDS +
                         ("cti", "TYPE", "type", "detectionType", "STATUS", "status",
                          "CATEGORY", "SOFTWARE", "PORT", "PROTOCOL", "CVE", "TITLE", "QID"))

_warned_no_severity_fields = False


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


def _vector_texts(d):
    for key in _VECTOR_FIELDS:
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
    """Metrics of the preferred (v3/v4 before v2) vector that has an AV, else {}."""
    for text in _vector_texts(d):
        m = _parse_metrics(text)
        if "AV" in m:
            return m
    return {}


def attack_vector(d):
    for text in _vector_texts(d):
        av = _parse_metrics(text).get("AV")
        if av in _AV_CODES:
            return av
        word = re.sub(r"[\s\-]+", "_", text)
        if word in _AV_WORDS:
            return _AV_WORDS[word]
    return None


def pr_of(m):
    """Privileges required as N/L/H (v2 'Au' mapped: N->N, S->L, M->H), or None."""
    pr = m.get("PR")
    if pr:
        return pr
    return {"N": "N", "S": "L", "M": "H"}.get(m.get("AU"))


def impact_high(m):
    return ((m.get("C") in ("H", "C") and m.get("I") in ("H", "C"))
            or (m.get("VC") == "H" and m.get("VI") == "H"))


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
    cves = _cve_list(d)
    if cves:
        if len(cves) > C.MAX_CVES_IN_LABEL:
            shown = cves[:C.MAX_CVES_IN_LABEL]
            return ", ".join(shown) + f", +{len(cves) - len(shown)} more"
        return ", ".join(cves)
    return d.get("qid") or d.get("QID") or d.get("title") or d.get("TITLE")


# ---------------------------------------------------------------------------
# Detection status / type / rollups
# ---------------------------------------------------------------------------

def detection_active(d):
    """False for Fixed/Ignored/Disabled detections and Info-gathered ones."""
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
    """[(port, proto, service_name, product)] or None if unknown."""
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
        out.append((port,
                    str(p.get("protocol") or "tcp").lower(),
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
    return CATEGORY_SERVICES.get(_norm(d.get("CATEGORY")))


def _port_matches(spec, p, proto, svc_name, product):
    if spec.proto and proto != spec.proto:
        return False
    if not (p in spec.ports or any(n in svc_name for n in spec.names)):
        return False
    # If the scanner identified the product on this port and it is not the
    # one the QID is about, this is a different server (IIS is not Tomcat).
    if spec.hint and product and spec.hint not in product:
        return False
    return True


def network_exposure(d, open_ports):
    """Returns (reachable True/False/None, reason, port_text)."""
    if requires_user_interaction(d) or _norm(d.get("CATEGORY")) in CLIENT_SIDE_CATEGORIES:
        return C.CLIENT_SIDE_IS_REACHABLE, "client-side (user interaction)", None
    port = _to_int(d.get("PORT"))
    if port:
        proto = str(d.get("PROTOCOL") or "tcp").lower()
        return True, "found by scanner on a port", f"{port}/{proto}"
    spec = service_spec(d)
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
    """An internet entry must be unauthenticated and not a rollup's weak signal."""
    if pr_of(m) not in (None, "N"):
        return False
    if is_rollup(d) and not C.ROLLUP_ALLOWS_ENTRY:
        return False
    return True


# ---------------------------------------------------------------------------
# Scoring and cost
# ---------------------------------------------------------------------------

def detection_score(d):
    for key in _CVSS_SCORE_FIELDS:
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
    """TYPE weight, rollup discount, and (legacy model only) maturity bonus."""
    score *= detection_weight(d)
    if is_rollup(d):
        score *= C.ROLLUP_SCORE_FACTOR
    if C.COST_MODEL == "cvss_legacy" and has_exploit_maturity(d):
        score += C.EXPLOIT_MATURITY_BONUS
    return min(10.0, max(0.0, score))


def step_probability(d, score):
    """Rough probability that an attacker succeeds with this one step."""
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


def step_cost(d, score, m=None):
    """Cost of one exploitation step. likelihood: -ln(p). legacy: 10 - score."""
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
    p = min(0.99, max(1e-4, p))
    return max(C.MIN_EXPLOIT_COST, -math.log(p))


# ---------------------------------------------------------------------------
# Post-compromise classification
# ---------------------------------------------------------------------------

def privesc_source(d):
    """Why this detection counts as local privilege escalation, or None."""
    if _qid(d) in DATASET_PRIVESC_QIDS:
        return "seed QID"
    if any(t in PRIVESC_TAGS for t in _cti_labels(d.get("cti"))):
        return "threat-intel tag"
    m = metrics_of(d)
    if (m.get("AV") == "L" and pr_of(m) == "L" and m.get("UI") != "R" and impact_high(m)):
        return "vector (AV:L PR:L high C+I)"
    title = _title(d)
    if any(k in title for k in PRIVESC_TITLE_KEYWORDS):
        return "title keyword"
    return None


def credential_signal(d):
    """0 none, 1 tag-only (noisy), 2 QID/keyword (strong)."""
    title = _title(d)
    if _qid(d) in DATASET_CRED_QIDS or any(k in title for k in CRED_TITLE_KEYWORDS):
        return 2
    if any(t in CRED_TAGS for t in _cti_labels(d.get("cti"))):
        return 1
    return 0


def lands_as_admin(d, m):
    """Remote code execution that typically yields SYSTEM/root directly."""
    if _qid(d) in DIRECT_ADMIN_QIDS:
        return True
    if not (pr_of(m) in (None, "N") and m.get("UI") in (None, "N") and impact_high(m)):
        return False
    if _norm(d.get("CATEGORY")) in SYSTEM_LEVEL_CATEGORIES:
        return True
    title = _title(d)
    return "remote code execution" in title and bool(SYSTEM_LEVEL_TITLE_RE.search(title))


def privesc_capability(asset):
    """(cost, score, label, source) of the cheapest local privesc finding, or None."""
    best = None
    for d in active_detections(asset):
        src = privesc_source(d)
        if not src:
            continue
        score = adjust_score(d, detection_score(d) or 0.0)
        cand = (step_cost(d, score), score, _detection_label(d), src)
        if best is None or (cand[0], str(cand[2])) < (best[0], str(best[2])):
            best = cand
    return best


def credential_capability(asset):
    """(score, label) of the strongest credential-exposure finding, or None."""
    best_rank, best = (-1, -1.0), None
    for d in active_detections(asset):
        sig = credential_signal(d)
        if not sig:
            continue
        s = detection_score(d) or 0.0
        if (sig, s) > best_rank:
            best_rank, best = (sig, s), (s, _detection_label(d))
    return best


def has_admin_port(asset):
    ports = open_ports_of(asset)
    return bool(ports) and any(p in ADMIN_PORTS for p, *_ in ports)


# ---------------------------------------------------------------------------
# Per-asset exposure
# ---------------------------------------------------------------------------

def evaluate_asset(asset):
    """Cheapest usable finding per (move, landing privilege) slot.

    Each slot is None or (cost, score, label). Slots:
      lat_user / lat_admin     attacker already on the segment
      entry_user / entry_admin attacker on the internet
    """
    global _warned_no_severity_fields
    dets = active_detections(asset)
    internal = open_ports_of(asset)
    ext_field = C.EXTERNAL_PORTS_FIELD
    has_ext_ports = bool(ext_field) and ext_field in asset
    entry_ports = open_ports_of(asset, ext_field) if has_ext_ports else internal

    slots = {"lat_user": None, "lat_admin": None, "entry_user": None, "entry_admin": None}

    def offer(slot, cost, score, label):
        cur = slots[slot]
        if cur is None or (cost, -score, str(label)) < (cur[0], -cur[1], str(cur[2])):
            slots[slot] = (cost, score, label)

    saw_score, n_lateral, color_score = False, 0, 0.0
    for d in dets:
        av, m = attack_vector(d), metrics_of(d)
        reach_l, _reason, port_text = network_exposure(d, internal)
        reach_e = network_exposure(d, entry_ports)[0] if has_ext_ports else reach_l
        lateral_ok = allows_lateral(av, reach_l)
        entry_ok = allows_entry(av, reach_e) and entry_auth_ok(d, m)
        if lateral_ok:
            n_lateral += 1
        raw = detection_score(d)
        if raw is None:
            continue
        saw_score = True
        if not (lateral_ok or entry_ok):
            continue
        score = adjust_score(d, raw)
        cost = step_cost(d, score, m)
        label = _detection_label(d)
        if label is not None and port_text:
            label = f"{label} @{port_text}"
        admin = lands_as_admin(d, m)
        if lateral_ok and score >= C.EXPLOITABLE_SCORE_THRESHOLD:
            offer("lat_admin" if admin else "lat_user", cost, score, label)
            color_score = max(color_score, score)
        if entry_ok:
            offer("entry_admin" if admin else "entry_user", cost, score, label)

    if not saw_score and dets:
        if not _warned_no_severity_fields:
            print("WARNING: no recognized CVSS/severity field found on any detection -- "
                  "falling back to a count-based proxy score. Check the field lists "
                  "against your JSON schema (see schema_report).")
            _warned_no_severity_fields = True
        if n_lateral:
            score = min(10.0, n_lateral * 1.5)
            if score >= C.EXPLOITABLE_SCORE_THRESHOLD:
                offer("lat_user", step_cost(None, score, {}), score,
                      f"{n_lateral} unscored detection(s)")
                color_score = score

    return SimpleNamespace(
        slots=slots, color_score=color_score, n_detections=len(dets),
        entry_from_internal_only=not has_ext_ports,
    )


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
    """[(kind, value, scope, is_heuristic, is_vm)], or None if the asset must
    stay unplaced (placeholder subnet). kind: 'net' | 'gw' | 'net24'."""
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
    """Fold gateway addresses that lie inside a known CIDR (same scope) into
    that CIDR's segment, so one network gets one ID.

    Returns {asset_key: [(seg_id, label, is_heuristic, is_vm)]}."""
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


def load_routes(path, segment_nodes):
    """[(from_seg, to_seg, ports)] from the reachability file."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    routes = data.get("routes", []) if isinstance(data, dict) else data

    def match(name, scope):
        hits = []
        for sid in segment_nodes:
            s_scope, s_val = _seg_parts(sid)
            if sid == name or s_val == name:
                if not scope or s_scope == scope:
                    hits.append(sid)
        return hits

    out, unmatched = [], 0
    for r in routes:
        src, dst = match(str(r.get("from")), r.get("scope")), match(str(r.get("to")), r.get("scope"))
        if not src or not dst:
            unmatched += 1
            continue
        ports = r.get("ports")
        for a in src:
            for b in dst:
                if a == b:
                    continue
                out.append((a, b, ports))
                if r.get("bidirectional", True):
                    out.append((b, a, ports))
    print(f"Loaded {len(out)} directed route(s) from {path}"
          + (f" ({unmatched} rule(s) matched no segment)" if unmatched else ""))
    return out


def load_identity(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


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


def admin_of(key):
    return key + ADMIN_SUFFIX


def is_admin_id(node):
    return isinstance(node, str) and node.endswith(ADMIN_SUFFIX)


def base_of(admin_id):
    return admin_id[:-len(ADMIN_SUFFIX)]


def severity_color(score, max_score=10.0):
    if score <= 0 or max_score <= 0:
        return "#ffffff"
    ratio = min(1.0, score / max_score)
    channel = max(0, min(255, round(255 - ratio * 163)))
    hexval = f"{channel:02x}"
    return f"#ff{hexval}{hexval}"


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
    edges = set()
    stack, visited = [target], {target}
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
    """Which candidate field names actually occur? Guessed names that never
    match silently do nothing, so make that visible."""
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
    for group, fields in (("score", _CVSS_SCORE_FIELDS + _QID_SEVERITY_FIELDS + _QDS_FIELDS),
                          ("vector", _VECTOR_FIELDS), ("epss", _EPSS_FIELDS),
                          ("exploit maturity", _EXPLOIT_MATURITY_FIELDS + ("cti",)),
                          ("type/status", ("TYPE", "type", "detectionType", "STATUS", "status"))):
        present = [f"{f}={seen[f]}" for f in fields if seen[f]]
        absent = [f for f in fields if not seen[f]]
        print(f"  {group:17s} present: {', '.join(present) or 'NONE'}")
        if absent:
            print(f"  {'':17s} never seen: {', '.join(absent)}")
    if total and not any(seen[f] for f in _CVSS_SCORE_FIELDS + _QID_SEVERITY_FIELDS + _QDS_FIELDS):
        print("  WARNING: no score field matched; scores will fall back to a count proxy.")


def print_exposure_report(assets):
    reasons, unknown_qids = Counter(), Counter()
    for a in assets:
        open_ports = open_ports_of(a)
        for d in active_detections(a):
            if attack_vector(d) not in C.LATERAL_VECTORS:
                continue
            reachable, reason, _p = network_exposure(d, open_ports)
            reasons[(reason, reachable)] += 1
            if reason == "service unknown":
                unknown_qids[(_qid(d), d.get("CATEGORY") or "?")] += 1
    if not C.REQUIRE_LISTENING_SERVICE:
        print("Listening-service check is OFF (REQUIRE_LISTENING_SERVICE = False)")
    total = sum(reasons.values())
    print("AV:N/AV:A detections by service exposure:")
    for (reason, reachable), n in sorted(reasons.items(), key=lambda e: -e[1]):
        verdict = {True: "reachable", False: "NOT reachable", None: "unknown"}[reachable]
        print(f"    {n:6d}  {reason}  -> {verdict}")
    unknown = sum(n for (_r, rc), n in reasons.items() if rc is None)
    if total and unknown / total > 0.3:
        print(f"  WARNING: {unknown / total:.0%} of network detections have unknown exposure; "
              f"entry points and paths mostly reflect the defaults, not the environment.")
    if unknown_qids:
        print(f"  QIDs with unknown service (top {C.MAX_EXPOSURE_EXAMPLES}; add to "
              f"--service-overrides):")
        for (qid, cat), n in unknown_qids.most_common(C.MAX_EXPOSURE_EXAMPLES):
            print(f"    QID {qid} [{cat}] x{n}")


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def analyze(assets, verbose=True, routes_path=None, identity=None):
    """Builds the model and runs Dijkstra. Returns a SimpleNamespace with
    everything the DOT writer and the sensitivity mode need."""
    log = print if verbose else (lambda *a, **k: None)
    routes_path = routes_path if routes_path is not None else C.REACHABILITY_PATH
    identity = identity or {}

    keys = [asset_identity(a, i) for i, a in enumerate(assets)]
    ip_of = {k: a.get("ip") for k, a in zip(keys, assets)}
    acs_scores = {k: (_to_float(a.get("acs")) or 0) for k, a in zip(keys, assets)}
    external_attack = {k: bool(a.get(C.EXTERNAL_FLAG_FIELD)) for k, a in zip(keys, assets)}
    expo = {k: evaluate_asset(a) for k, a in zip(keys, assets)}
    admin_port = {k: has_admin_port(a) for k, a in zip(keys, assets)}
    ident_of = {k: identity.get(k) or identity.get(str(ip_of[k])) for k in keys}

    ip_key_counts = Counter(ip_of[k] for k in keys)
    dup_ip_seen = {}

    def display_label(key):
        ip = ip_of[key]
        if ip_key_counts[ip] <= 1:
            return ip
        n = dup_ip_seen.get(ip, 0)
        dup_ip_seen[ip] = n + 1
        return f"{ip} [{chr(ord('a') + n) if n < 26 else n}]"

    # ---- segment placement -------------------------------------------------
    claims = {k: raw_segment_claims(a) for k, a in zip(keys, assets)}
    if not any(segment_scope(a) for a in assets):
        gw_seen = Counter(v for cl in claims.values() for kind, v, *_ in (cl or ())
                          if kind == "gw")
        if any(n > 1 for n in gw_seen.values()) and verbose:
            log("NOTE: no scope field (site/subscription/vnet) found on any asset. If your "
                "estate reuses private ranges across sites, unrelated networks will merge "
                "into one segment. Set C.SCOPE_FIELDS or add a 'segmentScope' field.")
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

    # ---- role sets ---------------------------------------------------------
    all_high_value = {k for k, v in acs_scores.items() if v >= C.HIGH_VALUE_ACS_THRESHOLD}
    all_ext = ({k for k, v in external_attack.items() if v}
               if C.REQUIRE_EXTERNAL_ATTACK else set(keys))
    has_entry = {k for k in keys
                 if expo[k].slots["entry_user"] or expo[k].slots["entry_admin"]}
    all_entry = all_ext & has_entry
    high_value = all_high_value & placed
    ext_attack_set = all_entry & placed
    dropped_no_vector = (all_ext & placed) - ext_attack_set
    exploitable_network = {k for k in placed
                           if expo[k].slots["lat_user"] or expo[k].slots["lat_admin"]}

    log(f"Segment placement: {len(segment_nodes)} segments, {n_heur} via /24 heuristic, "
        f"{n_unplaced} unplaced, {n_multihomed} multi-homed")
    log(f"High-value targets (ACS >= {C.HIGH_VALUE_ACS_THRESHOLD}): {len(high_value)}")
    internal_only = [k for k in ext_attack_set if expo[k].entry_from_internal_only]
    log(f"Externally-reachable entry points: {len(ext_attack_set)} "
        f"({len(internal_only)} rest on internal-scan ports only; "
        f"'{C.EXTERNAL_FLAG_FIELD}' decides the top of the graph -- confirm what it means)")
    if dropped_no_vector:
        log(f"Flagged external but no reachable unauthenticated AV:N detection: "
            f"{len(dropped_no_vector)}")
    dropped = (all_entry | all_high_value) - placed
    if dropped:
        log(f"WARNING: {len(dropped)} entry/high-value host(s) could not be placed on any segment.")
    log(f"Exploitable-network hosts (score >= {C.EXPLOITABLE_SCORE_THRESHOLD}): "
        f"{len(exploitable_network)}")

    # components (for DOT clustering)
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

    segs_of = defaultdict(set)
    for host_key, seg_id in host_edges:
        segs_of[host_key].add(seg_id)

    admin_nodes = set()
    entry_edges = []     # (host, node, cost, label)
    attack_edges = []    # (seg, node, cost, label, score)
    privesc_edges = []   # (user, admin, cost, label)
    cred_edges = []      # (admin, target, cost, label, verified)
    route_edges = []     # (seg_a, seg_b, cost, label)
    assumed_edges = []   # (u, v, cost)

    for k in sorted(ext_attack_set):
        s = expo[k].slots
        if s["entry_user"]:
            cost, _sc, lbl = s["entry_user"]
            add_edge(SOURCE, k, cost)
            entry_edges.append((k, k, cost, lbl))
        if s["entry_admin"]:
            cost, _sc, lbl = s["entry_admin"]
            admin_nodes.add(admin_of(k))
            add_edge(SOURCE, admin_of(k), cost)
            entry_edges.append((k, admin_of(k), cost, lbl))

    for host_key, seg_id in host_edges:
        add_edge(host_key, seg_id, C.SEGMENT_HOP_COST)
        if host_key in exploitable_network:
            s = expo[host_key].slots
            if s["lat_user"]:
                cost, sc, lbl = s["lat_user"]
                add_edge(seg_id, host_key, cost)
                attack_edges.append((seg_id, host_key, cost, lbl, sc))
            if s["lat_admin"]:
                cost, sc, lbl = s["lat_admin"]
                admin_nodes.add(admin_of(host_key))
                add_edge(seg_id, admin_of(host_key), cost)
                attack_edges.append((seg_id, admin_of(host_key), cost, lbl, sc))

    # routing between segments
    have_routing = False
    if routes_path:
        for a, b, ports in load_routes(routes_path, segment_nodes) if verbose else \
                load_routes_quiet(routes_path, segment_nodes):
            add_edge(a, b, C.ROUTED_HOP_COST)
            lbl = "routed" + (f" ports {','.join(map(str, ports))}" if ports else "")
            route_edges.append((a, b, C.ROUTED_HOP_COST, lbl))
            have_routing = True
    route_targets = defaultdict(set)
    for a, b, _c, _l in route_edges:
        route_targets[a].add(b)
    if C.ASSUME_ROUTED_SEGMENTS:
        have_routing = True
        half = C.ROUTED_ASSUMED_HOP_COST / 2.0
        for seg_id in segment_nodes:
            add_edge(seg_id, ROUTED_CORE, half)
            add_edge(ROUTED_CORE, seg_id, half)
            assumed_edges.append((seg_id, ROUTED_CORE, half))
            assumed_edges.append((ROUTED_CORE, seg_id, half))

    # post-compromise layer
    priv_info = {}
    if C.ENABLE_POST_COMPROMISE:
        src_counts = Counter()
        for k, a in zip(keys, assets):
            if k not in placed:
                continue
            cap = privesc_capability(a)
            if cap is not None:
                cost, _sc, lbl, src = cap
                src_counts[src] += 1
                priv_info[k] = cap
                admin_nodes.add(admin_of(k))
                add_edge(k, admin_of(k), cost)
                privesc_edges.append((k, admin_of(k), cost, lbl or "privesc"))
            elif C.ASSUME_PRIVESC_WITHOUT_FINDING and (k in exploitable_network or k in ext_attack_set):
                admin_nodes.add(admin_of(k))
                add_edge(k, admin_of(k), C.LOCAL_PRIVESC_MISSING_COST)
                privesc_edges.append((k, admin_of(k), C.LOCAL_PRIVESC_MISSING_COST,
                                      "assumed privesc (no finding)"))
        if src_counts:
            log("Local privesc findings by source: "
                + ", ".join(f"{s}={n}" for s, n in src_counts.most_common()))

        creds = {k: credential_capability(a) for k, a in zip(keys, assets) if k in placed}
        placed_list = sorted(placed)
        for h in placed_list:
            if creds.get(h) is None or admin_of(h) not in admin_nodes:
                continue
            for m in placed_list:
                if m == h or not admin_port.get(m):
                    continue
                same_seg = bool(segs_of[h] & segs_of[m])
                routed = any(t in route_targets[s] for s in segs_of[h] for t in segs_of[m])
                if not (same_seg or routed or C.ASSUME_ROUTED_SEGMENTS):
                    continue
                ih, im = ident_of.get(h), ident_of.get(m)
                verdict = None
                if ih is not None and im is not None:
                    if im.get("laps"):
                        verdict = False
                    else:
                        gh, gm = set(ih.get("admin_groups", ())), set(im.get("admin_groups", ()))
                        verdict = bool(gh & gm) if gh and gm else None
                if verdict is False:
                    continue
                if verdict is None and not C.CRED_REUSE_UNVERIFIED_ALLOWED:
                    continue
                cost = C.CRED_REUSE_COST_VERIFIED if verdict else C.CRED_REUSE_COST_UNVERIFIED
                lbl = f"{creds[h][1] or 'creds'} -> admin port" + ("" if verdict else " (unverified)")
                add_edge(admin_of(h), m, cost)
                cred_edges.append((admin_of(h), m, cost, lbl, bool(verdict)))

    for a_id in sorted(admin_nodes):
        node_labels[a_id] = node_labels[base_of(a_id)] + " [admin]"
        add_edge(a_id, base_of(a_id), 0.0)   # admin implies a foothold on the host

    dist, preds = dijkstra(adj, SOURCE)

    def best_target_node(hv):
        cands = []
        if not C.ADMIN_IS_HIGH_VALUE_LEVEL and hv in dist:
            cands.append((dist[hv], hv))
        if admin_of(hv) in dist:
            cands.append((dist[admin_of(hv)], admin_of(hv)))
        return min(cands) if cands else (None, None)

    target_node = {hv: best_target_node(hv)[1] for hv in high_value}
    path_edges_to_highlight = set()
    target_reports = []
    for hv in sorted(high_value, key=lambda k: (dist.get(target_node[k], float("inf"))
                                                if target_node[k] else float("inf"),
                                                node_labels[k])):
        tnode = target_node[hv]
        if tnode is None:
            target_reports.append((hv, None, 0, []))
            continue
        path_edges_to_highlight |= shortest_path_edges(preds, tnode)
        n_paths = count_shortest_paths(preds, SOURCE, tnode)
        paths = enumerate_shortest_paths(preds, SOURCE, tnode, C.MAX_PATHS_PRINTED)
        target_reports.append((hv, dist[tnode], n_paths, paths))

    def path_value(target_key, cost):
        if cost is None:
            return None
        return acs_scores.get(target_key, 0) / max(cost, C.PATH_COST_EPS)

    target_value = {hv: path_value(hv, cost) for hv, cost, _n, _p in target_reports}

    def hop_name(p):
        if p == SOURCE:
            return "INTERNET"
        if p == ROUTED_CORE:
            return "ROUTED-CORE (assumed)"
        return node_labels.get(p, segment_nodes.get(p, (p,))[0])

    if verbose:
        model = ("legacy: 10 - score" if C.COST_MODEL == "cvss_legacy"
                 else "likelihood: -ln(p), p from EPSS/KEV/maturity/score prior")
        print(f"\n--- Shortest attack paths to high-value targets (step cost = {model}; "
              f"{C.SEGMENT_HOP_COST} per segment hop; path value = ACS / cost) ---")
        if not have_routing:
            print("NOTE: no routing/ACL data and ASSUME_ROUTED_SEGMENTS is off. Segments are "
                  "treated as isolated islands joined only by multi-homed hosts.")
        for hv, cost, n_paths, paths in target_reports:
            label = node_labels[hv]
            if cost is None:
                print(f"  {label}: NO PATH IN MODEL"
                      + ("" if have_routing else
                         " (no pivot in the data -- NOT proof the target is unreachable)"))
                continue
            plural = "s" if n_paths != 1 else ""
            print(f"  {label}: cost={cost:.2f}  ACS={acs_scores.get(hv, 0):g}  "
                  f"path value={target_value[hv]:.2f}  ({n_paths} equal-cost shortest path{plural})")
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
        exploitable_network=exploitable_network, admin_nodes=admin_nodes,
        entry_edges=entry_edges, attack_edges=attack_edges, privesc_edges=privesc_edges,
        cred_edges=cred_edges, route_edges=route_edges, assumed_edges=assumed_edges,
        dist=dist, preds=preds, target_reports=target_reports, target_value=target_value,
        path_edges_to_highlight=path_edges_to_highlight, have_routing=have_routing,
        hop_name=hop_name,
    )


def load_routes_quiet(path, segment_nodes):
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        return load_routes(path, segment_nodes)


# ---------------------------------------------------------------------------
# DOT output
# ---------------------------------------------------------------------------

def write_dot(R, output_path):
    node_labels, segment_nodes = R.node_labels, R.segment_nodes
    expo, uf = R.expo, R.uf
    hl_edges = R.path_edges_to_highlight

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

    def admin_node_line(a_id, indent="  "):
        label = f"{escape_label(node_labels[a_id])}\\nADMIN / SYSTEM"
        attrs = [f'label="{label}"', 'shape=octagon', 'style="filled"',
                 'fillcolor="#f4cccc"', 'color="firebrick"', 'penwidth=2']
        return f'{indent}"{a_id}" [{", ".join(attrs)}];'

    def segment_node_line(seg_id, indent="  "):
        label, is_heur, _vm = segment_nodes[seg_id]
        attrs = [f'label="{escape_label(label)}"', "shape=box", 'style="filled"',
                 f'fillcolor="{HEURISTIC_FILL if is_heur else GATEWAY_FILL}"']
        if uf.find(seg_id) in R.noise_roots:
            attrs += ['color="gray70"', 'fontsize=8']
        return f'{indent}"{seg_id}" [{", ".join(attrs)}];'

    def component_title(members):
        seg_ids = sorted(members["segments"])
        if not seg_ids:
            return "no shared segment on record"
        labels = [segment_nodes[s][0] for s in seg_ids]
        shown = labels[:C.MAX_SEGMENT_LABELS_IN_TITLE]
        text = ", ".join(shown)
        if len(labels) > len(shown):
            text += f", +{len(labels) - len(shown)} more"
        return text

    def emit_host(key, indent):
        lines.append(host_node_line(key, indent))
        a_id = admin_of(key)
        if a_id in R.admin_nodes:
            lines.append(admin_node_line(a_id, indent))

    cluster_i = 0
    for root in sorted(R.structured_roots, key=lambda r: (-max(
            (R.acs_scores.get(h, 0) for h in R.component_members[r]["hosts"]), default=0), str(r))):
        members = R.component_members[root]
        has_hv = any(h in R.high_value for h in members["hosts"])
        cluster_i += 1
        kind = "Subnet" if any(segment_nodes[s][2] for s in members["segments"]) else "Component"
        title = f"{kind} {cluster_i}: {component_title(members)}" + \
                ("  [HIGH-VALUE TARGET INSIDE]" if has_hv else "")
        lines += [f"  subgraph cluster_{cluster_i} {{", f'    label="{escape_label(title)}";',
                  "    fontsize=12;", f'    color="{"gold" if has_hv else "black"}";']
        for key in sorted(members["hosts"], key=lambda k: node_labels[k]):
            emit_host(key, "    ")
        for seg_id in sorted(members["segments"]):
            lines.append(segment_node_line(seg_id, "    "))
        lines += ["  }", ""]

    for root in sorted(R.noise_roots):
        members = R.component_members[root]
        for key in sorted(members["hosts"], key=lambda k: node_labels[k]):
            emit_host(key, "  ")
        for seg_id in sorted(members["segments"]):
            lines.append(segment_node_line(seg_id))

    # Assumed-routing core node only if a highlighted path uses it.
    if any(ROUTED_CORE in e for e in hl_edges):
        lines.append(f'  "{ROUTED_CORE}" [label="assumed routing", shape=box, style=dashed];')

    lines += ["", "  // -- entry edges --"]
    for host, node, cost, lbl in sorted(R.entry_edges, key=lambda e: (node_labels[e[0]], e[1])):
        hl = (SOURCE, node) in hl_edges
        attrs = ['color="orange"', 'penwidth=4'] if hl else ['color="green"', 'style=bold']
        attrs.append(f'label="{escape_label(lbl)}\\ncost {cost:.2f}"')
        lines.append(f'  "{SOURCE}" -> "{node}" [{", ".join(attrs)}];')

    lines += ["", "  // -- membership edges --"]
    for host_key, seg_id in sorted(R.host_edges, key=lambda e: (node_labels[e[0]], e[1])):
        color = "gray85" if uf.find(host_key) in R.noise_roots else "gray50"
        lines.append(f'  "{host_key}" -> "{seg_id}" [color="{color}", penwidth=1, dir=none, style=dashed];')

    lines += ["", "  // -- bridge edges (multi-homed host) --"]
    host_to_segs = defaultdict(list)
    for host_key, seg_id in R.host_edges:
        host_to_segs[host_key].append(seg_id)
    seen_pairs = set()
    for host_key, segs in sorted(host_to_segs.items(), key=lambda e: node_labels[e[0]]):
        for a, b in itertools.combinations(sorted(set(segs)), 2):
            if (a, b) in seen_pairs:
                continue
            seen_pairs.add((a, b))
            lines.append(f'  "{a}" -> "{b}" [dir=both, color="purple", style=dotted, penwidth=2, '
                         f'label="via {escape_label(node_labels[host_key])}"];')

    lines += ["", "  // -- routed edges (from --reachability; assumed routing only when on a path) --"]
    for a, b, cost, lbl in sorted(R.route_edges):
        hl = (a, b) in hl_edges
        color = "orange" if hl else "steelblue"
        lines.append(f'  "{a}" -> "{b}" [label="{escape_label(lbl)}", color="{color}", '
                     f'penwidth={4 if hl else 1.5}, style=dotted];')
    for u, v, cost in R.assumed_edges:
        if (u, v) in hl_edges:
            lines.append(f'  "{u}" -> "{v}" [label="assumed routing", color="orange", '
                         f'penwidth=4, style=dotted];')

    lines += ["", "  // -- attack edges (segment -> host via a reachable AV:N/AV:A detection) --"]
    for seg_id, node, cost, lbl, score in sorted(
            R.attack_edges, key=lambda e: (node_labels[e[1]], e[0])):
        hl = (seg_id, node) in hl_edges
        pen = 2 + score / 3.0
        if is_admin_id(node):
            lbl = f"RCE as admin: {lbl}"
        attrs = [f'label="{escape_label(lbl)}\\ncost {cost:.2f}"',
                 f'color="{"orange" if hl else "red"}"', f'penwidth={pen + (2 if hl else 0):.2f}']
        lines.append(f'  "{seg_id}" -> "{node}" [{", ".join(attrs)}];')

    if C.ENABLE_POST_COMPROMISE:
        lines += ["", "  // -- privilege-escalation edges --"]
        for u, a_id, cost, lbl in sorted(R.privesc_edges, key=lambda e: node_labels[e[0]]):
            hl = (u, a_id) in hl_edges
            lines.append(f'  "{u}" -> "{a_id}" [label="privesc: {escape_label(lbl)}\\ncost {cost:.2f}", '
                         f'color="{"orange" if hl else "firebrick"}", penwidth={4 if hl else 2}, style=bold];')
        lines += ["", "  // -- credential-reuse edges --"]
        for a_id, m, cost, lbl, verified in sorted(
                R.cred_edges, key=lambda e: (node_labels[e[0]], node_labels[e[1]])):
            hl = (a_id, m) in hl_edges
            color = "orange" if hl else ("darkviolet" if verified else "mediumpurple")
            lines.append(f'  "{a_id}" -> "{m}" [label="{escape_label(lbl)}\\ncost {cost:.2f}", '
                         f'color="{color}", penwidth={4 if hl else 2}, '
                         f'style={"dashed" if verified else "dotted"}];')
        lines += ["", "  // -- admin implies foothold --"]
        for a_id in sorted(R.admin_nodes):
            hl = (a_id, base_of(a_id)) in hl_edges
            lines.append(f'  "{a_id}" -> "{base_of(a_id)}" [style=dotted, arrowhead=none, '
                         f'color="{"orange" if hl else "gray60"}"];')

    lines += [
        "", "  subgraph cluster_legend {",
        '    label="Legend"; fontsize=12; color="black"; style=dashed;',
        '    legend_internet [label="INTERNET", shape=doubleoctagon, style=filled, fillcolor="#333333", fontcolor=white];',
        '    legend_entry [label="Entry-point host\\n(externalAttack + unauthenticated AV:N)", style=filled, fillcolor="#ffffff", color="green", penwidth=2];',
        '    legend_hv [label="High-value target\\n(path value = ACS / cost)", style="filled,bold", fillcolor="#ffffff", color="gold", penwidth=4, peripheries=2];',
        f'    legend_seg [label="Segment / subnet", shape=box, style=filled, fillcolor="{GATEWAY_FILL}"];',
        f'    legend_bridge [label="Multi-homed bridge", shape=box, style=filled, fillcolor="{GATEWAY_FILL}"];',
        '    legend_route [label="Routed segment\\n(from --reachability)", shape=box, style=filled, fillcolor="' + GATEWAY_FILL + '"];',
        '    legend_admin [label="Admin/SYSTEM state", shape=octagon, style=filled, fillcolor="#f4cccc", color="firebrick", penwidth=2];',
        '    legend_user [label="Host (user foothold)"];',
        '    legend_internet -> legend_entry [label="exploit (service listening)", color="green"];',
        '    legend_entry -> legend_seg [label="on same wire", dir=none, style=dashed, color="gray50"];',
        '    legend_seg -> legend_hv [label="exploit AV:N/AV:A (orange = shortest path)", color="red"];',
        '    legend_seg -> legend_bridge [label="via multi-homed host", dir=both, color="purple", style=dotted];',
        '    legend_seg -> legend_route [label="routed / ACL allowed", color="steelblue", style=dotted];',
        '    legend_user -> legend_admin [label="privesc (local vuln)", color="firebrick", style=bold];',
        '    legend_admin -> legend_hv [label="credential reuse\\n(dashed = verified, dotted = unverified)", color="darkviolet", style=dashed];',
        "  }", "}",
    ]
    with open(output_path, "w", encoding="utf-8") as w:
        w.write("\n".join(lines) + "\n")
    print(f"\nNodes: {len(node_labels)} hosts/admin nodes + {len(segment_nodes)} segments + 1 INTERNET")
    print(f"Output: {output_path}")


# ---------------------------------------------------------------------------
# Sensitivity analysis
# ---------------------------------------------------------------------------

_BOOL_PARAMS = (
    "REQUIRE_LISTENING_SERVICE", "UNKNOWN_SERVICE_IS_REACHABLE_LATERAL",
    "UNKNOWN_SERVICE_IS_REACHABLE_ENTRY", "CLIENT_SIDE_IS_REACHABLE",
    "EMPTY_PORT_LIST_MEANS_CLOSED", "ENABLE_POST_COMPROMISE",
    "CRED_REUSE_UNVERIFIED_ALLOWED", "ASSUME_ROUTED_SEGMENTS",
    "ASSUME_PRIVESC_WITHOUT_FINDING", "ROLLUP_ALLOWS_ENTRY", "REQUIRE_EXTERNAL_ATTACK",
)
_SCALE_PARAMS = (
    "SEGMENT_HOP_COST", "ROUTED_HOP_COST", "ROUTED_ASSUMED_HOP_COST",
    "CRED_REUSE_COST_VERIFIED", "CRED_REUSE_COST_UNVERIFIED", "LOCAL_PRIVESC_MISSING_COST",
    "MIN_EXPLOIT_COST", "EXPLOITABLE_SCORE_THRESHOLD", "P_FLOOR", "P_CEIL",
    "P_PUBLIC_EXPLOIT", "P_KEV", "AC_HIGH_FACTOR", "PR_LOW_FACTOR", "PR_HIGH_FACTOR",
)


def _signature(R):
    """{target label: first shortest path as labels, or None}."""
    sig = {}
    for hv, cost, _n, paths in R.target_reports:
        sig[R.node_labels[hv]] = (tuple(R.hop_name(p) for p in paths[0]) if paths else None)
    return sig


def run_sensitivity(assets, routes_path=None, identity=None):
    base = _signature(analyze(assets, verbose=False, routes_path=routes_path, identity=identity))
    n = len(base)
    print(f"\n--- Sensitivity analysis over {n} high-value target(s) ---")
    if not n:
        print("  no high-value targets; nothing to compare")
        return
    scenarios = [("COST_MODEL", "cvss_legacy" if C.COST_MODEL == "likelihood" else "likelihood")]
    scenarios += [(p, not getattr(C, p)) for p in _BOOL_PARAMS]
    for p in _SCALE_PARAMS:
        scenarios += [(p, getattr(C, p) * 0.5), (p, getattr(C, p) * 2.0)]
    rows = []
    for name, value in scenarios:
        old = getattr(C, name)
        setattr(C, name, value)
        try:
            sig = _signature(analyze(assets, verbose=False, routes_path=routes_path,
                                     identity=identity))
        finally:
            setattr(C, name, old)
        changed = sum(1 for t in base if sig.get(t) != base[t])
        flipped = sum(1 for t in base if (sig.get(t) is None) != (base[t] is None))
        rows.append((changed, flipped, name, value, old))
    for changed, flipped, name, value, old in sorted(rows, reverse=True):
        v = f"{value:g}" if isinstance(value, float) else str(value)
        o = f"{old:g}" if isinstance(old, float) else str(old)
        print(f"  {name:38s} {o:>12s} -> {v:<12s} path changed: {changed:3d}/{n}"
              f"   reachability flipped: {flipped:3d}")
    worst = max(r[0] for r in rows)
    print(f"  Worst case: {worst}/{n} target paths change. If this is large, the ranking "
          f"reflects the parameters, not the network.")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--input", default=C.INPUT_PATH)
    ap.add_argument("--output", default=C.OUTPUT_PATH)
    ap.add_argument("--reachability", help="segment reachability / routing JSON")
    ap.add_argument("--identity", help="identity data JSON (admin groups, LAPS)")
    ap.add_argument("--service-overrides", help="QID -> service JSON")
    ap.add_argument("--sensitivity", action="store_true", help="run sensitivity analysis")
    args = ap.parse_args(argv)

    C.INPUT_PATH, C.OUTPUT_PATH = args.input, args.output
    C.REACHABILITY_PATH = args.reachability
    if args.service_overrides:
        load_service_overrides(args.service_overrides)
    identity = load_identity(args.identity) if args.identity else {}

    with open(C.INPUT_PATH, encoding="utf-8") as f:
        raw_assets = json.load(f)
    assets = [a for a in raw_assets if not is_deleted(a)]
    print(f"Excluded {len(raw_assets) - len(assets)} asset(s) with vmNetwork state DELETED "
          f"({len(assets)} remaining)")

    n_all = n_inactive = 0
    av_counts = Counter()
    for a in assets:
        for d in a.get("detections") or []:
            if isinstance(d, dict):
                n_all += 1
                if not detection_active(d):
                    n_inactive += 1
                else:
                    av_counts[attack_vector(d) or "unknown"] += 1
    print(f"Dropped {n_inactive}/{n_all} detections by STATUS/TYPE (fixed/ignored/disabled/info)")
    print("Active detections by attack vector: " + ", ".join(
        f"AV:{v}={av_counts[v]}" for v in ("N", "A", "L", "P")) + f", no vector={av_counts['unknown']}")
    schema_report(assets)
    print_exposure_report(assets)

    R = analyze(assets, verbose=True, identity=identity)
    write_dot(R, C.OUTPUT_PATH)
    if args.sensitivity:
        run_sensitivity(assets, identity=identity)


if __name__ == "__main__":
    main()