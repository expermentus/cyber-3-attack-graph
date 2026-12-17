#!/usr/bin/env python3
"""
Network-layer attack graph over Qualys-style asset data.

Usage
-----
  python combined_graph_servers_13.py --style clean   --reachability json-files/reach.json --profile v55
  python combined_graph_servers_13.py --style default --reachability json-files/reach.json --profile v55

Scoring
-------
  exploitability score = CVSS temporal (0-10)
  step cost            = (10 / exploitability) ** 2
  host cost            = cheapest usable detection on the host
  path value           = ACS / total path cost * 10

Reachability file
-----------------
  {"routes": [{"from": "10.0.1.0/24", "to": "10.0.2.0/24",
               "bidirectional": true, "ports": [443], "scope": "siteA"}]}
"""

import argparse
import heapq
import ipaddress
import itertools
import json
import re
from collections import Counter, defaultdict, namedtuple
from types import SimpleNamespace

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

C = SimpleNamespace(
    INPUT_PATH="json-files/api-combined-network-assessment-servers-test-5.json",
    OUTPUT_PATH="api-attack-graph-servers-13-test.dot",

    HIGH_VALUE_ACS_THRESHOLD=4,
    EXPLOITABLE_SCORE_THRESHOLD=0.1,
    MAX_SEGMENT_LABELS_IN_TITLE=3,
    MAX_CVES_IN_LABEL=2,
    MAX_PATHS_PRINTED=5,
    PATH_COST_EPS=1e-9,

    # Entry gating
    EXTERNAL_FLAG_FIELD="externalAttack",
    EXTERNAL_PORTS_FIELD="externalPorts",
    ENTRY_VECTORS={"N"},
    LATERAL_VECTORS={"N", "A"},
    UNKNOWN_VECTOR_IS_REACHABLE=True,

    # Service confirmation (scales the score of steps whose service is not confirmed listening)
    CLIENT_SIDE_IS_REACHABLE=False,
    EMPTY_PORT_LIST_MEANS_CLOSED=False,
    UNCONFIRMED_SCORE_FACTOR=0.5,

    # Cost model
    MIN_SCORE_FOR_COST=0.1,            # floor so a 0 score does not divide by zero
    PATH_VALUE_SCALE=10.0,
    SEGMENT_HOP_COST=0.1,
    ROUTED_HOP_COST=0.1,

    # Network model
    SCOPE_FIELDS=("segmentScope", "site", "siteName", "location", "tenantId",
                  "subscriptionId", "vmNetwork.vnet", "vmNetwork.subscriptionId"),
    PLACEHOLDER_SUBNETS={"DEALLOCATED"},
    ALLOW_SLASH24_FALLBACK=True,
)

GATEWAY_FILL = "#87ceeb"
HEURISTIC_FILL = "#fff2cc"
SOURCE = "__INTERNET__"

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

# Sentinel for library/runtime bugs (not a network service, needs a consumer)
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
    # "local" is deliberately NOT mapped: its service is found by title keywords or
    # marked as a library bug.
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
TITLE_SERVICE_HINTS = (
    ("openssh", SSH), ("apache http", WEB), ("nginx", WEB), ("tomcat", WEB),
    ("iis", WEB), ("jboss", WEB), ("weblogic", WEB),
    ("samba", SMB), ("remote desktop", RDP), ("rdp", RDP),
    ("ms-sql", svc({1433}, ("ms-sql", "mssql"))),
    ("mysql", svc({3306}, ("mysql",))),
    ("postgresql", svc({5432}, ("postgres",))),
)
LIBRARY_TITLE_KEYWORDS = ("python", "openssl", "expat", "zlib", "libxml", "sqlite",
                          "glibc", "gnutls", "libcurl", "libpng", "libjpeg")
QID_SERVICE_OVERRIDES = {"90043": SMB, "90044": SMB, "90007": NOT_NETWORK}

# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

SCORE_FIELDS = ("CVSS_TEMPORAL", "CVSS3_TEMPORAL")
VECTOR_FIELDS = ("CVSS_VECTOR", "CVSS3_VECTOR", "cvssVector", "cvss3Vector",
                 "attackVector", "cvss3AttackVector")
AV_CODES = {"N", "A", "L", "P"}
AV_WORDS = {"NETWORK": "N", "ADJACENT_NETWORK": "A", "ADJACENT": "A",
            "LOCAL": "L", "PHYSICAL": "P"}

_warned_no_score_fields = False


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
    for key in VECTOR_FIELDS:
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


def attack_vector(d):
    for text in _vector_texts(d):
        av = _parse_metrics(text).get("AV")
        if av in AV_CODES:
            return av
        word = re.sub(r"[\s\-]+", "_", text)
        if word in AV_WORDS:
            return AV_WORDS[word]
    return None


def requires_user_interaction(d):
    for text in _vector_texts(d):
        ui = _parse_metrics(text).get("UI")
        if ui is not None:
            return ui in ("R", "P", "A")
    return None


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


def detections_of(asset):
    return [d for d in (asset.get("detections") or []) if isinstance(d, dict)]


# ---------------------------------------------------------------------------
# Service exposure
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
    t = _title(d)
    for kw, s in TITLE_SERVICE_HINTS:
        if kw in t:
            return s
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


def lateral_vector_ok(av):
    return C.UNKNOWN_VECTOR_IS_REACHABLE if av is None else av in C.LATERAL_VECTORS


# ---------------------------------------------------------------------------
# Scoring and cost
# ---------------------------------------------------------------------------

def detection_score(d):
    """Exploitability score = CVSS temporal (None when the detection has none)."""
    for key in SCORE_FIELDS:
        s = _to_float(d.get(key))
        if s is not None:
            return min(10.0, max(0.0, s))
    return None


def step_cost(score, conf=1.0):
    """(10 / exploitability) ** 2. conf < 1 scales the score down when the
    service is not confirmed listening."""
    eff = max(C.MIN_SCORE_FOR_COST, min(10.0, score * conf))
    return (10.0 / eff) ** 2


# ---------------------------------------------------------------------------
# Per-asset exposure
# ---------------------------------------------------------------------------

def _entry_ports(asset):
    field = C.EXTERNAL_PORTS_FIELD
    has_ext = bool(field) and field in asset
    return (open_ports_of(asset, field) if has_ext else open_ports_of(asset)), has_ext


def evaluate_asset(asset):
    """slots 'lat' (attacker already on the segment) and 'entry' (from the
    internet): each None or (cost, score, label). The cheapest detection sets the
    cost; the label shows it plus how many others are usable."""
    global _warned_no_score_fields
    dets = detections_of(asset)
    internal = open_ports_of(asset)
    entry_ports, has_ext_ports = _entry_ports(asset)

    offers = {"lat": {}, "entry": {}}     # slot -> qid -> (cost, score, label)

    def offer(slot, cost, score, label, qid):
        key = qid or str(label)
        cur = offers[slot].get(key)
        if cur is None or (cost, -score) < (cur[0], -cur[1]):
            offers[slot][key] = (cost, score, str(label))

    saw_score, n_lateral, color_score = False, 0, 0.0
    for d in dets:
        av = attack_vector(d)
        reach_l, _reason, port_text = network_exposure(d, internal)
        reach_e = network_exposure(d, entry_ports)[0] if has_ext_ports else reach_l
        lateral_ok = lateral_vector_ok(av)
        entry_ok = av in C.ENTRY_VECTORS
        if lateral_ok:
            n_lateral += 1
        label = _detection_label(d)
        if label is not None and port_text:
            label = f"{label} @{port_text}"
        qid = _qid(d)
        score = detection_score(d)
        if score is None:
            if entry_ok:
                offer("entry", step_cost(0.0), 0.0, label, qid)
            continue
        saw_score = True
        if not (lateral_ok or entry_ok):
            continue
        conf_l = 1.0 if reach_l is True else (C.UNCONFIRMED_SCORE_FACTOR if reach_l is None else 0.0)
        conf_e = 1.0 if reach_e is True else (C.UNCONFIRMED_SCORE_FACTOR if reach_e is None else 0.0)
        tag_l = "" if conf_l == 1.0 else " [?]"
        tag_e = "" if conf_e == 1.0 else " [?]"
        if lateral_ok and score >= C.EXPLOITABLE_SCORE_THRESHOLD:
            offer("lat", step_cost(score, conf_l), score, f"{label or ''}{tag_l}", qid)
            color_score = max(color_score, score)
        if entry_ok:
            offer("entry", step_cost(score, conf_e), score, f"{label or ''}{tag_e}", qid)

    if not saw_score and dets:
        if not _warned_no_score_fields:
            print("WARNING: no CVSS temporal score found on any detection -- "
                  "falling back to a count-based proxy score (see schema report).")
            _warned_no_score_fields = True
        if n_lateral:
            score = min(10.0, n_lateral * 1.5)
            if score >= C.EXPLOITABLE_SCORE_THRESHOLD:
                offer("lat", step_cost(score), score,
                      f"{n_lateral} unscored detection(s)", "__unscored__")
                color_score = score

    def finalize(slot):
        items = sorted(offers[slot].values(), key=lambda t: (t[0], -t[1], t[2]))
        if not items:
            return None
        cost, best_score, best_label = items[0]
        extra = len(items) - 1
        return (cost, best_score, best_label + (f"  (+{extra} more)" if extra else ""))

    return SimpleNamespace(slots={"lat": finalize("lat"), "entry": finalize("entry")},
                           color_score=color_score, n_detections=len(dets))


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


def load_routes(path, segment_nodes):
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
    print(f"Loaded {len(out)} directed route(s) from {path}"
          + (f" ({unmatched} rule(s) matched no segment)" if unmatched else ""))
    return out


# ---------------------------------------------------------------------------
# Graph helpers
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
# Data-quality report
# ---------------------------------------------------------------------------

def schema_report(assets):
    total = 0
    seen = Counter()
    for a in assets:
        for d in detections_of(a):
            total += 1
            for f in SCORE_FIELDS + VECTOR_FIELDS:
                if d.get(f) not in (None, "", [], {}):
                    seen[f] += 1
    print(f"Detection field coverage ({total} detections):")
    for name, fields in (("temporal score", SCORE_FIELDS), ("vector", VECTOR_FIELDS)):
        print(f"  {name:15s} present: "
              f"{', '.join(f'{f}={seen[f]}' for f in fields if seen[f]) or 'NONE'}")
    if total and not any(seen[f] for f in SCORE_FIELDS):
        print("  WARNING: no CVSS temporal field matched; scores fall back to a count proxy.")


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def analyze(assets, routes_path=None):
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
    if not any(segment_scope(a) for a in assets):
        gw_seen = Counter(v for cl in claims.values() for kind, v, *_ in (cl or ()) if kind == "gw")
        if any(n > 1 for n in gw_seen.values()):
            print("NOTE: no scope field (site/subscription/vnet) on any asset; private ranges "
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
    all_entry = {k for k, v in external_attack.items() if v and expo[k].slots["entry"]}
    high_value = all_high_value & placed
    ext_attack_set = all_entry & placed
    exploitable_network = {k for k in placed if expo[k].slots["lat"]}

    print(f"Segment placement: {len(segment_nodes)} segments, {n_heur} via /24 heuristic, "
          f"{n_unplaced} unplaced, {n_multihomed} multi-homed")
    print(f"High-value targets (ACS >= {C.HIGH_VALUE_ACS_THRESHOLD}): {len(high_value)}")
    print(f"Entry points: {len(ext_attack_set)}  "
          f"('{C.EXTERNAL_FLAG_FIELD}' decides the top of the graph -- confirm what it means)")
    dropped = (all_entry | all_high_value) - placed
    if dropped:
        print(f"WARNING: {len(dropped)} entry/high-value host(s) could not be placed on any segment.")
    print(f"Exploitable-network hosts (score >= {C.EXPLOITABLE_SCORE_THRESHOLD}): "
          f"{len(exploitable_network)}")
    if not any(C.EXTERNAL_PORTS_FIELD in a for a in assets):
        print(f"NOTE: no {C.EXTERNAL_PORTS_FIELD} on any asset; entry checks use internal ports.")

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

    entry_edges, attack_edges, route_edges = [], [], []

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

    if routes_path:
        for a, b, ports in load_routes(routes_path, segment_nodes):
            add_edge(a, b, C.ROUTED_HOP_COST)
            route_edges.append((a, b, C.ROUTED_HOP_COST,
                                "routed" + (f" ports {','.join(map(str, ports))}" if ports else "")))
    have_routing = bool(route_edges)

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
                         else acs_scores.get(hv, 0) / max(cost, C.PATH_COST_EPS) * C.PATH_VALUE_SCALE)
                    for hv, cost, _n, _p in target_reports}

    def hop_name(p):
        if p == SOURCE:
            return "INTERNET"
        return node_labels.get(p, segment_nodes.get(p, (p,))[0])

    print(f"\n--- Shortest attack paths to high-value targets (step cost = (10 / CVSS temporal)^2, "
          f"cheapest detection per host; {C.SEGMENT_HOP_COST} per segment hop; "
          f"path value = ACS / cost x {C.PATH_VALUE_SCALE:g}) ---")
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
        acs_scores=acs_scores, expo=expo,
        node_labels=node_labels, segment_nodes=segment_nodes, host_edges=host_edges,
        uf=uf, component_members=component_members,
        structured_roots=structured_roots, noise_roots=noise_roots,
        high_value=high_value, ext_attack_set=ext_attack_set,
        exploitable_network=exploitable_network,
        entry_edges=entry_edges, attack_edges=attack_edges, route_edges=route_edges,
        target_value=target_value, path_edges_to_highlight=path_edges_to_highlight,
    )


# ---------------------------------------------------------------------------
# DOT output
# ---------------------------------------------------------------------------

def write_dot(R, output_path, style):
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

    lines += ["", "  // -- routed edges (--reachability) --"]
    for a, b, _cost, lbl in sorted(R.route_edges):
        if a not in keep_segs or b not in keep_segs:
            continue
        hl = (a, b) in hl_edges
        lines.append(f'  "{a}" -> "{b}" [label="{escape_label(lbl)}", '
                     f'color="{"orange" if hl else "steelblue"}", penwidth={4 if hl else 1.5}, style=dotted];')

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
        '    legend_hv [label="High-value target\\n(path value = ACS / cost x 10)", style="filled,bold", fillcolor="#ffffff", color="gold", penwidth=4, peripheries=2];',
        f'    legend_seg [label="Segment / subnet", shape=box, style=filled, fillcolor="{GATEWAY_FILL}"];',
        f'    legend_bridge [label="Multi-homed bridge", shape=box, style=filled, fillcolor="{GATEWAY_FILL}"];',
        f'    legend_route [label="Routed segment\\n(from --reachability)", shape=box, style=filled, fillcolor="{GATEWAY_FILL}"];',
        '    legend_internet -> legend_entry [label="exploit AV:N detection\\n(cost = (10 / CVSS temporal)^2, cheapest QID)", color="green"];',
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
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description="Network-layer attack graph")
    ap.add_argument("--style", choices=["default", "clean"], default="default",
                    help="default = draw every segment; clean = only segments containing a "
                         "vulnerable, entry-point or high-value host")
    ap.add_argument("--reachability", help="segment reachability / routing JSON")
    ap.add_argument("--profile", choices=["v55"], default="v55",
                    help="accepted for compatibility; v55 is the only profile")
    args = ap.parse_args(argv)

    with open(C.INPUT_PATH, encoding="utf-8") as f:
        raw_assets = json.load(f)
    assets = [a for a in raw_assets if not is_deleted(a)]
    print(f"Excluded {len(raw_assets) - len(assets)} asset(s) with vmNetwork state DELETED "
          f"({len(assets)} remaining)")

    av_counts = Counter(attack_vector(d) or "unknown" for a in assets for d in detections_of(a))
    print("Detections by attack vector: " + ", ".join(
        f"AV:{v}={av_counts[v]}" for v in ("N", "A", "L", "P")) + f", no vector={av_counts['unknown']}")
    schema_report(assets)

    R = analyze(assets, routes_path=args.reachability)
    write_dot(R, C.OUTPUT_PATH, style=args.style)


if __name__ == "__main__":
    main()