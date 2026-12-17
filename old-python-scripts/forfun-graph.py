"""
v5.2: entry and attack edges now require a vulnerability that is actually
reachable, not just "host is flagged external" / "host has some CVE".

WHAT CHANGED IN v5.2
--------------------
1. INTERNET -> host edges are no longer drawn for every externalAttack host.
   An edge now requires BOTH:
     a) inbound exposure evidence (see EXPOSURE_MODE), and
     b) either
        - "exploit" entry: a detection that is network-exploitable
          (CVSS AV:N), needs no authentication (PR:N / Au:N), scores
          >= ENTRY_MIN_CVSS, AND is tied to an exposed listening port
          (detection PORT field, or an explicit SERVICE_ALIASES mapping), or
        - "credential" entry: an exposed remote-access service
          (SSH/RDP/SMB/WinRM/VNC/Telnet) with no qualifying CVE. Drawn
          dashed with a higher cost, because a password attack is not free.
   Hosts that fail are listed on the console with the reason.

2. segment -> host attack edges ("lateral") use the same idea: AV:N or
   AV:A, no auth, score >= LATERAL_MIN_CVSS, and (by default) tied to a
   listening port on the host. Agent-detected software flaws with no
   listening service (e.g. an outdated Python install on a laptop) no
   longer create attack edges. They still colour the node.

3. Bug fix: "pciFlag" removed from the exploit-maturity fields -- it is a
   compliance flag, not exploit intelligence, and was adding +2 to scores.

4. Credential-based lateral edges: a host with no LAN-reachable CVE but a
   listening SMB/RPC/RDP/WinRM/SSH/VNC service gets a dashed segment->host
   edge at LATERAL_CREDENTIAL_COST. Pass-the-hash, PsExec and WMI need
   credentials, not CVEs. Set LATERAL_CREDENTIAL_EDGES = False to disable.

5. "Potential" detections are excluded from edges unless INCLUDE_POTENTIAL.

Everything else (segment placement, multi-homed bridges, deleted-VM
filtering, clustering, legend layout) is unchanged from v5.1.

KNOWN LIMITS (data, not code)
-----------------------------
* Cloud Agent port data lists LISTENING sockets. It does not say whether a
  socket is bound to localhost, the LAN, or reachable through NAT/NSG.
  "Listening" is therefore an upper bound on exposure.
* Agent software detections usually have no PORT. Without SERVICE_ALIASES
  they can never qualify for an edge (by design).
* Segment grouping by gateway IP / subnet name is still v5.1 behaviour and
  can merge unrelated home networks or same-named Azure subnets.
"""

import json
import ipaddress
import heapq
import itertools
from collections import defaultdict, Counter

INPUT_PATH = "json-files/api-combined-network-assessment-servers-test.json"
OUTPUT_PATH = "api-attack-graph-servers-2.dot"

GATEWAY_FILL = "#87ceeb"
HEURISTIC_FILL = "#fff2cc"
HIGH_VALUE_ACS_THRESHOLD = 4       # Qualys ACS 1-5; 4-5 = critical/high
MAX_SEGMENT_LABELS_IN_TITLE = 3
MAX_CVES_IN_LABEL = 2

# ---------------------------------------------------------------------------
# Reachability rules (NEW in v5.2) -- tune these
# ---------------------------------------------------------------------------

# "strict": externalAttack flag AND a globally routable IP on the asset.
# "flag":   trust externalAttack alone (v5.1 behaviour for the exposure half).
EXPOSURE_MODE = "strict"

# Fields that may carry a public IP (asset root or vmNetwork). Adjust to schema.
PUBLIC_IP_FIELDS = ("publicIp", "publicIpAddress", "publicIPAddress",
                    "publicIps", "externalIp", "externalIpAddress")

ENTRY_MIN_CVSS = 7.0
LATERAL_MIN_CVSS = 7.0
INCLUDE_POTENTIAL = False
LATERAL_REQUIRE_LISTENING_SERVICE = True
EXPLOIT_INTEL_BONUS = 2.0
CREDENTIAL_ENTRY_COST = 6.0   # compare: exploit entry cost = max(0.5, 10 - score)

# Credential-based LATERAL movement: a host with no reachable CVE can still be
# reached from its segment with stolen/reused credentials over these services.
LATERAL_CREDENTIAL_EDGES = True
LATERAL_CREDENTIAL_COST = 5.0
LATERAL_ACCESS_PORTS = {
    ("TCP", 445): "SMB", ("TCP", 139): "NetBIOS", ("TCP", 135): "RPC/WMI",
    ("TCP", 3389): "RDP", ("TCP", 5985): "WinRM", ("TCP", 5986): "WinRM",
    ("TCP", 22): "SSH", ("TCP", 5900): "VNC",
}

# Link-local / LAN-discovery services that are never internet-facing.
LOCAL_ONLY_PORTS = {
    ("UDP", 137), ("UDP", 138),   # NetBIOS
    ("UDP", 5353),                # mDNS
    ("UDP", 1900),                # SSDP/UPnP
    ("UDP", 5355),                # LLMNR
}

# Exposed remote-access services -> credential-based entry.
REMOTE_ACCESS_PORTS = {
    ("TCP", 22): "SSH", ("TCP", 23): "Telnet", ("TCP", 445): "SMB",
    ("TCP", 3389): "RDP", ("UDP", 3389): "RDP",
    ("TCP", 5900): "VNC", ("TCP", 5985): "WinRM", ("TCP", 5986): "WinRM",
}

# Optional: tie agent software findings (no PORT) to a listening service.
# Key = substring of the detection RESULTS text (lowercase),
# value = set of Qualys "detectedService" names (lowercase).
# Only add a mapping when that software really serves the port.
SERVICE_ALIASES = {
    # "openssh": {"sshd"},
    # "apache http server": {"httpd", "apache"},
}

# ---------------------------------------------------------------------------
# Detection field helpers
# ---------------------------------------------------------------------------

_CVSS_SCORE_FIELDS = (
    "CVSS_BASE", "CVSS_TEMPORAL",
    "cvss3Score", "cvssV3BaseScore", "cvss3BaseScore", "cvssBaseScore", "cvssBase", "cvss",
)
_QID_SEVERITY_FIELDS = ("SEVERITY", "severity", "qualysSeverity", "qds")
_EXPLOIT_MATURITY_FIELDS = (          # v5.2: "pciFlag" removed
    "cti", "exploitAvailable", "exploitability", "exploitCodeMaturity",
    "malware", "weaponized",
)
_VECTOR_FIELDS = ("CVSS_VECTOR", "cvssVector", "cvss3Vector", "attackVector", "cvss3AttackVector")

_warned_no_severity_fields = False


def _to_float(v):
    if v is None or v == "" or isinstance(v, bool):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _to_int(v):
    f = _to_float(v)
    return int(f) if f is not None else None


def detection_score(d):
    for key in _CVSS_SCORE_FIELDS:
        s = _to_float(d.get(key))
        if s is not None:
            return s
    for key in _QID_SEVERITY_FIELDS:
        raw = _to_float(d.get(key))
        if raw is not None:
            return raw * 2.0
    return None


def has_exploit_intel(d):
    for key in _EXPLOIT_MATURITY_FIELDS:
        v = d.get(key)
        if isinstance(v, list) and len(v) > 0:
            return True
        if isinstance(v, bool) and v:
            return True
        if isinstance(v, str) and v.strip().lower() not in ("", "none", "false", "no", "n"):
            return True
    return False


def detection_vector(d):
    """Parse the CVSS vector into {'AV': 'N', 'PR': 'N', ...}. {} if unknown."""
    for key in _VECTOR_FIELDS:
        v = d.get(key)
        if not (isinstance(v, str) and v):
            continue
        if ":" in v:
            out = {}
            for part in v.split("/"):
                if ":" in part:
                    k, val = part.split(":", 1)
                    out[k.strip().upper()] = val.strip().upper()
            return out
        up = v.upper()
        for word, code in (("NETWORK", "N"), ("ADJACENT", "A"), ("LOCAL", "L"), ("PHYSICAL", "P")):
            if word in up:
                return {"AV": code}
    return {}


def needs_no_auth(vec):
    return vec.get("PR") == "N" or vec.get("AU") == "N"   # CVSS v3 / v2


def is_potential(d):
    return str(d.get("TYPE") or "").strip().lower() == "potential"


def detection_label(d):
    cve = d.get("CVE") or d.get("cveId") or d.get("cve")
    if isinstance(cve, list):
        if len(cve) > MAX_CVES_IN_LABEL:
            shown = cve[:MAX_CVES_IN_LABEL]
            cve = ", ".join(shown) + f", +{len(cve) - len(shown)} more"
        else:
            cve = ", ".join(cve) if cve else None
    return cve or d.get("qid") or d.get("QID") or d.get("title") or "vuln"


def get_max_vuln_score(asset):
    """Highest score over ALL detections -- used only for node colour/label.
    Says nothing about reachability."""
    global _warned_no_severity_fields
    detections = [d for d in (asset.get("detections") or []) if isinstance(d, dict)]
    best = 0.0
    saw = False
    for d in detections:
        s = detection_score(d)
        if s is None:
            continue
        saw = True
        if has_exploit_intel(d):
            s = min(10.0, s + EXPLOIT_INTEL_BONUS)
        best = max(best, s)
    if not saw and detections:
        if not _warned_no_severity_fields:
            print("WARNING: no recognized CVSS/severity field found on any detection -- "
                  "node colours use a count-based proxy. Check _CVSS_SCORE_FIELDS.")
            _warned_no_severity_fields = True
        best = min(10.0, len(detections) * 1.5)
    return best


# ---------------------------------------------------------------------------
# Ports and exposure (NEW in v5.2)
# ---------------------------------------------------------------------------

def listening_ports(asset):
    """[(proto, port, service)] from the asset's port list."""
    out = []
    for p in asset.get("ports") or []:
        if not isinstance(p, dict):
            continue
        port = _to_int(p.get("port"))
        if port is None:
            continue
        proto = str(p.get("protocol") or "TCP").strip().upper()
        svc = str(p.get("detectedService") or "").strip().lower()
        out.append((proto, port, svc))
    return out


def internet_facing_ports(ports):
    return [p for p in ports if (p[0], p[1]) not in LOCAL_ONLY_PORTS]


def public_ips(asset):
    cands = []
    for src in (asset, asset.get("vmNetwork") or {}):
        if isinstance(src, dict):
            for f in PUBLIC_IP_FIELDS:
                cands.append(src.get(f))
    cands.append(asset.get("ip"))
    for iface in asset.get("network") or []:
        if isinstance(iface, dict):
            cands.append(iface.get("addressIpV4"))
    found = set()
    for c in cands:
        for x in (c if isinstance(c, list) else [c]):
            if x in (None, ""):
                continue
            try:
                if ipaddress.ip_address(str(x)).is_global:
                    found.add(str(x))
            except ValueError:
                pass
    return sorted(found)


def inbound_exposure(asset):
    """(is_exposed, reason)."""
    flag = bool(asset.get("externalAttack"))
    if EXPOSURE_MODE == "flag":
        return flag, ("externalAttack flag" if flag else "no externalAttack flag")
    if not flag:
        return False, "no externalAttack flag"
    pubs = public_ips(asset)
    if pubs:
        return True, f"externalAttack + public IP {pubs[0]}"
    return False, "externalAttack flag, but only private addresses (behind NAT?)"


def detection_service_match(d, ports):
    """Return a description of the port this detection lives on, or None."""
    dport = _to_int(d.get("PORT") or d.get("port"))
    if dport is not None:
        dproto = str(d.get("PROTOCOL") or d.get("protocol") or "").strip().upper()
        for proto, port, svc in ports:
            if port == dport and (not dproto or proto == dproto):
                return f"{proto}/{port}" + (f" {svc}" if svc else "")
        return None
    results = str(d.get("RESULTS") or "").lower()
    for app, svc_names in SERVICE_ALIASES.items():
        if app in results:
            for proto, port, svc in ports:
                if svc in svc_names:
                    return f"{proto}/{port} {svc} (name match)"
    return None


def _qualifying_detections(asset, allowed_av, min_score, ports, require_port):
    """Yield (score, label, where) for detections passing the rules.
    Also returns a flag telling whether any detection passed everything
    except the port check (useful for explaining drops)."""
    hits, unmatched = [], False
    for d in asset.get("detections") or []:
        if not isinstance(d, dict):
            continue
        if is_potential(d) and not INCLUDE_POTENTIAL:
            continue
        vec = detection_vector(d)
        if vec.get("AV") not in allowed_av or not needs_no_auth(vec):
            continue
        score = detection_score(d)
        if score is None or score < min_score:
            continue
        where = detection_service_match(d, ports)
        if where is None:
            if require_port:
                unmatched = True
                continue
            where = "service not verified"
        if has_exploit_intel(d):
            score = min(10.0, score + EXPLOIT_INTEL_BONUS)
        hits.append((score, detection_label(d), where))
    return hits, unmatched


def classify_entry(asset):
    """(kind, cost, label, reason). kind in {'exploit', 'credential', None}."""
    exposed, why = inbound_exposure(asset)
    if not exposed:
        return None, None, None, why
    ports = internet_facing_ports(listening_ports(asset))
    hits, unmatched = _qualifying_detections(asset, {"N"}, ENTRY_MIN_CVSS, ports, True)
    if hits:
        score, lbl, where = max(hits)
        return "exploit", max(0.5, 10.0 - score), f"{lbl} @ {where}", why
    remote = sorted({REMOTE_ACCESS_PORTS[(p, n)] for p, n, _ in ports if (p, n) in REMOTE_ACCESS_PORTS})
    if remote:
        return "credential", CREDENTIAL_ENTRY_COST, "exposed " + "/".join(remote), why
    if unmatched:
        return None, None, None, ("remote-exploitable CVEs exist but none on an exposed "
                                  "service (software/agent findings)")
    return None, None, None, "exposed, but no remotely exploitable service"


def classify_lateral(asset):
    """(kind, cost, label) for reaching this host from its segment, or None.
    kind 'exploit'    = LAN-reachable vuln on a listening service
    kind 'credential' = no such vuln, but an admin/remote-access service listens"""
    ports = listening_ports(asset)
    hits, _ = _qualifying_detections(asset, {"N", "A"}, LATERAL_MIN_CVSS, ports,
                                     LATERAL_REQUIRE_LISTENING_SERVICE)
    if hits:
        score, lbl, where = max(hits)
        return "exploit", max(0.5, 10.0 - score), f"{lbl} @ {where}"
    if LATERAL_CREDENTIAL_EDGES:
        svcs = sorted({LATERAL_ACCESS_PORTS[(p, n)] for p, n, _ in ports if (p, n) in LATERAL_ACCESS_PORTS})
        if svcs:
            return "credential", LATERAL_CREDENTIAL_COST, "creds via " + "/".join(svcs)
    return None


# ---------------------------------------------------------------------------
# Asset filtering / placement (unchanged from v5.1)
# ---------------------------------------------------------------------------

def is_deleted(asset):
    vm = asset.get("vmNetwork")
    if not isinstance(vm, dict):
        return False
    return str(vm.get("state") or "").strip().upper() == "DELETED"


def get_segments(asset):
    segments = {}

    vmIface = asset.get("vmNetwork") or {}
    if vmIface.get("subnet") == "DEALLOCATED":
        return []
    if vmIface.get("state") is not None:
        gw = vmIface.get("subnet")
        if gw:
            segments.setdefault(f"gw:{gw}", (gw, False, True))

    ifaces = asset.get("network") or []

    for iface in ifaces:
        gw = iface.get("gatewayAddress") or iface.get("gateway")
        if gw:
            segments.setdefault(f"gw:{gw}", (gw, False, False))

    for iface in ifaces:
        if iface.get("gatewayAddress") or iface.get("gateway"):
            continue
        ip = iface.get("addressIpV4") or iface.get("address") or iface.get("ip")
        netmask = iface.get("netmask") or iface.get("subnet") or iface.get("prefix")
        if ip and netmask:
            try:
                net = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
                segments.setdefault(f"net:{net}", (str(net), False, False))
            except ValueError:
                continue

    if not segments:
        ip = asset.get("ip")
        if ip:
            try:
                net = ipaddress.ip_network(f"{ip}/24", strict=False)
                segments[f"net24:{net}"] = (f"{net} (heuristic)", True, False)
            except ValueError:
                pass

    return [(seg_id, label, is_heur, is_vm) for seg_id, (label, is_heur, is_vm) in segments.items()]


def asset_identity(asset, index):
    for field in ("assetId", "qwebHostId", "id", "hostId", "assetUuid"):
        val = asset.get(field)
        if val not in (None, ""):
            return f"{field}:{val}"
    return f"idx:{index}"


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
    prev = {}
    pq = [(0.0, source)]
    seen = set()
    while pq:
        d, u = heapq.heappop(pq)
        if u in seen:
            continue
        seen.add(u)
        for v, w in adj.get(u, ()):
            nd = d + w
            if nd < dist.get(v, float("inf")):
                dist[v] = nd
                prev[v] = u
                heapq.heappush(pq, (nd, v))
    return dist, prev


def reconstruct_path(prev, source, target):
    if target != source and target not in prev:
        return None
    path = [target]
    while path[-1] != source:
        path.append(prev[path[-1]])
    path.reverse()
    return path


def main():
    with open(INPUT_PATH, encoding="utf-8") as f:
        raw_assets = json.load(f)

    assets = [a for a in raw_assets if not is_deleted(a)]
    print(f"Excluded {len(raw_assets) - len(assets)} asset(s) with vmNetwork state DELETED "
          f"({len(assets)} remaining)")

    keys = [asset_identity(a, i) for i, a in enumerate(assets)]
    ip_of = {k: a.get("ip") for k, a in zip(keys, assets)}
    acs_scores = {k: (a.get("acs") or 0) for k, a in zip(keys, assets)}
    external_flag = {k: bool(a.get("externalAttack")) for k, a in zip(keys, assets)}

    max_vuln = {}
    entry_info = {}     # key -> (kind, cost, label, reason)
    lateral_info = {}   # key -> (score, label) or None
    for k, a in zip(keys, assets):
        max_vuln[k] = get_max_vuln_score(a)
        entry_info[k] = classify_entry(a)
        lateral_info[k] = classify_lateral(a)

    ip_key_counts = Counter(ip_of[k] for k in keys)
    dup_ip_seen = {}

    def display_label(key):
        ip = ip_of[key]
        if ip_key_counts[ip] <= 1:
            return ip
        n = dup_ip_seen.get(ip, 0)
        dup_ip_seen[ip] = n + 1
        suffix = chr(ord("a") + n) if n < 26 else str(n)
        return f"{ip} [{suffix}]"

    # ------------------------------------------------------------------
    # Segment placement
    # ------------------------------------------------------------------
    node_labels = {}
    segment_nodes = {}
    host_edges = []
    uf = UnionFind()

    n_via_gateway = n_via_subnet = n_via_heuristic = n_unplaced = n_multihomed = 0
    for key, asset in zip(keys, assets):
        segs = get_segments(asset)
        if not segs:
            n_unplaced += 1
            continue
        if len(segs) > 1:
            n_multihomed += 1
        node_labels[key] = display_label(key)
        for seg_id, label, is_heuristic, is_vmnetwork in segs:
            if is_heuristic:
                n_via_heuristic += 1
            elif seg_id.startswith("gw:"):
                n_via_gateway += 1
            else:
                n_via_subnet += 1
            prev = segment_nodes.get(seg_id)
            segment_nodes[seg_id] = (label, is_heuristic, is_vmnetwork or (prev[2] if prev else False))
            host_edges.append((key, seg_id))
            uf.union(key, seg_id)

    placed = set(node_labels)

    all_high_value = {k for k, acs in acs_scores.items() if acs >= HIGH_VALUE_ACS_THRESHOLD}
    all_entry = {k for k, info in entry_info.items() if info[0] is not None}

    high_value = all_high_value & placed
    entry_set = all_entry & placed
    lateral_set = {k for k in placed if lateral_info[k] is not None}

    dropped_entry = all_entry - placed
    dropped_hv = all_high_value - placed
    if dropped_entry or dropped_hv:
        print(f"WARNING: {len(dropped_entry)} entry point(s) and {len(dropped_hv)} high-value "
              f"target(s) could not be placed on any segment and were left off the graph:")
        for k in sorted(dropped_entry | dropped_hv):
            roles = (["entry"] if k in dropped_entry else []) + (["high-value"] if k in dropped_hv else [])
            print(f"    {k} (ip={ip_of[k]}, {', '.join(roles)})")

    # Explain every externalAttack host that did NOT become an entry point.
    flagged_rejected = sorted(k for k in placed if external_flag[k] and k not in entry_set)
    reason_counts = Counter(entry_info[k][3] for k in flagged_rejected)

    print(f"Segment placement: {n_via_gateway} via gateway, {n_via_subnet} via subnet, "
          f"{n_via_heuristic} via /24 heuristic, {n_unplaced} unplaced")
    print(f"Multi-homed hosts (bridge >1 segment): {n_multihomed}")
    print(f"High-value targets (ACS >= {HIGH_VALUE_ACS_THRESHOLD}): {len(high_value)}")
    n_exp = sum(1 for k in entry_set if entry_info[k][0] == "exploit")
    print(f"Entry points: {len(entry_set)} ({n_exp} exploit, {len(entry_set) - n_exp} credential)")
    print(f"externalAttack hosts rejected as entry points: {len(flagged_rejected)}")
    for reason, n in reason_counts.most_common():
        print(f"    {n:4d}  {reason}")
    n_lat_exp = sum(1 for k in lateral_set if lateral_info[k][0] == "exploit")
    print(f"Lateral targets: {len(lateral_set)} ({n_lat_exp} exploit, "
          f"{len(lateral_set) - n_lat_exp} credential-only)")

    component_members = {}
    for key in node_labels:
        component_members.setdefault(uf.find(key), {"hosts": set(), "segments": set()})["hosts"].add(key)
    for seg_id in segment_nodes:
        component_members.setdefault(uf.find(seg_id), {"hosts": set(), "segments": set()})["segments"].add(seg_id)

    structured_roots, noise_roots = set(), set()
    for root, members in component_members.items():
        hs = members["hosts"]
        if len(hs) > 1 or hs & lateral_set or hs & high_value or hs & entry_set:
            structured_roots.add(root)
        else:
            noise_roots.add(root)
    print(f"Components: {len(structured_roots)} structured (boxed), {len(noise_roots)} noise (de-emphasized)")

    # ------------------------------------------------------------------
    # Weighted directed graph
    # ------------------------------------------------------------------
    adj = {}

    def add_edge(u, v, w):
        adj.setdefault(u, []).append((v, w))

    SOURCE = "__INTERNET__"
    for k in entry_set:
        add_edge(SOURCE, k, entry_info[k][1])

    for host_key, seg_id in host_edges:
        add_edge(host_key, seg_id, 0.1)   # a compromised host can reach its segment
        if host_key in lateral_set:
            add_edge(seg_id, host_key, lateral_info[host_key][1])

    dist, prev = dijkstra(adj, SOURCE)

    path_edges_to_highlight = set()
    target_reports = []
    for hv in sorted(high_value, key=lambda k: dist.get(k, float("inf"))):
        if hv not in dist:
            target_reports.append((hv, None, None))
            continue
        path = reconstruct_path(prev, SOURCE, hv)
        path_edges_to_highlight.update(zip(path, path[1:]))
        target_reports.append((hv, dist[hv], path))

    print("\n--- Shortest attack paths to high-value targets ---")
    for hv, cost, path in target_reports:
        label = node_labels[hv]
        if cost is None:
            print(f"  {label}: NO PATH FOUND from any entry point through reachable vulns.")
        else:
            hops = [("INTERNET" if p == SOURCE else node_labels.get(p, segment_nodes.get(p, (p,))[0]))
                    for p in path]
            print(f"  {label}: cost={cost:.1f}  path=" + " -> ".join(hops))

    # ------------------------------------------------------------------
    # Emit .dot
    # ------------------------------------------------------------------
    lines = [
        "digraph attack_graph {",
        "  rankdir=LR;",
        "  compound=true;",
        "  node [shape=ellipse, fontsize=10];",
        "  edge [fontsize=8];",
        "",
        '  "__INTERNET__" [label="INTERNET", shape=doubleoctagon, style=filled, fillcolor="#333333", fontcolor=white];',
        "",
    ]

    def host_node_line(key, indent="  "):
        score = max_vuln[key]
        color = severity_color(score)
        acs = acs_scores.get(key, 0)
        display = node_labels[key]
        is_noise = uf.find(key) in noise_roots

        label = f"{display}\\nmax vuln {score:.1f}"
        if key in high_value:
            label += f"  ACS {acs}"
            attrs = [f'label="{label}"', 'style="filled,bold"', f'fillcolor="{color}"',
                     'color="gold"', 'penwidth=4', 'peripheries=2', 'fontsize=11']
        elif is_noise:
            attrs = [f'label="{label}"', 'style="filled"', f'fillcolor="{color}"',
                     'color="gray70"', 'fontsize=8', 'width=0.3', 'height=0.2']
        else:
            attrs = [f'label="{label}"', 'style="filled"', f'fillcolor="{color}"']
            if key in entry_set:
                attrs += ['color="green"', 'penwidth=2']
        return f'{indent}"{key}" [{", ".join(attrs)}];'

    def segment_node_line(seg_id, indent="  "):
        label, is_heuristic, _ = segment_nodes[seg_id]
        fill = HEURISTIC_FILL if is_heuristic else GATEWAY_FILL
        attrs = [f'label="{label}"', "shape=box", 'style="filled"', f'fillcolor="{fill}"']
        if uf.find(seg_id) in noise_roots:
            attrs += ['color="gray70"', 'fontsize=8']
        return f'{indent}"{seg_id}" [{", ".join(attrs)}];'

    def component_segment_title(members):
        seg_ids = sorted(members["segments"])
        if not seg_ids:
            return "no shared segment on record"
        seg_labels = [segment_nodes[s][0] for s in seg_ids]
        shown = seg_labels[:MAX_SEGMENT_LABELS_IN_TITLE]
        text = ", ".join(shown)
        if len(seg_labels) > len(shown):
            text += f", +{len(seg_labels) - len(shown)} more"
        return text

    def component_kind(members):
        return "Subnet" if any(segment_nodes[s][2] for s in members["segments"]) else "Component"

    cluster_i = 0
    for root in sorted(structured_roots, key=lambda r: -max(
            (acs_scores.get(h, 0) for h in component_members[r]["hosts"]), default=0)):
        members = component_members[root]
        has_hv = bool(members["hosts"] & high_value)
        cluster_i += 1
        hv_suffix = "  [HIGH-VALUE TARGET INSIDE]" if has_hv else ""
        label_text = f"{component_kind(members)} {cluster_i}: {component_segment_title(members)}{hv_suffix}"
        lines.append(f'  subgraph cluster_{cluster_i} {{')
        lines.append(f'    label="{escape_label(label_text)}";')
        lines.append('    fontsize=12;')
        lines.append(f'    color="{"gold" if has_hv else "black"}";')
        for key in sorted(members["hosts"], key=lambda k: node_labels[k]):
            lines.append(host_node_line(key, indent="    "))
        for seg_id in sorted(members["segments"]):
            lines.append(segment_node_line(seg_id, indent="    "))
        lines.append("  }")
        lines.append("")

    for root in sorted(noise_roots):
        members = component_members[root]
        for key in sorted(members["hosts"], key=lambda k: node_labels[k]):
            lines.append(host_node_line(key))
        for seg_id in sorted(members["segments"]):
            lines.append(segment_node_line(seg_id))

    lines.append("")
    lines.append("  // -- entry-point edges (exposure + reachable vuln / remote-access service) --")
    for k in sorted(entry_set, key=lambda k: node_labels[k]):
        kind, _cost, lbl, _why = entry_info[k]
        hl = (SOURCE, k) in path_edges_to_highlight
        attrs = [f'label="{escape_label(lbl)}"']
        if kind == "credential":
            attrs += ['style=dashed']
        attrs += ['color="orange"', 'penwidth=4'] if hl else ['color="green"', 'penwidth=2']
        lines.append(f'  "__INTERNET__" -> "{k}" [{", ".join(attrs)}];')

    lines.append("")
    lines.append("  // -- membership edges (host is on this segment) --")
    for host_key, seg_id in sorted(host_edges, key=lambda e: (node_labels[e[0]], e[1])):
        color = "gray85" if uf.find(host_key) in noise_roots else "gray50"
        lines.append(f'  "{host_key}" -> "{seg_id}" [color="{color}", penwidth=1, dir=none, style=dashed];')

    lines.append("")
    lines.append("  // -- bridge edges (multi-homed host spans these segments) --")
    host_to_segs = defaultdict(list)
    for host_key, seg_id in host_edges:
        host_to_segs[host_key].append(seg_id)
    bridge_pairs_seen = set()
    for host_key, segs in sorted(host_to_segs.items(), key=lambda e: node_labels[e[0]]):
        if len(segs) < 2:
            continue
        for pair in itertools.combinations(sorted(set(segs)), 2):
            if pair in bridge_pairs_seen:
                continue
            bridge_pairs_seen.add(pair)
            lines.append(
                f'  "{pair[0]}" -> "{pair[1]}" [dir=both, color="purple", style=dotted, penwidth=2, '
                f'label="via {escape_label(node_labels[host_key])}"];'
            )

    lines.append("")
    lines.append("  // -- attack edges (segment reaches a LAN-exploitable service) --")
    for host_key, seg_id in sorted(host_edges, key=lambda e: (node_labels[e[0]], e[1])):
        if host_key not in lateral_set:
            continue
        kind, cost, lbl = lateral_info[host_key]
        hl = (seg_id, host_key) in path_edges_to_highlight
        penwidth = 2 + max(0.0, 10.0 - cost) / 3.0
        color = "orange" if hl else "red"
        if hl:
            penwidth += 2
        style = ", style=dashed" if kind == "credential" else ""
        lines.append(f'  "{seg_id}" -> "{host_key}" [label="{escape_label(lbl)}", '
                     f'color="{color}", penwidth={penwidth:.2f}{style}];')

    lines.append("")
    lines.append("  subgraph cluster_legend {")
    lines.append('    label="Legend"; fontsize=12; color="black"; style=dashed;')
    lines.append('    legend_internet [label="INTERNET", shape=doubleoctagon, style=filled, fillcolor="#333333", fontcolor=white];')
    lines.append('    legend_entry [label="Entry-point host", style=filled, fillcolor="#ffffff", color="green", penwidth=2];')
    lines.append('    legend_entry2 [label="Entry via exposed\\nremote-access service", style=filled, fillcolor="#ffffff", color="green", penwidth=2];')
    lines.append('    legend_hv [label="High-value target", style="filled,bold", fillcolor="#ffffff", color="gold", penwidth=4, peripheries=2];')
    lines.append('    legend_seg [label="Segment / subnet", shape=box, style=filled, fillcolor="' + GATEWAY_FILL + '"];')
    lines.append('    legend_bridge [label="Multi-homed bridge", shape=box, style=filled, fillcolor="' + GATEWAY_FILL + '"];')
    lines.append('    legend_internet -> legend_entry [label="exploitable vuln\\non exposed port", color="green"];')
    lines.append('    legend_internet -> legend_entry2 [label="credential attack", color="green", style=dashed];')
    lines.append('    legend_entry -> legend_seg [label="on same wire", dir=none, style=dashed, color="gray50"];')
    lines.append('    legend_seg -> legend_hv [label="LAN-exploitable\\nservice", color="red"];')
    lines.append('    legend_cred [label="Host w/ admin service\\n(no reachable CVE)", style=filled, fillcolor="#ffffff"];')
    lines.append('    legend_seg -> legend_cred [label="credential reuse\\n(SMB/RPC/RDP/WinRM)", color="red", style=dashed];')
    lines.append('    legend_seg -> legend_bridge [label="via multi-homed host", dir=both, color="purple", style=dotted];')
    lines.append("  }")
    lines.append("}")

    with open(OUTPUT_PATH, "w", encoding="utf-8") as w:
        w.write("\n".join(lines) + "\n")

    print(f"\nNodes: {len(node_labels)} hosts + {len(segment_nodes)} segments + 1 INTERNET")
    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()