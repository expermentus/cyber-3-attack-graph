#!/usr/bin/env python3
"""Network-layer attack graph, MulVAL style.

Every usable detection is its own node in the graph (one node per QID per host), so an
attack step reads

    [where the attacker is] -> [vulnerability on host X] -> [host X]

  access edge     INTERNET / segment -> [vulnerability]
                  "the attacker can reach this vulnerable service" (MulVAL: netAccess / hacl)
                  cost 0 from the internet or the same segment, C.ROUTED_HOP_COST across a route
  exploit edge    [vulnerability] -> host
                  "exploiting it gives control of the host" (MulVAL: vulExists -> execCode)
                  cost per C.COST_MODEL: "risk" = (10 / CVSS temporal) ** 2 x f(EPSS)
                  (inverse risk: an impact penalty times a likelihood penalty f, see
                  likelihood_factor); "epss" =
                  -ln(EPSS x CVSS temporal / 10) (negative log of the step's success
                  probability); "cvss" = (10 / CVSS temporal) ** 2 (EPSS not used)
  pivot edge      host -> its segment
                  "a controlled host puts the attacker on its network", cost C.SEGMENT_HOP_COST

A full path therefore looks like
    INTERNET -> [QID 1 on A] -> A -> segment -> [QID 2 on B] -> B -> ...

Usable attack step: the detection gives control of the host (cti control label; a CVSS
impact that gives control only counts when C.CONTROL_FROM_CVSS_IMPACT, off by default), has a temporal score
>= C.EXPLOITABLE_SCORE_THRESHOLD, and a vector that can be reached at all.

Reached over the network at all (internet, segment or route): only detections with PR:N
(C.REMOTE_PR); PR:L / PR:H need access to the host already.

Crossing a route: only AV:N detections, and only when the detection's port is allowed by the
route and its evidence tier is accepted (see "Port evidence").

Port evidence (the strongest tier present on the detection is used; written by json-sorting-10.py):
  scanner        PORT reported by the scanner for the detection
  service match  an open port whose detected service names the vulnerable product
                 (crosses a route when C.ACCEPT_INFERRED_PORTS)
  protocol match an open port whose IANA service name (RFC 6335 registry) is a protocol the
                 product is served over, e.g. PHP -> http / https
                 (crosses a route when C.ACCEPT_PROTOCOL_PORTS)
  assumed        no port evidence. Entry from the internet still happens (externalAttack host,
                 AV:N detection) and the edge says the port is assumed. A route needs a port, so
                 an assumed port never crosses one.
"""
import argparse
import contextlib
import heapq
import io
import ipaddress
import itertools
import json
import math
import re
import textwrap
from collections import Counter, defaultdict
from types import SimpleNamespace

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

C = SimpleNamespace(
    INPUT_PATH="json-files/api-combined-network-assessment-servers-test-7.json",
    OUTPUT_PATH="api-attack-graph-servers-29-test.dot",

    HIGH_VALUE_ACS_THRESHOLD=4,
    EXPLOITABLE_SCORE_THRESHOLD=0.1,
    MAX_SEGMENT_LABELS_IN_TITLE=3,
    MAX_CVES_IN_LABEL=2,
    MAX_PATHS_PRINTED=5,
    RESULT_ORDER=("compromised", "compromised_analysis", "shortest_paths"),   # printed top to bottom
    ANALYSIS_TXT_PATH="network_analysis.txt",   # file the analysis is written to; "" = do not write
    ANALYSIS_TXT_SECTIONS=("compromised_analysis", "shortest_paths"),   # sections written to that file
    EXPLAIN_WIDTH=130,                 # wrap width of the path explanation; 0 = one line per edge
    PATH_COST_EPS=1e-9,

    # Vulnerability nodes (MulVAL style: access -> [vulnerability] -> asset)
    MAX_VULNS_DRAWN_PER_HOST=0,        # DRAWING ONLY: cheapest N vulnerability nodes per host, plus
                                       # any on a highlighted path; 0 = draw all. The analysis
                                       # always uses every usable detection.
    ONLY_CONFIRMED=False,              # True = ignore detections whose TYPE is set and is not
                                       # "Confirmed" (Qualys "Potential"), everywhere in the model
    DETECTION_TYPE_FIELD="TYPE",
    # Product shown in the vulnerability box (first field found wins). Accepts a string, a list,
    # {"PRODUCT": ..., "VENDOR": ...} records, or the Qualys KB SOFTWARE_LIST/SOFTWARE shape.
    PRODUCT_FIELDS=("PRODUCT", "product", "SOFTWARE_LIST", "softwareList", "software",
                    "VENDOR_PRODUCT", "vendorProduct"),
    MAX_PRODUCTS_IN_LABEL=1,
    PRODUCT_LABEL_WIDTH=28,            # wrap width of the product line in the box

    # Entry gating
    EXTERNAL_FLAG_FIELD="externalAttack",
    ENTRY_VECTORS={"N"},
    LATERAL_VECTORS={"N", "A"},        # exploitable from the SAME segment
    ROUTED_VECTORS={"N"},              # exploitable ACROSS a route. Do NOT add "A": CVSS AV:A
                                       # requires the attacker on the target's own broadcast
                                       # domain / subnet, which a route never provides
    UNKNOWN_VECTOR_IS_REACHABLE=True,
    # Privileges Required (CVSS PR). A step reached over the network (internet, segment, route)
    # must need no privileges on the target: PR:L needs the attacker to already run code as a
    # user on that host, PR:H already SYSTEM / admin on it, so neither can be how the attacker
    # gets onto the host. The multilayer script uses PR:L ones as local privilege escalation.
    REMOTE_PR={"N"},
    UNKNOWN_PR_IS_NONE=True,           # detection without PR in its vector counts as PR:N

    # Port gating on routed exploits
    DETECTION_PORT_FIELDS=("PORT", "port"),   # tier 1, read from the detection only
    INFERRED_PORT_FIELD="INFERRED_PORTS",     # tiers 2 and 3: records with "evidence":
                                              # "service" (default) or "protocol"
    ASSET_PORT_FIELD="ports",                 # the asset's open-port inventory
    ACCEPT_INFERRED_PORTS=True,               # tier 2 (service match) can cross a route
    ACCEPT_PROTOCOL_PORTS=True,               # tier 3 (protocol match) can cross a route
    COMPROMISED_INCLUDE_VMS=True,             # score VMs too (assume-breach: any host can be a foothold)
    # Usable attack step (see "Usable attack step" in the docstring)
    REQUIRE_CONTROL=True,                     # step needs a control label or control impact
    CONTROL_FROM_CVSS_IMPACT=False,           # False = only cti control labels count. Off: a high
                                              # integrity impact (e.g. I:H) is not proof of code
                                              # execution, so it no longer enables movement
    UNKNOWN_IMPACT_GIVES_FOOTHOLD=False,      # detection without C/I/A impact in its vector
    CTI_FIELD="cti",
    CONTROL_LABELS={"Remote_Code_Execution", "High_Lateral_Movement", "Lateral_Movement",
                    "Wormable", "Privilege_Escalation"},

    # Cost model
    COST_MODEL="risk",                 # "risk": (10 / CVSS temporal) ** RISK_IMPACT_EXP x f(EPSS used)
                                       #         risk = impact x likelihood, the cost is its inverse:
                                       #         severity penalty x likelihood penalty f (below)
                                       # "epss": -ln(p), p = EPSS used x CVSS temporal / 10
                                       # "cvss": (10 / CVSS temporal) ** 2   (EPSS not used)
                                       # EPSS used = max(EPSS, floor), see EPSS_FLOOR
    RISK_IMPACT_EXP=2.0,               # exponent of the severity term of "risk" (2 as in "cvss")
    EPSS_FIELD="EPSS",                 # raw EPSS 0..1 on the detection (epss.py); None / missing = no EPSS
    EPSS_FLOOR=None,                   # EPSS used when the detection has none, and the lowest EPSS
                                       # used at all. None = the 5th percentile of all CVEs (P5)
    # Bounds of the likelihood factor: percentiles of the EPSS of all CVEs, written on the detection
    # by epss.py (EPSS_P5 / EPSS_P95, daily FIRST file). These are used only when it has none.
    EPSS_P5=0.00156,
    EPSS_P95=0.0820,
    RISK_F_MAX=10.0,                   # f at EPSS <= P5 (and for unknown EPSS: the floor is P5)
    RISK_F_MIN=0.2,                    # f at EPSS = 1; f = 1 at P95
    EPSS_EASY_EXPLOIT_MULT=10,         # the floor is this many times higher for a detection with
    EASY_EXPLOIT_LABELS={"Easy_Exploit"},   # one of these threat-intel labels (5 or 10)
    MIN_SCORE_FOR_COST=0.1,            # floor so a 0 score does not divide by zero
    PATH_VALUE_SCALE=10.0,
    # Hop costs are priced as a reference exploit step under the active C.COST_MODEL
    # (step_cost of a CVSS HOP_REF_CVSS detection at the given EPSS), set by set_hop_costs()
    # at the start of analyze(). The values below are only placeholders until then.
    HOP_REF_CVSS=10.0,
    SEGMENT_HOP_EPSS=0.9,              # host <-> its own segment: like a CVSS 10, EPSS 0.9 exploit
    ROUTED_HOP_EPSS=0.1,               # crossing a route: like a CVSS 10, EPSS 0.1 exploit
    SEGMENT_HOP_COST=0.1,              # host <-> its own segment (set by set_hop_costs)
    ROUTED_HOP_COST=1.0,               # crossing a route, on the access edge into the vulnerability
                                       # (set by set_hop_costs)

    # Compromised-value display scale (fixed bounds, NOT fitted to the current data).
    # raw value = ACS / cost * 10. COMP_VALUE_BEST maps to 10, COMP_VALUE_WORST maps
    # to 1, log-spaced in between. Values outside the bounds clamp to 1 or 10.
    # ACS is 1-5 here: BEST = ACS 5 over one perfect step (cost ~1.1) ~ 45.
    # Bounds per cost model. "cvss" and "risk" use COMP_VALUE_BEST / WORST (a perfect step costs
    # ~1). "epss": one near-certain step costs ~0.1, a typical step 3-5, so
    # BEST = ACS 5 over cost ~0.13 ~ 385, WORST = ACS 1 over cost ~10.
    COMP_VALUE_BEST=45.0,
    COMP_VALUE_WORST=1.0,
    COMP_VALUE_BEST_EPSS=385.0,
    COMP_VALUE_WORST_EPSS=1.0,
    COMP_SCALE_MIN=1.0,
    COMP_SCALE_MAX=10.0,

    # Network model
    SCOPE_FIELDS=("segmentScope", "site", "siteName", "location", "tenantId",
                  "virtualNetwork", "vmNetwork.virtualNetwork"),
    # Read from asset["vmNetwork"]. They always split segments, but are only shown in the
    # label when they are the reason two otherwise identical segments are kept apart.
    SCOPE_EXTRA_FIELDS=("subscriptionId", "resourceGroupName"),
    PLACEHOLDER_SUBNETS={"DEALLOCATED"},
    ALLOW_SLASH24_FALLBACK=True,
)

GATEWAY_FILL = "#87ceeb"
HEURISTIC_FILL = "#fff2cc"
SOURCE = "__INTERNET__"

# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

SCORE_FIELDS = ("CVSS_TEMPORAL", "CVSS3_TEMPORAL")
VECTOR_FIELDS = ("CVSS_VECTOR", "CVSS3_VECTOR", "cvssVector", "cvss3Vector",
                 "attackVector", "cvss3AttackVector")
AV_CODES = {"N", "A", "L", "P"}
AV_WORDS = {"NETWORK": "N", "ADJACENT_NETWORK": "A", "ADJACENT": "A",
            "LOCAL": "L", "PHYSICAL": "P"}


def _to_float(v):
    if isinstance(v, dict):
        v = v.get("#text", v.get("value"))
    if v is None or v == "" or isinstance(v, bool):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _qid(d):
    return str(d.get("QID") or d.get("qid") or "")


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


def privileges_required(d):
    """CVSS Privileges Required: 'N', 'L', 'H' or None (not in the vector)."""
    for text in _vector_texts(d):
        pr = _parse_metrics(text).get("PR")
        if pr in ("N", "L", "H"):
            return pr
    return None


def remote_pr_ok(pr):
    """Can a step with this PR be how the attacker gets onto the host (see C.REMOTE_PR)?"""
    return C.UNKNOWN_PR_IS_NONE if pr is None else pr in C.REMOTE_PR


def is_confirmed(d):
    """False only when the detection type is set and is not 'Confirmed' (e.g. 'Potential')."""
    t = d.get(C.DETECTION_TYPE_FIELD)
    return t in (None, "") or str(t).strip().lower() == "confirmed"


def _norm_label(text):
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def _cti_raw(d):
    """Threat-intel labels as written in the data; accepts ["Label", ...] or the raw KB
    [{"@attributes": ..., "#text": "Label"}, ...] shape (also a single dict)."""
    raw = d.get(C.CTI_FIELD)
    items = raw if isinstance(raw, list) else ([raw] if raw else [])
    out = []
    for it in items:
        if isinstance(it, dict):
            it = it.get("#text") or it.get("TEXT") or it.get("value")
        if it:
            out.append(str(it))
    return out


def cti_labels(d):
    """Normalised threat-intel labels."""
    return {_norm_label(x) for x in _cti_raw(d)}


def _norm_set(labels):
    return {_norm_label(x) for x in labels}


def gives_control(d):
    """Any control label, or (when C.CONTROL_FROM_CVSS_IMPACT) a CVSS impact that gives control."""
    if cti_labels(d) & _norm_set(C.CONTROL_LABELS):
        return True
    return C.CONTROL_FROM_CVSS_IMPACT and gives_foothold(d)


def step_failure(d):
    """None if the detection is a usable attack step, else 'no_control'."""
    if C.REQUIRE_CONTROL and not gives_control(d):
        return "no_control"
    return None


def gives_foothold(d):
    """True when the detection's CVSS impact gives control of the host (see docstring)."""
    for text in _vector_texts(d):
        m = _parse_metrics(text)
        i = m.get("I")
        if i is None:
            continue
        return i == "H"                             # CVSS v3 only (no v2 fallback)
    return C.UNKNOWN_IMPACT_GIVES_FOOTHOLD


def impact_text(d):
    """'C:H/I:H/A:N' from the first vector that has an impact metric, else ''."""
    for text in _vector_texts(d):
        m = _parse_metrics(text)
        if m.get("I") is not None:
            return "/".join(f"{k}:{m[k]}" for k in ("C", "I", "A") if k in m)
    return ""


def control_reason(d):
    """Why the detection gives control, for the path explanation ('' if it does not)."""
    control = _norm_set(C.CONTROL_LABELS)
    hits = [lab for lab in _cti_raw(d) if _norm_label(lab) in control]
    if hits:
        return "threat-intel label " + ", ".join(hits)
    if C.CONTROL_FROM_CVSS_IMPACT and gives_foothold(d):
        return f"CVSS impact {impact_text(d)}"
    return ""


def _cve_list(d):
    cve = d.get("CVE") or d.get("cveId") or d.get("cve")
    if cve is None:
        return []
    return [str(c) for c in cve] if isinstance(cve, list) else [str(cve)]


def _product_names(v):
    """Product names from a string, list, {"PRODUCT"/"VENDOR"} record or SOFTWARE_LIST shape."""
    if v is None or v == "" or isinstance(v, bool):
        return []
    if isinstance(v, (str, int, float)):
        return [str(v).strip()] if str(v).strip() else []
    if isinstance(v, list):
        return [n for item in v for n in _product_names(item)]
    if isinstance(v, dict):
        for nested in ("SOFTWARE", "software"):
            if nested in v:
                return _product_names(v[nested])
        prod = v.get("PRODUCT") or v.get("product") or v.get("name") or v.get("#text")
        vend = v.get("VENDOR") or v.get("vendor")
        if not prod:
            return []
        prod, vend = str(prod).strip(), str(vend or "").strip()
        # skip the vendor when the product name already starts with it ("microsoft windows")
        if vend and not prod.lower().startswith(vend.lower()):
            return [f"{vend} {prod}"]
        return [prod]
    return []


def product_list(d):
    """Distinct product names of a detection, in order ([] when none is recorded)."""
    for field in C.PRODUCT_FIELDS:
        names = _product_names(d.get(field))
        if names:
            return list(dict.fromkeys(n.replace("_", " ") for n in names))
    return []


def _product_text(products):
    shown = ", ".join(products[:C.MAX_PRODUCTS_IN_LABEL])
    more = (f" +{len(products) - C.MAX_PRODUCTS_IN_LABEL}"
            if len(products) > C.MAX_PRODUCTS_IN_LABEL else "")
    return shown + more


def _cve_text(cves):
    shown = ", ".join(cves[:C.MAX_CVES_IN_LABEL])
    more = f" +{len(cves) - C.MAX_CVES_IN_LABEL}" if len(cves) > C.MAX_CVES_IN_LABEL else ""
    return shown + more


def _detection_label(d):
    """'QID 91234: CVE-A, CVE-B +56' (or just the QID / title when no CVEs)."""
    qid = _qid(d)
    cves = _cve_list(d)
    if cves:
        return f"QID {qid}: {_cve_text(cves)}" if qid else _cve_text(cves)
    if qid:
        return f"QID {qid}"
    return d.get("title") or d.get("TITLE")


def detections_of(asset):
    return [d for d in (asset.get("detections") or []) if isinstance(d, dict)]


def lateral_vector_ok(av):
    return C.UNKNOWN_VECTOR_IS_REACHABLE if av is None else av in C.LATERAL_VECTORS


# ---------------------------------------------------------------------------
# Ports
# ---------------------------------------------------------------------------

def _port_numbers(v):
    """Yield valid port numbers from a scalar or a (nested) list of scalars."""
    if v is None or isinstance(v, bool):
        return
    if isinstance(v, (int, float, str)):
        try:
            n = int(float(str(v).strip()))
        except ValueError:
            return
        if 0 < n <= 65535:
            yield n
    elif isinstance(v, list):
        for item in v:
            yield from _port_numbers(item)


def _ports_from_records(records):
    """Port numbers from a list of {"port": ...} records."""
    out = set()
    for r in records or ():
        if isinstance(r, dict):
            out.update(_port_numbers(r.get("port")))
    return frozenset(out)


def detection_ports(d):
    """Tier 1: the port the scanner reported for this detection ('0'/'' = none)."""
    out = set()
    for field in C.DETECTION_PORT_FIELDS:
        out.update(_port_numbers(d.get(field)))
    return frozenset(out)


def inferred_ports(d):
    """Tiers 2 + 3: every open port the combiner tied to the detection."""
    return _ports_from_records(d.get(C.INFERRED_PORT_FIELD))


def _inferred_records(d, evidence):
    return [r for r in (d.get(C.INFERRED_PORT_FIELD) or ())
            if isinstance(r, dict) and (r.get("evidence") or "service") == evidence]


def service_ports(d):
    """Tier 2: open ports whose detected service names the QID's product."""
    return _ports_from_records(_inferred_records(d, "service"))


def protocol_ports(d):
    """Tier 3: open ports speaking a protocol the QID's product is served over.
    -> (ports, sorted service names that matched)."""
    recs = _inferred_records(d, "protocol")
    names = sorted({n for r in recs for n in (r.get("matched") or ())})
    return _ports_from_records(recs), names


def asset_ports(asset):
    """Tier 3: the asset's open-port inventory (empty if never inventoried)."""
    return _ports_from_records(asset.get(C.ASSET_PORT_FIELD))


def parse_port_spec(spec):
    """Route ports -> frozenset of ints, or None for 'no restriction'."""
    if spec is None or spec == "" or spec == []:
        return None
    out = set()
    for item in (spec if isinstance(spec, list) else [spec]):
        text = str(item).strip().lower()
        if text in ("*", "any", "all"):
            return None
        for lo, hi in re.findall(r"(\d+)(?:\s*-\s*(\d+))?", text):
            lo = int(lo)
            hi = int(hi) if hi else lo
            out.update(range(max(0, lo), min(65535, hi) + 1))
    return frozenset(out) if out else None


def fmt_ports(ports, limit=8):
    ports = sorted(ports)
    text = ",".join(map(str, ports[:limit]))
    return text + (f",+{len(ports) - limit}" if len(ports) > limit else "")


# port_src -> evidence tier ("" = no port evidence)
EVIDENCE_TIER = {"det": "scanner", "inferred": "service match", "protocol": "protocol match",
                 "": "assumed"}


def evidence_tier(c):
    """Tier name of a candidate's port evidence, with the matched protocols for a protocol match."""
    tier = EVIDENCE_TIER.get(c.port_src, "assumed")
    if c.port_src == "protocol" and getattr(c, "port_match", None):
        tier += f" ({', '.join(c.port_match)})"
    return tier


def port_evidence(c, route_ports=None):
    """'port 443, evidence: scanner' / 'port unknown, evidence: assumed'."""
    if not c.ports:
        return "port unknown, evidence: assumed"
    shown = c.ports & route_ports if route_ports is not None else c.ports
    return f"port {fmt_ports(shown or c.ports)}, evidence: {evidence_tier(c)}"


def port_note(c, route_ports=None):
    return f"  [{port_evidence(c, route_ports)}]"


EVIDENCE_RANK = {"det": 0, "inferred": 1, "protocol": 2, "": 3}


def vuln_port_evidence(v):
    """Port evidence of a vulnerability node: its strongest instance's."""
    return port_evidence(min(v.instances, key=lambda c: EVIDENCE_RANK.get(c.port_src, 3)))


def accepted_port_src(src):
    return (src == "det" or (src == "inferred" and C.ACCEPT_INFERRED_PORTS)
            or (src == "protocol" and C.ACCEPT_PROTOCOL_PORTS))


def route_block_reason(x, route_ports):
    """Why none of host x's detections can cross a route allowing route_ports."""
    vec_ok = [c for c in x.local_cands if c.av in C.ROUTED_VECTORS]
    if not vec_ok:
        return "vector", (f"only AV:{'/'.join(x.local_avs)} detection(s): cannot cross a route; "
                          "needs a foothold on its own segment")
    with_port = [c for c in vec_ok if accepted_port_src(c.port_src) and c.ports]
    if not with_port:
        return "no_port", "no port evidence for its network detection(s) (port unknown)"
    seen = frozenset().union(*(c.ports for c in with_port))
    return "mismatch", (f"vulnerable service on port(s) {fmt_ports(seen)}; "
                        f"route allows {fmt_ports(route_ports)}")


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


def likelihood_factor(epss, p5, p95):
    """Likelihood penalty f of the "risk" cost model, log-linear in EPSS, in two segments:
      EPSS <= P95:  n = ln(EPSS / P5) / ln(P95 / P5) (clamped to 0..1)   f = RISK_F_MAX .. 1
      EPSS >  P95:  t = ln(EPSS / P95) / ln(1 / P95) (0 at P95, 1 at EPSS = 1)
                                                                          f = 1 .. RISK_F_MIN
    f is 1 at P95, so a CVSS 10 detection at P95 costs 1."""
    epss = min(1.0, max(epss, 1e-9))
    if epss <= p95:
        n = min(1.0, max(0.0, math.log(epss / p5) / math.log(p95 / p5)))
        return 1.0 + (C.RISK_F_MAX - 1.0) * (1.0 - n)
    t = min(1.0, math.log(epss / p95) / math.log(1.0 / p95))
    return 1.0 - (1.0 - C.RISK_F_MIN) * t


def epss_info(d, score):
    """How EPSS enters the cost of detection d: SimpleNamespace(raw, used, floor, source, p).
    used = max(raw EPSS, floor), floor = C.EPSS_FLOOR or P5 (x C.EPSS_EASY_EXPLOIT_MULT with an
    easy-exploit threat-intel label); p = used x CVSS temporal / 10 = success probability.
    source: "epss" (EPSS used as is), "floor" (EPSS below the floor), "none" (no EPSS)."""
    raw = _to_float(d.get(C.EPSS_FIELD))
    p5 = _to_float(d.get("EPSS_P5")) or C.EPSS_P5
    p95 = _to_float(d.get("EPSS_P95")) or C.EPSS_P95
    floor = p5 if C.EPSS_FLOOR is None else C.EPSS_FLOOR
    if cti_labels(d) & _norm_set(C.EASY_EXPLOIT_LABELS):
        floor *= C.EPSS_EASY_EXPLOIT_MULT
    floor = min(1.0, max(floor, 1e-9))
    if raw is None:
        used, source = floor, "none"
    elif raw < floor:
        used, source = floor, "floor"
    else:
        used, source = min(1.0, raw), "epss"
    p = used * max(C.MIN_SCORE_FOR_COST, score) / 10.0
    return SimpleNamespace(raw=raw, used=used, floor=floor, source=source, p=p,
                           p5=p5, p95=p95, f=likelihood_factor(used, p5, p95))


def step_cost(score, d=None, model=None):
    """Cost of one exploit step (the models need the detection d for EPSS, see epss_info):
      "risk": (10 / exploitability) ** RISK_IMPACT_EXP x f(EPSS used), see likelihood_factor
      "epss": -ln(EPSS used x exploitability / 10)
      "cvss": (10 / exploitability) ** 2, with a floor so a 0 score does not divide by zero."""
    model = model or C.COST_MODEL
    sev = (10.0 / max(C.MIN_SCORE_FOR_COST, score))
    if model == "risk" and d is not None:
        return sev ** C.RISK_IMPACT_EXP * epss_info(d, score).f
    if model == "epss" and d is not None:
        return -math.log(epss_info(d, score).p)
    return sev ** 2


def set_hop_costs(assets):
    """Price the pivot (host -> segment) and the route crossing as reference exploit steps under
    the active C.COST_MODEL: step_cost of a CVSS C.HOP_REF_CVSS detection with EPSS
    C.SEGMENT_HOP_EPSS / C.ROUTED_HOP_EPSS. The EPSS percentile bounds (for "risk") are taken
    from the data (epss.py writes them on every detection) so hops and exploits share one scale."""
    bounds = next(((d.get("EPSS_P5"), d.get("EPSS_P95")) for a in assets for d in detections_of(a)
                   if _to_float(d.get("EPSS_P5")) and _to_float(d.get("EPSS_P95"))),
                  (C.EPSS_P5, C.EPSS_P95))

    def ref(epss):
        d = {C.EPSS_FIELD: epss, "EPSS_P5": bounds[0], "EPSS_P95": bounds[1]}
        return step_cost(C.HOP_REF_CVSS, d)

    C.SEGMENT_HOP_COST = round(ref(C.SEGMENT_HOP_EPSS), 4)
    C.ROUTED_HOP_COST = round(ref(C.ROUTED_HOP_EPSS), 4)
    print(f"Hop costs ({C.COST_MODEL}): pivot {C.SEGMENT_HOP_COST:g} (CVSS {C.HOP_REF_CVSS:g}, "
          f"EPSS {C.SEGMENT_HOP_EPSS:g}), route {C.ROUTED_HOP_COST:g} (CVSS {C.HOP_REF_CVSS:g}, "
          f"EPSS {C.ROUTED_HOP_EPSS:g})")


def epss_text(e):
    """One line for tooltips / path explanations."""
    if e.source == "epss":
        return f"EPSS {e.raw:.4f}"
    if e.source == "floor":
        return f"EPSS {e.raw:.4f} raised to the floor {e.used:.4f}"
    return f"no EPSS, floor {e.used:.4f}"


def scale_compromised(value):
    """Map a raw compromised value onto COMP_SCALE_MIN..COMP_SCALE_MAX using fixed,
    log-spaced bounds, so the result does not depend on which hosts are in the data."""
    worst, best = ((C.COMP_VALUE_WORST_EPSS, C.COMP_VALUE_BEST_EPSS) if C.COST_MODEL == "epss"
                   else (C.COMP_VALUE_WORST, C.COMP_VALUE_BEST))
    lo, hi = math.log10(worst), math.log10(best)
    x = math.log10(max(value, 1e-12))
    frac = max(0.0, min(1.0, (x - lo) / (hi - lo)))
    return C.COMP_SCALE_MIN + frac * (C.COMP_SCALE_MAX - C.COMP_SCALE_MIN)


# ---------------------------------------------------------------------------
# Per-asset exposure
# ---------------------------------------------------------------------------

def _summarize(items):
    """Cheapest candidate (one per QID) ->
    (cost, score, label, ports, port_src, av, chosen candidate, number of usable QIDs) or None.
    The label shows the cheapest detection plus how many others are usable."""
    best = {}
    for c in items:
        key = c.qid or c.label
        cur = best.get(key)
        if cur is None or (c.cost, -c.score) < (cur.cost, -cur.score):
            best[key] = c
    ordered = sorted(best.values(), key=lambda c: (c.cost, -c.score, c.label))
    if not ordered:
        return None
    top = ordered[0]
    extra = len(ordered) - 1
    return (top.cost, top.score, top.label + (f"  (+{extra} more)" if extra else ""),
            top.ports, top.port_src, top.av, top, len(ordered))


def _group_vulns(items):
    """One vulnerability object per QID (falls back to the label when there is no QID).
    A QID can be detected more than once on a host (e.g. on two ports); every instance is
    kept so access gating (vector / port) can use whichever instance fits. The exploit cost
    is the cheapest instance's: Qualys scores are per QID, so instances share a score."""
    groups = defaultdict(list)
    for c in items:
        groups[c.qid or c.label].append(c)
    out = []
    for key, inst in groups.items():
        inst.sort(key=lambda c: (c.cost, -c.score, c.label))
        best = inst[0]
        out.append(SimpleNamespace(
            key=key, best=best, instances=inst, cost=best.cost, score=best.score,
            label=best.label, title=best.title, epss=best.epss,
            short=f"QID {best.qid}" if best.qid else (best.label or "unnamed detection")))
    out.sort(key=lambda v: (v.cost, -v.score, v.label))
    return out


def vuln_access(v, mode, route_ports=None):
    """Cheapest instance of vulnerability v reachable in this way, or None.
    mode: 'entry' (from the internet), 'lat' (same segment), 'routed' (across a route
    that allows route_ports; None = any port)."""
    for c in v.instances:
        if mode == "entry":
            ok = c.av in C.ENTRY_VECTORS
        elif mode == "lat":
            ok = lateral_vector_ok(c.av)
        else:
            ok = c.av in C.ROUTED_VECTORS and (
                route_ports is None
                or (accepted_port_src(c.port_src) and bool(c.ports & route_ports)))
        if ok:
            return c
    return None


def evaluate_asset(asset):
    """slots:
      'lat'   attacker already on the same segment (any AV:N / AV:A detection)
      'entry' attacker on the internet (AV:N detections)
    each None or (cost, score, label, ports, port_src, av). via_route(route_ports) gives the same
    tuple for an attacker on ANOTHER segment crossing a route that allows
    route_ports (None = any port); see "Crossing a route" in the module docstring.
    vulns: every usable detection grouped per QID, the vulnerability nodes of the graph."""
    dets = detections_of(asset)
    cands = []
    for d in dets:
        if C.ONLY_CONFIRMED and not is_confirmed(d):
            continue
        score = detection_score(d)
        if score is None:
            continue
        dp, sp = detection_ports(d), service_ports(d)
        pp, pmatch = protocol_ports(d)
        if dp:
            ports, src = dp, "det"
        elif sp:
            ports, src = sp, "inferred"
        elif pp:
            ports, src = pp, "protocol"
        else:
            ports, src = frozenset(), ""
        cands.append(SimpleNamespace(
            cost=step_cost(score, d), score=score, av=attack_vector(d), pr=privileges_required(d),
            epss=epss_info(d, score),
            label=_detection_label(d) or "", qid=_qid(d), ports=ports, port_src=src,
            port_match=pmatch if src == "protocol" else [],
            cves=_cve_list(d), products=product_list(d),
            title=str(d.get("TITLE") or d.get("title") or ""), control_why=control_reason(d),
            fail=step_failure(d)))

    reachable = [c for c in cands
                 if lateral_vector_ok(c.av) and c.score >= C.EXPLOITABLE_SCORE_THRESHOLD]
    color_score = max((c.score for c in reachable), default=0.0)   # DoS exposure stays visible
    needs_priv = [c for c in reachable if c.fail is None and not remote_pr_ok(c.pr)]
    local = [c for c in reachable if c.fail is None and remote_pr_ok(c.pr)]
    failing = [c for c in reachable if c.fail is not None]
    no_control = _summarize(failing)
    no_step_reason = "no detection gives control of the host (low impact)"
    entry = [c for c in cands
             if c.av in C.ENTRY_VECTORS and c.fail is None and remote_pr_ok(c.pr)
             and c.score >= C.EXPLOITABLE_SCORE_THRESHOLD]
    usable = [c for c in cands
              if c.fail is None and c.score >= C.EXPLOITABLE_SCORE_THRESHOLD
              and remote_pr_ok(c.pr) and (lateral_vector_ok(c.av) or c.av in C.ENTRY_VECTORS)]

    def via_route(route_ports):
        return _summarize([c for c in local if c.av in C.ROUTED_VECTORS and
                           (route_ports is None or
                            (accepted_port_src(c.port_src) and bool(c.ports & route_ports)))])

    return SimpleNamespace(slots={"lat": _summarize(local), "entry": _summarize(entry)},
                           via_route=via_route, local_cands=local, no_control=no_control,
                           needs_priv=needs_priv,
                           no_step_reason=no_step_reason, no_step_kind="no_control",
                           local_avs=sorted({c.av or "?" for c in local}),
                           color_score=color_score, n_detections=len(dets),
                           vulns=_group_vulns(usable))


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


def segment_scope_parts(asset):
    """(base scope, *extras) where extras follow C.SCOPE_EXTRA_FIELDS, read from vmNetwork.
    Lower-cased because Azure resource group casing is inconsistent between APIs."""
    vm = asset.get("vmNetwork") if isinstance(asset.get("vmNetwork"), dict) else {}
    extras = tuple(str(vm.get(f) or "").strip().lower() for f in C.SCOPE_EXTRA_FIELDS)
    return (segment_scope(asset), *extras)


def _scope_id(scope):
    """Scope string used inside the segment id; extras are only appended when set."""
    base, *extras = scope
    return base + "".join(f"#{n}={v}" for n, v in zip(C.SCOPE_EXTRA_FIELDS, extras) if v)


def raw_segment_claims(asset):
    """[(kind, value, scope, is_heuristic, is_vm)] or None if unplaced.
    scope is a tuple: (base scope, *extras), see segment_scope_parts."""
    scope = segment_scope_parts(asset)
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
    """Fold gateways inside a known same-scope CIDR into that CIDR's segment.
    Extras (subscription / resource group) separate segments, but are only printed in the
    label when more than one distinct value exists for the same CIDR + base scope."""
    nets = defaultdict(list)
    for claims in claims_by_asset.values():
        for kind, val, scope, _h, _vm in claims or ():
            if kind == "net":
                nets[scope].append(ipaddress.ip_network(val))

    # pass 1: fold gateways, and record which extra values occur per (cidr/gateway, base scope)
    folded = {}
    variants = defaultdict(lambda: [set() for _ in C.SCOPE_EXTRA_FIELDS])
    for key, claims in claims_by_asset.items():
        rows = []
        for kind, val, scope, heur, vm in claims or ():
            if kind == "gw":
                try:
                    gw = ipaddress.ip_address(val)
                except ValueError:
                    gw = None
                if gw is not None:
                    cands = [n for n in nets[scope] if n.version == gw.version and gw in n]
                    if cands:
                        kind, val = "net", str(max(cands, key=lambda n: n.prefixlen))
            rows.append((kind, val, scope, heur, vm))
            for slot, v in zip(variants[(val, scope[0])], scope[1:]):
                slot.add(v)
        folded[key] = rows

    # pass 2: build ids and labels
    out = {}
    for key, rows in folded.items():
        segs = {}
        for kind, val, scope, heur, vm in rows:
            scope_id = _scope_id(scope)
            sid = f"{kind}:{scope_id}|{val}" if scope_id else f"{kind}:{val}"
            shown = variants[(val, scope[0])]
            parts = [scope[0]] if scope[0] else []
            parts += [v for v, slot in zip(scope[1:], shown) if v and len(slot) > 1]
            label = f"{val} [{', '.join(parts)}]" if parts else val
            prev = segs.get(sid)
            segs[sid] = (label, heur, vm or (prev[2] if prev else False))
        out[key] = [(sid, *v) for sid, v in segs.items()]
    return out


def _scope_extras(scope_id):
    """{'subscriptionId': '...', 'resourceGroupName': '...'} parsed from the '#name=value'
    suffixes of a segment's scope string (only the extras that were set)."""
    out = {}
    for part in scope_id.split("#")[1:]:
        name, _, val = part.partition("=")
        out[name] = val
    return out


def _seg_parts(seg_id):
    rest = seg_id.split(":", 1)[1]
    scope, sep, value = rest.partition("|")
    return (scope, value) if sep else ("", rest)


def load_routes(path, segment_nodes):
    """[(from_segment, to_segment, allowed_ports_or_None)] (directed)."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    routes = data.get("routes", []) if isinstance(data, dict) else data

    def wanted_extras(r, side):
        """{field: value} the rule requires on one side, from 'from_<field>' / 'to_<field>'."""
        want = {}
        for f in C.SCOPE_EXTRA_FIELDS:
            v = r.get(f"{side}_{f}")
            if v not in (None, ""):
                want[f] = str(v).strip().lower()
        return want

    def match(name, scope, want):
        hits = []
        for sid in segment_nodes:
            s_scope, s_val = _seg_parts(sid)
            if not (sid == name or s_val == name):
                continue
            if scope and s_scope != scope and s_scope.split("#")[0] != scope:
                continue
            have = _scope_extras(s_scope)
            if any(have.get(f) != v for f, v in want.items()):
                continue
            hits.append(sid)
        return hits

    out, unmatched = [], 0
    for r in routes:
        src = match(str(r.get("from")), r.get("scope"), wanted_extras(r, "from"))
        dst = match(str(r.get("to")), r.get("scope"), wanted_extras(r, "to"))
        if not src or not dst:
            unmatched += 1
            continue
        ports = parse_port_spec(r.get("ports"))
        for a in src:
            for b in dst:
                if a != b:
                    out.append((a, b, ports))
                    if r.get("bidirectional", True):
                        out.append((b, a, ports))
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


def is_vm_asset(asset):
    """VM = the asset carries a vmNetwork block with a state."""
    vm = asset.get("vmNetwork")
    return isinstance(vm, dict) and vm.get("state") is not None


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
    total = with_ports = with_inferred = n_control = with_product = 0
    seen, label_counts, types = Counter(), Counter(), Counter()
    for a in assets:
        for d in detections_of(a):
            total += 1
            n_control += step_failure(d) is None
            types[str(d.get(C.DETECTION_TYPE_FIELD) or "unset")] += 1
            with_product += bool(product_list(d))
            raw = d.get(C.CTI_FIELD)
            for it in (raw if isinstance(raw, list) else ([raw] if raw else [])):
                if isinstance(it, dict):
                    it = it.get("#text") or it.get("TEXT") or it.get("value")
                if it:
                    label_counts[str(it)] += 1
            if detection_ports(d):
                with_ports += 1
            elif inferred_ports(d):
                with_inferred += 1
            for f in SCORE_FIELDS + VECTOR_FIELDS:
                if d.get(f) not in (None, "", [], {}):
                    seen[f] += 1
    print(f"Detection field coverage ({total} detections):")
    for name, fields in (("temporal score", SCORE_FIELDS), ("vector", VECTOR_FIELDS)):
        print(f"  {name:15s} present: "
              f"{', '.join(f'{f}={seen[f]}' for f in fields if seen[f]) or 'NONE'}")
    print(f"  {'step rule':15s} {n_control}/{total} give control (usable as attack steps)")
    print(f"  {'product':15s} {with_product}/{total} detections name a product"
          + ("" if with_product else f" (none of C.PRODUCT_FIELDS found: {', '.join(C.PRODUCT_FIELDS)})"))
    print(f"  {'detection type':15s} " + ", ".join(f"{t}={n}" for t, n in types.most_common())
          + ("  (only Confirmed used)" if C.ONLY_CONFIRMED else ""))
    known = _norm_set(C.CONTROL_LABELS)
    if label_counts:
        print("  cti labels     " + ", ".join(
            f"{lab}={n}" + ("" if _norm_label(lab) in known else " (not used)")
            for lab, n in label_counts.most_common()))
    else:
        print("  cti labels     NONE found (C.CTI_FIELD): control is judged on CVSS impact only")
    n_host_ports = sum(1 for a in assets if asset_ports(a))
    n_no_inventory = sum(1 for a in assets if a.get(C.ASSET_PORT_FIELD) is None)
    print(f"  {'port evidence':15s} tier 1 scanner PORT: {with_ports}/{total} detections; "
          f"tier 2 service match only: {with_inferred}; none: {total - with_ports - with_inferred}")
    print(f"  {'asset ports':15s} {n_host_ports}/{len(assets)} assets have open ports listed; "
          f"{n_no_inventory} were never port-inventoried (inventory alone is not evidence)")
    if total and not any(seen[f] for f in SCORE_FIELDS):
        print("  WARNING: no CVSS temporal field matched; no detection can be scored.")
    if total and not (with_ports or with_inferred):
        print("  WARNING: no detection carries port evidence (PORT / INFERRED_PORTS), so no "
              "exploit can cross a port-restricted route. Was the input built with "
              "combine_qualys_assets.py?")


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def analyze(assets, routes_path=None):
    set_hop_costs(assets)
    keys = [asset_identity(a, i) for i, a in enumerate(assets)]
    ip_of = {k: a.get("ip") for k, a in zip(keys, assets)}
    acs_scores = {k: (_to_float(a.get("acs")) or 0) for k, a in zip(keys, assets)}
    external_attack = {k: bool(a.get(C.EXTERNAL_FLAG_FIELD)) for k, a in zip(keys, assets)}
    expo = {k: evaluate_asset(a) for k, a in zip(keys, assets)}
    pr_blocked = Counter(c.pr for x in expo.values() for c in x.needs_priv)
    if pr_blocked:
        print("Not reachable over the network (needs privileges on the host first): "
              + ", ".join(f"PR:{p}={n}" for p, n in sorted(pr_blocked.items())) + " detection(s)")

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
    if not any(any(segment_scope_parts(a)) for a in assets):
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

    seg_hosts = defaultdict(list)
    host_segs = defaultdict(set)
    for host_key, seg_id in host_edges:
        seg_hosts[seg_id].append(host_key)
        host_segs[host_key].add(seg_id)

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
    # Nodes: INTERNET, hosts, segments and vulnerability nodes (one per QID per host).
    #   access  : INTERNET / segment -> [vuln]   cost 0, or C.ROUTED_HOP_COST across a route
    #   exploit : [vuln] -> host                 cost per C.COST_MODEL (risk / epss / cvss)
    #   pivot   : host -> segment                cost C.SEGMENT_HOP_COST
    adj = {}

    def add_edge(u, v, w):
        adj.setdefault(u, []).append((v, w))

    entry_edges, attack_edges, route_edges, routed_attack_edges = [], [], [], []
    exploit_edges = []
    edge_info = {}            # (from, to) -> facts used to explain the edge in the path analysis
    vuln_nodes = {}           # vuln node id -> (host, vulnerability)

    def vuln_node(host, v):
        vid = "vuln:" + re.sub(r'["\\]', "_", f"{host}|{v.key}")
        vuln_nodes.setdefault(vid, (host, v))
        return vid

    # internet -> [vuln] on an externalAttack host
    for k in sorted(ext_attack_set):
        for v in expo[k].vulns:
            c = vuln_access(v, "entry")
            if c is None:
                continue
            vid = vuln_node(k, v)
            add_edge(SOURCE, vid, 0.0)
            entry_edges.append((vid, 0.0, c.label + port_note(c)))
            edge_info[(SOURCE, vid)] = {"kind": "entry", "cost": 0.0, "top": c}

    # same segment: membership (pivot) + segment -> [vuln]
    for host_key, seg_id in host_edges:
        add_edge(host_key, seg_id, C.SEGMENT_HOP_COST)
        edge_info[(host_key, seg_id)] = {"kind": "pivot", "cost": C.SEGMENT_HOP_COST,
                                         "other_segs": len(host_segs[host_key]) - 1}
        for v in expo[host_key].vulns:
            c = vuln_access(v, "lat")
            if c is None:
                continue
            vid = vuln_node(host_key, v)
            add_edge(seg_id, vid, 0.0)
            attack_edges.append((seg_id, vid, 0.0, c.label, c.score))
            edge_info[(seg_id, vid)] = {"kind": "lateral", "cost": 0.0, "top": c}

    # cross-segment: a route only exposes ports; the vulnerability must sit on one of them
    route_ports_by_pair = {}
    if routes_path:
        for a, b, ports in load_routes(routes_path, segment_nodes):
            if (a, b) in route_ports_by_pair:
                prev = route_ports_by_pair[(a, b)]
                route_ports_by_pair[(a, b)] = None if (prev is None or ports is None) else prev | ports
            else:
                route_ports_by_pair[(a, b)] = ports

        best_routed = {}          # (from_segment, vuln node) -> (label, score, to_segment, instance, ports)
        n_blocked = Counter()     # console summary only; blocked attempts are not drawn
        for (a, b), ports in route_ports_by_pair.items():
            route_edges.append((a, b, C.ROUTED_HOP_COST,
                                "routed" + (f" ports {fmt_ports(ports)}" if ports else "")))
            for h in seg_hosts.get(b, ()):
                if a in host_segs[h]:
                    continue                      # already on that wire: local edge is cheaper
                picks = [(v, c) for v in expo[h].vulns
                         for c in [vuln_access(v, "routed", ports)] if c is not None]
                if not picks:
                    if expo[h].slots["lat"] is None:
                        if expo[h].no_control is not None:   # findings, but none is a usable step
                            n_blocked[expo[h].no_step_kind] += 1
                        continue
                    n_blocked[route_block_reason(expo[h], ports)[0]] += 1
                    continue
                for v, c in picks:
                    vid = vuln_node(h, v)
                    if (a, vid) not in best_routed:
                        best_routed[(a, vid)] = (c.label + port_note(c, ports),
                                                 c.score, b, c, ports)
        for (a, vid), (lbl, sc, b, top, rports) in best_routed.items():
            add_edge(a, vid, C.ROUTED_HOP_COST)
            routed_attack_edges.append((a, vid, b, C.ROUTED_HOP_COST, lbl, sc))
            edge_info[(a, vid)] = {"kind": "routed", "cost": C.ROUTED_HOP_COST, "top": top,
                                   "to_seg": b, "route_ports": rports}
        print(f"Routed exploits: {len(routed_attack_edges)} cross-segment access edge(s) into "
              f"vulnerabilities; blocked host/route pairs: {n_blocked['vector']} by attack vector, "
              f"{n_blocked['no_port']} by missing port evidence, {n_blocked['mismatch']} by port "
              f"not allowed, {n_blocked['no_control']} by no control gained (low impact)")
    have_routing = bool(route_edges)

    # [vuln] -> host: exploiting the vulnerability gives control of the host
    for vid, (h, v) in sorted(vuln_nodes.items()):
        add_edge(vid, h, v.cost)
        exploit_edges.append((vid, h, v.cost, v.score))
        edge_info[(vid, h)] = {"kind": "exploit", "cost": v.cost, "vuln": v}
    print(f"Vulnerability nodes: {len(vuln_nodes)} (one per usable QID per host) on "
          f"{len({h for h, _ in vuln_nodes.values()})} host(s)")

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

    # ---- compromised value: cost to reach a high-value asset FROM each host ----
    # Dijkstra on the reversed graph from each high-value target gives the cheapest
    # cost from every node TO that target.
    radj = defaultdict(list)
    for u, nbrs in adj.items():
        for v, w in nbrs:
            radj[v].append((u, w))

    scored = placed if C.COMPROMISED_INCLUDE_VMS else \
        ({k for k, a in zip(keys, assets) if not is_vm_asset(a)} & placed)
    compromised = {}          # host -> (raw value, cost, target, scaled 1-10 score)
    first_seg = {}            # host -> segment it pivots onto on its cheapest route
    for hv in sorted(high_value, key=lambda k: node_labels[k]):   # sorted: ties resolve the same every run
        rdist, _ = dijkstra(radj, hv)
        acs = acs_scores.get(hv, 0)
        for h in scored:
            if h == hv or h not in rdist:
                continue
            val = acs / max(rdist[h], C.PATH_COST_EPS) * C.PATH_VALUE_SCALE
            if h not in compromised or val > compromised[h][0]:
                compromised[h] = (val, rdist[h], hv, scale_compromised(val))
                first_seg[h] = min((s for s in host_segs[h] if s in rdist),
                                   key=lambda s: (rdist[s], s))

    # One analysis per segment: every host that pivots onto the same segment continues
    # along the same path from there, so the path is worked out once per segment.
    seg_groups = defaultdict(list)
    for h, s in first_seg.items():
        seg_groups[s].append(h)
    compromised_groups = []
    for s, hosts in seg_groups.items():
        hosts.sort(key=lambda k: node_labels[k])
        hv = compromised[hosts[0]][2]
        sdist, spreds = dijkstra(adj, s)
        if hv not in sdist:
            continue
        compromised_groups.append({
            "seg": s, "target": hv, "cost": sdist[hv],
            "n_paths": count_shortest_paths(spreds, s, hv),
            "path": enumerate_shortest_paths(spreds, s, hv, 1)[0],
            "hosts": [(h, len(host_segs[h]) - 1) for h in hosts]})
    compromised_groups.sort(key=lambda g: (-max(compromised[h][0] for h, _ in g["hosts"]),
                                           segment_nodes[g["seg"]][0]))

    # ---- why a high-value target has no path (shown in the graph and printed later) ----
    no_path_lines = {}
    for hv, cost, _n, _p in target_reports:
        if cost is not None:
            continue
        why = []
        if not ext_attack_set:
            why.append("no entry points")
        if expo[hv].slots["lat"] is None:
            why.append(expo[hv].no_step_reason if expo[hv].no_control else
                       f"host has {expo[hv].n_detections} detection(s), "
                       "none usable as a lateral step")
        elif have_routing:
            routes_in = [p for (_a, b), p in route_ports_by_pair.items() if b in host_segs[hv]]
            if not routes_in:
                why.append("no route leads into its segment")
            elif all(expo[hv].via_route(p) is None for p in routes_in):
                reasons = sorted({route_block_reason(expo[hv], p)[1] for p in routes_in})
                why.append("; ".join(reasons) + " -- and no other host on its segment "
                           "can be reached as a foothold")
            else:
                why.append("reachable from a neighbouring segment, but no entry point leads there")
        no_path_lines[hv] = why

    return SimpleNamespace(
        acs_scores=acs_scores, expo=expo,
        node_labels=node_labels, segment_nodes=segment_nodes, host_edges=host_edges,
        uf=uf, component_members=component_members,
        structured_roots=structured_roots, noise_roots=noise_roots,
        high_value=high_value, ext_attack_set=ext_attack_set,
        exploitable_network=exploitable_network,
        entry_edges=entry_edges, attack_edges=attack_edges, route_edges=route_edges,
        routed_attack_edges=routed_attack_edges, exploit_edges=exploit_edges,
        vuln_nodes=vuln_nodes,
        no_path_lines=no_path_lines, target_reports=target_reports, have_routing=have_routing,
        edge_info=edge_info, compromised_groups=compromised_groups,
        target_value=target_value, path_edges_to_highlight=path_edges_to_highlight,
        compromised=compromised,
    )


# ---------------------------------------------------------------------------
# Results (printed last, after the DOT file is written)
# ---------------------------------------------------------------------------

PORT_SRC_LONG = {"det": "reported by the scanner",
                 "inferred": "open port whose detected service names the product",
                 "protocol": "open port whose IANA service is a protocol the product is served over"}


AV_PLAIN = {"N": "exploitable over the network", "A": "exploitable from the same local network only",
            "L": "exploitable locally only", "P": "exploitable with physical access only"}


def _av_phrase(av):
    if not av:
        return "no attack-vector data (treated as reachable)"
    return f"AV:{av} ({AV_PLAIN.get(av, 'unknown vector')})"


def _port_phrase(top, route_ports):
    if not top.ports:
        return ("port unknown, evidence: assumed (no port on record; exposure is assumed from "
                f"{C.EXTERNAL_FLAG_FIELD} and the AV:N vector)")
    return f"{port_evidence(top, route_ports)} ({PORT_SRC_LONG.get(top.port_src, 'source unknown')})"


def explain_edge(R, u, v, hop_name):
    """One sentence saying why the edge u -> v is possible, from the facts recorded when
    the graph was built (the same rules that decided the edge)."""
    info = R.edge_info.get((u, v))
    if info is None:
        return "no explanation recorded"
    kind = info["kind"]
    if kind == "pivot":
        text = "the compromised host sits on this segment, so the attacker is on that network"
        if info["other_segs"]:
            text += f" (multi-homed host, also on {info['other_segs']} other segment(s))"
        return text

    if kind == "exploit":
        vul = info["vuln"]
        det = vul.label + (f" ({vul.title})" if vul.title else "")
        return (f"exploit {det}: CVSS temporal {vul.score:g}"
                + (f", {epss_text(vul.epss)}" if C.COST_MODEL != "cvss" else "")
                + (f", likelihood factor {vul.epss.f:.2f}" if C.COST_MODEL == "risk" else "")
                + f", step cost {vul.cost:.2f}; "
                f"gives control: {vul.best.control_why or 'control check disabled'}, "
                f"so the attacker now controls {hop_name(v)}")

    top = info["top"]
    host = hop_name(R.vuln_nodes[v][0])
    if kind == "entry":
        return (f"{host} has {C.EXTERNAL_FLAG_FIELD} set and the detection is {_av_phrase(top.av)}, "
                f"so it can be reached from the internet; {_port_phrase(top, None)}")
    if kind == "lateral":
        return (f"the attacker is on the same segment as {host}, so no route or port is needed; "
                f"the detection is {_av_phrase(top.av)}")
    rports = info["route_ports"]
    route = (f"route {hop_name(u)} -> {hop_name(info['to_seg'])} allows "
             + ("all ports" if rports is None else f"port(s) {fmt_ports(rports)}"))
    allowed = "allowed by the route" if rports is not None else "not restricted by the route"
    return (f"{route}; the detection is AV:N so it can cross a route, {_port_phrase(top, rports)}, "
            f"{allowed}; route crossing cost {C.ROUTED_HOP_COST:g}")


def print_path_steps(R, path, hop_name, indent="          "):
    """One explained line per edge of the path, with the cost of the edge and a running total."""
    running = 0.0
    for u, v in zip(path, path[1:]):
        info = R.edge_info.get((u, v))
        step = info["cost"] if info else 0.0
        running += step
        line = (f"{hop_name(u)} -> {hop_name(v)}: {explain_edge(R, u, v, hop_name)}"
                f"  [cost {step:.2f}, total {running:.2f}]")
        if C.EXPLAIN_WIDTH:
            print(textwrap.fill(line, width=C.EXPLAIN_WIDTH, initial_indent=indent,
                                subsequent_indent=indent + "    "))
        else:
            print(indent + line)


def print_compromised_analysis(R, hop_name):
    """Why a compromised host can reach a high-value asset: one analysis per segment."""
    node_labels, acs_scores = R.node_labels, R.acs_scores
    print("\n--- Compromised value analysis ---")
    print("(one analysis per segment: every compromised host first pivots onto its segment, "
          "then the same path applies)")
    if not R.compromised_groups:
        print("  none (no host can reach a high-value asset in the model)")
    total = len(R.compromised_groups)
    for i, g in enumerate(R.compromised_groups, 1):
        seg, hv = g["seg"], g["target"]
        print("\n  " + "=" * 78)
        print(f"  SEGMENT ANALYSED ({i} of {total}): {hop_name(seg)}")
        print("  " + "=" * 78)
        print(f"  Cheapest way to a high-value asset: {node_labels[hv]} "
              f"(ACS {acs_scores.get(hv, 0):g}), cost from the segment {g['cost']:.2f}")
        print("      Compromised hosts that start here (pivot onto the segment costs "
              f"{C.SEGMENT_HOP_COST:g}, then the path below):")
        for h, other in g["hosts"]:
            val, cost, _hv, scaled = R.compromised[h]
            note = (f"; multi-homed, also on {other} other segment(s), this is its cheapest way out"
                    if other else "")
            print(f"          {node_labels[h]}: compromised score {scaled:.1f}/10 "
                  f"(raw {val:.2f}, total cost {cost:.2f}){note}")
        print("      Pivot: the compromised host sits on this segment, so the attacker is on that network.")
        print("      " + " -> ".join(hop_name(p) for p in g["path"]))
        print_path_steps(R, g["path"], hop_name)
        if g["n_paths"] > 1:
            print(f"      (+{g['n_paths'] - 1} other path(s) with the same cost not shown)")


def print_compromised_list(R, hop_name):
    node_labels, acs_scores = R.node_labels, R.acs_scores
    scope = "all hosts incl. VMs" if C.COMPROMISED_INCLUDE_VMS else "non-VM hosts"
    print(f"\n--- Compromised value ({scope} that can reach a high-value asset) ---")
    if not R.compromised:
        print("  none (no host can reach a high-value asset in the model)")
    for h, (val, cost, hv, scaled) in sorted(R.compromised.items(),
                                             key=lambda e: (-e[1][0], node_labels[e[0]])):
        print(f"  {node_labels[h]}: compromised score={scaled:.1f}/10  (raw={val:.2f}  "
              f"cost={cost:.2f})  -> {node_labels[hv]} (ACS {acs_scores.get(hv, 0):g})")


def print_shortest_paths(R, hop_name):
    node_labels, acs_scores = R.node_labels, R.acs_scores
    print("\n--- Internet entry analysis ---")
    print("(only analysis the most critical path from entry to high-value targets)")
    print("\n  " + "=" * 78)
    print("  " + "Shortest attack paths to high-value targets")
    print("  " + "=" * 78)
    print(f"  (each [QID on host] is one vulnerability node; "
          f"exploit cost on [vulnerability] -> host = "
          + {"risk": "(10 / CVSS temporal)^2 x f(EPSS)",
             "epss": "-ln(EPSS x CVSS temporal / 10)"}.get(C.COST_MODEL, "(10 / CVSS temporal)^2")
          + "; "
          f"High-value target = ACS >= {C.HIGH_VALUE_ACS_THRESHOLD}; "
          f"{C.SEGMENT_HOP_COST} host -> segment, "
          f"{C.ROUTED_HOP_COST:g} per route crossed (segment -> [vulnerability]); "
          f"path value = ACS / all steps combined cost x {C.PATH_VALUE_SCALE:g}) ---")
    if not R.have_routing:
        print("NOTE: no routing data; segments are isolated islands joined only by "
              "multi-homed hosts.")
    for hv, cost, n_paths, paths in R.target_reports:
        label = node_labels[hv]
        if cost is None:
            why = R.no_path_lines.get(hv, [])
            print(f"  {label}: NO PATH IN MODEL"
                  + (f" ({'; '.join(why)})" if why else "")
                  + ("" if R.have_routing else " (no pivot in the data -- NOT proof of unreachable)"))
            continue
        print(f"  {label}: cost={cost:.2f}  ACS={acs_scores.get(hv, 0):g}  "
              f"path value={R.target_value[hv]:.2f}  "
              f"({n_paths} equal-cost shortest path{'s' if n_paths != 1 else ''})")
        for path in paths:
            print("      " + " -> ".join(hop_name(p) for p in path))
            print_path_steps(R, path, hop_name)
            print()
        if n_paths > len(paths):
            print(f"      ... +{n_paths - len(paths)} more (all highlighted in the graph)")


RESULT_SECTIONS = {
    "compromised": print_compromised_list,
    "compromised_analysis": print_compromised_analysis,
    "shortest_paths": print_shortest_paths,
}


def _capture(section, R, hop_name):
    """Run a print section and return its text instead of printing it."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        section(R, hop_name)
    return buf.getvalue()


def print_results(R):
    def hop_name(p):
        if p == SOURCE:
            return "INTERNET"
        if p in R.vuln_nodes:
            h, v = R.vuln_nodes[p]
            return f"[{v.short} on {R.node_labels[h]}]"
        return R.node_labels.get(p, R.segment_nodes.get(p, (p,))[0])

    wanted = list(dict.fromkeys((*C.RESULT_ORDER, *C.ANALYSIS_TXT_SECTIONS)))
    for name in wanted:
        if name not in RESULT_SECTIONS:
            raise SystemExit(f"Unknown section {name!r} in C.RESULT_ORDER / C.ANALYSIS_TXT_SECTIONS; "
                             f"use any of {sorted(RESULT_SECTIONS)}")
    texts = {name: _capture(RESULT_SECTIONS[name], R, hop_name) for name in wanted}

    for name in C.RESULT_ORDER:                       # console
        print(texts[name], end="")

    if C.ANALYSIS_TXT_PATH and C.ANALYSIS_TXT_SECTIONS:   # txt file
        body = "".join(texts[name].strip("\n") + "\n\n" for name in C.ANALYSIS_TXT_SECTIONS)
        with open(C.ANALYSIS_TXT_PATH, "w", encoding="utf-8") as w:
            w.write("NETWORK ANALYSIS\n" + "=" * 78 + "\n\n" + body)
        print(f"\nAnalysis written to: {C.ANALYSIS_TXT_PATH}")


# ---------------------------------------------------------------------------
# DOT output
# ---------------------------------------------------------------------------

def write_dot(R, output_path, style):
    node_labels, segment_nodes, expo, uf = R.node_labels, R.segment_nodes, R.expo, R.uf
    hl_edges = R.path_edges_to_highlight
    path_nodes = {n for e in hl_edges for n in e}

    def host_of(vid):
        return R.vuln_nodes[vid][0]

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

    # vulnerability nodes: cheapest C.MAX_VULNS_DRAWN_PER_HOST per host (0 = all),
    # plus every vulnerability on a highlighted path
    vulns_by_host = defaultdict(list)
    for vid, (h, v) in R.vuln_nodes.items():
        if h in keep_hosts:
            vulns_by_host[h].append((v.cost, -v.score, v.label, vid))
    drawn_vulns, hidden_by_host = set(), Counter()
    for h, items in vulns_by_host.items():
        items.sort()
        for i, (*_, vid) in enumerate(items):
            if not C.MAX_VULNS_DRAWN_PER_HOST or i < C.MAX_VULNS_DRAWN_PER_HOST or vid in path_nodes:
                drawn_vulns.add(vid)
            else:
                hidden_by_host[h] += 1
    drawn_by_host = defaultdict(list)
    for h, items in vulns_by_host.items():
        drawn_by_host[h] = [vid for *_, vid in items if vid in drawn_vulns]

    def tip(text):
        return f'tooltip="{escape_label(text)}"'

    lines = [
        "digraph attack_graph {", "  rankdir=LR;", "  compound=true;", "  forcelabels=true;",
        "  node [shape=ellipse, fontsize=11];", "  edge [fontsize=10];", "",
        f'  "{SOURCE}" [label="INTERNET", shape=doubleoctagon, style=filled, '
        f'fillcolor="#333333", fontcolor=white];', "",
    ]

    def host_node_line(key, indent="  "):
        score = expo[key].color_score
        acs = R.acs_scores.get(key, 0)
        display = escape_label(node_labels[key])
        comp = R.compromised.get(key)
        is_hv = key in R.high_value
        is_entry = key in R.ext_attack_set
        fill = severity_color(score)

        parts = [display, f"exploit {score:.1f}"]
        tip_parts = [f"{node_labels[key]}", f"exploit {score:.1f}", f"ACS {acs:g}"]
        if is_hv:
            parts[1] = f"exploit {score:.1f}  ACS {acs:g}"
            val = R.target_value.get(key)
            if val is not None:
                parts.append(f"path value {val:.2f}")
                tip_parts.append(f"path value {val:.2f}")
            else:
                why = R.no_path_lines.get(key, [])
                parts.append("NO PATH IN MODEL")
                core = why[0].split(" -- ")[0].split("; needs")[0] if why else ""
                parts += [escape_label(w) for w in textwrap.wrap(core, 30)]
                tip_parts.append("no path in model: " + "; ".join(why))
        if comp:
            parts.append(f"compromised {comp[3]:.1f}/10")
            tip_parts.append(f"compromised {comp[3]:.1f}/10 (raw {comp[0]:.2f}, cost {comp[1]:.2f}) "
                             f"-> {node_labels[comp[2]]}")
        if hidden_by_host[key]:
            parts.append(f"+{hidden_by_host[key]} vulns not drawn")
            tip_parts.append(f"{hidden_by_host[key]} more usable vulnerabilities not drawn "
                             f"(C.MAX_VULNS_DRAWN_PER_HOST)")
        label = "\\n".join(parts)

        attrs = [f'label="{label}"', f'style="{"filled,bold" if is_hv else "filled"}"',
                 f'fillcolor="{fill}"', tip(" | ".join(tip_parts))]
        if is_hv:
            attrs += ['color="gold"', 'penwidth=4', 'peripheries=2', 'fontsize=12']
        elif is_entry:
            attrs += ['color="green"', 'penwidth=2']
        elif uf.find(key) in R.noise_roots:
            attrs += ['color="gray70"', 'fontsize=8', 'width=0.3', 'height=0.2']
        return f'{indent}"{key}" [{", ".join(attrs)}];'

    def vuln_node_line(vid, indent="  "):
        host, v = R.vuln_nodes[vid]
        best = v.best
        parts = [v.short]
        if best.products:
            parts += textwrap.wrap(_product_text(best.products), C.PRODUCT_LABEL_WIDTH) or []
        if best.qid and best.cves:
            parts.append(_cve_text(best.cves))
        parts.append(f"CVSS {v.score:g}" + (f"  EPSS {v.epss.used:.3f}" if C.COST_MODEL != "cvss" else "")
                     + f"  cost {v.cost:.2f}")
        ports = frozenset().union(*(c.ports for c in v.instances))
        tip_parts = [f"{v.label} on {node_labels[host]}"]
        if best.products:
            tip_parts.append("product: " + ", ".join(best.products))
        if v.title:
            tip_parts.append(v.title)
        tip_parts += [f"CVSS temporal {v.score:g}, {_av_phrase(best.av)}"]
        if C.COST_MODEL != "cvss":
            tip_parts.append(epss_text(v.epss))
        tip_parts += [
                      f"gives control: {best.control_why or 'control check disabled'}",
                      f"port(s) {fmt_ports(ports)}" if ports else "no port data"]
        on_path = vid in path_nodes
        label = "\\n".join(escape_label(p) for p in parts)
        attrs = [f'label="{label}"', "shape=box",
                 'style="rounded,filled"', f'fillcolor="{severity_color(v.score)}"', "fontsize=9",
                 f'color="{"orange" if on_path else "gray30"}"', f"penwidth={3 if on_path else 1}",
                 tip(" | ".join(tip_parts))]
        return f'{indent}"{vid}" [{", ".join(attrs)}];'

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
        hv_in = [h for h in hosts if h in R.high_value]
        has_hv = bool(hv_in)
        cluster_i += 1
        kind = "Subnet" if any(segment_nodes[s][2] for s in segs) else "Component"
        unreachable = has_hv and all(R.target_value.get(h) is None for h in hv_in)
        title = f"{kind} {cluster_i}: {component_title(segs)}" + \
                ("  [HIGH-VALUE TARGET INSIDE" + (" - NOT REACHABLE IN MODEL]" if unreachable else "]")
                 if has_hv else "")
        lines += [f"  subgraph cluster_{cluster_i} {{", f'    label="{escape_label(title)}";',
                  "    fontsize=12;", f'    color="{"gold" if has_hv else "black"}";']
        for key in sorted(hosts, key=lambda k: node_labels[k]):
            lines.append(host_node_line(key, "    "))
            for vid in drawn_by_host.get(key, ()):
                lines.append(vuln_node_line(vid, "    "))
        for seg_id in sorted(segs):
            lines.append(segment_node_line(seg_id, "    "))
        lines += ["  }", ""]
    for root in sorted(R.noise_roots):
        members = R.component_members[root]
        for key in sorted(members["hosts"] & keep_hosts, key=lambda k: node_labels[k]):
            lines.append(host_node_line(key))
            for vid in drawn_by_host.get(key, ()):
                lines.append(vuln_node_line(vid))
        for seg_id in sorted(members["segments"] & keep_segs):
            lines.append(segment_node_line(seg_id))

    lines += ["", "  // -- entry access edges: INTERNET -> [vulnerability] (hover for detail) --"]
    for vid, _cost, lbl in sorted(R.entry_edges, key=lambda e: (node_labels[host_of(e[0])], e[0])):
        if vid not in drawn_vulns:
            continue
        hl = (SOURCE, vid) in hl_edges
        attrs = ['color="orange"', 'penwidth=4'] if hl else ['color="green"', 'style=bold']
        attrs.append(tip(f"from the internet: {lbl}"))
        lines.append(f'  "{SOURCE}" -> "{vid}" [{", ".join(attrs)}];')

    lines += ["", "  // -- membership edges (orange arrow = pivot step on a highlighted path) --"]
    for host_key, seg_id in sorted(R.host_edges, key=lambda e: (node_labels[e[0]], e[1])):
        if host_key not in keep_hosts or seg_id not in keep_segs:
            continue
        if (host_key, seg_id) in hl_edges:
            lines.append(f'  "{host_key}" -> "{seg_id}" [color="orange", penwidth=4, style=dashed, '
                         f'{tip("pivot: compromised host puts the attacker on this segment")}];')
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

    lines += ["", "  // -- routed edges (--reachability; allowed ports shown) --"]
    for a, b, _cost, lbl in sorted(R.route_edges):
        if a not in keep_segs or b not in keep_segs:
            continue
        # always the normal style: the highlighted path is drawn on the access edge
        # from the segment to the vulnerability, not on the route itself
        lines.append(f'  "{a}" -> "{b}" [label="{escape_label(lbl)}", '
                     f'color="steelblue", fontcolor="steelblue4", '
                     f'penwidth=1.5, style=dotted];')

    lines += ["", "  // -- access edges, same segment: segment -> [vulnerability] --"]
    for seg_id, vid, _cost, lbl, _score in sorted(
            R.attack_edges, key=lambda e: (node_labels[host_of(e[1])], e[1], e[0])):
        if seg_id not in keep_segs or vid not in drawn_vulns:
            continue
        hl = (seg_id, vid) in hl_edges
        attrs = [f'color="{"orange" if hl else "red"}"', f'penwidth={4 if hl else 1}',
                 tip(f"same segment: {lbl}")]
        lines.append(f'  "{seg_id}" -> "{vid}" [{", ".join(attrs)}];')

    lines += ["", "  // -- access edges, across a route: segment -> [vulnerability] --"]
    for seg_id, vid, _to_seg, cost, lbl, _score in sorted(
            R.routed_attack_edges, key=lambda e: (node_labels[host_of(e[1])], e[1], e[0])):
        if seg_id not in keep_segs or vid not in drawn_vulns:
            continue
        hl = (seg_id, vid) in hl_edges
        attrs = [f'color="{"orange" if hl else "firebrick"}"', "style=dashed",
                 f'penwidth={4 if hl else 1.5}',
                 tip(f"across a route: {lbl}  route cost {cost:g}")]
        if hl:
            attrs.append(f'xlabel="route {cost:g}"')
        lines.append(f'  "{seg_id}" -> "{vid}" [{", ".join(attrs)}];')

    lines += ["", "  // -- exploit edges: [vulnerability] -> host it gives control of --"]
    for vid, host, cost, score in sorted(R.exploit_edges, key=lambda e: (node_labels[e[1]], e[0])):
        if vid not in drawn_vulns:
            continue
        hl = (vid, host) in hl_edges
        pen = 1 + score / 4.0 + (2.5 if hl else 0)
        attrs = [f'color="{"orange" if hl else "darkred"}"', f'penwidth={pen:.2f}',
                 tip(f"exploit gives control of {node_labels[host]}  cost {cost:.2f}")]
        if hl:
            attrs.append(f'xlabel="cost {cost:.2f}"')
        lines.append(f'  "{vid}" -> "{host}" [{", ".join(attrs)}];')

    lines += [
        "", "  subgraph cluster_legend {",
        '    label="Legend"; fontsize=12; color="black"; style=dashed;',
        '    legend_internet [label="INTERNET", shape=doubleoctagon, style=filled, fillcolor="#333333", fontcolor=white];',
        f'    legend_vuln_e [label="QID 12345\\nCVE-2024-0001\\nCVSS 9.5  cost 1.11", shape=box, style="rounded,filled", fontsize=9, fillcolor="{severity_color(9.5)}"];',
        '    legend_entry [label="Entry-point host\\n(externalAttack + AV:N detection)", style=filled, fillcolor="#ffffff", color="green", penwidth=2];',
        '    legend_hv [label="High-value target\\n(path value = ACS / cost x 10)", style="filled,bold", fillcolor="#ffffff", color="gold", penwidth=4, peripheries=2];',
        f'    legend_vuln_l [label="Vulnerability\\n(one per QID per host)", shape=box, style="rounded,filled", fontsize=9, fillcolor="{severity_color(7)}"];',
        f'    legend_vuln_r [label="Vulnerability\\n(AV:N, allowed port)", shape=box, style="rounded,filled", fontsize=9, fillcolor="{severity_color(8)}"];',
        f'    legend_x10 [label="exploit 10\\n(easily exploitable)", style=filled, fillcolor="{severity_color(10)}"];',
        f'    legend_x5 [label="exploit 5", style=filled, fillcolor="{severity_color(5)}"];',
        '    legend_x0 [label="exploit 0\\n(nothing usable)", style=filled, fillcolor="#ffffff"];',
        f'    legend_comp [label="10.0.0.5\\nexploit 8.8\\ncompromised 6.2/10\\n(if this host is compromised: how\\ncheaply it reaches a high-value asset;\\n10 = trivially)", style=filled, fillcolor="{severity_color(8.8)}"];',
        f'    legend_seg [label="Segment / subnet", shape=box, style=filled, fillcolor="{GATEWAY_FILL}"];',
        f'    legend_bridge [label="Multi-homed bridge", shape=box, style=filled, fillcolor="{GATEWAY_FILL}"];',
        f'    legend_route [label="Routed segment\\n(from --reachability)", shape=box, style=filled, fillcolor="{GATEWAY_FILL}"];',
        '    legend_internet -> legend_vuln_e [label="reach AV:N vulnerability\\n(orange = shortest path)", color="green"];',
        '    legend_vuln_e -> legend_entry [label="exploit = control\\n(cost on this edge)", color="darkred", penwidth=3];',
        '    legend_entry -> legend_seg [label="on same wire\\n(orange arrow = pivot on a path)", dir=none, style=dashed, color="gray50"];',
        '    legend_seg -> legend_vuln_l [label="same segment", color="red"];',
        '    legend_vuln_l -> legend_hv [label="exploit", color="darkred", penwidth=3];',
        '    legend_seg -> legend_bridge [label="via multi-homed host", dir=both, color="purple", style=dotted];',
        '    legend_seg -> legend_route [label="route (ports allowed)", color="steelblue", style=dotted];',
        '    legend_route -> legend_vuln_r [label="across a route:\\nAV:N on an allowed port", color="firebrick", style=dashed];',
        '    legend_vuln_r -> legend_hv [label="exploit", color="darkred", penwidth=3];',
        "  }", "}",
    ]
    with open(output_path, "w", encoding="utf-8") as w:
        w.write("\n".join(lines) + "\n")
    print(f"\nStyle: {style}")
    if style == "clean":
        print(f"Drawn (clean): {len(keep_hosts)}/{len(node_labels)} hosts, "
              f"{len(keep_segs)}/{len(segment_nodes)} segments")
    print(f"Nodes: {len(keep_hosts)} hosts + {len(drawn_vulns)}/{len(R.vuln_nodes)} vulnerabilities "
          f"+ {len(keep_segs)} segments + 1 INTERNET")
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
    ap.add_argument("--cost-model", choices=["risk", "epss", "cvss"], default=C.COST_MODEL,
                    help="exploit step cost: risk = (10 / CVSS) ** 2 x f(EPSS), "
                         "epss = -ln(EPSS x CVSS / 10), cvss = (10 / CVSS) ** 2")
    args = ap.parse_args(argv)
    C.COST_MODEL = args.cost_model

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
    print_results(R)


if __name__ == "__main__":
    main()