"""
Combine Qualys asset, ACS, detection and KnowledgeBase exports into one
per-asset JSON for the attack-graph script.

Port evidence per detection (read by combined_graph_servers_23.py):
  PORT / PROTOCOL  exactly as the Host List Detection API returned them. Present
                   for remote (network) scan findings; usually absent for
                   cloud-agent findings. Strongest evidence: the scanner saw the
                   vulnerable service on that port.
  INFERRED_PORTS   [{"port", "protocol", "service", "iana", "evidence", "matched"}]
                   open ports tied to the detection, two tiers ("evidence"):
                     "service"   the port's detected service names one of the QID's KB
                                 products. Medium evidence: the product is listening there.
                     "protocol"  the port speaks a protocol the product is served over
                                 (PHP -> http / https). Weaker: the protocol fits, the
                                 product is not named. "matched" = the protocol names.
  asset "ports"    the asset's whole open-port inventory (None = never
                   inventoried), each port with its IANA service names ("iana").

Protocol match (the hosting map), built from two standard vocabularies:
  ports     IANA Service Name and Transport Protocol Port Number Registry (RFC 6335),
            IANA_PATH: port/transport -> registered service names (443/tcp -> https).
            The port's own detected service name counts too when it is exactly one of
            the protocol names (an agent reporting "http" on 8000, which IANA lists as
            irdmi).
  products  the KB SOFTWARE_LIST VENDOR / PRODUCT pair, which follows CPE 2.3 naming
            (php:php, apache:http_server, openssl_project:openssl).
  bridge    PRODUCT_PROTOCOLS: CPE vendor:product -> IANA service names the product is
            reached through, and CATEGORY_PROTOCOLS: Qualys KB category -> the same. No
            published standard maps a product to the protocol that carries it, so this
            table is the one curated part, keyed by the two standards above.
  A protocol match only adds port evidence. It does not by itself tie the detection to
  the asset (an open web port does not prove PHP is installed).

KB fields attached to each detection:
  CVSS_VECTOR   v3 vector. CVSS v2 is not used as a fallback: v2 and v3 scores are not
                comparable, so a QID without a v3 vector is dropped (no score to rank it by)
  CVSS3_VECTOR  v3 vector only (carries UI: user interaction)
  CATEGORY      Qualys KB category, e.g. "Web server", "SMB / NETBIOS"
  SOFTWARE      ["product", ...] from SOFTWARE_LIST (lower-case)
  VULN_TYPE     Qualys KB type, e.g. "Vulnerability", "Information Gathered"
  cti           list of threat-intel labels, e.g. ["Exploit_Public"]
  EPSS          FIRST.org EPSS of the detection: the highest EPSS of its CVEs (None when
                it has no CVE or FIRST does not know them). EPSS_CVE = that CVE,
                EPSS_DATE = model date, EPSS_SOURCE = "epss" | "none". The raw value:
                the floor for "none" is applied by the graph (C.EPSS_FLOOR).

Software list:
  Each entry carries usedWithin30DaysOfBoot. With FILTER_SOFTWARE_NOT_RECENTLY_USED,
  entries last used more than 30 days before the last boot are removed, so they
  cannot tie a detection to the asset. Entries whose use is unknown (no
  lastUseDate or no lastBoot) are kept unless KEEP_SOFTWARE_WITH_UNKNOWN_USE is False.

Detection eligibility (applied before the KB lookup / exposure check):
  dropped when STATUS is in DROP_STATUSES, IS_IGNORED or IS_DISABLED is set,
  the detection TYPE is in DROP_DETECTION_TYPES, or the KB VULN_TYPE is in
  DROP_KB_VULN_TYPES. All comparisons ignore case.
"""

import copy
import ipaddress
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import epss                                  # noqa: E402  (FIRST.org EPSS, see epss.py)

RECENT_USE_WINDOW = timedelta(days=30)
FILTER_SOFTWARE_NOT_RECENTLY_USED = True
KEEP_SOFTWARE_WITH_UNKNOWN_USE = True       # no lastUseDate / lastBoot -> keep

DROP_STATUSES = {"fixed", "ignored", "disabled"}
DROP_DETECTION_TYPES = {"info", "information gathered", "ig", "practice"}
DROP_KB_VULN_TYPES = {"information gathered", "practice"}

ASSETS_PATH = "json-files/api-assets.json"
ACS_PATH = "json-files/api-acs-from-xml.json"
VUL_PATH = "json-files/api-vul-from-xml.json"
KB_PATH = "json-files/api-qid-cve.json"
OUTPUT_PATH = "json-files/api-combined-network-assessment-noip6-10.json"

SOFTWARE_STATS = Counter()

# EPSS (FIRST.org, see epss.py): highest EPSS of a detection's CVEs, raw value.
ADD_EPSS = True

# IANA port registry (RFC 6335), CSV from
# https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv
# None / missing file = no protocol matches by port number (detected service names still count).
IANA_PATH = "json-files/iana-service-names-port-numbers.csv"

# Product (CPE vendor:product, as in the KB SOFTWARE_LIST, lower-case) -> IANA service names
# the product is reached through. Runtimes, libraries and modules have no port of their own:
# they are reached through the service that hosts them.
WEB = ("http", "https", "http-alt")
TLS = ("https", "ldaps", "imaps", "pop3s", "submissions", "ftps")
PRODUCT_PROTOCOLS = {
    "php:php": WEB,
    "apache:http_server": WEB, "apache:httpserver": WEB, "apache:http server": WEB,
    "apache:tomcat": WEB, "apache:log4j": WEB, "apache:struts": WEB,
    "nginx:nginx": WEB, "f5:nginx": WEB,
    "microsoft:internet_information_services": WEB, "microsoft:iis": WEB,
    "microsoft:asp.net": WEB, "microsoft:asp.net_core": WEB,
    "microsoft:exchange_server": WEB + ("smtp",),
    "jenkins:jenkins": WEB,
    "bea:weblogic_server": WEB, "oracle:weblogic_server": WEB,
    "wordpress:wordpress": WEB, "drupal:drupal": WEB, "joomla:joomla": WEB,
    "openssl_project:openssl": TLS, "openssl:openssl": TLS, "multi-vendor:ssl/tls server": TLS,
    "oracle:mysql": ("mysql",), "oracle:mysql server": ("mysql",), "mysql:mysql": ("mysql",),
    "mariadb:mariadb": ("mysql",),
    "microsoft:sql_server": ("ms-sql-s",),
    "postgresql:postgresql": ("postgresql",),
    "openbsd:openssh": ("ssh",),
}
# Qualys KB CATEGORY (lower-case) -> IANA service names, for QIDs whose product is not above.
# "Local" / "Windows" are deliberately absent: they say how Qualys found it, not the protocol.
CATEGORY_PROTOCOLS = {
    "web server": WEB,
    "cgi": WEB,
    "web application": WEB,
    "database": ("mysql", "ms-sql-s", "postgresql"),
    "smb / netbios": ("microsoft-ds", "netbios-ssn"),
}


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def is_ipv4(ip):
    """Return True only if ip is a valid IPv4 address string."""
    if not ip:
        return False
    try:
        ipaddress.IPv4Address(ip)
        return True
    except ValueError:
        return False


def as_list(v):
    """XML->JSON gives a dict for one element and a list for several."""
    if v is None or v == "":
        return []
    return v if isinstance(v, list) else [v]


def _to_float(v):
    if isinstance(v, dict):
        v = v.get("#text")
    if v is None or v == "":
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _s(v):
    """str() that maps None to '' instead of the string 'None'."""
    return "" if v is None else str(v)


def _norm(v):
    return _s(v).strip().lower()


def _flag_set(v):
    return _norm(v) in ("1", "true", "yes")


def parse_ts(v):
    """Parse '2026-09-21T05:54:51.000Z' -> aware datetime, or None."""
    if not v or str(v) == "None":
        return None
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# KnowledgeBase extraction
# ---------------------------------------------------------------------------

def extract_cves(item):
    """Flat list of CVE IDs from a QID entry's CVE_LIST."""
    return [c.get("ID") for c in as_list((item.get("CVE_LIST") or {}).get("CVE"))
            if isinstance(c, dict) and c.get("ID")]


def extract_threat_intel(item):
    """Flat list of threat-intel labels. The KB shape is
    [{"@attributes": {"id": "2"}, "#text": "Exploit_Public"}, ...]."""
    labels = []
    for t in as_list((item.get("THREAT_INTELLIGENCE") or {}).get("THREAT_INTEL")):
        label = (t.get("#text") or t.get("TEXT")) if isinstance(t, dict) else t
        if label:
            labels.append(str(label))
    return labels


def extract_cpe_products(item):
    """["php:php", ...] (lower-case CPE-style VENDOR:PRODUCT) from SOFTWARE_LIST."""
    out = []
    for s in as_list((item.get("SOFTWARE_LIST") or {}).get("SOFTWARE")):
        if isinstance(s, dict) and s.get("PRODUCT"):
            out.append(f"{_norm(s.get('VENDOR'))}:{_norm(s['PRODUCT'])}")
    return out


def load_iana(path):
    """(port, transport) -> [IANA service names], {} if the file is missing."""
    import csv
    out = defaultdict(list)
    if not path or not os.path.exists(path):
        print(f"IANA registry not found ({path}): protocol matches use detected service names only")
        return {}
    with open(path, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            name, port, proto = (row.get("Service Name") or "").strip().lower(), \
                (row.get("Port Number") or "").strip(), (row.get("Transport Protocol") or "").strip().lower()
            if not name or not port.isdigit() or not proto:
                continue
            if name not in out[(int(port), proto)]:
                out[(int(port), proto)].append(name)
    return dict(out)


IANA = {}


def extract_software(item):
    """["http_server", ...] (lower-case PRODUCT names) from SOFTWARE_LIST."""
    out = []
    for s in as_list((item.get("SOFTWARE_LIST") or {}).get("SOFTWARE")):
        if isinstance(s, dict) and s.get("PRODUCT"):
            out.append(str(s["PRODUCT"]).lower())
    return out


def vector_of(cvss_block):
    return (cvss_block or {}).get("VECTOR_STRING") or ""


# ---------------------------------------------------------------------------
# Asset inventories
# ---------------------------------------------------------------------------

def normalize_open_ports(item):
    """[{port, protocol, service}], or None if the asset has no port inventory."""
    raw = (item.get("openPortListData") or {}).get("openPort")
    if raw is None:
        return None
    out = []
    for p in as_list(raw):
        if not isinstance(p, dict):
            continue
        try:
            port = int(p.get("port"))
        except (TypeError, ValueError):
            continue
        proto = str(p.get("protocol") or "tcp").lower()
        out.append({
            "port": port,
            "protocol": proto,
            "service": str(p.get("detectedService") or p.get("serviceName") or "").lower(),
            "iana": IANA.get((port, proto), []),
        })
    return out


def normalize_software_list(item, last_boot=None):
    """[{id, fullName, productName, lastUseDate, discoveredName,
         usedWithin30DaysOfBoot}], or None if the asset has no software
    inventory at all.

    usedWithin30DaysOfBoot:
        True  -> lastUseDate is no more than 30 days before the last boot
                 (or later than the boot)
        False -> last used more than 30 days before the last boot
        None  -> lastUseDate or last boot missing/unparseable
    False entries are removed when FILTER_SOFTWARE_NOT_RECENTLY_USED is set;
    None entries are removed only when KEEP_SOFTWARE_WITH_UNKNOWN_USE is False.
    """
    raw = (item.get("softwareListData") or {}).get("software")
    if raw is None:
        return None

    boot_dt = parse_ts(last_boot)
    out = []
    for s in as_list(raw):
        if not isinstance(s, dict):
            continue
        entry = {
            "id": _s(s.get("id")),
            "fullName": _s(s.get("fullName")),
            "productName": _s(s.get("productName")),
            "lastUseDate": _s(s.get("lastUseDate")),
            "discoveredName": _s(s.get("discoveredName")),
        }
        if not (entry["fullName"] or entry["productName"] or entry["discoveredName"]):
            SOFTWARE_STATS["dropped: no name"] += 1
            continue
        use_dt = parse_ts(s.get("lastUseDate"))
        recent = (None if use_dt is None or boot_dt is None
                  else use_dt >= boot_dt - RECENT_USE_WINDOW)
        entry["usedWithin30DaysOfBoot"] = recent
        if FILTER_SOFTWARE_NOT_RECENTLY_USED:
            if recent is False:
                SOFTWARE_STATS["dropped: not used within 30 days of boot"] += 1
                continue
            if recent is None and not KEEP_SOFTWARE_WITH_UNKNOWN_USE:
                SOFTWARE_STATS["dropped: use unknown"] += 1
                continue
        SOFTWARE_STATS["kept" if recent is not None else "kept: use unknown"] += 1
        out.append(entry)
    return out


def normalized_service_list(item):
    """[{description, name}] of RUNNING services ([] when none are recorded)."""
    raw = (item.get("serviceList") or {}).get("service")
    out = []
    for s in as_list(raw):
        if not isinstance(s, dict) or str(s.get("status")) != "RUNNING":
            continue
        out.append({
            "description": _s(s.get("description")).lower(),
            "name": _s(s.get("name")).lower(),
        })
    return out


# ---------------------------------------------------------------------------
# Detection eligibility
# ---------------------------------------------------------------------------

def ineligible_reason(d):
    """Reason string if the detection itself says it should not be analysed, else None."""
    status = _norm(d.get("STATUS"))
    if status in DROP_STATUSES:
        return f"dropped: status {status}"
    if _flag_set(d.get("IS_IGNORED")):
        return "dropped: ignored flag"
    if _flag_set(d.get("IS_DISABLED")):
        return "dropped: disabled flag"
    dtype = _norm(d.get("TYPE"))
    if dtype in DROP_DETECTION_TYPES:
        return f"dropped: type {dtype}"
    return None


# ---------------------------------------------------------------------------
# Detection <-> asset matching
# ---------------------------------------------------------------------------

def _is_isolated_match(software_name, text):
    """True if software_name appears in text without a letter directly before or after it."""
    if not software_name or not text:
        return False
    pattern = rf"(?<![^\W\d_]){re.escape(software_name)}(?![^\W\d_])"
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


def detection_protocols(detection):
    """IANA service names the detection's product is reached through (the hosting map)."""
    out = set()
    for cpe in detection.get("SOFTWARE_CPE") or []:
        out.update(PRODUCT_PROTOCOLS.get(cpe, ()))
    if not out:
        out.update(CATEGORY_PROTOCOLS.get(_norm(detection.get("CATEGORY")), ()))
    return out


def match_detection_to_asset(detection, asset):
    """-> (exploitable, inferred_ports).

    exploitable: one of the QID's KB software products is seen on the asset as a
    running service, an open port's service or installed software. A QID whose
    KB lists no software is NOT kept (such findings cannot be tied to anything
    on the asset).
    inferred_ports: open ports tied to the detection, "evidence" "service" (the port's
    detected service names a product) or "protocol" (the port speaks a protocol the
    product is served over, see detection_protocols). Protocol matches do not make the
    detection exploitable by themselves.
    """
    products = [p for p in (detection.get("SOFTWARE") or []) if p]
    if not products:
        return False, []
    if "none" in products:                          # KB explicitly lists no product
        return True, []

    asset_ports = asset.get("ports") or []
    asset_services = asset.get("serviceList") or []
    asset_software = asset.get("softwareList") or []

    inferred, seen, matched = [], set(), False
    for product in products:
        for p in asset_ports:
            if _is_isolated_match(product, p.get("service") or ""):
                key = (p.get("port"), p.get("protocol"))
                if key not in seen:
                    seen.add(key)
                    inferred.append({**p, "evidence": "service"})
        if not matched:
            matched = (any(_is_isolated_match(product, s.get("name") or "")
                           for s in asset_services)
                       or any(_is_isolated_match(product, s.get("discoveredName") or "")
                              for s in asset_software))
    exploitable = matched or bool(inferred)

    protocols = detection_protocols(detection)
    if exploitable and protocols:
        for p in asset_ports:
            key = (p.get("port"), p.get("protocol"))
            if key in seen:
                continue
            hit = (set(p.get("iana") or ()) | {p.get("service") or ""}) & protocols
            if hit:
                seen.add(key)
                inferred.append({**p, "evidence": "protocol", "matched": sorted(hit)})
    return exploitable, inferred


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    IANA.update(load_iana(IANA_PATH))
    with open(ASSETS_PATH, encoding="utf-8") as f:
        asset_data = json.load(f)
    with open(ACS_PATH, encoding="utf-8") as f:
        acs_raw = json.load(f)
    with open(VUL_PATH, encoding="utf-8") as f:
        vul_raw = json.load(f)
    with open(KB_PATH, encoding="utf-8") as f:
        qid_raw = json.load(f)

    vul_data = as_list(vul_raw["HOST_LIST_VM_DETECTION_OUTPUT"]["RESPONSE"]["HOST_LIST"]["HOST"])
    acs_data = as_list(acs_raw["HOST_LIST_OUTPUT"]["RESPONSE"]["HOST_LIST"]["HOST"])
    qid_data = as_list(qid_raw["KNOWLEDGE_BASE_VULN_LIST_OUTPUT"]["RESPONSE"]["VULN_LIST"]["VULN"])

    # QID -> KB info, built once
    qid_info_map = {}
    for item in qid_data:
        v3 = item.get("CVSS_V3") or {}
        qid_info_map[str(item.get("QID"))] = {
            "vector": vector_of(v3),
            "cvss3_vector": vector_of(v3),
            "cvss_temporal": v3.get("TEMPORAL"),     # v3 only, no v2 fallback
            "cve": extract_cves(item),
            "cti": extract_threat_intel(item),
            "title": item.get("TITLE"),
            "category": item.get("CATEGORY"),
            "software": extract_software(item),
            "software_cpe": extract_cpe_products(item),
            "vuln_type": item.get("VULN_TYPE"),
        }

    results = []
    for item in asset_data:
        ip = item["address"]
        if not is_ipv4(ip):
            continue

        tag_list = as_list((item.get("tagList") or {}).get("tag"))
        is_easm = any(tag.get("tagName") == "EASM" for tag in tag_list if isinstance(tag, dict))

        cloud = item.get("cloudProvider") or {}
        azure = cloud.get("azure") or {}

        results.append({
            "id": item["assetId"],
            "assetUUID": item.get("assetUUID"),
            "ip": ip,
            "hostId": item.get("hostId"),
            "netbiosName": item.get("netbiosName"),
            "users": item.get("userAccountListData", {}).get("userAccount", []) or [],
            "externalAttack": is_easm,
            "truRisk": None,
            "assetRisk": None,
            "lastBootTime": item.get("lastBoot"),
            "softwareList": normalize_software_list(item, item.get("lastBoot")),
            "serviceList": normalized_service_list(item),
            "acs": _to_float((item.get("criticality") or {}).get("score")),
            "network": as_list((item.get("networkInterfaceListData") or {}).get("networkInterface")),
            "vmNetwork": azure.get("vm"),
            "ports": normalize_open_ports(item),
            "detections": [],
        })

    acs_by_uuid = {h.get("QG_HOSTID"): h for h in acs_data}
    for result in results:
        h = acs_by_uuid.get(result["assetUUID"])
        if h:
            result["truRisk"] = h.get("TRURISK_SCORE")
            result["assetRisk"] = h.get("ASSET_RISK_SCORE")
            acs = _to_float(h.get("ASSET_CRITICALITY_SCORE"))
            if acs is not None:
                result["acs"] = acs

    # Detections are joined on the Qualys host ID only. The IP is not used: an IP can move to
    # another machine (DHCP), which attached one host's detections to another asset. An asset
    # without a host ID gets no detections.
    vul_by_id = defaultdict(list)
    for item in vul_data:
        if item.get("ID") not in (None, ""):
            vul_by_id[str(item["ID"])].append(item)
    for result in results:
        if result["hostId"] in (None, ""):
            continue
        for item in vul_by_id.get(str(result["hostId"]), []):
            result["detections"].extend(
                copy.deepcopy(d) for d in as_list((item.get("DETECTION_LIST") or {}).get("DETECTION"))
                if isinstance(d, dict))

    # Eligibility, then KB info, then the exposure check.
    stats = Counter()
    for result in results:
        kept = []
        for d in result["detections"]:
            stats["detections"] += 1
            reason = ineligible_reason(d)
            if reason:
                stats[reason] += 1
                continue
            info = qid_info_map.get(str(d.get("QID", "")))
            if not info:
                stats["dropped: QID not in KB"] += 1
                continue
            kb_type = _norm(info["vuln_type"])
            if kb_type in DROP_KB_VULN_TYPES:
                stats[f"dropped: KB type {kb_type}"] += 1
                continue
            if not info["cvss3_vector"] or not info["cvss_temporal"]:
                stats["dropped: no CVSS v3"] += 1
                continue
            d["CVE"] = info["cve"]
            d["CVSS_VECTOR"] = info["vector"]
            d["CVSS3_VECTOR"] = info["cvss3_vector"]
            d["CVSS_TEMPORAL"] = info["cvss_temporal"]
            d["cti"] = info["cti"]
            d["TITLE"] = info["title"]
            d["CATEGORY"] = info["category"]
            d["SOFTWARE"] = info["software"]
            d["SOFTWARE_CPE"] = info["software_cpe"]
            d["VULN_TYPE"] = info["vuln_type"]
            exploitable, inferred = match_detection_to_asset(d, result)
            if not exploitable:
                stats["dropped: software not seen on asset"] += 1
                continue
            d["INFERRED_PORTS"] = inferred
            stats["kept"] += 1
            if str(d.get("PORT") or "").strip() not in ("", "0"):
                stats["kept with scanner PORT"] += 1
            elif any(p["evidence"] == "service" for p in inferred):
                stats["kept with service-match port"] += 1
            elif inferred:
                stats["kept with protocol-match port only"] += 1
            else:
                stats["kept with no port evidence"] += 1
            kept.append(d)
        result["detections"] = kept

    epss_stats, epss_date = epss.add_epss(results) if ADD_EPSS else (Counter(), None)

    print(f"Assets: {len(results)}  ({sum(r['ports'] is not None for r in results)} with a port inventory)")
    print("Software entries:")
    for k, n in sorted(SOFTWARE_STATS.items()):
        print(f"  {k:42s} {n}")
    print("Detections:")
    order = ["detections"] + sorted(k for k in stats if k.startswith("dropped")) + [
        "kept", "kept with scanner PORT", "kept with service-match port", "kept with protocol-match port only", "kept with no port evidence"]
    for k in order:
        print(f"  {k:42s} {stats[k]}")

    if ADD_EPSS:
        epss.print_stats(epss_stats, epss_date)

    with open(OUTPUT_PATH, "w", encoding="utf-8") as w:
        json.dump(results, w, indent=2)
    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()