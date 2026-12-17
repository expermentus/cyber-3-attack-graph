"""
Combine Qualys asset, ACS, detection and KnowledgeBase exports into one
per-asset JSON for the attack-graph script.

Port evidence per detection (read by combined_graph_servers_18.py):
  PORT / PROTOCOL  exactly as the Host List Detection API returned them. Present
                   for remote (network) scan findings; usually absent for
                   cloud-agent findings. Strongest evidence: the scanner saw the
                   vulnerable service on that port.
  INFERRED_PORTS   [{"port", "protocol", "service"}] open ports whose detected
                   service name matches one of the QID's KB software products.
                   Medium evidence: the vulnerable product is listening there.
  asset "ports"    the asset's whole open-port inventory (None = never
                   inventoried). Weak evidence for a specific detection.

KB fields attached to each detection:
  CVSS_VECTOR   v3 vector if the QID has one, else v2
  CVSS3_VECTOR  v3 vector only (carries UI: user interaction)
  CATEGORY      Qualys KB category, e.g. "Web server", "SMB / NETBIOS"
  SOFTWARE      ["product", ...] from SOFTWARE_LIST (lower-case)
  cti           list of threat-intel labels, e.g. ["Exploit_Public"]

Fixes vs. the previous version:
  - ensure_vulnerability_is_exploitable crashed on an empty SOFTWARE list and only
    checked the first product; it now checks every product and also returns the
    matching open ports (INFERRED_PORTS).
  - The "None" product check could never match (products are lower-cased).
  - normalized_service_list returned a dict when the asset had no services.
  - normalize_software_list now does what its docstring says: lastBoot is passed
    in, entries are KEPT and carry usedWithin30DaysOfBoot (it previously dropped
    recently used software, and dropped software without a lastUseDate).
"""

import copy
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

RECENT_USE_WINDOW = timedelta(days=30)

ASSETS_PATH = "json-files/api-assets.json"
ACS_PATH = "json-files/api-acs-from-xml.json"
VUL_PATH = "json-files/api-vul-from-xml.json"
KB_PATH = "json-files/api-qid-cve.json"
OUTPUT_PATH = "json-files/api-combined-network-assessment-noip6-9.json"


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
        out.append({
            "port": port,
            "protocol": str(p.get("protocol") or "tcp").lower(),
            "service": str(p.get("detectedService") or p.get("serviceName") or "").lower(),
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
    Entries are kept in every case; the flag is information, not a filter.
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
            continue                                # no usable identity
        use_dt = parse_ts(s.get("lastUseDate"))
        entry["usedWithin30DaysOfBoot"] = (None if use_dt is None or boot_dt is None
                                           else use_dt >= boot_dt - RECENT_USE_WINDOW)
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
# Detection <-> asset matching
# ---------------------------------------------------------------------------

def _is_isolated_match(software_name, text):
    """True if software_name appears in text without a letter directly before or after it."""
    if not software_name or not text:
        return False
    pattern = rf"(?<![^\W\d_]){re.escape(software_name)}(?![^\W\d_])"
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


def match_detection_to_asset(detection, asset):
    """-> (exploitable, inferred_ports).

    exploitable: one of the QID's KB software products is seen on the asset as a
    running service, an open port's service or installed software. A QID whose
    KB lists no software is NOT kept (unchanged policy; such findings cannot be
    tied to anything on the asset).
    inferred_ports: open ports whose detected service matches one of the products.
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
                    inferred.append(dict(p))
        if not matched:
            matched = (any(_is_isolated_match(product, s.get("name") or "")
                           for s in asset_services)
                       or any(_is_isolated_match(product, s.get("discoveredName") or "")
                              for s in asset_software))
    return (matched or bool(inferred)), inferred


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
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
        v2 = item.get("CVSS") or {}
        qid_info_map[str(item.get("QID"))] = {
            "vector": vector_of(v3) or vector_of(v2),
            "cvss3_vector": vector_of(v3),
            "cvss_temporal": v3.get("TEMPORAL") or v2.get("TEMPORAL"),
            "cve": extract_cves(item),
            "cti": extract_threat_intel(item),
            "title": item.get("TITLE"),
            "category": item.get("CATEGORY"),
            "software": extract_software(item),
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
            "hostId": item["hostId"],
            "netbiosName": item.get("netbiosName"),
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

    for result in results:
        for item in vul_data:
            if result["ip"] == item.get("IP") or str(result["hostId"]) == str(item.get("ID")):
                result["detections"].extend(
                    copy.deepcopy(d) for d in as_list((item.get("DETECTION_LIST") or {}).get("DETECTION"))
                    if isinstance(d, dict))

    # Attach KB info; drop detections whose QID is not in the KB export or whose
    # software cannot be tied to the asset.
    stats = Counter()
    for result in results:
        kept = []
        for d in result["detections"]:
            stats["detections"] += 1
            info = qid_info_map.get(str(d.get("QID", "")))
            if not info:
                stats["dropped: QID not in KB"] += 1
                continue
            d["CVE"] = info["cve"]
            d["CVSS_VECTOR"] = info["vector"]
            d["CVSS3_VECTOR"] = info["cvss3_vector"]
            d["CVSS_TEMPORAL"] = info["cvss_temporal"]
            d["cti"] = info["cti"]
            d["TITLE"] = info["title"]
            d["CATEGORY"] = info["category"]
            d["SOFTWARE"] = info["software"]
            exploitable, inferred = match_detection_to_asset(d, result)
            if not exploitable:
                stats["dropped: software not seen on asset"] += 1
                continue
            d["INFERRED_PORTS"] = inferred
            stats["kept"] += 1
            if str(d.get("PORT") or "").strip() not in ("", "0"):
                stats["kept with scanner PORT"] += 1
            elif inferred:
                stats["kept with INFERRED_PORTS only"] += 1
            else:
                stats["kept with no port evidence"] += 1
            kept.append(d)
        result["detections"] = kept

    print(f"Assets: {len(results)}  ({sum(r['ports'] is not None for r in results)} with a port inventory)")
    for k in ("detections", "dropped: QID not in KB", "dropped: software not seen on asset", "kept",
              "kept with scanner PORT", "kept with INFERRED_PORTS only", "kept with no port evidence"):
        print(f"  {k:38s} {stats[k]}")

    with open(OUTPUT_PATH, "w", encoding="utf-8") as w:
        json.dump(results, w, indent=2)
    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()