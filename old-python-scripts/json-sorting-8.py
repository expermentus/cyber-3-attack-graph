"""
Combine Qualys asset, ACS, detection and KnowledgeBase exports into one
per-asset JSON for the attack-graph script.

Changes vs. previous version (needed for port-aware exploitability, v5.6):
  - Every detection keeps PORT / PROTOCOL exactly as the Host List
    Detection API returned them (unchanged; they were already there).
  - KB fields attached to each detection:
        CVSS_VECTOR   v3 vector if the QID has one, else v2 (as before)
        CVSS3_VECTOR  v3 vector only (carries UI: user interaction)
        CATEGORY      Qualys KB category, e.g. "Web server", "SMB / NETBIOS"
        SOFTWARE      ["vendor:product", ...] from SOFTWARE_LIST
        cti           list of threat-intel LABELS, e.g. ["Exploit_Public"]
                      (previously the raw [{"@attributes":..,"#text":..}] blob,
                      which made every detection with ANY tag look "mature")
  - "ports" is normalised to [{"port": int, "protocol": "tcp", "service": str}]
    and is None when the asset has no port inventory at all, so the graph
    script can tell "nothing open" apart from "never inventoried".
"""

import json
import ipaddress
import re
from datetime import datetime, timedelta, timezone

RECENT_USE_WINDOW = timedelta(days=30)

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

def parse_ts(v):
    """Parse '2026-09-21T05:54:51.000Z' -> aware datetime, or None."""
    if not v or str(v) == "None":
        return None
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

with open("json-files/api-assets.json", encoding="utf-8") as f:
    asset_data = json.load(f)

with open("json-files/api-acs-from-xml.json", encoding="utf-8") as f:
    acs_raw = json.load(f)

with open("json-files/api-vul-from-xml.json", encoding="utf-8") as f:
    vul_raw = json.load(f)

with open("json-files/api-qid-cve.json", encoding="utf-8") as f:
    qid_raw = json.load(f)

vul_data = as_list(vul_raw["HOST_LIST_VM_DETECTION_OUTPUT"]["RESPONSE"]["HOST_LIST"]["HOST"])
acs_data = as_list(acs_raw["HOST_LIST_OUTPUT"]["RESPONSE"]["HOST_LIST"]["HOST"])
qid_data = as_list(qid_raw["KNOWLEDGE_BASE_VULN_LIST_OUTPUT"]["RESPONSE"]["VULN_LIST"]["VULN"])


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
    """["apache:http_server", ...] from SOFTWARE_LIST."""
    out = []
    for s in as_list((item.get("SOFTWARE_LIST") or {}).get("SOFTWARE")):
        if isinstance(s, dict):
            out.append(f"{s.get('PRODUCT', '')}".lower())
    return out


def vector_of(cvss_block):
    return (cvss_block or {}).get("VECTOR_STRING") or ""

def _is_isolated_match(software_name, text):
    """True if software_name appears in text without a letter directly before or after it."""
    if not software_name or not text:
        return False
    # (?<![^\W\d_]) -> previous char is not a letter (or start of string)
    # (?![^\W\d_])  -> next char is not a letter (or end of string)
    pattern = rf"(?<![^\W\d_]){re.escape(software_name)}(?![^\W\d_])"
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


def ensure_vulnerability_is_exploitable(detection, asset):
    detection_software = (detection.get("SOFTWARE") or "")[0]
    if not detection_software:
        return False

    asset_software = asset.get("softwareList") or []
    asset_ports = asset.get("ports") or []
    asset_services = asset.get("serviceList") or []

    if detection_software == "None":
        return True 

    for service in asset_services:
        if _is_isolated_match(detection_software, service.get("name") or ""):
            print(service)
            return True

    for port in asset_ports:
        if _is_isolated_match(detection_software, port.get("service") or ""):
            print(port)
            return True

    for software in asset_software:
        if _is_isolated_match(detection_software, software.get("discoveredName") or ""):
            print(software)
            return True

    return False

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
    """
    raw = (item.get("softwareListData") or {}).get("software")
    if raw is None:
        return None

    boot_dt = parse_ts(last_boot)
    out = []
    usedWithin30DaysOfBoot = None

    for s in as_list(raw):
        if not isinstance(s, dict):
            continue
        entry = {
            "id": str(s.get("id")),
            "fullName": str(s.get("fullName")),
            "productName": str(s.get("productName")),
            "lastUseDate": str(s.get("lastUseDate")),
            "discoveredName": str(s.get("discoveredName")),
        }
        # skip records that carry no usable identity
        if not (entry["fullName"] or entry["productName"] or entry["discoveredName"]) or entry["lastUseDate"] == "None":
            continue

        use_dt = parse_ts(s.get("lastUseDate"))
        if use_dt is None or boot_dt is None:
            usedWithin30DaysOfBoot = None
        else:
            usedWithin30DaysOfBoot = use_dt >= boot_dt - RECENT_USE_WINDOW

        if usedWithin30DaysOfBoot:
            continue
        out.append(entry)
    return out

def normalized_service_list(item):
    raw = (item.get("serviceList") or {}).get("service")
    if raw is None:
        return {"service": []}
    out = []
    for s in as_list(raw):
        if not isinstance(s, dict):
            continue
        if str(s.get("status")) != "RUNNING":
            continue
        out.append({
            "description": str(s.get("description")).lower(),
            "name": str(s.get("name")).lower(),
        })
    return out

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
        "softwareList": normalize_software_list(item),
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
        vul_id = item.get("ID")
        if result["ip"] == item.get("IP") or str(result["hostId"]) == str(vul_id):
            result["detections"].extend(
                d for d in as_list((item.get("DETECTION_LIST") or {}).get("DETECTION"))
                if isinstance(d, dict))

# Attach KB info; drop detections whose QID is not in the KB export.
for result in results:
    kept = []
    for d in result["detections"]:
        info = qid_info_map.get(str(d.get("QID", "")))
        if not info:
            continue
        d["CVE"] = info["cve"]
        d["CVSS_VECTOR"] = info["vector"]
        d["CVSS3_VECTOR"] = info["cvss3_vector"]
        d["CVSS_TEMPORAL"] = info["cvss_temporal"]
        d["cti"] = info["cti"]
        d["TITLE"] = info["title"]
        d["CATEGORY"] = info["category"]
        d["SOFTWARE"] = info["software"]
        if not ensure_vulnerability_is_exploitable(d, result):
            continue
        kept.append(d)
    result["detections"] = kept

with open("json-files/api-combined-network-assessment-noip6-8.json", "w", encoding="utf-8") as w:
    json.dump(results, w, indent=2)