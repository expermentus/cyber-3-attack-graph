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
            out.append(f"{s.get('VENDOR', '')}:{s.get('PRODUCT', '')}".lower())
    return out


def vector_of(cvss_block):
    return (cvss_block or {}).get("VECTOR_STRING") or ""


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
        "netbiosName": item.get("netbiosName"),
        "externalAttack": is_easm,
        "truRisk": None,
        "assetRisk": None,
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
        vul_netbios = item.get("NETBIOS")
        if result["ip"] == item.get("IP") or (
            result["netbiosName"] and vul_netbios and result["netbiosName"] == vul_netbios
        ):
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
        kept.append(d)
    result["detections"] = kept

with open("json-files/api-combined-network-assessment-noip6-7.json", "w", encoding="utf-8") as w:
    json.dump(results, w, indent=2)