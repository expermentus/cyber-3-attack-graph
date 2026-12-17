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


with open("json-files/api-assets.json", encoding="utf-8") as f:
    asset_data = json.load(f)

with open("json-files/api-acs-from-xml.json", encoding="utf-8") as f:
    acs_raw = json.load(f)

with open("json-files/api-vul-from-xml.json", encoding="utf-8") as f:
    vul_raw = json.load(f)

with open("json-files/api-qid-cve.json", encoding="utf-8") as f:
    qid_raw = json.load(f)

vul_data = vul_raw["HOST_LIST_VM_DETECTION_OUTPUT"]["RESPONSE"]["HOST_LIST"]["HOST"]
acs_data = acs_raw["HOST_LIST_OUTPUT"]["RESPONSE"]["HOST_LIST"]["HOST"]
qid_data = qid_raw["KNOWLEDGE_BASE_VULN_LIST_OUTPUT"]["RESPONSE"]["VULN_LIST"]["VULN"]

if isinstance(acs_data, dict):
    acs_data = [acs_data]

if isinstance(vul_data, dict):
    vul_data = [vul_data]

if isinstance(qid_data, dict):
    qid_data = [qid_data]


def extract_cves(item):
    """Pull a flat list of CVE IDs from a QID entry's CVE_LIST, if present."""
    cve_list = item.get("CVE_LIST", {}).get("CVE", [])
    if isinstance(cve_list, dict):
        cve_list = [cve_list]
    return [c.get("ID") for c in cve_list if c.get("ID")]


# Build a QID -> {vector, cvss, cve} lookup once
qid_info_map = {}
for item in qid_data:
    qid = item.get("QID")
    cvss = item.get("CVSS_V3", {}) or {}
    vector = cvss.get("VECTOR_STRING", "") or ""
    cti = item.get("THREAT_INTELLIGENCE", {}).get("THREAT_INTEL", "")
    qid_info_map[qid] = {
        "vector": vector,
        "cti": cti,
        "cvss_temporal": cvss.get("TEMPORAL"),
        "cve": extract_cves(item),
    }

results = []
for item in asset_data:
    ip = item["address"]

    # Skip assets whose IP is not a valid IPv4 address (e.g. IPv6 or malformed)
    if not is_ipv4(ip):
        continue

    tag_list = item.get("tagList", {}).get("tag", [])
    is_easm = any(tag.get("tagName") == "EASM" for tag in tag_list)

    # NEW: pull the Azure VM block once so we can lift out publicIpAddress
    # and power state, not just the subnet name the original script used.
    azure_vm = None
    if item.get("cloudProvider") and item.get("cloudProvider").get("azure"):
        azure_vm = item["cloudProvider"]["azure"].get("vm")

    result = {
        "id": item["assetId"],
        "assetUUID": item.get("assetUUID"),
        "ip": ip,
        "netbiosName": item.get("netbiosName"),
        "externalAttack": is_easm,
        "truRisk": None,
        "assetRisk": None,
        "acs": float(item.get("criticality").get("score")) if item.get("criticality") else None,
        "network": item["networkInterfaceListData"]["networkInterface"],
        "vmNetwork": azure_vm,
        # NEW: authoritative Azure-assigned public IP, when present. This is
        # real evidence (not a heuristic) that a host is internet-facing --
        # unlike the private "ip" field above, which is always the VNet
        # address and will never itself look public.
        "publicIp": (azure_vm.get("publicIpAddress") if azure_vm else None),
        # NEW: Azure power state ("DEALLOCATED", "STOPPED", "RUNNING", etc).
        # A vulnerability recorded against a currently powered-off VM is
        # stale evidence -- the host isn't a live attack surface until it's
        # running again, even though Qualys still has the last-scan result
        # on file.
        "vmState": (azure_vm.get("state") if azure_vm else None),
        "ports": item["openPortListData"]["openPort"],
        "detections": [],
    }
    results.append(result)

for result in results:
    for item in acs_data:
        assetUUID = item.get("QG_HOSTID")
        if result["assetUUID"] == assetUUID:
            result["truRisk"] = item.get("TRURISK_SCORE")
            result["assetRisk"] = item.get("ASSET_RISK_SCORE")
            result["acs"] = float(item.get("ASSET_CRITICALITY_SCORE"))

# Populate detections (flattened — always a list of individual detection dicts)
for result in results:
    for item in vul_data:
        vul_netbios = item.get("NETBIOS")
        if result["ip"] == item.get("IP") or (
            result["netbiosName"] and vul_netbios and result["netbiosName"] == vul_netbios
        ):
            detections = item.get("DETECTION_LIST", {}).get("DETECTION", [])
            if isinstance(detections, dict):
                detections = [detections]
            result["detections"].extend(detections)

# Keep only detections whose QID has a CVSS vector containing AV:N (network attack vector),
# and attach CVE/CVSS info onto each surviving detection.
for result in results:
    kept = []
    for d in result["detections"]:
        info = qid_info_map.get(d.get("QID", ""))
        if info and "AV:N" in info["vector"]:
            d["CVE"] = info["cve"]
            d["CVSS_VECTOR"] = info["vector"]
            d["cti"] = info["cti"]
            d["CVSS_TEMPORAL"] = info["cvss_temporal"]
            kept.append(d)
    result["detections"] = kept

with open("json-files/api-combined-network-assessment-3.json", "w", encoding="utf-8") as w:
    json.dump(results, w, indent=2)