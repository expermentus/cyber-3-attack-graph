"""
Data mocking for attack-graph research.

  1. Marks every non-Azure asset (vmNetwork explicitly null) as an entry point.
     ASSUMPTION: this models "any on-prem host can be compromised from outside"
     (e.g. phishing), not real internet exposure. Set MARK_ON_PREM_AS_ENTRY=False
     to keep only the EASM-tagged hosts from the combiner.
  2. Removes QID 90126 from every asset.
  3. Adds one mock vulnerability to every asset with ACS >= MOCK_ACS_THRESHOLD.

SCENARIO decides what the mock vulnerability is, and therefore what the graph
should show for the high-value targets:
  "adjacent"     AV:A, no port. Cannot cross a route: a high-value target that
                 only has this finding is reachable only from a foothold on its
                 own segment. Expected graph: NO PATH / BLOCKED edge unless such
                 a foothold exists.
  "network_443"  AV:N on tcp/443, scanner-confirmed port. Crosses any route that
                 allows 443. Expected graph: a path into the target's segment
                 when a 443 route leads there.
"""

import copy
import json

SCENARIO = "adjacent"                  # "adjacent" or "network_443"
MARK_ON_PREM_AS_ENTRY = True
# Threat-intel labels of the mock finding. The graph script uses a finding as an
# attack step when it has a control label (Remote_Code_Execution, Privilege_Escalation,
# ...) OR a CVSS impact that gives control. Both scenarios have I:C / I:H, so the mock
# is a usable step without any label. Other labels (Easy_Exploit, Exploit_Public, ...)
# have no effect on the graph.
MOCK_CTI = []                          # e.g. ["Remote_Code_Execution"]
MOCK_ACS_THRESHOLD = 4
REMOVE_QIDS = {"90126"}

INPUT_PATH = "json-files/api-combined-network-assessment-noip6-9.json"
OUTPUT_PATH = "json-files/api-combined-network-assessment-servers-test-6.json"

_BASE = {
    "UNIQUE_VULN_ID": "4819998199",
    "QID": "90043",
    "TYPE": "Confirmed",
    "SEVERITY": "3",
    "SSL": "0",
    "RESULTS": "Microsoft vulnerable Microsoft Desktop Installer detected\nVersion     &apos;1.27.350.0&apos;",
    "STATUS": "Active",
    "FIRST_FOUND_DATETIME": "2026-09-15T13:41:30Z",
    "LAST_FOUND_DATETIME": "2026-09-21T08:27:33Z",
    "TIMES_FOUND": "38",
    "LAST_TEST_DATETIME": "2026-09-21T08:27:33Z",
    "LAST_UPDATE_DATETIME": "2026-09-21T08:27:33Z",
    "IS_IGNORED": "0",
    "IS_DISABLED": "0",
    "LAST_PROCESSED_DATETIME": "2026-09-21T08:27:33Z",
    "CVE": ["CVE-2026-68821"],
    "cti": [],
    "CVSS_TEMPORAL": "6.8",
    "INFERRED_PORTS": [],
}

SCENARIOS = {
    "adjacent": {
        "CVSS_VECTOR": "CVSS:2.0/AV:A/AC:M/Au:N/C:C/I:C/A:N/E:U/RL:W/RC:C",
        "CVSS3_VECTOR": "",
    },
    "network_443": {
        "CVSS_VECTOR": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N/E:U/RL:W/RC:C",
        "CVSS3_VECTOR": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N/E:U/RL:W/RC:C",
        "PORT": "443",
        "PROTOCOL": "tcp",
    },
}


def main():
    if SCENARIO not in SCENARIOS:
        raise SystemExit(f"Unknown SCENARIO {SCENARIO!r}; use one of {sorted(SCENARIOS)}")
    mock_vul = {**_BASE, **SCENARIOS[SCENARIO], "cti": list(MOCK_CTI)}

    with open(INPUT_PATH, encoding="utf-8") as f:
        assets = json.load(f)

    n_entry = n_removed = 0
    mocked = []
    for asset in assets:
        if MARK_ON_PREM_AS_ENTRY and "vmNetwork" in asset and asset["vmNetwork"] is None:
            if not asset.get("externalAttack"):
                n_entry += 1
            asset["externalAttack"] = True

        if "detections" in asset:
            before = len(asset["detections"])
            asset["detections"] = [d for d in asset["detections"]
                                   if str(d.get("QID")) not in REMOVE_QIDS]
            n_removed += before - len(asset["detections"])

        acs = asset.get("acs")
        if acs is not None and acs >= MOCK_ACS_THRESHOLD and "detections" in asset:
            asset["detections"].append(copy.deepcopy(mock_vul))
            mocked.append(asset.get("ip"))

    with open(OUTPUT_PATH, "w", encoding="utf-8") as w:
        json.dump(assets, w, indent=2)

    print(f"Scenario: {SCENARIO}  (mock QID {mock_vul['QID']}, vector {mock_vul['CVSS_VECTOR']}, "
          f"port {mock_vul.get('PORT', 'none')}, cti {mock_vul['cti']})")
    print(f"Entry points added by on-prem assumption: {n_entry}")
    print(f"Removed {n_removed} detection(s) of QID {', '.join(sorted(REMOVE_QIDS))}")
    print(f"Mock added to {len(mocked)} asset(s) with ACS >= {MOCK_ACS_THRESHOLD}: {', '.join(map(str, mocked))}")
    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()