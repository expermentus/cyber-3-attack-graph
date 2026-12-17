"""
Data mocking for attack-graph research.

  1. Marks every non-Azure asset (vmNetwork explicitly null) as an entry point.
     ASSUMPTION: this models "any on-prem host can be compromised from outside"
     (e.g. phishing), not real internet exposure. Set MARK_ON_PREM_AS_ENTRY=False
     to keep only the EASM-tagged hosts from the combiner.
  2. Removes QID 90126 from every asset.
  3. Adds one mock vulnerability to every asset with ACS >= MOCK_ACS_THRESHOLD.
  4. Adds the fake asset from FAKE_ASSET_PATH (skipped if its id already exists).
  5. Replaces the detections of asset REPLACE_DETECTIONS_ASSET_ID with the list
     in REPLACEMENT_DETECTIONS_PATH. Runs last, so the result is exactly that list
     (QID removal and the ACS mock are not applied on top of it).
  6. Copies real detections onto other assets (COPY_DETECTIONS): the detection of that QID
     is taken from the first asset in the input that has it, so CVSS, EPSS and threat-intel
     labels stay real. Skipped when the target already has the QID.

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
from pathlib import Path

HERE = Path(__file__).resolve().parent      # .../mocking
ROOT = HERE.parent                          # project root
JSON_DIR = ROOT / "json-files"

SCENARIO = "adjacent"                  # "adjacent" or "network_443"
MARK_ON_PREM_AS_ENTRY = True
# Threat-intel labels of the mock finding. The graph script uses a finding as an
# attack step when it has a control label (Remote_Code_Execution, Privilege_Escalation,
# ...). The CVSS impact rule is off in the graph, so without a control label the mock is
# NOT a usable attack step. Both scenarios use a CVSS v3.1 vector (v2 is not used).
# Other labels (Easy_Exploit, Exploit_Public, ...) have no effect on the graph.
MOCK_CTI = []                          # e.g. ["Remote_Code_Execution"]
MOCK_ACS_THRESHOLD = 4
REMOVE_QIDS = {"90126"}

# --- additions -------------------------------------------------------------
FAKE_ASSET_PATH = HERE / "fake-asset-headscale.json"
REPLACE_DETECTIONS_ASSET_ID = 466045130
REPLACEMENT_DETECTIONS_PATH = HERE / "replacement-detections-466045130.json"

# Copy a real detection (QID) onto an asset id: (QID, target asset id, why).
COPY_DETECTIONS = [
    # local privilege escalation (AV:L, PR:L, Privilege_Escalation) on 192.168.1.67, the host
    # of the AD computer HIGHGARDEN: user on the host -> SYSTEM -> HIGHGARDEN (SameMachine)
    ("105484", 504336118, "local privilege escalation on the HIGHGARDEN host"),
]

# --- input/output (in json-files/, one level up) ---
INPUT_PATH = JSON_DIR / "api-combined-network-assessment-noip6-10.json"
OUTPUT_PATH = JSON_DIR / "api-combined-network-assessment-servers-test-7.json"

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
        "CVSS_VECTOR": "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N/E:U/RL:W/RC:C",
        "CVSS3_VECTOR": "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N/E:U/RL:W/RC:C",
    },
    "network_443": {
        "CVSS_VECTOR": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N/E:U/RL:W/RC:C",
        "CVSS3_VECTOR": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N/E:U/RL:W/RC:C",
        "PORT": "443",
        "PROTOCOL": "tcp",
    },
}


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main():
    if SCENARIO not in SCENARIOS:
        raise SystemExit(f"Unknown SCENARIO {SCENARIO!r}; use one of {sorted(SCENARIOS)}")
    mock_vul = {**_BASE, **SCENARIOS[SCENARIO], "cti": list(MOCK_CTI)}

    assets = load_json(INPUT_PATH)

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

    # 4. Add the fake asset (idempotent on id)
    fake_asset = load_json(FAKE_ASSET_PATH)
    if any(a.get("id") == fake_asset.get("id") for a in assets):
        fake_status = f"already present (id {fake_asset.get('id')}), skipped"
    else:
        assets.append(fake_asset)
        fake_status = f"added id {fake_asset.get('id')} ({fake_asset.get('ip')})"

    # 5. Replace detections of the target asset (runs last on purpose)
    replacement = load_json(REPLACEMENT_DETECTIONS_PATH)
    target = next((a for a in assets if a.get("id") == REPLACE_DETECTIONS_ASSET_ID), None)
    if target is None:
        replace_status = f"WARNING: asset id {REPLACE_DETECTIONS_ASSET_ID} not found"
    else:
        old_n = len(target.get("detections", []))
        target["detections"] = copy.deepcopy(replacement)
        replace_status = (f"asset {REPLACE_DETECTIONS_ASSET_ID} ({target.get('ip')}): "
                          f"{old_n} -> {len(replacement)} detection(s)")

    # 6. Copy real detections onto other assets
    copy_status = []
    for qid, target_id, _why in COPY_DETECTIONS:
        donor = next(((a, d) for a in assets for d in a.get("detections") or []
                      if str(d.get("QID")) == qid and a.get("id") != target_id), None)
        target = next((a for a in assets if a.get("id") == target_id), None)
        if donor is None or target is None:
            copy_status.append(f"WARNING: QID {qid} -> {target_id}: "
                               + ("no asset has the QID" if donor is None else "asset not found"))
        elif any(str(d.get("QID")) == qid for d in target.get("detections") or []):
            copy_status.append(f"QID {qid} -> {target.get('ip')}: already present, skipped")
        else:
            target.setdefault("detections", []).append(copy.deepcopy(donor[1]))
            copy_status.append(f"QID {qid} -> {target.get('ip')} (copied from {donor[0].get('ip')})")

    with open(OUTPUT_PATH, "w", encoding="utf-8") as w:
        json.dump(assets, w, indent=2)

    print(f"Scenario: {SCENARIO}  (mock QID {mock_vul['QID']}, vector {mock_vul['CVSS_VECTOR']}, "
          f"port {mock_vul.get('PORT', 'none')}, cti {mock_vul['cti']})")
    print(f"Entry points added by on-prem assumption: {n_entry}")
    print(f"Removed {n_removed} detection(s) of QID {', '.join(sorted(REMOVE_QIDS))}")
    print(f"Mock added to {len(mocked)} asset(s) with ACS >= {MOCK_ACS_THRESHOLD}: {', '.join(map(str, mocked))}")
    print(f"Fake asset: {fake_status}")
    print(f"Detections replaced: {replace_status}")
    for line in copy_status:
        print(f"Detection copied: {line}")
    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()