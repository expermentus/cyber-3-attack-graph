import json
#data mocking script to add a mock vulnerability to all assets with acs >= 4 and remove QID 90126 from detections - part of research for attack graph generation
with open("json-files/api-combined-network-assessment-noip6-8.json", encoding="utf-8") as f:
    sorted_assets_data = json.load(f)

mock_vul = {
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
        "CVE": [
          "CVE-2026-68821"
        ],
        "CVSS_VECTOR": "CVSS:2.0/AV:A/AC:M/Au:N/C:C/I:C/A:N/E:U/RL:W/RC:C",
        "cti": {
          "@attributes": {
            "id": "5"
          },
          "#text": "Easy_Exploit"
        },
        "CVSS_TEMPORAL": "6.8"
      }

for asset in sorted_assets_data:
    # Only match assets where vmNetwork is explicitly present and null
    if "vmNetwork" in asset and asset["vmNetwork"] is None:
        asset["externalAttack"] = True

    if "detections" in asset:
        asset["detections"] = [
            d for d in asset["detections"] if str(d.get("QID")) != "90126"
        ]
    if ("acs" in asset) and (asset["acs"] >= 4) and ("detections" in asset):
        asset["detections"].append(mock_vul)



with open("json-files/api-combined-network-assessment-servers-test-5.json", "w", encoding="utf-8") as w:
    json.dump(sorted_assets_data, w, indent=2)