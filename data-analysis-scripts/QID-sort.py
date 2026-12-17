import json
from pathlib import Path


def main():
    result = []
    input_file = Path("json-files/api-vul-from-xml.json")

    with input_file.open("r", encoding="utf-8") as file:
        data = json.load(file)

    hosts = data.get("HOST_LIST_VM_DETECTION_OUTPUT", {}) \
        .get("RESPONSE", {}) \
        .get("HOST_LIST", {}) \
        .get("HOST", [])

    if isinstance(hosts, dict):
        hosts = [hosts]

    qids = set()
    for host in hosts:
        detections = host.get("DETECTION_LIST", {}).get("DETECTION", [])
        if isinstance(detections, dict):
            detections = [detections]

        for detection in detections:
            qid = detection.get("QID")
            if qid is not None:
                qids.add(str(qid))

    count = 0
    for qid in sorted(qids):
        count += 1
        if count % len(qids) == 0:
            result.append(qid)
        else:
            result.append(qid + ',')

    with open("qid-list.txt", "w", encoding="utf-8") as w:
        w.write("".join(result))


if __name__ == "__main__":
    main()