"""Why are detections on externalAttack assets not counted as entry points?
Run next to attack_graph_v5_6.py; uses the same INPUT_PATH."""
import json
from collections import Counter
import combined_graph_servers_6 as g

with open(g.INPUT_PATH, encoding="utf-8") as f:
    assets = [a for a in json.load(f) if a.get("externalAttack") and not g.is_deleted(a)]

port_state, fields, verdicts, unknown_cats, unknown_products = (Counter() for _ in range(5))
for a in assets:
    ports = a.get("ports")
    port_state["no 'ports' key / None" if ports is None else
                "empty list" if ports in ([], {}) else "has ports"] += 1
    open_ports = g.open_ports_of(a)
    for d in a.get("detections") or []:
        if not isinstance(d, dict):
            continue
        for k in ("PORT", "CATEGORY", "SOFTWARE", "CVSS3_VECTOR"):
            fields[f"{k} {'present' if d.get(k) else 'missing'}"] += 1
        av = g.attack_vector(d)
        reachable, reason, _ = g.network_exposure(d, open_ports)
        verdicts[(f"AV:{av}", reason, g.allows_entry(av, reachable))] += 1
        if av == "N" and reason == "service unknown":
            unknown_cats[d.get("CATEGORY") or "?"] += 1
            for sw in d.get("SOFTWARE") or []:
                unknown_products[str(sw)] += 1

print(f"externalAttack assets: {len(assets)}")
print("Port inventory:", dict(port_state))
print("Detection fields:", dict(sorted(fields.items())))
print("Verdicts (vector, reason, entry?):")
for k, n in verdicts.most_common():
    print(f"  {n:5d}  {k}")
print("AV:N 'service unknown' by CATEGORY:", unknown_cats.most_common(15))
print("AV:N 'service unknown' by SOFTWARE:", unknown_products.most_common(15))