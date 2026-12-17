#!/usr/bin/env python3
"""Two-plane ("multilayer network") view of the combined attack graph.

    top plane     IDENTITY LAYER   the BloodHound graph (combined_graph_multilayer.build_ad_layer),
                                   clean: the AD nodes linked to drawn hosts and everything
                                   reachable onward, stopping at the domain / Tier-0
                                   (combined_graph_multilayer.clean_ad_nodes), plus attack paths
    bottom plane  NETWORK LAYER    the network attack graph in clean style, exactly the hosts /
                                   segments / vulnerabilities combined_graph_servers_29.py
                                   --style clean draws (plus anything on an attack path),
                                   grouped into the same subnet / component clusters as the
                                   DOT (shaded regions, same numbering and titles; heavier
                                   outline = high-value target inside)
    between       vertical dotted links where the layers meet:
                    host  -> AD computer   same machine, SYSTEM = computer account (blue, dotted)
                    AD computer -> host    same machine, AD control = admin on host (orange, solid)
                    host  -> AD user       credentials on host, needs SYSTEM     (green)
                  "SYSTEM on host" (combined_graph_multilayer: "Privilege on a host") is drawn
                  merged into its host; a local privilege escalation is a loop
                  host -> [QID] -> host (orange)

Every node keeps its own layout inside its plane; AD computers are pinned straight above
their network host so a "same machine" link is a vertical line.

Attack paths come from combined_graph_multilayer.build_model (one Dijkstra over both layers):
    solid ink, arrows     INTERNET -> target
    dashed ink            assume breach: the worst hosts to have breached -> domain

Outputs
    api-attack-graph-multilayer-3d.html   interactive: hover a node or edge for detail,
                                          pick a path to highlight it, path table below
    api-attack-graph-multilayer-3d.png    static, for reports

Usage
    python multilayer_3d_view.py [--reachability mocking-data/reach.json] [--style clean|default]
                                 [--cost-model epss|cvss]

    The HTML holds both cost models (toggle "Path cost"): epss = -ln(EPSS x CVSS / 10) and
    cvss = (10 / CVSS) ** 2, the previous one. Both are computed, so paths, costs and the
    highlighted path edges switch without a rerun; --cost-model picks the one shown first and
    the one drawn in the PNG. The graph itself (nodes, edges) is the same for both.

    The HTML holds both styles (toggle at the top): clean, as combined_graph_multilayer.py
    --style clean, and default = everything in both layers. --style picks the one shown
    first and the one drawn in the PNG.
"""
import argparse
import html
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

import networkx as nx

sys.dont_write_bytecode = True          # no .pyc of the imported project scripts
import combined_graph_multilayer as ML  # noqa: E402

ROOT = Path(__file__).resolve().parent
HTML_PATH = ROOT / "api-attack-graph-multilayer-3d.html"
PNG_PATH = ROOT / "api-attack-graph-multilayer-3d.png"   # "" = skip the PNG
LAYOUT_SEED = 7
STYLES = ("clean", "default")
COST_MODELS = ("risk", "cvss")      # "epss" (-ln(EPSS x CVSS / 10)) still works in the scripts' --cost-model
COST_LABELS = {"risk": "Risk", "epss": "Probability", "cvss": "CVSS only"}
QUIET_KINDS = {"Container", "CertTemplate", "IssuancePolicy", "AIACA", "NTAuthStore", "RootCA"}

# ---- geometry (SVG pixels) --------------------------------------------------
W, D, SKEW = 1150, 400, 300          # plane width, depth (screen height of a plane), back-edge shift
X0 = 50                              # left of the front edge
Y_AD, Y_NET = 450, 1010              # screen y of each plane's front edge
CANVAS_W, CANVAS_H = X0 + W + SKEW + 50, Y_NET + 50
BASE_NODES = 110                     # node count the base plane size above is made for


def set_geometry(n_nodes):
    """Grow the planes (not the text) with the number of nodes, so a big view (style
    "default") is not squeezed off its planes. Returns the scale factor."""
    global W, D, SKEW, Y_AD, Y_NET, CANVAS_W, CANVAS_H
    k = max(1.0, math.sqrt(n_nodes / BASE_NODES))
    W, D, SKEW = 1150 * k, 400 * k, 300 * k
    Y_AD = 50 + D
    Y_NET = Y_AD + D + 160
    CANVAS_W, CANVAS_H = X0 + W + SKEW + 50, Y_NET + 50
    return k
INSET = 0.06                         # keep nodes off the plane border
ZONE_PAD = 8                         # padding of a cluster region around its nodes (px)
TITLE_ROOM = 16                      # room above a cluster region for its title (px)
TITLE_CHAR_W = 7.0                   # width of one title character (measured 6.9 for bold caps)

# ---- colour roles (validated: dataviz palette slots 1-3, light + dark, all pairs) ----
LIGHT = {"surface": "#fcfcfb", "ink": "#0b0b0b", "text2": "#52514e", "muted": "#898781",
         "machine": "#2a78d6", "vuln": "#eb6834", "user": "#1baf7a", "exploit": "#d03535",
         "plane_net": "#e3effc", "plane_ad": "#ece9fb", "plane_edge": "#b7d3f6",
         "zone": "#cde2fb", "zone_edge": "#6da7ec"}
DARK = {"surface": "#1a1a19", "ink": "#f0efec", "text2": "#c3c2b7", "muted": "#898781",
        "machine": "#3987e5", "vuln": "#d95926", "user": "#199e70", "exploit": "#e5484d",
        "plane_net": "#1d2836", "plane_ad": "#262338", "plane_edge": "#2f4c70",
        "zone": "#22344d", "zone_edge": "#256abf"}

# kind -> (colour role, shape, radius)
NODE_STYLE = {
    "internet": ("ink", "octagon", 11), "host": ("machine", "circle", 7),
    "segment": ("muted", "square", 6), "vuln": ("vuln", "diamond", 5),
    "system": ("machine", "square", 5),
    "Domain": ("ink", "octagon", 12), "Computer": ("machine", "circle", 8),
    "User": ("user", "circle", 6), "Group": ("muted", "square", 6),
    "OU": ("muted", "square", 5), "Container": ("muted", "square", 4), "GPO": ("vuln", "square", 5),
    "CertTemplate": ("muted", "diamond", 4), "EnterpriseCA": ("machine", "diamond", 6),
    "RootCA": ("machine", "diamond", 5), "AIACA": ("machine", "diamond", 4),
    "NTAuthStore": ("machine", "diamond", 4), "IssuancePolicy": ("muted", "diamond", 4),
}


# ---------------------------------------------------------------------------
# Graph extraction
# ---------------------------------------------------------------------------

def network_clean_sets(R, path_nodes):
    """The hosts / segments write_dot(style='clean') keeps, plus nodes on attack paths."""
    interesting = R.high_value | R.exploitable_network | R.ext_attack_set
    seg_hosts = defaultdict(set)
    for h, s in R.host_edges:
        seg_hosts[s].add(h)
    keep_segs = {s for s, hs in seg_hosts.items() if hs & interesting}
    keep_segs |= {n for n in path_nodes if n in R.segment_nodes}
    keep_hosts = {h for s in keep_segs for h in seg_hosts[s]}
    keep_hosts |= {n for n in path_nodes if n in R.node_labels}
    return keep_hosts, keep_segs


def network_clusters(g, R, keep_hosts, keep_segs):
    """The subnet / component clusters of the network DOT, rebuilt with write_dot's rules:
    same order, numbering and title text. Each cluster lists its hosts, segments and the
    vulnerability nodes of its hosts."""
    def component_title(segs):
        seg_ids = sorted(segs)
        if not seg_ids:
            return "no shared segment on record"
        labels = [R.segment_nodes[x][0] for x in seg_ids]
        shown = labels[:g.C.MAX_SEGMENT_LABELS_IN_TITLE]
        text = ", ".join(shown)
        return text + (f", +{len(labels) - len(shown)} more" if len(labels) > len(shown) else "")

    out, i = [], 0
    for root in sorted(R.structured_roots, key=lambda r: (-max(
            (R.acs_scores.get(h, 0) for h in R.component_members[r]["hosts"]), default=0), str(r))):
        mem = R.component_members[root]
        hosts, segs = mem["hosts"] & keep_hosts, mem["segments"] & keep_segs
        if not hosts and not segs:
            continue
        i += 1
        hv_in = [h for h in hosts if h in R.high_value]
        kind = "Subnet" if any(R.segment_nodes[x][2] for x in segs) else "Component"
        unreachable = bool(hv_in) and all(R.target_value.get(h) is None for h in hv_in)
        title = f"{kind} {i}: {component_title(segs)}" + (
            "  [HIGH-VALUE TARGET INSIDE" + (" - NOT REACHABLE IN MODEL]" if unreachable else "]")
            if hv_in else "")
        vulns = {vid for vid, (h, _v) in R.vuln_nodes.items() if h in hosts}
        out.append({"title": title, "hv": bool(hv_in), "members": sorted(hosts | segs | vulns),
                    "n_hosts": len(hosts), "n_segs": len(segs), "n_vulns": len(vulns)})
    return out


def path_kinds(M):
    """{(u, v) as drawn: "breach" | "internet"} for the best paths of model M."""
    out = {}                                 # as drawn: SYSTEM merged into its host
    for e in ML.drawn_edges(M.breach_edges):
        out[e] = "breach"
    for e in ML.drawn_edges(M.internet_edges):
        out[e] = "internet"                  # internet wins when an edge is on both
    return out


def build_view(M, style="clean", models=None):
    """style "clean": as combined_graph_multilayer --style clean; "default": everything.
    M is the model the view is built from, models = {cost model: model} all of which have
    their paths drawn (the graph is the same, only the paths / costs differ)."""
    g, R, ad = M.g, M.R, M.ad
    models = models or {M.cost_model: M}
    kinds = {name: path_kinds(m) for name, m in models.items()}
    path_kind = kinds[M.cost_model]
    # every top path (not only the best, which is drawn as "path") stays in the view, so the
    # path picker can highlight it; of every cost model, so the toggle needs no other view
    all_path_edges = {e for m in models.values() for rec in m.top_paths for e in rec.edges}
    path_kind_union = {e for k in kinds.values() for e in k}
    path_nodes = ({n for e in path_kind_union for n in e}
                  | {n for e in ML.drawn_edges(all_path_edges) for n in e})
    if style == "clean":
        keep_hosts, keep_segs = network_clean_sets(R, path_nodes)
    else:
        keep_hosts, keep_segs = set(R.node_labels), set(R.segment_nodes)
    asset_of = dict(zip(M.keys, M.assets))

    nodes, edges = {}, []

    def cost_lines(vid):
        """EPSS and the exploit cost of the vulnerability node under every cost model."""
        out = []
        for name, m in models.items():
            hv = m.R.vuln_nodes.get(vid)
            if not hv:
                continue
            v = hv[1]
            if name == "epss":
                out.append(m.g.epss_text(v.epss) + f" (x CVSS {v.score:g} / 10 = p {v.epss.p:.4f})")
            elif name == "risk":
                out.append(m.g.epss_text(v.epss) + f", likelihood factor f {v.epss.f:.2f}")
            out.append(f"exploit cost {v.cost:.2f}  [{name}]")
        return out

    def node(nid, layer, kind, label, tip, show_label=True):
        nodes[nid] = {"id": nid, "layer": layer, "kind": kind, "label": label, "tip": tip,
                      "show": show_label}

    def edge(u, v, layer, kind, cost, tip):
        edges.append({"u": u, "v": v, "layer": layer, "kind": kind, "cost": cost, "tip": tip,
                      "path": path_kind.get((u, v)),
                      "paths": {name: k[(u, v)] for name, k in kinds.items() if (u, v) in k}})

    # ---- network layer --------------------------------------------------------
    node(g.SOURCE, "network", "internet", "INTERNET", "INTERNET -- attacker start")
    for h in sorted(keep_hosts):           # sorted: same layout on every run
        x = R.expo[h]
        roles = [r for r, s in (("entry point", R.ext_attack_set), ("high-value", R.high_value)) if h in s]
        ident = (asset_of[h].get("identity") or {}).get("computer") or {}
        tip = [f"Host {R.node_labels[h]}", f"exploit score {x.color_score:.1f}",
               f"ACS {R.acs_scores.get(h, 0):g}"] + roles
        if asset_of[h].get("netbiosName"):
            tip.append(f"netbios {asset_of[h]['netbiosName']}")
        if ident:
            tip.append(f"AD computer {ident.get('name')}")
        if asset_of[h].get("mockedIdentity"):
            tip.append("identity fields MOCKED")
        for name, m in models.items():
            for t, cost, p in m.internet_paths:
                if t == h:
                    tip.append(f"combined model, {name} cost (both layers): reachable from INTERNET, "
                               f"cost {cost:.2f}, {m.crossings(p)} layer crossings")
        node(h, "network", "host", R.node_labels[h], tip)
        nodes[h]["emph"] = "hv" if h in R.high_value else "entry" if h in R.ext_attack_set else None
    for s in sorted(keep_segs):
        node(s, "network", "segment", R.segment_nodes[s][0].split(" [")[0],
             [f"Segment {R.segment_nodes[s][0]}"])
    for vid, (h, v) in sorted(R.vuln_nodes.items()):
        if h in keep_hosts:
            node(vid, "network", "vuln", v.short,
                 [v.label, f"on {R.node_labels[h]}", f"CVSS temporal {v.score:g}",
                  g.vuln_port_evidence(v)]
                 + cost_lines(vid) + ([v.title] if v.title else []),
                 show_label=vid in path_nodes)

    def net_edge(u, v, kind, cost, tip):
        if u in nodes and v in nodes:
            edge(u, v, "network", kind, cost, tip)

    # privilege: SYSTEM is drawn merged into its host; its ways in go into the host tooltip,
    # a local privilege escalation is a QID node in a loop host -> [QID] -> host
    linked = {ML.host_of(n) for e in M.cross for n in e[:2] if ML.is_sys(n)}
    for h in sorted({ML.host_of(n) for e in M.priv for n in e[:2] if ML.is_sys(n)} & set(nodes)):
        ways = [f"{k} via {M.name(u)} ({c:.2f} [{M.cost_model}])" for u, v, k, c, note in M.priv
                if v == ML.sys_node(h) and k != "UserLevel"]
        if ways:
            nodes[h]["tip"].append("SYSTEM / local admin: " + "; ".join(ways))
        elif h in linked:
            nodes[h]["tip"].append("SYSTEM / local admin: only through AD control of the "
                                   "computer (AdminTo, ...)")
    def pe_cost_lines(pid):
        out = []
        for name, m in models.items():
            if pid in m.pe_nodes:
                pe_m = m.pe_nodes[pid][1]
                if name != "cvss":
                    out.append(m.g.epss_text(pe_m.epss)
                               + (f", likelihood factor f {pe_m.epss.f:.2f}" if name == "risk" else ""))
                out.append(f"cost {pe_m.cost:.2f}  [{name}]")
        return out

    for pid, (h, pe) in sorted(M.pe_nodes.items()):
        if h in nodes:
            node(pid, "network", "vuln", pe.short,
                 [f"{pe.label}  (local privilege escalation)", f"on {R.node_labels[h]}",
                  f"AV:{pe.av}, CVSS temporal {pe.score:g}"] + pe_cost_lines(pid) + [pe.why]
                 + ([pe.title] if pe.title else []), show_label=pid in path_nodes)

    clusters = network_clusters(g, R, keep_hosts, keep_segs)
    for i, cl in enumerate(clusters):
        cl["members"] = sorted(set(cl["members"]) | {pid for pid, (h, _pe) in M.pe_nodes.items()
                                                     if pid in nodes and h in cl["members"]})
        for n in cl["members"]:
            if n in nodes:
                nodes[n]["cluster"] = i

    for vid, cost, lbl in R.entry_edges:
        net_edge(g.SOURCE, vid, "entry", cost, f"from the internet: {lbl}")
    for h, s in R.host_edges:
        net_edge(h, s, "pivot", g.C.SEGMENT_HOP_COST, "on segment (pivot)")
    for s, vid, cost, lbl, _sc in R.attack_edges:
        net_edge(s, vid, "lateral", cost, f"same segment: {lbl}")
    for s, vid, _b, cost, lbl, _sc in R.routed_attack_edges:
        net_edge(s, vid, "routed", cost, f"across a route: {lbl}")
    for a, b, cost, lbl in R.route_edges:
        net_edge(a, b, "route", cost, lbl)
    to_system = {u: note for u, v, k, c, note in M.priv if k == "ExploitToSystem"}
    for vid, h, cost, _sc in R.exploit_edges:
        if vid in to_system:
            net_edge(vid, h, "ExploitToSystem", cost, f"exploit gives SYSTEM on {R.node_labels[h]}: "
                     f"{to_system[vid].split(': ', 1)[-1]}  ({'; '.join(cost_lines(vid))})")
        else:
            net_edge(vid, h, "exploit", cost, f"exploit gives control of {R.node_labels[h]} (user level)"
                     f"  ({'; '.join(cost_lines(vid))})")
    for u, v, k, c, note in M.priv:
        if k in ("LocalAccess", "LocalPrivEsc"):
            net_edge(ML.host_of(u), ML.host_of(v), k, c, f"{k}: {note}"
                     + (f"  ({'; '.join(pe_cost_lines(v))})" if k == "LocalPrivEsc" else ""))

    # ---- identity layer (BloodHound graph, clean: what the linked hosts lead to) ---
    starts = [n for u, v, *_r in M.cross for n in (u, v)
              if n in ad.nodes and ((ML.host_of(u) in nodes) or (ML.host_of(v) in nodes))]
    if style == "clean":
        used = ML.clean_ad_nodes(ad, starts, all_path_edges)
    else:
        hide = ML.admin_only_nodes(ad, all_path_edges)
        used = ({n for u, v, *_r in ad.edges for n in (u, v)} | set(starts)) - hide
    for n in sorted(used):
        kind, name, o = ad.nodes[n]
        p = o.get("Properties") or {}
        tip = [f"{kind} {name}"]
        if kind == "User":
            tip.append("enabled" if p.get("enabled") else "DISABLED")
        if ad.is_tier0(n) or kind == "Domain":
            tip.append("Tier-0")
        if p.get("description"):
            tip.append(p["description"])
        if kind == "Computer" and p.get("operatingsystem"):
            tip.append(p["operatingsystem"])
        short = name.split("@")[0] if kind != "Computer" else name.split(".")[0]
        # full view: the many containers / templates / policies keep their tooltip but no label
        node(n, "ad", kind, short, tip,
             show_label=style == "clean" or kind not in QUIET_KINDS or n in path_nodes)
        nodes[n]["emph"] = "tier0" if (ad.is_tier0(n) and kind != "Domain") else None
    for u, v, k, c in ad.edges:
        if u not in used or v not in used:
            continue
        edge(u, v, "ad", k, c, f"{k}: {ad.nodes[u][1]} -> {ad.nodes[v][1]}  cost {c:g}"
             + ("  (not traversable)" if k in ML.NON_TRAVERSABLE else ""))

    # ---- between the layers -----------------------------------------------------
    for u, v, k, c, note in M.cross:
        u, v = ML.host_of(u), ML.host_of(v)
        if u in nodes and v in nodes:
            # computer -> host: AD control gives admin on the host (own style)
            kd = "SameMachineAdmin" if k == "SameMachine" and u in ad.nodes else k
            edge(u, v, "cross", kd, c, f"{k}: {note}  cost {c:g}")

    # an edge whose reverse is drawn too is curved; the bend is relative to the edge's own
    # direction, so the two directions bow to opposite sides (as BloodHound draws them)
    pairs = {(e["u"], e["v"]) for e in edges}
    for e in edges:
        e["twin"] = e["u"] != e["v"] and (e["v"], e["u"]) in pairs
    return nodes, edges, clusters


# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------

def _normalise(pos, ids):
    xs = [pos[i][0] for i in ids]
    ys = [pos[i][1] for i in ids]
    x0, x1, y0, y1 = min(xs), max(xs), min(ys), max(ys)
    for i in ids:
        pos[i] = (INSET + (1 - 2 * INSET) * (pos[i][0] - x0) / ((x1 - x0) or 1),
                  INSET + (1 - 2 * INSET) * (pos[i][1] - y0) / ((y1 - y0) or 1))


def _box(nodes, n, x, y):
    """Screen-space box of a node and its label (labels are drawn right of the node)."""
    r = NODE_STYLE[nodes[n]["kind"]][2] + 2
    right = x + r + (4 + 6.2 * len(nodes[n]["label"]) if nodes[n]["show"] else 0)
    return x - r, right, y - max(r, 8), y + max(r, 8)


def _separate(nodes, pos, ids, fixed=(), rounds=1500):
    """Push overlapping node+label boxes apart in screen space (the projection squashes a
    plane's depth, so a layout that looks fine in the plane collides on screen)."""
    ids, fixed = list(ids), set(fixed)
    hits = defaultdict(int)                      # pair -> collisions so far
    for _ in range(rounds):
        moved = False
        scr = {n: project(nodes[n]["layer"], *pos[n]) for n in ids}
        boxes = {n: _box(nodes, n, *scr[n]) for n in ids}
        for i, a in enumerate(ids):
            for b in ids[i + 1:]:
                ax0, ax1, ay0, ay1 = boxes[a]
                bx0, bx1, by0, by1 = boxes[b]
                ox, oy = min(ax1, bx1) - max(ax0, bx0), min(ay1, by1) - max(ay0, by0)
                if ox <= 0 or oy <= 0:
                    continue
                moved = True
                movers = [n for n in (a, b) if n not in fixed]
                if not movers:
                    continue
                hits[(a, b)] += 1
                # separate along the cheaper axis; screen y up = plane y up. A pair that is
                # still colliding after 40 tries is wedged (e.g. between pinned nodes):
                # move it sideways instead.
                if oy <= ox and hits[(a, b)] <= 40:
                    step = (oy / 2 + 0.5) * (2 / len(movers))
                    sgn = 1 if scr[a][1] <= scr[b][1] else -1
                    for n, s in ((a, -sgn), (b, sgn)):
                        if n in movers:
                            x, y = pos[n]
                            pos[n] = (x, y - s * step / D)
                else:
                    step = (ox / 2 + 0.5) * (2 / len(movers))
                    sgn = 1 if scr[a][0] <= scr[b][0] else -1
                    for n, s in ((a, -sgn), (b, sgn)):
                        if n in movers:
                            x, y = pos[n]
                            pos[n] = (x + s * step / W, y)
                for n in movers:
                    x, y = pos[n]
                    pos[n] = (min(max(x, 0.02), 0.98), min(max(y, 0.03), 0.97))
        if not moved:
            break


def _group_box(nodes, pos, group, pad, title=""):
    """Screen box of a group: its node + label boxes, plus room for the title above it."""
    bs = [_box(nodes, n, *project(nodes[n]["layer"], *pos[n])) for n in group]
    x0 = min(b[0] for b in bs) - pad
    x1 = max(max(b[1] for b in bs) + pad, x0 + 4 + TITLE_CHAR_W * len(title))
    return (x0, x1, min(b[2] for b in bs) - pad - (TITLE_ROOM if title else 0),
            max(b[3] for b in bs) + pad)


def _separate_groups(nodes, pos, groups, titles, pad=ZONE_PAD + 4, rounds=400):
    """Move whole groups (clusters) apart until their screen boxes no longer overlap."""
    box = lambda i: _group_box(nodes, pos, groups[i], pad, titles[i])
    for _ in range(rounds):
        moved = False
        boxes = [box(i) for i in range(len(groups))]
        for i in range(len(groups)):
            for j in range(i + 1, len(groups)):
                ax0, ax1, ay0, ay1 = boxes[i]
                bx0, bx1, by0, by1 = boxes[j]
                ox, oy = min(ax1, bx1) - max(ax0, bx0), min(ay1, by1) - max(ay0, by0)
                if ox <= 0 or oy <= 0:
                    continue
                moved = True
                if oy <= ox:
                    step = oy / 2 + 0.5
                    sgn = 1 if (ay0 + ay1) <= (by0 + by1) else -1
                    shifts = ((groups[i], 0, sgn * step / D), (groups[j], 0, -sgn * step / D))
                else:
                    step = ox / 2 + 0.5
                    sgn = 1 if (ax0 + ax1) <= (bx0 + bx1) else -1
                    shifts = ((groups[i], -sgn * step / W, 0), (groups[j], sgn * step / W, 0))
                for grp, dx, dy in shifts:
                    for n in grp:
                        pos[n] = (pos[n][0] + dx, pos[n][1] + dy)
                boxes[i], boxes[j] = box(i), box(j)
        if not moved:
            return True
    return False


def _fit_groups_in_plane(nodes, pos, groups, titles, pad=ZONE_PAD + 4):
    """Shift a group sideways when its screen box (nodes, labels and title) sticks out over
    the left or right border of the network plane. Returns True when nothing had to move."""
    ok = True
    for g, t in zip(groups, titles):
        x0, x1, y0, y1 = _group_box(nodes, pos, g, pad, t)
        # the plane slants: its left border is tightest at the box's top
        left = X0 + (Y_NET - y0) / D * SKEW
        right = X0 + W + (Y_NET - (y0 + y1) / 2) / D * SKEW   # middle: compromise with packing
        shift = (right - 6 - x1) if x1 > right - 6 else (left + 6 - x0) if x0 < left + 6 else 0
        if shift:
            ok = False
            for n in g:
                pos[n] = (pos[n][0] + shift / W, pos[n][1])
    return ok


def layout(nodes, edges, clusters=()):
    """Plane coordinates (0..1, 0..1) per node; AD computers pinned above their host.
    Network layer: each DOT cluster is laid out as a group (members pulled to a shared
    anchor, INTERNET's pull weakened), then whole groups are pushed apart so the shaded
    cluster regions do not overlap."""
    pos = {}
    net = [n for n, d in nodes.items() if d["layer"] == "network"]
    cl_of = {n: nodes[n].get("cluster") for n in net}
    Gn = nx.Graph()
    Gn.add_nodes_from(net)
    for e in edges:
        if e["layer"] != "network":
            continue
        cu, cv = cl_of.get(e["u"]), cl_of.get(e["v"])
        w = 1.0 if (cu is not None and cu == cv) else 0.02 if "__INTERNET__" in (e["u"], e["v"]) else 0.1
        Gn.add_edge(e["u"], e["v"], weight=w)
    for i, cl in enumerate(clusters):
        anchor = f"__anchor{i}"
        for n in cl["members"]:
            if n in Gn:
                Gn.add_edge(anchor, n, weight=0.6)
    p = nx.spring_layout(Gn, k=2.0 / math.sqrt(max(len(Gn), 1)), iterations=800,
                         seed=LAYOUT_SEED, weight="weight")
    pos.update({n: p[n] for n in net})
    _normalise(pos, net)

    pairs = [([n for n in cl["members"] if n in pos], cl["title"]) for cl in clusters]
    pairs = [(g, t) for g, t in pairs if g]
    grouped = {n for g, _t in pairs for n in g}
    pairs += [([n], "") for n in net if n not in grouped]
    groups, titles = [g for g, _t in pairs], [t for _g, t in pairs]
    for _ in range(4):                              # groups apart, then fit into the plane
        _separate_groups(nodes, pos, groups, titles)
        _normalise(pos, net)
    for _ in range(10):                             # labels inside groups, then groups apart
        _separate(nodes, pos, net)
        _fit_groups_in_plane(nodes, pos, groups, titles)
        clear = _separate_groups(nodes, pos, groups, titles)
        _clamp_into_plane(nodes, pos, net)
        if clear and _fit_groups_in_plane(nodes, pos, groups, titles):
            break
    _separate_groups(nodes, pos, groups, titles)    # regions never overlap ...
    _clamp_into_plane(nodes, pos, net)              # ... and nothing is left off the plane

    adn = [n for n, d in nodes.items() if d["layer"] == "ad"]
    Ga = nx.Graph()
    Ga.add_nodes_from(adn)
    Ga.add_edges_from((e["u"], e["v"]) for e in edges if e["layer"] == "ad")
    init, fixed = {}, []
    for e in edges:
        if e["layer"] == "cross" and e["u"] in pos and e["v"] in Ga:
            init[e["v"]] = pos[e["u"]]
            if e["kind"] == "SameMachine":
                fixed.append(e["v"])
    # AD nodes with no AD edge (e.g. a service account only linked to a host) take no part
    # in the layout: placed straight above their host, they cannot stretch the layer
    lone = [n for n in adn if Ga.degree(n) == 0 and n in init]
    Ga.remove_nodes_from(lone)
    laid = [n for n in adn if n not in lone]
    fixed = [n for n in fixed if n in Ga]
    if fixed:
        # lay out around the pinned computers, fit everything into the plane, then put the
        # pinned computers back exactly above their hosts (vertical "same machine" links)
        p = nx.spring_layout(Ga, k=2.2 / math.sqrt(max(len(laid), 1)),
                             pos={n: init[n] for n in init if n in Ga} or None,
                             fixed=fixed, iterations=600, seed=LAYOUT_SEED)
        pos.update(p)
        _normalise(pos, laid)
        for n in fixed:
            pos[n] = init[n]
    else:
        pos.update(nx.spring_layout(Ga, k=2.2 / math.sqrt(max(len(laid), 1)), seed=LAYOUT_SEED))
        _normalise(pos, laid)
    for n in lone:
        pos[n] = init[n]
    _separate(nodes, pos, adn, fixed=fixed)
    return pos


def _clamp_into_plane(nodes, pos, ids):
    """Uniformly shrink a layer towards its centre if separation pushed it off the plane."""
    xs = [pos[n][0] for n in ids]
    ys = [pos[n][1] for n in ids]
    lo, hi = 0.02, 0.98
    if min(xs) >= lo and max(xs) <= hi and min(ys) >= lo + 0.01 and max(ys) <= hi - 0.01:
        return
    _normalise(pos, ids)


def cluster_hull(nodes, pos, cluster):
    """Screen-space convex hull around a cluster's node + label boxes."""
    pts = []
    for n in cluster["members"]:
        if n not in pos:
            continue
        x0, x1, y0, y1 = _box(nodes, n, *project(nodes[n]["layer"], *pos[n]))
        pts += [(x0 - ZONE_PAD, y0 - ZONE_PAD), (x1 + ZONE_PAD, y0 - ZONE_PAD),
                (x0 - ZONE_PAD, y1 + ZONE_PAD), (x1 + ZONE_PAD, y1 + ZONE_PAD)]
    pts = sorted(set(pts))
    if len(pts) < 3:
        return pts

    def cross(o, a, b):
        return (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])

    lower, upper = [], []
    for q in pts:
        while len(lower) >= 2 and cross(lower[-2], lower[-1], q) <= 0:
            lower.pop()
        lower.append(q)
    for q in reversed(pts):
        while len(upper) >= 2 and cross(upper[-2], upper[-1], q) <= 0:
            upper.pop()
        upper.append(q)
    return lower[:-1] + upper[:-1]


def zone_title_xy(hull, title):
    """Top-left of a cluster region, shifted left when the title would run off the
    network plane's right edge."""
    tx, ty = min(x for x, _y in hull), min(y for _x, y in hull)
    right_edge = X0 + W + (Y_NET - ty) / D * SKEW          # plane's right border at height ty
    return min(tx, right_edge - 8 - TITLE_CHAR_W * len(title)), ty


def project(layer, x, y):
    """Plane coordinates -> screen. y = 0 is the front edge, y = 1 the back edge."""
    base = Y_AD if layer == "ad" else Y_NET
    return X0 + x * W + y * SKEW, base - y * D


def plane_polygon(layer):
    return [project(layer, x, y) for x, y in ((0, 0), (1, 0), (1, 1), (0, 1))]


# ---------------------------------------------------------------------------
# SVG / HTML
# ---------------------------------------------------------------------------

def _shape_svg(shape, x, y, r, cls, attrs):
    if shape == "circle":
        return f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" class="{cls}" {attrs}/>'
    if shape == "square":
        return (f'<rect x="{x - r:.1f}" y="{y - r:.1f}" width="{2 * r}" height="{2 * r}" rx="2" '
                f'class="{cls}" {attrs}/>')
    if shape == "diamond":
        pts = f"{x},{y - r - 1} {x + r + 1},{y} {x},{y + r + 1} {x - r - 1},{y}"
        return f'<polygon points="{pts}" class="{cls}" {attrs}/>'
    pts = " ".join(f"{x + r * math.cos(math.pi / 8 + i * math.pi / 4):.1f},"
                   f"{y + r * math.sin(math.pi / 8 + i * math.pi / 4):.1f}" for i in range(8))
    return f'<polygon points="{pts}" class="{cls}" {attrs}/>'


CURVE = 0.22                 # bend of a curved edge, as a fraction of its length
CURVE_MAX = 36               # ... but at most this many pixels


def curve_ctrl(x1, y1, x2, y2):
    """Control point of the quadratic curve u -> v (bows to the left of the direction)."""
    dx, dy = x2 - x1, y2 - y1
    L_ = math.hypot(dx, dy) or 1
    off = min(CURVE * L_, CURVE_MAX)
    return (x1 + x2) / 2 - dy / L_ * off, (y1 + y2) / 2 + dx / L_ * off


def curve_points(x1, y1, x2, y2, n=24):
    cx, cy = curve_ctrl(x1, y1, x2, y2)
    ts = [i / n for i in range(n + 1)]
    return ([(1 - t) ** 2 * x1 + 2 * (1 - t) * t * cx + t * t * x2 for t in ts],
            [(1 - t) ** 2 * y1 + 2 * (1 - t) * t * cy + t * t * y2 for t in ts])


def build_svg(nodes, edges, pos, clusters=(), style="clean"):
    xy = {n: project(nodes[n]["layer"], *pos[n]) for n in nodes}
    size = f' style="width:{CANVAS_W:.0f}px;max-height:none"' if CANVAS_W > 1600 else ""
    out = [f'<svg viewBox="0 0 {CANVAS_W:.0f} {CANVAS_H:.0f}"{size} role="img" '
           f'aria-label="Two-layer attack graph: network layer below, identity layer above">',
           '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
           'markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" '
           'class="arrowhead"/></marker></defs>']

    def edge_svg(i, e):
        (x1, y1), (x2, y2) = xy[e["u"]], xy[e["v"]]
        r = NODE_STYLE[nodes[e["v"]]["kind"]][2] + 2
        cls = ["edge", f"layer-{e['layer']}", f"k-{e['kind']}"]
        if e["path"]:
            cls.append(f"path-{e['path']}")
        marker = ' marker-end="url(#arrow)"' if (e["path"] or e.get("paths")) else ""
        pm = "".join(f' data-path-{m}="{k}"' for m, k in (e.get("paths") or {}).items())
        if e.get("twin"):
            cx, cy = curve_ctrl(x1, y1, x2, y2)
            dx, dy = x2 - cx, y2 - cy                       # arrive along the curve's tangent
            L_ = math.hypot(dx, dy) or 1
            x2, y2 = x2 - dx / L_ * r, y2 - dy / L_ * r      # stop at the node rim
            return (f'<path d="M{x1:.1f},{y1:.1f} Q{cx:.1f},{cy:.1f} {x2:.1f},{y2:.1f}" '
                    f'class="{" ".join(cls)}" data-e="{i}"{pm}{marker}/>')
        dx, dy = x2 - x1, y2 - y1
        L_ = math.hypot(dx, dy) or 1
        x2, y2 = x2 - dx / L_ * r, y2 - dy / L_ * r          # stop at the node rim
        return (f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                f'class="{" ".join(cls)}" data-e="{i}"{pm}{marker}/>')

    def node_svg(n):
        d = nodes[n]
        role, shape, r = NODE_STYLE[d["kind"]]
        x, y = xy[n]
        cls = f"node fill-{role} kind-{d['kind']}" + (f" emph-{d['emph']}" if d.get("emph") else "")
        g = [f'<g class="nodeg" data-n="{html.escape(n)}">']
        if d.get("emph"):
            g.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r + 4}" class="ring ring-{d["emph"]}"/>')
        g.append(_shape_svg(shape, x, y, r, cls, ""))
        if d["show"]:
            g.append(f'<text x="{x + r + 3:.1f}" y="{y + 3.5:.1f}" class="lbl lbl-{d["layer"]}">'
                     f'{html.escape(d["label"])}</text>')
        g.append("</g>")
        return "".join(g)

    def layer_block(layer, title):
        poly = " ".join(f"{x:.1f},{y:.1f}" for x, y in plane_polygon(layer))
        fx, fy = project(layer, 0, 0)
        return [f'<polygon points="{poly}" class="plane plane-{layer}"/>',
                f'<text x="{fx + 10:.1f}" y="{fy + 18:.1f}" class="plane-title">{title}</text>']

    idx = list(enumerate(edges))
    order = lambda e: (bool(e[1]["paths"]), "internet" in e[1]["paths"].values())   # paths on top
    # bottom plane, then the links between the planes, then the top plane over them
    out += layer_block("network", f"NETWORK LAYER  -  Qualys attack graph ({style})")
    for i, cl in enumerate(clusters):              # segmentation regions under the graph
        hull = cluster_hull(nodes, pos, cl)
        if len(hull) < 3:
            continue
        pts = " ".join(f"{x:.1f},{y:.1f}" for x, y in hull)
        tx, ty = zone_title_xy(hull, cl["title"])
        out.append(f'<g class="zoneg" data-c="{i}"><polygon points="{pts}" '
                   f'class="zone{" zone-hv" if cl["hv"] else ""}"/>'
                   f'<text x="{tx + 4:.1f}" y="{ty - 4:.1f}" class="zone-title">'
                   f'{html.escape(cl["title"])}</text></g>')
    out += [edge_svg(i, e) for i, e in sorted((x for x in idx if x[1]["layer"] == "network"), key=order)]
    out += [node_svg(n) for n in nodes if nodes[n]["layer"] == "network"]
    out += [edge_svg(i, e) for i, e in sorted((x for x in idx if x[1]["layer"] == "cross"), key=order)]
    out += layer_block("ad", f"IDENTITY LAYER  -  BloodHound / Active Directory ({style})")
    out += [edge_svg(i, e) for i, e in sorted((x for x in idx if x[1]["layer"] == "ad"), key=order)]
    out += [node_svg(n) for n in nodes if nodes[n]["layer"] == "ad"]
    out.append("</svg>")
    return "\n".join(out)


def css_vars(c):
    return "".join(f"--{k}: {v};" for k, v in c.items())


def write_html(M, views, path, initial="clean", models=None, initial_model=None):
    """views: {style: (nodes, edges, svg, clusters)}; a toggle switches between them.
    models: {cost model: model}; a second toggle switches the paths / costs between them."""
    models = models or {M.cost_model: M}
    initial_model = initial_model or M.cost_model

    def paths_of(Mx):
        def title(rec):
            if rec.kind == "breach":
                return (f"assume breach #{rec.worst} worst: {Mx.name(rec.start)} -> {Mx.name(rec.target)}"
                        f"  ({rec.group})")
            base = f"INTERNET -> {Mx.name(rec.target)}"
            n = sum(1 for r in Mx.top_paths if (r.kind, r.start, r.target) == (rec.kind, rec.start, rec.target))
            return base + (f"  #{rec.rank}" if n > 1 else "")

        def is_vuln(n):
            return n in Mx.R.vuln_nodes or n in Mx.pe_nodes

        def steps_of(rec):
            """Table rows of a path. node -> [vulnerability] (cost 0) -> node is one row:
            from the first node, via the vulnerability, to the last node, both reasons kept."""
            raw = [{"layer": st[1], "kind": st[0], "cost": st[2], "from": Mx.name(u),
                    "to": Mx.name(v), "net": st[4], "why": Mx.why(u, v, st), "vuln": is_vuln(v)}
                   for (u, v), st in zip(rec.edges, rec.steps)]
            out, i = [], 0
            while i < len(raw):
                a = raw[i]
                if a["vuln"] and a["cost"] == 0 and i + 1 < len(raw):
                    b = raw[i + 1]
                    layer = a["layer"] if a["layer"] == b["layer"] else f'{a["layer"]} -> {b["layer"]}'
                    out.append({"layer": layer, "kind": f'{a["kind"]} + {b["kind"]}',
                                "cost": a["cost"] + b["cost"], "from": a["from"], "via": a["to"],
                                "to": b["to"], "net": b["net"] or a["net"],
                                "why": f'{a["kind"]}: {a["why"]}\n{b["kind"]}: {b["why"]}'})
                    i += 2
                else:
                    a.pop("vuln")
                    out.append(a)
                    i += 1
            return out

        return [{"kind": rec.kind, "title": title(rec), "cost": round(rec.cost, 2),
                 "edges": [[ML.host_of(u), ML.host_of(v)] for u, v in rec.edges
                           if ML.host_of(u) != ML.host_of(v)],     # SYSTEM drawn in its host
                 "steps": steps_of(rec)}
                for rec in Mx.top_paths]

    paths_by_model = {name: paths_of(m) for name, m in models.items()}
    g_ = M.g
    def other_steps(name):
        return (f"Other steps: segment hop {g_.C.SEGMENT_HOP_COST:g}, route crossing "
                f"{g_.C.ROUTED_HOP_COST:g}, AD action {models[name].ad_step_cost:g} (constant).")
    bd = next(((d.get("EPSS_P5"), d.get("EPSS_P95"), d.get("EPSS_BOUNDS_DATE")) for a in M.assets
               for d in (a.get("detections") or []) if d.get("EPSS_P5")), None)
    p5, p95, bdate = bd or (g_.C.EPSS_P5, g_.C.EPSS_P95, "default")
    fl = g_.C.EPSS_FLOOR
    floor_text = (f"EPSS used = max(EPSS, floor); floor = {'P5' if fl is None else format(fl, 'g')}, "
                  f"x{g_.C.EPSS_EASY_EXPLOIT_MULT:g} with an easy-exploit label "
                  f"({', '.join(sorted(g_.C.EASY_EXPLOIT_LABELS))}), also used when there is no EPSS.")
    note_text = {
        "risk": lambda: (
            f"cost of an exploit step = (10 / CVSS temporal)^{g_.C.RISK_IMPACT_EXP:g} x f(EPSS used): "
            f"risk = impact x likelihood, the cost is its inverse (severity penalty x likelihood penalty). "
            f"f is log-linear in EPSS: {g_.C.RISK_F_MAX:g} at P5 = {p5:.5f}, 1 at P95 = {p95:.4f}, "
            f"{g_.C.RISK_F_MIN:g} at EPSS 1 (percentiles of all CVEs, FIRST {bdate}). "
            + floor_text + " " + other_steps("risk")),
        "epss": lambda: (
            "cost of an exploit step = -ln(p), p = EPSS used x CVSS temporal / 10; a path's cost = "
            "-ln(probability of the path). " + floor_text + " " + other_steps("epss")),
        "cvss": lambda: "cost of an exploit step = (10 / CVSS temporal)^2 (EPSS not used). " + other_steps("cvss")}
    model_note = {m: note_text[m]() for m in models}
    view_data, view_svg = {}, {}
    for style, (nodes, edges, svg, clusters) in views.items():
        view_svg[style] = svg
        cnt = lambda l, xs: sum(1 for x in xs if x["layer"] == l)
        view_data[style] = {
            "nodes": {n: {"tip": d["tip"] if isinstance(d["tip"], list) else [d["tip"]]}
                      for n, d in nodes.items()},
            "edges": [{"u": e["u"], "v": e["v"], "tip": e["tip"], "layer": e["layer"],
                       "both": bool(e.get("both"))} for e in edges],
            "clusters": [{"title": c["title"], "members": c["members"],
                          "counts": f"{c['n_hosts']} host(s), {c['n_segs']} segment(s), "
                                    f"{c['n_vulns']} vulnerability node(s)"} for c in clusters],
            "summary": f"Network layer: {cnt('network', nodes.values())} nodes, "
                       f"{cnt('network', edges)} edges. Identity layer: {cnt('ad', nodes.values())} "
                       f"nodes, {cnt('ad', edges)} edges. {cnt('cross', edges)} links between the layers."}
    data = {"views": view_data, "paths": paths_by_model, "notes": model_note,
            "modelLabels": {m: COST_LABELS.get(m, m) for m in models}}
    labels = {"clean": "Clean (what the attack can reach)", "default": "Everything (default style)"}
    mocked = sum(1 for a in M.assets if a.get("mockedIdentity"))
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Multilayer attack graph</title>
<style>
.viz-root {{ color-scheme: light; {css_vars(LIGHT)} }}
@media (prefers-color-scheme: dark) {{
  :root:where(:not([data-theme="light"])) .viz-root {{ color-scheme: dark; {css_vars(DARK)} }}
}}
:root[data-theme="dark"] .viz-root {{ color-scheme: dark; {css_vars(DARK)} }}
body {{ margin: 0; }}
.viz-root {{ background: var(--surface); color: var(--ink); font: 13px/1.4 system-ui, sans-serif;
            padding: 16px 20px; min-height: 100vh; box-sizing: border-box; }}
h1 {{ font-size: 18px; margin: 0 0 2px; }}
.sub {{ color: var(--text2); margin: 0 0 10px; }}
.bar {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px; }}
.seg {{ display: inline-flex; margin-right: 12px; }}
.seg button {{ border-radius: 0; margin-left: -1px; cursor: pointer; }}
.seg button:first-child {{ border-radius: 6px 0 0 6px; }}
.seg button:last-child {{ border-radius: 0 6px 6px 0; }}
.seg button[aria-pressed="true"] {{ background: var(--ink); color: var(--surface); border-color: var(--ink); }}
.bar select, .bar button {{ font: inherit; color: var(--ink); background: var(--surface);
            border: 1px solid var(--muted); border-radius: 6px; padding: 3px 8px; }}
.legend {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 6px 28px;
           color: var(--text2); margin: 4px 0 10px; font-size: 12px; }}
.lg-h {{ font-weight: 600; color: var(--ink); margin-bottom: 3px; font-size: 12px; }}
.lg-i {{ display: grid; grid-template-columns: 30px 1fr; align-items: center; column-gap: 8px; min-height: 18px; }}
.lg-s {{ display: flex; justify-content: center; align-items: center; }}
.lg-s svg {{ display: block; width: auto; height: auto; max-height: none; }}
.sw {{ width: 12px; height: 12px; display: inline-block; }}
svg {{ width: 100%; height: auto; max-height: 92vh; display: block; }}
.wrap {{ overflow: auto; max-height: 92vh; }}
.plane {{ stroke: var(--plane_edge); stroke-width: 1.5; }}
.plane-network {{ fill: var(--plane_net); }}
.plane-ad {{ fill: var(--plane_ad); fill-opacity: .88; }}
.plane-title {{ fill: var(--text2); font-size: 14px; font-weight: 600; letter-spacing: .04em; }}
.zone {{ fill: var(--zone); fill-opacity: .75; stroke: var(--zone_edge); stroke-width: 1.2;
         stroke-dasharray: 5 3; stroke-linejoin: round; }}
.zone-hv {{ stroke: var(--ink); stroke-width: 2; stroke-dasharray: none; }}
.zone-title {{ font-size: 10px; font-weight: 600; fill: var(--text2); paint-order: stroke;
               stroke: var(--plane_net); stroke-width: 3px; stroke-linejoin: round; }}
.zoneg {{ cursor: default; }}
.dim .zoneg {{ opacity: .35; }}
.edge {{ stroke: var(--muted); stroke-width: 1; opacity: .55; fill: none; }}
.k-pivot, .k-MemberOf, .k-Contains, .k-GPLink, .k-DCFor, .k-HasSIDHistory {{ stroke-dasharray: 4 3; opacity: .45; }}
.k-route {{ stroke-dasharray: 1 3; }}
.k-LocalAccess {{ stroke-dasharray: 2 2; opacity: .45; }}
.k-exploit {{ stroke: var(--exploit); opacity: .6; }}
.k-LocalPrivEsc, .k-ExploitToSystem {{ stroke: var(--exploit); opacity: .9; stroke-width: 1.8; }}
.k-GetChanges, .k-GetChangesAll, .k-GetChangesInFilteredSet, .k-Enroll, .k-ManageCA, .k-ManageCertificates, .k-PublishedTo, .k-IssuedSignedBy, .k-TrustedForNTAuth, .k-RootCAFor, .k-NTAuthStoreFor, .k-HostsCAService {{ stroke-dasharray: 1 3; opacity: .3; }}
.layer-cross {{ stroke-dasharray: 2 4; stroke-width: 1.5; opacity: .9; }}
.layer-cross.k-SameMachine {{ stroke: var(--machine); }}
.layer-cross.k-SameMachineAdmin {{ stroke: var(--vuln); stroke-dasharray: none; stroke-width: 2; }}
.layer-cross.k-CredLastLogon {{ stroke: var(--user); }}
.layer-cross.k-CredAccountList {{ stroke: var(--muted); stroke-dasharray: 6 3; }}
.path-internet {{ stroke: var(--ink); stroke-width: 3; opacity: 1; stroke-dasharray: none; }}
.path-breach {{ stroke: var(--ink); stroke-width: 2; opacity: .85; stroke-dasharray: 7 4; }}
.arrowhead {{ fill: var(--ink); }}
.fill-machine {{ fill: var(--machine); }} .fill-vuln {{ fill: var(--vuln); }}
.fill-user {{ fill: var(--user); }} .fill-muted {{ fill: var(--muted); }} .fill-ink {{ fill: var(--ink); }}
.node {{ stroke: var(--surface); stroke-width: 2; }}
.ring {{ fill: none; stroke-width: 2; }}
.ring-hv, .ring-tier0 {{ stroke: var(--ink); }}
.ring-entry {{ stroke: var(--ink); stroke-dasharray: 2 2; }}
.lbl {{ font-size: 10.5px; fill: var(--ink); paint-order: stroke; stroke: var(--surface);
        stroke-width: 3px; stroke-linejoin: round; pointer-events: none; }}
.dim .edge, .dim .nodeg {{ opacity: .12; }}
.dim .edge.hot {{ opacity: 1; stroke: var(--ink); stroke-width: 2.5; }}
.dim .nodeg.hot {{ opacity: 1; }}
.nodeg {{ cursor: pointer; }}
#tip {{ position: fixed; pointer-events: none; background: var(--surface); color: var(--ink);
        border: 1px solid var(--muted); border-radius: 6px; padding: 6px 8px; max-width: 360px;
        box-shadow: 0 2px 8px rgba(0,0,0,.18); display: none; font-size: 12px; }}
#tip b {{ display: block; margin-bottom: 2px; }}
table {{ border-collapse: collapse; margin-top: 10px; font-size: 12px; }}
th, td {{ text-align: left; padding: 3px 10px 3px 0; border-bottom: 1px solid var(--plane_edge); }}
th {{ color: var(--text2); font-weight: 600; }}
td.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
td.why {{ max-width: 560px; color: var(--text2); white-space: pre-line; }}
.ptable {{ padding: 2px 10px 6px; margin-top: 8px; border-left: 4px solid transparent; border-radius: 4px; }}
.ptable h3 {{ font-size: 13px; margin: 6px 0 2px; }}
.ptable.sel {{ border-left-color: var(--ink); background: var(--plane_net); }}
#tables.picked .ptable:not(.sel) {{ opacity: .45; }}
</style></head>
<body><div class="viz-root">
<h1>Multilayer attack graph</h1>
<p class="sub"><span id="summary"></span>{f" Identity of {mocked} host(s) is MOCKED." if mocked else ""}
Hover a node or edge for detail.</p>
<div class="bar"><span role="group" aria-label="Style" class="seg">
{"".join(f'<button type="button" data-style="{st}" aria-pressed="{str(st == initial).lower()}">{labels.get(st, st)}</button>' for st in views)}
</span>
<span role="group" aria-label="Path cost" class="seg">
{"".join(f'<button type="button" data-model="{m}" aria-pressed="{str(m == initial_model).lower()}">{html.escape(COST_LABELS.get(m, m))}</button>' for m in models)}
</span>
<label for="pathsel">Highlight path</label>
<select id="pathsel"></select></div>
<p class="sub" id="modelnote"></p>
<div class="legend">
<div class="lg"><div class="lg-h">Nodes</div>
<div class="lg-i"><span class="lg-s"><svg width="14" height="14" viewBox="0 0 12 12"><circle cx="6" cy="6" r="5" class="fill-machine"/></svg></span><span>host / AD computer</span></div>
<div class="lg-i"><span class="lg-s"><svg width="14" height="14" viewBox="0 0 12 12"><circle cx="6" cy="6" r="5" class="fill-user"/></svg></span><span>user</span></div>
<div class="lg-i"><span class="lg-s"><svg width="14" height="14" viewBox="0 0 12 12"><rect x="1" y="1" width="10" height="10" rx="2" class="fill-muted"/></svg></span><span>segment / group</span></div>
<div class="lg-i"><span class="lg-s"><svg width="14" height="14" viewBox="0 0 12 12"><polygon points="6,0 12,6 6,12 0,6" class="fill-vuln"/></svg></span><span>vulnerability (QID)</span></div>
<div class="lg-i"><span class="lg-s"><svg width="14" height="14" viewBox="0 0 12 12"><circle cx="6" cy="6" r="5" class="fill-ink"/></svg></span><span>INTERNET / domain</span></div>
<div class="lg-i"><span class="lg-s"><svg width="26" height="26" viewBox="-13 -13 26 26"><circle r="10.5" fill="none" style="stroke:var(--ink)" stroke-width="1.8"/><circle r="6.5" class="fill-machine"/></svg></span><span>ring: high-value / Tier-0</span></div>
<div class="lg-i"><span class="lg-s"><svg width="26" height="26" viewBox="-13 -13 26 26"><circle r="10.5" fill="none" style="stroke:var(--ink)" stroke-width="1.8" stroke-dasharray="2 2"/><circle r="6.5" class="fill-machine"/></svg></span><span>dashed ring: entry point (internet-facing)</span></div>
</div>
<div class="lg"><div class="lg-h">Links</div>
<div class="lg-i"><span class="lg-s"><svg width="28" height="10"><line x1="0" y1="5" x2="28" y2="5" style="stroke:var(--exploit)" stroke-width="1.2"/></svg></span><span>QID &rarr; asset: exploit (user level)</span></div>
<div class="lg-i"><span class="lg-s"><svg width="28" height="10"><line x1="0" y1="5" x2="28" y2="5" style="stroke:var(--exploit)" stroke-width="2.6"/></svg></span><span>QID &rarr; asset: gives SYSTEM (exploit, or loop host &rarr; QID &rarr; host)</span></div>
<div class="lg-i"><span class="lg-s"><svg width="28" height="10"><line x1="0" y1="5" x2="28" y2="5" style="stroke:var(--machine)" stroke-width="2" stroke-dasharray="2 4"/></svg></span><span>same machine: SYSTEM on host = computer account</span></div>
<div class="lg-i"><span class="lg-s"><svg width="28" height="10"><line x1="0" y1="5" x2="28" y2="5" style="stroke:var(--vuln)" stroke-width="2"/></svg></span><span>same machine: AD computer &rarr; host = admin on host</span></div>
<div class="lg-i"><span class="lg-s"><svg width="28" height="10"><line x1="0" y1="5" x2="28" y2="5" style="stroke:var(--muted)" stroke-width="2" stroke-dasharray="6 3"/></svg></span><span>credentials on host (userAccountList; needs SYSTEM)</span></div>
<div class="lg-i"><span class="lg-s"><svg width="28" height="10"><line x1="0" y1="5" x2="28" y2="5" style="stroke:var(--user)" stroke-width="2" stroke-dasharray="2 4"/></svg></span><span>credentials on host (lastLoggedOnUser, if enabled)</span></div>
</div>
<div class="lg"><div class="lg-h">Paths &amp; regions</div>
<div class="lg-i"><span class="lg-s"><svg width="28" height="10"><line x1="0" y1="5" x2="28" y2="5" stroke="currentColor" stroke-width="3"/></svg></span><span>path from INTERNET (best)</span></div>
<div class="lg-i"><span class="lg-s"><svg width="28" height="10"><line x1="0" y1="5" x2="28" y2="5" stroke="currentColor" stroke-width="2" stroke-dasharray="7 4"/></svg></span><span>assume-breach path (worst hosts to have breached)</span></div>
<div class="lg-i"><span class="lg-s"><svg width="28" height="14"><rect x="1" y="1" width="26" height="12" rx="3" style="fill:var(--zone);stroke:var(--zone_edge)" stroke-dasharray="4 2"/></svg></span><span>subnet / component (solid outline: high-value inside)</span></div>
</div>
</div>
{"".join(f'<div class="wrap" data-style="{st}"{"" if st == initial else " hidden"}>{view_svg[st]}</div>' for st in views)}
<div id="tip"></div>
<h2 style="font-size:15px;margin:14px 0 0">Attack paths (table view)</h2>
<div id="tables"></div>
<script>
const DATA = {json.dumps(data)};
const tip = document.getElementById("tip"), sel = document.getElementById("pathsel");
const esc = s => String(s).replace(/[&<>"]/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}}[c]));
function show(ev, title, lines) {{
  tip.innerHTML = "<b>" + esc(title) + "</b>" + lines.map(esc).join("<br>");
  tip.style.display = "block";
  const x = Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8);
  const y = Math.min(ev.clientY + 14, innerHeight - tip.offsetHeight - 8);
  tip.style.left = x + "px"; tip.style.top = y + "px";
}}
function initView(wrap, V) {{
  const svg = wrap.querySelector("svg");
  const nodeEls = {{}}; svg.querySelectorAll(".nodeg").forEach(g => nodeEls[g.dataset.n] = g);
  const edgeEls = [...svg.querySelectorAll(".edge")];
  function focus(nodeIds, edgeIdx) {{
    svg.classList.add("dim");
    edgeEls.forEach(el => el.classList.toggle("hot", edgeIdx.has(+el.dataset.e)));
    Object.entries(nodeEls).forEach(([n, g]) => g.classList.toggle("hot", nodeIds.has(n)));
  }}
  function clearFocus() {{
    svg.classList.remove("dim");
    svg.querySelectorAll(".hot").forEach(el => el.classList.remove("hot"));
  }}
  Object.entries(nodeEls).forEach(([n, g]) => {{
    g.addEventListener("mousemove", ev => {{ const t = V.nodes[n].tip; show(ev, t[0], t.slice(1)); }});
    g.addEventListener("mouseenter", () => {{
      if (sel.value) return;
      const ids = new Set([n]), eidx = new Set();
      V.edges.forEach((e, i) => {{ if (e.u === n || e.v === n) {{ eidx.add(i); ids.add(e.u); ids.add(e.v); }} }});
      focus(ids, eidx);
    }});
    g.addEventListener("mouseleave", () => {{ tip.style.display = "none"; if (!sel.value) clearFocus(); }});
  }});
  edgeEls.forEach(el => {{
    el.style.pointerEvents = "stroke"; el.style.strokeLinecap = "round";
    el.addEventListener("mousemove", ev => {{ const e = V.edges[+el.dataset.e]; show(ev, e.layer + " edge", [e.tip]); }});
    el.addEventListener("mouseleave", () => tip.style.display = "none");
  }});
  svg.querySelectorAll(".zoneg").forEach(z => {{
    const c = V.clusters[+z.dataset.c];
    z.addEventListener("mousemove", ev => show(ev, c.title, [c.counts]));
    z.addEventListener("mouseleave", () => tip.style.display = "none");
  }});
  return {{
    path(i) {{
      if (i === "") return clearFocus();
      const p = DATA.paths[model][+i], ids = new Set(), eidx = new Set();
      const want = new Set(p.edges.map(([u, v]) => u + "\\u0000" + v));
      V.edges.forEach((e, k) => {{ if (want.has(e.u + "\\u0000" + e.v) || (e.both && want.has(e.v + "\\u0000" + e.u))) {{ eidx.add(k); ids.add(e.u); ids.add(e.v); }} }});
      focus(ids, eidx);
    }}
  }};
}}
const views = {{}};
document.querySelectorAll(".wrap").forEach(w => views[w.dataset.style] = initView(w, DATA.views[w.dataset.style]));
let model = null;
function setModel(m) {{
  model = m;
  document.querySelectorAll(".seg button[data-model]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.model === m)));
  document.getElementById("modelnote").textContent = DATA.modelLabels[m] + ": " + DATA.notes[m];
  // best paths of this model drawn on the graph
  document.querySelectorAll("svg .edge").forEach(el => {{
    el.classList.remove("path-internet", "path-breach");
    const k = el.dataset["path" + m[0].toUpperCase() + m.slice(1)];
    if (k) {{ el.classList.add("path-" + k); el.setAttribute("marker-end", "url(#arrow)"); }}
    else el.removeAttribute("marker-end");
  }});
  // path picker and tables
  sel.innerHTML = "<option value=''>all paths</option>" + DATA.paths[m].map((p, i) =>
    "<option value='" + i + "'>" + esc(p.title) + " (cost " + p.cost + ")</option>").join("");
  Object.values(views).forEach(v => v.path(""));
  document.getElementById("tables").innerHTML = DATA.paths[m].map((p, n) =>
    "<div class='ptable' data-i='" + n + "'><h3>" + esc(p.title) + " &mdash; cost " + p.cost + "</h3>" +
    "<table><tr><th>#</th><th>layer</th><th>from</th><th>edge</th><th>to</th><th>cost</th><th>why it is possible / what it gives</th></tr>" +
    p.steps.map((s, i) => "<tr><td class='num'>" + (i + 1) + "</td><td>" + esc(s.layer) + "</td><td>" +
      esc(s.from) + "</td><td>" + esc(s.kind) + (s.via ? "<br>via " + esc(s.via) : "") + "</td><td>" + esc(s.to) + "</td><td class='num'>" +
      (+s.cost).toFixed(2) + "</td><td class='why'>" + esc(s.why) + "</td></tr>").join("") + "</table></div>").join("") ||
    "<p class='sub'>No attack paths found.</p>";
  markTable("");
}}
// the table of the path picked in the dropdown is highlighted, the others are dimmed
function markTable(i) {{
  const t = document.getElementById("tables");
  t.classList.toggle("picked", i !== "");
  t.querySelectorAll(".ptable").forEach(el => el.classList.toggle("sel", el.dataset.i === String(i)));
}}
document.querySelectorAll(".seg button[data-model]").forEach(b => b.addEventListener("click", () => setModel(b.dataset.model)));
sel.addEventListener("change", () => {{ Object.values(views).forEach(v => v.path(sel.value)); markTable(sel.value); }});
const buttons = document.querySelectorAll(".seg button[data-style]");
function setStyle(st) {{
  buttons.forEach(b => b.setAttribute("aria-pressed", String(b.dataset.style === st)));
  document.querySelectorAll(".wrap").forEach(w => w.hidden = w.dataset.style !== st);
  document.getElementById("summary").textContent = DATA.views[st].summary;
}}
buttons.forEach(b => b.addEventListener("click", () => setStyle(b.dataset.style)));
setStyle({json.dumps(initial)});
setModel({json.dumps(initial_model)});
</script>
</div></body></html>
"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)


# ---------------------------------------------------------------------------
# PNG (matplotlib, light mode)
# ---------------------------------------------------------------------------

def write_png(nodes, edges, pos, path, clusters=(), style="clean"):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Polygon

    c = LIGHT
    xy = {n: project(nodes[n]["layer"], *pos[n]) for n in nodes}
    fig, ax = plt.subplots(figsize=(CANVAS_W / 100, CANVAS_H / 100), dpi=150)
    ax.set_xlim(0, CANVAS_W)
    ax.set_ylim(CANVAS_H, 0)
    ax.axis("off")
    fig.patch.set_facecolor(c["surface"])
    marker = {"circle": "o", "square": "s", "diamond": "D", "octagon": "8"}

    def draw_edges(layer, z):
        for e in edges:
            if e["layer"] != layer:
                continue
            (x1, y1), (x2, y2) = xy[e["u"]], xy[e["v"]]
            xs, ys = curve_points(x1, y1, x2, y2) if e.get("twin") else ([x1, x2], [y1, y2])
            if e["path"]:
                if e.get("twin"):                  # curve, then the arrow on its last piece
                    ax.plot(xs[:-2], ys[:-2], color=c["ink"], lw=2.2 if e["path"] == "internet" else 1.5,
                            ls="-" if e["path"] == "internet" else (0, (5, 3)), zorder=z + 2)
                    x1, y1 = xs[-3], ys[-3]
                ax.annotate("", xy=(x2, y2), xytext=(x1, y1), zorder=z + 2,
                            arrowprops=dict(arrowstyle="-|>", color=c["ink"],
                                            lw=2.2 if e["path"] == "internet" else 1.5,
                                            ls="-" if e["path"] == "internet" else (0, (5, 3)),
                                            shrinkA=6, shrinkB=8, mutation_scale=10))
            elif layer == "cross":
                col = {"SameMachine": c["machine"], "SameMachineAdmin": c["vuln"],
                       "CredAccountList": c["muted"]}.get(e["kind"], c["user"])
                ls = ((0, (5, 2.5)) if e["kind"] == "CredAccountList" else "-"
                      if e["kind"] == "SameMachineAdmin" else (0, (1.5, 3)))
                ax.plot(xs, ys, color=col, lw=1.2, ls=ls, zorder=z)
            elif e["kind"] in ("LocalPrivEsc", "ExploitToSystem", "exploit"):
                strong = e["kind"] != "exploit"
                ax.plot(xs, ys, color=c["exploit"], lw=1.2 if strong else 0.7,
                        alpha=.9 if strong else .6, zorder=z)
            else:
                dashed = (e["kind"] in ("pivot", "route", "LocalAccess") or e["kind"] in ML.STRUCTURAL_KINDS
                          or e["kind"] in ML.NON_TRAVERSABLE)
                ax.plot(xs, ys, color=c["muted"], lw=0.7, alpha=.55,
                        ls=(0, (4, 3)) if dashed else "-", zorder=z)

    def draw_nodes(layer, z):
        for n, d in nodes.items():
            if d["layer"] != layer:
                continue
            role, shape, r = NODE_STYLE[d["kind"]]
            x, y = xy[n]
            if d.get("emph"):
                ax.scatter([x], [y], s=(2 * r + 9) ** 2 * .55, facecolors="none", edgecolors=c["ink"],
                           linewidths=1.3, linestyle="--" if d["emph"] == "entry" else "-", zorder=z)
            ax.scatter([x], [y], s=(2 * r) ** 2 * .55, c=c[role], marker=marker[shape],
                       edgecolors=c["surface"], linewidths=1.2, zorder=z + 1)
            if d["show"]:
                ax.text(x + r + 3, y + 3, d["label"], fontsize=6.5, color=c["ink"], zorder=z + 2,
                        path_effects=[__import__("matplotlib.patheffects", fromlist=["x"]).withStroke(
                            linewidth=2.2, foreground=c["surface"])])

    for layer, fill, title, z in (("network", c["plane_net"], f"NETWORK LAYER - Qualys attack graph ({style})", 1),
                                  ("ad", c["plane_ad"], "IDENTITY LAYER - BloodHound / Active Directory", 20)):
        if layer == "ad":
            draw_edges("cross", 15)
        ax.add_patch(Polygon(plane_polygon(layer), closed=True, facecolor=fill, edgecolor=c["plane_edge"],
                             lw=1.2, alpha=.9 if layer == "ad" else 1, zorder=z))
        fx, fy = project(layer, 0, 0)
        ax.text(fx + 10, fy + 18, title, fontsize=9, color=c["text2"], weight="bold", zorder=z + 1)
        if layer == "network":
            for cl in clusters:
                hull = cluster_hull(nodes, pos, cl)
                if len(hull) < 3:
                    continue
                ax.add_patch(Polygon(hull, closed=True, facecolor=c["zone"], alpha=.75,
                                     edgecolor=c["ink"] if cl["hv"] else c["zone_edge"],
                                     lw=1.4 if cl["hv"] else 0.9, ls="-" if cl["hv"] else (0, (5, 3)),
                                     joinstyle="round", zorder=z + 0.5))
                tx, ty = zone_title_xy(hull, cl["title"])
                ax.text(tx + 4, ty - 4, cl["title"], fontsize=6.3, color=c["text2"], weight="bold",
                        zorder=z + 0.6, path_effects=[__import__("matplotlib.patheffects",
                        fromlist=["x"]).withStroke(linewidth=2.2, foreground=c["plane_net"])])
        draw_edges(layer, z + 1)
        draw_nodes(layer, z + 5)
    fig.savefig(path, facecolor=c["surface"], bbox_inches="tight", pad_inches=0.1)
    plt.close(fig)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Two-plane view of the multilayer attack graph")
    ap.add_argument("--reachability", help="segment reachability / routing JSON")
    ap.add_argument("--style", choices=STYLES, default="clean",
                    help="view shown first in the HTML (both are in it, switch with the toggle) "
                         "and the one drawn in the PNG")
    ap.add_argument("--cost-model", choices=COST_MODELS, default=COST_MODELS[0],
                    help="cost model shown first in the HTML (both are in it, switch with the "
                         "toggle) and the one drawn in the PNG")
    args = ap.parse_args(argv)

    models = {m: ML.build_model(args.reachability, quiet=True, cost_model=m) for m in COST_MODELS}
    M = models[args.cost_model]
    views = {}
    for style in STYLES:
        nodes, edges, clusters = build_view(M, style, models)
        k = set_geometry(len(nodes))           # layout, SVG and PNG of this view use it
        pos = layout(nodes, edges, clusters)
        views[style] = (nodes, edges, build_svg(nodes, edges, pos, clusters, style), clusters)
        if PNG_PATH and style == args.style:
            write_png(nodes, edges, pos, PNG_PATH, clusters, style)
        by = lambda l: sum(1 for d in nodes.values() if d["layer"] == l)
        print(f"[{style}] network layer {by('network')} nodes, identity layer {by('ad')} nodes, "
              f"{sum(1 for e in edges if e['layer'] == 'cross')} cross-layer links, "
              f"{len(clusters)} network cluster(s), planes x{k:.2f}")
    write_html(M, views, HTML_PATH, initial=args.style, models=models, initial_model=args.cost_model)
    for name, m in models.items():
        print(f"[{name}] {len(m.internet_paths)} internet path(s), {len(m.breach_paths)} assume-breach path(s)")
    print(f"Output: {HTML_PATH}" + (f"\n        {PNG_PATH}" if PNG_PATH else ""))


if __name__ == "__main__":
    main()
