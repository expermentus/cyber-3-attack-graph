#!/usr/bin/env python3
"""Multi-layer attack graph: network layer (Qualys) + identity layer (BloodHound / AD).

Layers
  network   built by combined_graph_servers_29.py (imported, not changed):
            INTERNET -> [vuln] -> host -> segment -> [vuln] -> host ...
  ad        built here from the SharpHound JSON in BLOODHOUND_DIR, the way BloodHound CE
            builds it: same nodes, same edge names and directions ("controlling A gives
            control of B"), several edges between the same pair kept, nothing pruned or
            hidden. Node kinds: User, Group, Computer, Domain, OU, Container, GPO,
            CertTemplate, EnterpriseCA, RootCA, AIACA, NTAuthStore, IssuancePolicy.
              MemberOf        Members lists, PrimaryGroupSID, and the well-known links
                              Domain Users / Domain Computers -> Authenticated Users -> Everyone
              Contains        parent domain / OU / container -> child (ContainedBy)
              GPLink          GPO -> domain / OU
              AdminTo / CanRDP / CanPSRemote / ExecuteDCOM
                              local groups of a computer, and the same rights set by GPO.
                              The logon edges count as control, also on a DC, as in
                              BloodHound (C.LOGON_EDGES_IN_PATHS)
              HasSession      computer -> user
              <ACE right>     every right SharpHound reports (GenericAll, WriteDacl, Owns,
                              ForceChangePassword, AddMember, AddKeyCredentialLink, Enroll, ...)
              DCSync          GetChanges + GetChangesAll on the domain (also when split over
                              two groups)
              ProtectAdminGroups  AdminSDHolder container -> every object of its domain with
                              adminsdholderprotected (SDProp copies the AdminSDHolder ACL)
              DCFor           domain controller -> domain
              AllowedToDelegate / AllowedToAct / HasSIDHistory / CoerceToTGT / SQLAdmin
              ADCS            PublishedTo, EnterpriseCAFor, TrustedForNTAuth, RootCAFor,
                              NTAuthStoreFor, HostsCAService (structural), GoldenCert (CA host
                              -> domain), ADCSESC1 (principal -> domain),
                              CoerceAndRelayNTLMToADCS (Authenticated Users -> computer: ESC8
                              relay of the computer's NTLM to the CA's web enrollment)
            Costs (BloodHound itself has none: it counts hops):
              0  structural edges, not an action: MemberOf, Contains, GPLink, DCFor,
                 HasSIDHistory, ProtectAdminGroups (STRUCTURAL_KINDS)
  route every action edge (C.AD_STEP_COST; HasSession C.CRED_THEFT_COST): by default
                 AD_COST = "route", the network layer's route-crossing cost under the
                 active cost model (a CVSS 10, EPSS 0.1 exploit step, see set_hop_costs
                 in the network script), so an AD action and a route crossing weigh the same
            Not traversable (drawn, never used in a path), as in BloodHound: GetChanges,
            GetChangesAll, GetChangesInFilteredSet, Enroll, ManageCA, ManageCertificates and
            the structural ADCS edges (NON_TRAVERSABLE).
            Not built: ADCS ESC3/4/6/9/10/13, NTLM relay to SMB / LDAP(S),
            cross-domain trust edges (trusts are drawn; the other domains are not collected),
            sites.

Privilege on a host (C.PRIVILEGE_LEVELS; MulVAL execCode(host, user) / execCode(host, root))
  host                   code execution as some user: what an exploit gives unless it is
                         known to give more, and the start of an assume-breach path. Enough to
                         pivot to the host's segment, not to harvest other users' credentials.
  SYSTEM on host         local admin / SYSTEM (node "sys:<host>", on every network host).
                         Needed for LSASS / cached logons / LSA secrets and for the computer
                         account, so every cross-layer edge leaves or enters here.
  Required state (CVSS PR / AV, required_state): a detection is used from the state it needs on
                         its host: PR:N with AV:N / AV:A -> none (a network vulnerability node,
                         reached over the internet / a segment / a route); PR:L, or AV:L /
                         AV:P -> user on the host; PR:H -> SYSTEM on the host. It gives SYSTEM
                         (system_reason) or user, and is only a step when it gives a higher
                         state than it needs. A PR:H one never is (SYSTEM already controls the
                         host); such detections are listed in the analysis as "never a step".
  How SYSTEM is reached
    ExploitToSystem      [vulnerability] -> SYSTEM on host, same cost as its exploit edge, when
                         the detection gives SYSTEM (system_reason): a threat-intel label in
                         C.SYSTEM_CTI_LABELS (Qualys "Privilege_Escalation", any attack
                         vector). Only the CTI decides; the CVSS vector is not used
    LocalPrivEsc         user on host -> [QID, local privilege escalation] -> SYSTEM on host:
                         a detection that needs the user state (PR:L, or AV:L / AV:P; see
                         "Required state") and gives SYSTEM by the same rule. A remotely
                         reachable PR:N one is a network vulnerability node instead, reached
                         over the segment, then ExploitToSystem.
                         One node "pe:<host>|<QID>" per QID; host -> it cost 0 (LocalAccess),
                         it -> SYSTEM cost as an exploit (C.COST_MODEL of the network script)
    AdminTo / ...        AD control of the computer object -> SameMachine -> SYSTEM on host
  SYSTEM on host -> host (UserLevel, cost 0): SYSTEM can do everything a user can (pivot).
  Drawing: "SYSTEM on host" is a state of the host, not a separate node -- it is drawn merged
  into its host. A local privilege escalation shows as a loop host -> [QID] -> host, an
  exploit giving SYSTEM as the normal exploit edge, and SameMachine computer -> host (AD
  control = admin on the host) in its own style (SAME_MACHINE_ADMIN_COLOR, bold).

Network position (C.NETWORK_GATING, off by default: the identity layer keeps BloodHound's
assumption that every computer can reach every other computer)
  The search state is (node, attacker position): the position is the last network host the
  attacker controls (INTERNET at the start; the start host for assume breach). Entering a host
  (or SYSTEM on it) moves the position there; an execution edge (AdminTo, CanRDP, ...) into a
  computer moves it to that computer's host. Remote AD actions are only possible when the
  position can reach the target, with the network layer's own rules: same host, a shared
  segment (any port), or a route from a segment of the position to a segment of the target
  that allows one of the ports (--reachability; without it no route exists):
    AdminTo / CanRDP / CanPSRemote / ExecuteDCOM / SQLAdmin   position -> target host, C.GATED_PORTS
    CoerceAndRelayNTLMToADCS   position -> victim host C.RELAY_COERCE_PORTS (coercion), victim
                               -> position C.RELAY_CALLBACK_PORTS (the NTLM authentication),
                               position -> CA host on the relayable web enrollment port (80 /
                               443 without EPA)
  An AD computer without a Qualys host (or a position on such a computer) has no known place in
  the network: C.UNMAPPED_REACHABLE decides; the path explanation says when it was assumed.
  Not gated: LDAP / SAMR / DRSUAPI actions against a DC (ACL edges, DCSync, ...): every
  domain-joined machine must reach a DC to work at all, so this would not remove anything.

Top paths (C.TOP_PATHS, INTERNET -> target only)
  Up to N cheapest paths per target (Yen's k-shortest paths on the state graph). Paths that
  only differ in which vulnerability of the same host is exploited count as one (the cheapest).

Cross-layer edges (from the "identity" block written by bloodhound-combine.py)
  SYSTEM on host <-> AD computer
                         same machine. SYSTEM on the host = the computer account, and
                         control of the computer object (AdminTo, ...) = SYSTEM on the host.
                         Cost C.SAME_MACHINE_COST.
  SYSTEM on host -> AD user
                         the account is on the host: SYSTEM on the host lets the attacker
                         harvest its credentials. Split by Qualys evidence (drawn in different
                         colours so the two can be judged separately):
                           CredLastLogon    lastLoggedOnUser (possibly also in the account list)
                                            cost C.CRED_LAST_LOGON_COST
                           CredAccountList  only in the userAccountList (a profile exists, not
                                            proof that credentials are recoverable)
                                            cost C.CRED_ACCOUNT_LIST_COST
                         Not created for members of Protected Users (RID 525): no NTLM hash,
                         no cached logon, no plaintext left on the host
                         (C.DROP_PROTECTED_USERS_CREDS).

Analysis (one Dijkstra over both layers)
  * INTERNET -> every network high-value host and every domain (Tier-0). Network edges
    of these paths are highlighted orange by the network drawing, AD / cross-layer
    edges orange here.
  * Assume breach: which hosts are worst to have breached? Every network host is tried as
    the breached one (as a user on it, e.g. phishing, not SYSTEM) and ranked by its cheapest
    path to a domain; the C.BREACH_WORST_HOSTS worst are shown, one path each and at most one
    per segment (the worst host of it; hosts on the same segments form one group, the line says
    how many hosts of the group have exactly that cost). Drawn magenta.
  * AD only: every enabled user that can reach a domain.

Usage
  python combined_graph_multilayer.py [--reachability mocking-data/reach.json] [--style clean|default]

Style (default "clean", as combined_graph_servers_29.py --style clean)
  clean    network layer: only segments with a vulnerable, entry-point or high-value host
           identity layer: only AD nodes linked to a drawn host and everything reachable
           onward from them over AD edges
  default  everything in both layers, except containers / cert templates that only Tier-0
           principals have rights on (admin_only_nodes)
"""
import argparse
import contextlib
import glob
import heapq
import importlib.util
import io
import json
import os
import tempfile
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent

AD_COST = "route"   # cost of an AD action: "route" = the network layer's ROUTED_HOP_COST
                    # (CVSS 10, EPSS 0.1 reference step) under the active cost model

L = SimpleNamespace(
    INPUT_PATH=ROOT / "json-files" / "api-combined-with-bloodhound.json",
    BLOODHOUND_DIR=ROOT / "bloodhound",
    NETWORK_SCRIPT=ROOT / "combined_graph_servers_29.py",
    OUTPUT_PATH=ROOT / "api-attack-graph-multilayer-test.dot",
    ANALYSIS_TXT_PATH=ROOT / "multilayer_analysis.txt",     # "" = do not write
    BH_QUERIES_PATH=ROOT / "bloodhound-queries.txt",        # Cypher for BloodHound CE; "" = skip
    ONLY_CONFIRMED=False,    # True = only Qualys "Confirmed" detections; "Potential" ones are
                            # ignored everywhere (sets the network script's C.ONLY_CONFIRMED)

    # The four costs below: a number, {cost model: number}, or "route" (see ad_cost). Not
    # derived from the edge's own CVSS / EPSS: an AD right is configuration, it works every
    # time, so every action edge costs the same (the route-crossing reference step).
    AD_STEP_COST=AD_COST,                # every action edge; STRUCTURAL_KINDS cost 0
    CRED_THEFT_COST=AD_COST,             # HasSession (BloodHound: live session, creds in LSASS)
    CRED_LAST_LOGON_COST=AD_COST,        # CredLastLogon   (Qualys lastLoggedOnUser)
    CRED_ACCOUNT_LIST_COST=AD_COST,      # CredAccountList (Qualys userAccountList only)
    DROP_PROTECTED_USERS_CREDS=True,     # no host -> user credential edge for Protected Users
    PROTECTED_USERS_RID="525",
    SAME_MACHINE_COST=0.0,
    LOGON_EDGES_IN_PATHS=True,           # CanRDP / CanPSRemote / ExecuteDCOM used in paths, as
                                         # BloodHound does (False = drawn only: a logon is not
                                         # control without a local privilege escalation)
    INCLUDE_QUALYS_ACCOUNT_EDGES=False,  # host -> user from the Qualys account list. Off: the
                                         # userAccountList (profiles, not AD users, maybe old) and
                                         # lastLoggedOnUser (not fresh) do not justify an edge.
                                         # Planned source: AD users with a recent logon per asset
                                         # (Get-ADUser LastLogonDate, last 30 days)
    USE_LAST_LOGGED_ON_USER=False,       # Qualys lastLoggedOnUser as credential evidence (off:
                                         # a past logon is not credentials in memory; live
                                         # sessions come from SharpHound as HasSession)

    # network gating of remote AD actions (see "Network position" in the docstring)
    NETWORK_GATING=False,                # False = AD actions need no network access (BloodHound).
                                         # Off: the identity layer keeps the BloodHound assumption,
                                         # as the reachability data is mocked
    UNMAPPED_REACHABLE=True,             # target / attacker host not in the Qualys data: assume
                                         # reachable (False = such an action is never possible)
    GATED_PORTS={                        # action -> ports, any one of them is enough
        "AdminTo": {445, 135, 5985, 5986},   # SMB (PsExec / smbexec / svc), RPC (WMI, DCOM,
                                             # schtasks), WinRM
        "CanRDP": {3389},
        "CanPSRemote": {5985, 5986},
        "ExecuteDCOM": {135},
        "SQLAdmin": {1433},
    },
    RELAY_COERCE_PORTS={445},            # attacker -> victim: coercion RPC over SMB named pipes
    RELAY_CALLBACK_PORTS={445, 80},      # victim -> attacker: SMB, or HTTP (WebDAV / WebClient)
    TOP_PATHS=5,                         # INTERNET -> target: up to N cheapest distinct paths
                                         # per target (1 = best only)

    # privilege on a host (see "Privilege on a host" in the docstring)
    PRIVILEGE_LEVELS=True,               # False = any control of a host counts as SYSTEM
    SYSTEM_CTI_LABELS={"Privilege_Escalation"},  # detection label -> gives SYSTEM / admin
    SYSTEM_TO_USER_COST=0.0,             # SYSTEM on host -> host
    BREACH_WORST_HOSTS=5,                # assume breach: the N hosts that are worst to have
                                         # breached (cheapest path to a domain), one path each,
                                         # at most one per segment

    # local group RID -> edge name
    LOCAL_GROUP_EDGES={"544": "AdminTo", "555": "CanRDP", "580": "CanPSRemote", "562": "ExecuteDCOM"},
    # principals shown as Tier-0 (gold outline only; does not change any edge)
    # (526 / 527 = Key Admins / Enterprise Key Admins: Tier-0 in BloodHound)
    TIER0_PRINCIPAL_RIDS={"512", "516", "518", "519", "526", "527", "544", "548", "549", "551",
                          "9", "18"},
)

# SharpHound file type -> node kind (BloodHound names)
BH_FILES = [("users", "User"), ("groups", "Group"), ("computers", "Computer"), ("domains", "Domain"),
            ("ous", "OU"), ("containers", "Container"), ("gpos", "GPO"),
            ("certtemplates", "CertTemplate"), ("enterprisecas", "EnterpriseCA"), ("rootcas", "RootCA"),
            ("aiacas", "AIACA"), ("ntauthstores", "NTAuthStore"), ("issuancepolicies", "IssuancePolicy")]
STRUCTURAL_KINDS = {"MemberOf", "Contains", "GPLink", "DCFor", "HasSIDHistory", "ProtectAdminGroups"}
NON_TRAVERSABLE = {"GetChanges", "GetChangesAll", "GetChangesInFilteredSet", "Enroll", "ManageCA",
                   "ManageCertificates", "PublishedTo", "EnterpriseCAFor", "TrustedForNTAuth",
                   "RootCAFor", "NTAuthStoreFor", "HostsCAService"}
ENROLL_RIGHTS = {"Enroll", "AllExtendedRights", "GenericAll"}
# traversable BloodHound edges this model does not build (only used in the generated Cypher)
BH_EXTRA_TRAVERSABLE = {"ADCSESC3", "ADCSESC4", "ADCSESC6a", "ADCSESC6b", "ADCSESC9a", "ADCSESC9b",
                        "ADCSESC10a", "ADCSESC10b", "ADCSESC13", "CoerceAndRelayNTLMToADCS",
                        "CoerceAndRelayNTLMToSMB", "CoerceAndRelayNTLMToLDAP",
                        "CoerceAndRelayNTLMToLDAPS", "SameForestTrust",
                        "ClaimSpecialIdentity", "WriteGPLink"}
GPO_CHANGE_EDGES = {"LocalAdmins": "AdminTo", "RemoteDesktopUsers": "CanRDP",
                    "DcomUsers": "ExecuteDCOM", "PSRemoteUsers": "CanPSRemote"}


# Why an AD edge is possible and what it gives, per BloodHound edge name ({u} = source,
# {v} = target). Used for the explanation column of the path tables (step_why).
AD_WHY = {
    "MemberOf": "{u} is a member of {v}; group membership is inherited, so {u} holds every right {v} has",
    "Contains": "{u} contains {v} in the AD tree; rights and GPOs set on a container apply to what it contains "
                "(structural, cost 0)",
    "GPLink": "{u} is linked to {v}; its settings apply to everything below it (structural, cost 0)",
    "DCFor": "{u} is a domain controller of {v}; controlling it is controlling the domain (structural, cost 0)",
    "ProtectAdminGroups": "{u} is the AdminSDHolder object; SDProp copies its ACL onto the protected "
                          "object {v} about every 60 minutes, so control of {u} becomes control of {v} "
                          "(structural, cost 0)",
    "HasSIDHistory": "{u} carries the SID of {v} in its SID history, so it gets the rights granted to {v}'s SID "
                     "(identity equivalence, cost 0)",
    "HasSession": "{u} has a logged-on session of {v}; the credentials sit in memory (LSASS) and can be stolen "
                  "with SYSTEM on the host, giving the attacker {v}",
    "AdminTo": "{u} is local administrator on {v}; it can run code there (SMB / RPC / WinRM), which gives "
               "SYSTEM on that machine",
    "CanRDP": "{u} may log on to {v} with Remote Desktop; an interactive logon gives code execution there "
              "(counted as control, C.LOGON_EDGES_IN_PATHS)",
    "CanPSRemote": "{u} may open a PowerShell remoting session on {v}; code execution there "
                   "(counted as control, C.LOGON_EDGES_IN_PATHS)",
    "ExecuteDCOM": "{u} may execute DCOM objects on {v}; code execution there "
                   "(counted as control, C.LOGON_EDGES_IN_PATHS)",
    "SQLAdmin": "{u} is sysadmin on the SQL Server of {v}; it can run OS commands as the service account",
    "GenericAll": "{u} has GenericAll on {v}: full control (reset the password, change membership, write any "
                  "attribute), so it can act as or take over {v}",
    "GenericWrite": "{u} can write attributes of {v} (e.g. shadow credentials or an SPN), which can lead to "
                    "taking over {v}",
    "WriteDacl": "{u} can rewrite the ACL of {v}, so it can grant itself GenericAll on it",
    "WriteOwner": "{u} can make itself owner of {v}; an owner can rewrite the ACL and grant itself full control",
    "Owns": "{u} owns {v}; an owner can rewrite the ACL and so has full control",
    "AllExtendedRights": "{u} holds all extended rights on {v} (reset password, read secrets, DCSync "
                         "on a domain)",
    "AddMember": "{u} can add accounts to {v}, itself included, and so inherits the group's rights",
    "AddSelf": "{u} can add itself to {v} and inherit its rights",
    "ForceChangePassword": "{u} can reset the password of {v} without knowing the old one and then log on as it",
    "AddKeyCredentialLink": "{u} can write msDS-KeyCredentialLink on {v} (shadow credentials) and authenticate as it",
    "WriteSPN": "{u} can set an SPN on {v} and Kerberoast it (offline crack of its password hash)",
    "ReadLAPSPassword": "{u} can read the local administrator password (LAPS) of {v}",
    "ReadGMSAPassword": "{u} can read the managed password of {v}",
    "DCSync": "{u} has GetChanges + GetChangesAll on the domain {v}: it can replicate the password hashes of "
              "every account (DCSync)",
    "AllowedToDelegate": "{u} is trusted for constrained delegation to {v}: it can request tickets to {v} "
                         "as any user",
    "AllowedToAct": "{u} is in the resource-based constrained delegation of {v}: it can request tickets to {v} "
                    "as any user",
    "ADCSESC1": "{u} can enrol in a certificate template that lets it name any subject (ESC1) and so obtain "
                "a certificate as any user of {v}",
    "GoldenCert": "{u} hosts the enterprise CA of {v}; with its private key the attacker forges certificates "
                  "for any account",
    "CoerceAndRelayNTLMToADCS": "any authenticated user can coerce {v} to authenticate and relay that NTLM "
                                "login to the CA's web enrollment (ESC8), getting a certificate as {v}",
}


def step_why_ad(kind, u_name, v_name):
    """Explanation of an AD edge from the rule of its kind."""
    tpl = AD_WHY.get(kind)
    if tpl is None:
        return f"BloodHound edge {kind}: control of {u_name} gives that right over {v_name}"
    return tpl.format(u=u_name, v=v_name)


CURRENT_MODEL = {"name": "risk", "route": 1.0}   # set by build_model (route: ROUTED_HOP_COST)


def ad_cost(value):
    """An AD cost setting: the number, the number of the cost model in use, or "route" = the
    network layer's route-crossing cost (ROUTED_HOP_COST) under the cost model in use."""
    if value == "route":
        return CURRENT_MODEL["route"]
    return value[CURRENT_MODEL["name"]] if isinstance(value, dict) else value


def edge_cost(kind):
    if kind in STRUCTURAL_KINDS or kind in NON_TRAVERSABLE:
        return 0.0
    return ad_cost(L.CRED_THEFT_COST if kind == "HasSession" else L.AD_STEP_COST)


AD_FILL = {"User": "#c8e6c9", "Group": "#fff3b0", "Computer": "#d0d8ff", "Domain": "#333333",
           "OU": "#e1bee7", "Container": "#eeeeee", "GPO": "#ffe0b2", "CertTemplate": "#b2ebf2",
           "EnterpriseCA": "#80deea", "RootCA": "#80deea", "AIACA": "#80deea",
           "NTAuthStore": "#80deea", "IssuancePolicy": "#b2ebf2"}
AD_SHAPE = {"User": "ellipse", "Group": "box", "Computer": "box3d", "Domain": "doubleoctagon",
            "OU": "folder", "Container": "folder", "GPO": "note", "CertTemplate": "component",
            "EnterpriseCA": "cylinder", "RootCA": "cylinder", "AIACA": "cylinder",
            "NTAuthStore": "cylinder", "IssuancePolicy": "component"}
EDGE_COLOR = {"MemberOf": "gray40", "AdminTo": "red3", "HasSession": "darkgreen", "DCFor": "gold3",
              "Contains": "gray55", "GPLink": "darkorange3", "GoldenCert": "red4", "ADCSESC1": "red4", "CoerceAndRelayNTLMToADCS": "red4",
              "CanRDP": "orangered", "CanPSRemote": "orangered", "ExecuteDCOM": "orangered",
              "DCSync": "red4", "Trust": "gray60",
              "SameMachine": "purple", "CredLastLogon": "darkgreen", "CredAccountList": "deepskyblue3",
              "ExploitToSystem": "red3", "LocalPrivEsc": "red3", "UserLevel": "gray55",
              "LocalAccess": "gray55"}
SAME_MACHINE_ADMIN_COLOR = "firebrick"      # SameMachine computer -> host: admin on the host
HL_INTERNET, HL_BREACH = "orange", "magenta"
LOGON_KINDS = {"CanRDP", "CanPSRemote", "ExecuteDCOM"}
CRED_KINDS = {"CredLastLogon", "CredAccountList"}
PRIV_KINDS = {"ExploitToSystem", "LocalPrivEsc", "UserLevel", "LocalAccess"}
SYS_PREFIX = "sys:"
PE_PREFIX = "pe:"


def sys_node(host):
    """The 'SYSTEM on host' node (the host itself when C.PRIVILEGE_LEVELS is off)."""
    return SYS_PREFIX + host if L.PRIVILEGE_LEVELS else host


def is_sys(n):
    return isinstance(n, str) and n.startswith(SYS_PREFIX)


def host_of(n):
    """Network host key of a host or 'SYSTEM on host' node (anything else unchanged)."""
    return n[len(SYS_PREFIX):] if is_sys(n) else n


def is_pe(n):
    return isinstance(n, str) and n.startswith(PE_PREFIX)


def drawn_edges(path_edges):
    """Path edges as drawn: SYSTEM merged into its host, the SYSTEM -> host step dropped."""
    out = set()
    for u, v in path_edges:
        e = (host_of(u), host_of(v))
        if e[0] != e[1]:
            out.add(e)
    return out


def system_reason(g, d):
    """Why the detection gives SYSTEM / local admin ('' if it is not known to)."""
    want = g._norm_set(L.SYSTEM_CTI_LABELS)
    hits = [x for x in g._cti_raw(d) if g._norm_label(x) in want]
    if hits:
        return "threat-intel label " + ", ".join(dict.fromkeys(hits))
    return ""      # decided by the threat-intel labels only, never by the CVSS vector


def load_network_module():
    import sys
    sys.dont_write_bytecode = True      # do not leave a .pyc of the network script behind
    spec = importlib.util.spec_from_file_location("network_graph", L.NETWORK_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def dijkstra(adj, source):
    """Single-predecessor Dijkstra (zero-cost edges in both directions are safe)."""
    dist, pred, pq, done = {source: 0.0}, {}, [(0.0, 0, source)], set()
    tie = 0
    while pq:
        d, _t, u = heapq.heappop(pq)
        if u in done:
            continue
        done.add(u)
        for v, w in adj.get(u, ()):
            if d + w < dist.get(v, float("inf")) - 1e-9:
                dist[v], pred[v] = d + w, u
                tie += 1
                heapq.heappush(pq, (d + w, tie, v))
    return dist, pred


def rid(sid):
    return str(sid).rsplit("-", 1)[-1]


def esc(text):
    return str(text).replace("\\", "\\\\").replace('"', '\\"')


# ---------------------------------------------------------------------------
# AD layer
# ---------------------------------------------------------------------------

def load_bh(kind):
    out = []
    for path in sorted(glob.glob(str(L.BLOODHOUND_DIR / f"*_{kind}.json"))):
        with open(path, encoding="utf-8-sig") as f:
            out.extend(json.load(f).get("data") or [])
    return out


def ad_id(sid):
    return f"ad:{sid}"


def build_ad_layer():
    """-> SimpleNamespace(nodes={id: (kind, name, obj)}, edges=[(u, v, kind, cost)], trusts=[...])

    Follows what BloodHound CE builds from the same SharpHound files (see module docstring).
    Several edges may join the same pair of nodes (e.g. GenericAll + WriteDacl + Owns), as in
    BloodHound."""
    nodes = {}
    for fname, kind in BH_FILES:
        for o in load_bh(fname):
            nid = ad_id(o["ObjectIdentifier"])
            if nid in nodes:
                # SharpHound writes some objects twice (built-in groups: once complete, once
                # as an empty stub). BloodHound merges them; a plain overwrite would lose the
                # ACEs and the parent container of the first copy.
                old = nodes[nid][2]
                for k, v in o.items():
                    if k == "Properties":
                        for pk, pv in v.items():
                            if pv not in (None, "", [], {}) and old["Properties"].get(pk) in (None, "", [], {}):
                                old["Properties"][pk] = pv
                    elif isinstance(v, list) and isinstance(old.get(k), list):
                        old[k] = old[k] + [x for x in v if x not in old[k]]
                    elif v not in (None, "", [], {}) and old.get(k) in (None, "", [], {}):
                        old[k] = v
                o = old
            nodes[nid] = (kind, o["Properties"].get("name") or o["ObjectIdentifier"], o)
    domain_by_name = {n: nid for nid, (k, n, _o) in nodes.items() if k == "Domain"}

    def domain_of(o):
        return domain_by_name.get((o["Properties"].get("domain") or "").upper())

    def dom_name_of(o):
        return (o["Properties"].get("domain") or "").upper()

    edges = {}

    def add(u, v, kind, cost=None):
        if u in nodes and v in nodes and u != v:
            edges[(u, v, kind)] = edge_cost(kind) if cost is None else cost

    # ---- membership --------------------------------------------------------------------
    for nid, (kind, _n, o) in nodes.items():
        if kind == "Group":
            for m in o.get("Members") or []:
                add(ad_id(m["ObjectIdentifier"]), nid, "MemberOf")
        if kind in ("User", "Computer") and o.get("PrimaryGroupSID"):
            add(nid, ad_id(o["PrimaryGroupSID"]), "MemberOf")
        if kind == "Computer" and o.get("IsDC"):
            # on a DC the "local" groups are the domain's BUILTIN groups (SharpHound names
            # them IGNOREME): BloodHound turns their members into MemberOf the domain group
            for lg in o.get("LocalGroups") or []:
                for m in lg.get("Results") or []:
                    add(ad_id(m["ObjectIdentifier"]), ad_id(lg["ObjectIdentifier"]), "MemberOf")
    # well-known groups, linked as BloodHound does after ingest:
    # Domain Users / Domain Computers -> Authenticated Users -> Everyone; Guest -> Everyone
    for dname, dom in domain_by_name.items():
        dsid = nodes[dom][2]["ObjectIdentifier"]
        auth, everyone = ad_id(f"{dname}-S-1-5-11"), ad_id(f"{dname}-S-1-1-0")
        add(ad_id(f"{dsid}-513"), auth, "MemberOf")
        add(ad_id(f"{dsid}-515"), auth, "MemberOf")
        add(auth, everyone, "MemberOf")
        add(ad_id(f"{dsid}-501"), everyone, "MemberOf")          # Guest

    member_of = defaultdict(set)
    for (u, v, k) in edges:
        if k == "MemberOf":
            member_of[u].add(v)

    def groups_of(n):
        seen, stack = set(), [n]
        while stack:
            for g in member_of.get(stack.pop(), ()):
                if g not in seen:
                    seen.add(g)
                    stack.append(g)
        return seen

    def is_tier0(n):
        """Only for display (gold outline); does not change any edge."""
        if n not in nodes:
            return False
        kind, _name, o = nodes[n]
        if kind == "Computer" and o.get("IsDC"):
            return True
        if rid(n) in L.TIER0_PRINCIPAL_RIDS:
            return True
        return any(rid(g) in L.TIER0_PRINCIPAL_RIDS for g in groups_of(n))

    protected_users = {n for n, (k, *_r) in nodes.items()
                       if k == "User" and any(rid(g) == L.PROTECTED_USERS_RID for g in groups_of(n))}

    # ---- per object ----------------------------------------------------------------------
    sync = defaultdict(set)                       # domain -> principal -> {GetChanges, ...}
    for nid, (kind, _n, o) in nodes.items():
        dom = domain_of(o)
        if kind == "Computer":
            if o.get("IsDC") and dom:
                add(nid, dom, "DCFor")
            for lg in o.get("LocalGroups") or []:
                ename = L.LOCAL_GROUP_EDGES.get(rid(lg.get("ObjectIdentifier", "")))
                # on a DC BloodHound draws AdminTo only: whether the RDP / remote-management
                # groups may log on there depends on user rights SharpHound did not collect
                if ename in LOGON_KINDS and o.get("IsDC"):
                    continue
                for m in (lg.get("Results") or []) if ename else ():
                    add(ad_id(m["ObjectIdentifier"]), nid, ename)
            for key in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
                for s in (o.get(key) or {}).get("Results") or []:
                    add(nid, ad_id(s.get("UserSID")), "HasSession")
            for a in o.get("AllowedToAct") or []:
                add(ad_id(a["ObjectIdentifier"]), nid, "AllowedToAct")
        if kind in ("User", "Computer"):
            for t in o.get("AllowedToDelegate") or []:
                add(nid, ad_id(t["ObjectIdentifier"]), "AllowedToDelegate")
            for h in o.get("HasSIDHistory") or []:
                add(nid, ad_id(h["ObjectIdentifier"]), "HasSIDHistory")
            for t in o.get("SPNTargets") or []:
                add(nid, ad_id(t["ComputerSID"]), t.get("Service") or "SQLAdmin")
            if ((o.get("UnconstrainedDelegation") or o["Properties"].get("unconstraineddelegation"))
                    and dom and not o.get("IsDC")):
                add(nid, dom, "CoerceToTGT")

        # Contains: parent container / OU / domain -> child
        parent = o.get("ContainedBy")
        if parent:
            add(ad_id(parent["ObjectIdentifier"]), nid, "Contains")

        # GPLink: GPO -> OU / domain, and what the linked GPOs grant on the affected computers
        for link in o.get("Links") or []:
            add(ad_id(link["GUID"]), nid, "GPLink")
        changes = o.get("GPOChanges") or {}
        for field, ename in GPO_CHANGE_EDGES.items():
            for p in changes.get(field) or []:
                for c in changes.get("AffectedComputers") or []:
                    add(ad_id(p["ObjectIdentifier"]), ad_id(c["ObjectIdentifier"]), ename)

        # ACEs: every right SharpHound reports becomes an edge (it only reports abusable ones)
        aces = list(o.get("Aces") or [])
        if kind == "EnterpriseCA":
            aces += [a for a in ((o.get("CARegistryData") or {}).get("CASecurity") or {}).get("Data") or []
                     if a["RightName"] in ("Enroll", "ManageCA", "ManageCertificates")]
        for ace in aces:
            p, right = ad_id(ace["PrincipalSID"]), ace["RightName"]
            if kind == "Domain" and right in ("GetChanges", "GetChangesAll"):
                sync[nid, p].add(right)
            add(p, nid, right)

    # ProtectAdminGroups: AdminSDHolder -> every object of its domain that SDProp protects
    # (adminsdholderprotected); BloodHound derives the edge from the same property
    holders = {dom_name_of(o): nid for nid, (k, _n, o) in nodes.items() if k == "Container"
               and (o["Properties"].get("distinguishedname") or "").upper().startswith(
                   "CN=ADMINSDHOLDER,CN=SYSTEM,")}
    for nid, (_k, _n, o) in nodes.items():
        if o["Properties"].get("adminsdholderprotected") and dom_name_of(o) in holders:
            add(holders[dom_name_of(o)], nid, "ProtectAdminGroups")

    # DCSync: GetChanges + GetChangesAll, also when the two come from different groups
    # (e.g. a DC: Enterprise Domain Controllers + Domain Controllers). Emitted from the
    # principal that first holds both, not again from every member below it.
    for dom in domain_by_name.values():
        own = {p: r for (d, p), r in sync.items() if d == dom}
        both = {"GetChanges", "GetChangesAll"}
        for n in nodes:
            if nodes[n][0] not in ("User", "Computer", "Group"):
                continue
            gs = groups_of(n)
            eff = set(own.get(n, ())).union(*(own.get(g, ()) for g in gs))
            if eff >= both and not any(own.get(g, set()) >= both for g in gs):
                add(n, dom, "DCSync")

    # ---- ADCS ------------------------------------------------------------------------------
    stores = {n: set(o["Properties"].get("certthumbprints") or [])
              for n, (k, _nm, o) in nodes.items() if k == "NTAuthStore"}
    relay_via = defaultdict(list)       # relay victim -> [(CA host computer, web ports)]
    roots = defaultdict(list)
    for n, (k, _nm, o) in nodes.items():
        if k in ("RootCA", "AIACA"):
            roots[o["Properties"].get("certthumbprint")].append(n)
    for n, (k, _nm, o) in nodes.items():
        dom = domain_of(o)
        if k == "RootCA" and dom:
            add(n, dom, "RootCAFor")
        if k == "NTAuthStore" and dom:
            add(n, dom, "NTAuthStoreFor")
        if k != "EnterpriseCA":
            continue
        p = o["Properties"]
        chain = p.get("certchain") or []
        thumb = p.get("certthumbprint") or (chain[0] if chain else None)
        for t in chain:
            for r in roots.get(t, ()):
                add(n, r, "EnterpriseCAFor")
        trusted = False
        for st, thumbs in stores.items():
            if thumb in thumbs:
                add(n, st, "TrustedForNTAuth")
                trusted = True
        host = ad_id(o["HostingComputer"]) if o.get("HostingComputer") else None
        if host:
            add(host, n, "HostsCAService")
            if dom:
                add(host, dom, "GoldenCert")     # the CA host can forge certificates for anyone
        ca_enrollers = {u for (u, v, kk) in edges if v == n and kk in ENROLL_RIGHTS}
        ca_open = any(nodes[u][2]["ObjectIdentifier"].upper().endswith(("-S-1-5-11", "-S-1-1-0"))
                      for u in ca_enrollers)
        for tpl in o.get("EnabledCertTemplates") or []:
            tid = ad_id(tpl["ObjectIdentifier"])
            add(tid, n, "PublishedTo")
            if tid not in nodes or not (trusted and dom):
                continue
            tp = nodes[tid][2]["Properties"]
            esc1 = (tp.get("authenticationenabled") and tp.get("enrolleesuppliessubject")
                    and not tp.get("requiresmanagerapproval")
                    and (tp.get("schemaversion") == 1 or not tp.get("authorizedsignatures")))
            if not esc1:
                continue
            for (u, v, kk) in list(edges):
                if v == tid and kk in ENROLL_RIGHTS and (ca_open or ({u} | groups_of(u)) & ca_enrollers):
                    add(u, dom, "ADCSESC1")

        # ESC8 relay: coerce a computer to authenticate (PetitPotam, PrinterBug, ...) and relay
        # its NTLM to the CA's web enrollment, getting a certificate for the computer account.
        # Conditions (as BloodHound CE: same result for all computers of this collection):
        #   CA trusted for NTAuth with an NTLM endpoint over HTTP, or HTTPS without EPA
        #   computer: outbound NTLM collected and not "deny all" (RestrictSendingNtlmTraffic 2),
        #             not the CA host (a machine cannot be relayed to itself),
        #             may enroll (template and CA) in a published template allowing
        #             authentication without manager approval / authorised signatures
        web_ports = set()
        for e in o.get("HttpEnrollmentEndpoints") or []:
            res = e.get("Result") or {}
            if res.get("ADCSWebEnrollmentHTTP"):
                web_ports.add(80)
            if res.get("ADCSWebEnrollmentHTTPS") and not res.get("ADCSWebEnrollmentEPA"):
                web_ports.add(443)
        relayable = bool(web_ports)
        auth = ad_id(f"{dom_name_of(o)}-S-1-5-11") if dom else None
        if not (relayable and trusted and auth in nodes):
            continue
        auth_tpls = set()
        for tpl in o.get("EnabledCertTemplates") or []:
            tid = ad_id(tpl["ObjectIdentifier"])
            tp = nodes[tid][2]["Properties"] if tid in nodes else {}
            if (tp.get("authenticationenabled") and not tp.get("requiresmanagerapproval")
                    and (tp.get("schemaversion") == 1 or not tp.get("authorizedsignatures"))):
                auth_tpls.add(tid)
        for c, (ck, _cn, co) in nodes.items():
            ntlm = co.get("NTLMRegistryData") or {}
            if ck != "Computer" or c == host or not ntlm.get("Collected"):
                continue
            if ((ntlm.get("Result") or {}).get("RestrictSendingNtlmTraffic")) == 2:
                continue
            mine = {c} | groups_of(c)
            if not (ca_open or mine & ca_enrollers):
                continue
            if any((u, t, kk) in edges for t in auth_tpls for u in mine for kk in ENROLL_RIGHTS):
                add(auth, c, "CoerceAndRelayNTLMToADCS")
                relay_via[c].append((host, web_ports))

    trusts = []
    for nid, (kind, name, o) in nodes.items():
        if kind == "Domain":
            for t in o.get("Trusts") or []:
                trusts.append((nid, t.get("TargetDomainName"), t.get("TrustDirection"),
                               t.get("TrustType"), t.get("SidFilteringEnabled")))

    return SimpleNamespace(nodes=nodes, edges=[(u, v, k, c) for (u, v, k), c in edges.items()],
                           trusts=trusts, is_tier0=is_tier0, protected_users=protected_users,
                           relay_via=relay_via)


def clean_ad_nodes(ad, starts, path_edges=()):
    """AD nodes of interest: the starts (AD nodes linked to drawn hosts) plus everything
    reachable onward over traversable edges, stopping at a domain or a Tier-0 node (owning
    one already means owning everything below it via Contains), plus all nodes on paths."""
    out = defaultdict(list)
    for u, v, k, _c in ad.edges:
        if k not in NON_TRAVERSABLE:
            out[u].append(v)
    keep, stack = set(starts), list(starts)
    while stack:
        n = stack.pop()
        if ad.nodes[n][0] == "Domain" or ad.is_tier0(n):
            continue
        for v in out.get(n, ()):
            if v not in keep:
                keep.add(v)
                stack.append(v)
    return keep | {n for e in path_edges for n in e if n in ad.nodes}


ADMIN_ONLY_KINDS = {"Container", "CertTemplate"}


def admin_only_nodes(ad, path_edges=()):
    """Containers / cert templates that only admins reach: every edge into them (Contains
    from the parent aside) comes from a Tier-0 principal. Such an object adds no attack path
    (whoever controls it already owns the domain), so the full view leaves it out. Kept when
    it is on a path or still contains something that stays."""
    on_path = {n for e in path_edges for n in e}
    into, children = defaultdict(set), defaultdict(set)
    for u, v, k, _c in ad.edges:
        if k == "Contains":
            children[u].add(v)
        else:
            into[v].add(u)
    drop = {n for n, (k, *_r) in ad.nodes.items()
            if k in ADMIN_ONLY_KINDS and n not in on_path and all(ad.is_tier0(u) for u in into[n])}
    while True:                       # a container that still holds a kept object stays
        keep = {n for n in drop if children[n] - drop}
        if not keep:
            return drop
        drop -= keep


def bloodhound_queries(M):
    """Cypher for the BloodHound CE Cypher tab showing the same identity-layer nodes as the
    clean and the default view. BloodHound draws every edge it has between those nodes, so
    edges we do not build (or build differently) show up there as differences. Plus one
    allShortestPaths query per attack path (same start and end as the AD part of the path)."""
    ad = M.ad
    paths = M.internet_edges | M.breach_edges
    starts = [n for u, v, *_r in M.cross for n in (u, v) if n in ad.nodes]
    sets = {
        "clean": clean_ad_nodes(ad, starts, paths),
        "default": ({n for u, v, *_r in ad.edges for n in (u, v)} | set(starts))
                   - admin_only_nodes(ad, paths),
    }

    def oid(n):
        return ad.nodes[n][2]["ObjectIdentifier"].upper()

    def id_list(nodes):
        return "[\n  " + ",\n  ".join(f'"{oid(n)}"' for n in sorted(nodes, key=lambda n: (ad.nodes[n][1], oid(n)))) + "\n]"

    out = ["// Paste ONE query at a time into BloodHound CE -> Explore -> Cypher, then Run.",
           "// Generated by combined_graph_multilayer.py from the same SharpHound data.", ""]
    for style, nodes in sets.items():
        out += [f"// ---- identity layer, {style} view: {len(nodes)} nodes ----",
                "MATCH p=(a)-[r]->(b)",
                f"WHERE a.objectid IN {id_list(nodes)}",
                f"AND b.objectid IN {id_list(nodes)}",
                "RETURN p", ""]
    rows = ([(f"INTERNET -> {M.name(t)}", c, p) for t, c, p in M.internet_paths]
            + [(f"assume breach {M.name(h)} -> {M.name(t)}", c, p) for h, t, c, p in M.breach_paths])
    # traversable edge types (ours plus BloodHound's ADCS / relay / trust edges we do not build);
    # they must be listed in the pattern, a WHERE filter makes allShortestPaths return nothing
    rel_types = "|".join(sorted({k for _u, _v, k, _c in ad.edges if k not in NON_TRAVERSABLE}
                                | BH_EXTRA_TRAVERSABLE))
    for title, cost, p in rows:
        hops = [n for n in p if n in ad.nodes]
        if len(hops) < 2:
            continue
        out += [f"// ---- AD part of path {title} (our cost {cost:.2f}): "
                f"{ad.nodes[hops[0]][1]} -> {ad.nodes[hops[-1]][1]} ----",
                "// all BloodHound shortest paths (fewest hops, traversable edge types only)",
                f'MATCH p=allShortestPaths((s {{objectid: "{oid(hops[0])}"}})-[:{rel_types}*1..]->'
                f'(t {{objectid: "{oid(hops[-1])}"}}))',
                "RETURN p", ""]
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Cross-layer edges
# ---------------------------------------------------------------------------

def build_cross_edges(assets, keys, ad):
    """-> ([(u, v, kind, cost, note)] between network host keys and AD nodes,
           [(host key, user id, sources)] credential edges dropped for Protected Users)"""
    out, dropped = [], []
    for key, a in zip(keys, assets):
        ident = a.get("identity") or {}
        comp = ident.get("computer")
        if comp and ad_id(comp["objectId"]) in ad.nodes:
            cid = ad_id(comp["objectId"])
            out.append((sys_node(key), cid, "SameMachine", L.SAME_MACHINE_COST,
                        f"same machine (matched by {comp.get('matchedBy')}): SYSTEM on the host = computer account"))
            out.append((cid, sys_node(key), "SameMachine", L.SAME_MACHINE_COST,
                        "control of the AD computer object = SYSTEM on the host"))
        if not L.INCLUDE_QUALYS_ACCOUNT_EDGES:
            continue
        sources = defaultdict(set)
        for acc in ident.get("accounts") or []:
            if acc.get("status") == "matched" and ad_id(acc["objectId"]) in ad.nodes:
                sources[ad_id(acc["objectId"])].add(acc.get("source"))
        for uid, srcs in sources.items():
            if not L.USE_LAST_LOGGED_ON_USER:
                srcs = srcs - {"lastLoggedOnUser"}
                if not srcs:
                    continue
            if L.DROP_PROTECTED_USERS_CREDS and uid in ad.protected_users:
                dropped.append((key, uid, srcs))
                continue
            if "lastLoggedOnUser" in srcs:
                kind, cost = "CredLastLogon", ad_cost(L.CRED_LAST_LOGON_COST)
            else:
                kind, cost = "CredAccountList", ad_cost(L.CRED_ACCOUNT_LIST_COST)
            out.append((sys_node(key), uid, kind, cost,
                        "account on host (" + ", ".join(sorted(srcs))
                        + "): harvest credentials (needs SYSTEM / local admin)"))
    return out, dropped


PRIV_RANK = {"user": 1, "SYSTEM": 2}


def required_state(g, d):
    """Privilege state on the host a detection needs before it can be used (CVSS PR, AV):
    PR:H -> "SYSTEM"; PR:L, or a local / physical vector (AV:L / AV:P) -> "user"; else None
    (reachable over the network, a vulnerability node of the network layer)."""
    pr = g.privileges_required(d)
    if pr == "H":
        return "SYSTEM"
    if pr == "L" or g.attack_vector(d) in ("L", "P"):
        return "user"
    return None


def build_privilege_edges(g, R, assets, keys, hosts):
    """-> ([(u, v, kind, cost, note)] between 'host' and 'SYSTEM on host' for every given host,
    {pe node: (host, SimpleNamespace)} local privilege escalation nodes,
    [(host, QID, reason)] detections whose required state (PR) is not lower than what they
    give, so they are never a step); see "Privilege on a host" in the docstring."""
    pe_nodes, skipped = {}, []
    if not L.PRIVILEGE_LEVELS:
        return [], pe_nodes, skipped
    asset_of = dict(zip(keys, assets))
    vulns_of = defaultdict(list)
    for vid, (h, v) in R.vuln_nodes.items():
        vulns_of[h].append((vid, v))
    out = []
    for h in sorted(hosts):
        sysn = sys_node(h)
        state_node = {"user": h, "SYSTEM": sysn}
        out.append((sysn, h, "UserLevel", L.SYSTEM_TO_USER_COST,
                    "SYSTEM can do everything a user can (pivot to the segment, ...)"))
        dets = [d for d in g.detections_of(asset_of[h])
                if not (g.C.ONLY_CONFIRMED and not g.is_confirmed(d))]
        why = {id(d): system_reason(g, d) for d in dets}
        # remote exploit (PR:N, a network vulnerability node) that already lands as SYSTEM
        for vid, v in vulns_of[h]:
            reasons = [why[id(d)] for d in dets if why[id(d)]
                       and (g._qid(d) or g._detection_label(d)) == v.key]
            if reasons:
                out.append((vid, sysn, "ExploitToSystem", v.cost,
                            f"exploit gives SYSTEM / admin: {reasons[0]}"))
        # local steps: a detection that needs a privilege state on the host first (PR:L / AV:L
        # -> user, PR:H -> SYSTEM) starts from that state and gives SYSTEM (system_reason) or
        # user. Only a step that gives a higher state than it needs is kept.
        have = {v.key for _vid, v in vulns_of[h]}
        best = {}
        for d in dets:
            score = g.detection_score(d)
            key = g._qid(d) or g._detection_label(d)
            need = required_state(g, d)
            if (score is None or score < g.C.EXPLOITABLE_SCORE_THRESHOLD or not key
                    or key in have or need is None or g.step_failure(d) is not None):
                continue
            gives = "SYSTEM" if why[id(d)] else "user"
            if PRIV_RANK[gives] <= PRIV_RANK[need]:
                skipped.append((h, key, f"needs {need} (PR:{g.privileges_required(d) or '?'}, "
                                        f"AV:{g.attack_vector(d) or '?'}), gives {gives}"))
                continue
            if key not in best or score > best[key][0]:
                best[key] = (score, d, need)
        for key, (score, d, need) in sorted(best.items()):
            pid = PE_PREFIX + h + "|" + key
            label = g._detection_label(d) or key
            pe = SimpleNamespace(key=key, label=label, score=score, cost=g.step_cost(score, d),
                                 pr=g.privileges_required(d) or "?", needs=need,
                                 epss=g.epss_info(d, score),
                                 av=g.attack_vector(d) or "?", why=why[id(d)],
                                 title=str(d.get("TITLE") or d.get("title") or ""),
                                 short=f"QID {g._qid(d)}" if g._qid(d) else label)
            pe_nodes[pid] = (h, pe)
            out.append((state_node[need], pid, "LocalAccess", 0.0,
                        f"attacker runs code on the host as {need} (required by PR:{pe.pr}, "
                        f"AV:{pe.av})"))
            out.append((pid, sysn, "LocalPrivEsc", pe.cost,
                        f"{label} (AV:{pe.av}, PR:{pe.pr}, CVSS temporal {score:g}): {pe.why}"))
    return out, pe_nodes, skipped


# ---------------------------------------------------------------------------
# Combined graph and analysis
# ---------------------------------------------------------------------------

def network_adjacency(g, R):
    """Rebuild the network layer's weighted edges exactly as analyze() adds them."""
    edges = []
    for vid, cost, _l in R.entry_edges:
        edges.append((g.SOURCE, vid, cost))
    for h, s in R.host_edges:
        edges.append((h, s, g.C.SEGMENT_HOP_COST))
    for s, vid, cost, *_r in R.attack_edges:
        edges.append((s, vid, cost))
    for s, vid, _b, cost, *_r in R.routed_attack_edges:
        edges.append((s, vid, cost))
    for vid, h, cost, _sc in R.exploit_edges:
        edges.append((vid, h, cost))
    return edges


def build_model(reachability=None, quiet=False, cost_model=None):
    """Network layer + AD layer + cross-layer edges + path analysis, shared by the DOT
    writer below and by multilayer_3d_view.py. cost_model: "risk", "epss" or "cvss" (exploit step
    cost, see the network script's C.COST_MODEL); None = the network script's default.
    Every call loads its own copy of the network module, so two models can be built side
    by side."""
    if quiet:
        with contextlib.redirect_stdout(io.StringIO()):
            return build_model(reachability, quiet=False, cost_model=cost_model)
    g = load_network_module()
    g.C.INPUT_PATH = str(L.INPUT_PATH)
    g.C.ONLY_CONFIRMED = L.ONLY_CONFIRMED
    if cost_model:
        g.C.COST_MODEL = cost_model
    CURRENT_MODEL["name"] = g.C.COST_MODEL

    with open(L.INPUT_PATH, encoding="utf-8") as f:
        raw = json.load(f)
    assets = [a for a in raw if not g.is_deleted(a)]
    keys = [g.asset_identity(a, i) for i, a in enumerate(assets)]

    print("== network layer ==")
    R = g.analyze(assets, routes_path=reachability)
    CURRENT_MODEL["route"] = g.C.ROUTED_HOP_COST       # AD_COST "route" follows the route cost

    print("\n== AD layer ==")
    ad = build_ad_layer()
    cross, dropped_protected = build_cross_edges(assets, keys, ad)
    cross = [e for e in cross if host_of(e[0]) in R.node_labels or host_of(e[1]) in R.node_labels]
    linked_hosts = {host_of(n) for e in cross for n in e[:2] if host_of(n) in R.node_labels}
    net_hosts = {k for k in keys if k in R.node_labels}
    priv, pe_nodes, priv_skipped = build_privilege_edges(g, R, assets, keys, net_hosts)
    dropped_protected = [d for d in dropped_protected if d[0] in R.node_labels]
    print(f"AD nodes in BloodHound: {len(ad.nodes)}, AD edges: {len(ad.edges)}, "
          f"cross-layer edges: {len(cross)}, Protected Users: {len(ad.protected_users)}, "
          f"credential edges dropped for Protected Users: {len(dropped_protected)}")
    if L.PRIVILEGE_LEVELS:
        n_pe = len({h for h, _pe in pe_nodes.values()})
        n_ex = sum(1 for e in priv if e[2] == "ExploitToSystem")
        print(f"Privilege: user / SYSTEM states on {len(net_hosts)} host(s) "
              f"({len(linked_hosts)} identity-linked), {n_pe} with a local privilege escalation, "
              f"{n_ex} exploit(s) giving SYSTEM directly, {len(priv_skipped)} detection(s) never "
              f"a step (need at least the state they give)")

    # ---- combined graph ----------------------------------------------------
    # E[u] = [(v, cost, kind, layer, note)]; several edges per node pair are kept (the gate
    # can block one kind and allow another). info[(u, v)] = the cheapest, for drawing.
    E = defaultdict(list)
    info = {}
    for u, v, c in network_adjacency(g, R):
        k = R.edge_info.get((u, v), {}).get("kind", "network")
        E[u].append((v, c, k, "network", ""))
        info.setdefault((u, v), ("network", k, c, ""))
    for u, v, k, c in ad.edges:
        if k in NON_TRAVERSABLE or (k in LOGON_KINDS and not L.LOGON_EDGES_IN_PATHS):
            continue
        E[u].append((v, c, k, "ad", ""))
        if (u, v) not in info or c < info[(u, v)][2]:      # several edges per pair: show the cheapest
            info[(u, v)] = ("ad", k, c, "")
    for u, v, k, c, note in cross:
        E[u].append((v, c, k, "cross", note))
        info[(u, v)] = ("cross", k, c, note)
    for u, v, k, c, note in priv:
        E[u].append((v, c, k, "host", note))
        info[(u, v)] = ("host", k, c, note)

    # ---- network position (see "Network position" in the docstring) ---------
    segs = defaultdict(set)
    for h, sg in R.host_edges:
        segs[h].add(sg)
    routes = {}                                   # (from segment, to segment) -> ports / None
    if reachability:
        for a, b, ports in g.load_routes(reachability, R.segment_nodes):
            prev = routes.get((a, b), frozenset())
            routes[(a, b)] = None if (ports is None or prev is None) else frozenset(prev) | frozenset(ports)
    comp_host = {u: host_of(v) for u, v, k, *_r in cross
                 if k == "SameMachine" and u in ad.nodes}            # AD computer -> host
    UNKNOWN = "?"

    def hname(h):
        return R.node_labels.get(h, h)

    def seg_name(sg):
        return R.segment_nodes[sg][0].split(" [")[0]

    reach_cache = {}

    def reach(src, dst, ports):
        """-> (possible, reason): can a position at host src open one of ports on host dst?"""
        key = (src, dst, frozenset(ports))
        if key in reach_cache:
            return reach_cache[key]
        pt = "/".join(str(x) for x in sorted(ports))
        if src == UNKNOWN or dst is None:
            who = "attacker position" if src == UNKNOWN else "target"
            res = (L.UNMAPPED_REACHABLE, f"{who} has no Qualys host: "
                   + ("assumed reachable" if L.UNMAPPED_REACHABLE else "not reachable")
                   + " (C.UNMAPPED_REACHABLE)")
        elif src == g.SOURCE:
            res = (False, "attacker is not inside the network yet")
        elif src == dst:
            res = (True, f"on {hname(dst)} itself")
        elif segs[src] & segs[dst]:
            res = (True, f"same segment {seg_name(min(segs[src] & segs[dst]))}, port {pt}")
        else:
            res = (False, f"no route from {hname(src)} to {hname(dst)} allowing port {pt}")
            for a in sorted(segs[src]):
                for b in sorted(segs[dst]):
                    if (a, b) in routes and (routes[(a, b)] is None or routes[(a, b)] & set(ports)):
                        ok = sorted(set(ports) & routes[(a, b)]) if routes[(a, b)] else sorted(ports)
                        res = (True, f"route {seg_name(a)} -> {seg_name(b)} allows port "
                                     + "/".join(map(str, ok)))
                        break
                if res[0]:
                    break
        reach_cache[key] = res
        return res

    def gate(pos, v, k):
        """-> (allowed, reason) for taking edge kind k into v from position pos."""
        if not L.NETWORK_GATING or pos is None:
            return True, ""
        if k in L.GATED_PORTS:
            ok, why = reach(pos, comp_host.get(v), L.GATED_PORTS[k])
            return ok, f"network: from {hname(pos)} to {hname(comp_host.get(v, '?'))}: {why}"
        if k == "CoerceAndRelayNTLMToADCS":
            victim = comp_host.get(v)
            parts = [("coerce", reach(pos, victim, L.RELAY_COERCE_PORTS)),
                     ("callback", reach(victim, pos, L.RELAY_CALLBACK_PORTS)
                      if victim is not None and pos != UNKNOWN else reach(UNKNOWN, None, ()))]
            cas = [(ca, reach(pos, comp_host.get(ca), ports)) for ca, ports in ad.relay_via.get(v, ())]
            best_ca = next((x for x in cas if x[1][0]), cas[0] if cas else None)
            if best_ca:
                parts.append(("to CA " + (ad.nodes[best_ca[0]][1].split(".")[0] if best_ca[0] in ad.nodes
                                          else "?"), best_ca[1]))
            ok = all(r[0] for _n, r in parts)
            return ok, "network: " + "; ".join(f"{n}: {r[1]}" for n, r in parts)
        return True, ""

    def new_pos(pos, v, k):
        if v in R.node_labels or is_sys(v):
            return host_of(v)
        if pos is not None and (k in L.GATED_PORTS) and v in ad.nodes:
            return comp_host.get(v, UNKNOWN)            # code execution on that computer
        return pos

    def search(start, target, banned_edges=frozenset(), banned_states=frozenset()):
        """Dijkstra on (node, position) states from state start to any state of node target.
        -> (cost, [states], [(kind, layer, cost, note, gate reason)]) or None."""
        dist, pred, pq, done, tie = {start: 0.0}, {}, [(0.0, 0, start)], set(), 0
        while pq:
            d, _t, st = heapq.heappop(pq)
            if st in done:
                continue
            done.add(st)
            u, pos = st
            if u == target:
                states, steps = [st], []
                while states[-1] in pred:
                    prev, step = pred[states[-1]]
                    states.append(prev)
                    steps.append(step)
                return d, states[::-1], steps[::-1]
            for v, c, k, layer, note in E.get(u, ()):
                if (st, v, k) in banned_edges:
                    continue
                ok, why = gate(pos, v, k)
                if not ok:
                    continue
                nst = (v, new_pos(pos, v, k))
                if nst in banned_states or nst in done:
                    continue
                if d + c < dist.get(nst, float("inf")) - 1e-9:
                    dist[nst] = d + c
                    pred[nst] = (st, (k, layer, c, note, why))
                    tie += 1
                    heapq.heappush(pq, (d + c, tie, nst))
        return None

    def signature(states):
        """What makes two paths different: the hosts / segments / AD objects, not which
        vulnerability of the same host is exploited."""
        sig = []
        for n, _pos in states:
            if n in R.vuln_nodes or n in pe_nodes:
                continue
            n = host_of(n)
            if not sig or sig[-1] != n:
                sig.append(n)
        return tuple(sig)

    def top_paths(start, target, k):
        """Yen's k-shortest loopless paths on the state graph, distinct by signature."""
        first = search(start, target)
        if first is None:
            return []
        A, sigs, B, tie = [first], {signature(first[1])}, [], 0
        tried = set()
        last = first
        for _round in range(k * 8):
            if len(A) >= k:
                break
            _c, states, steps = last
            for i in range(len(states) - 1):
                root, root_steps = states[:i + 1], steps[:i]
                banned_e = {(p[1][i], p[1][i + 1][0], p[2][i][0]) for p in A + [last]
                            if p[1][:i + 1] == root and len(p[1]) > i + 1}
                spur = search(states[i], target, frozenset(banned_e), frozenset(root[:-1]))
                if spur is None:
                    continue
                cost = sum(x[2] for x in root_steps) + spur[0]
                cand_states = root[:-1] + spur[1]
                key = tuple(cand_states)
                if key in tried:
                    continue
                tried.add(key)
                nodes_only = [n for n, _p in cand_states]
                if len(set(nodes_only)) < len(nodes_only):
                    continue                                    # revisits a node
                tie += 1
                heapq.heappush(B, (cost, tie, (cost, cand_states, root_steps + spur[2])))
            nxt = None
            while B:
                _cst, _t, cand = heapq.heappop(B)
                if signature(cand[1]) not in sigs:
                    nxt = cand
                    break
                last = cand                       # same route, other vulnerability: explore on
            if nxt is None:
                if not B:
                    break
                continue
            A.append(nxt)
            sigs.add(signature(nxt[1]))
            last = nxt
        return A

    def name(n):
        if n == g.SOURCE:
            return "INTERNET"
        if is_sys(n):
            return f"SYSTEM on host {R.node_labels[host_of(n)]}"
        if n in pe_nodes:
            h, pe = pe_nodes[n]
            return f"[{pe.label} on {R.node_labels[h]}, local privilege escalation]"
        if n in R.node_labels:
            return f"host {R.node_labels[n]}"
        if n in R.segment_nodes:
            return f"segment {R.segment_nodes[n][0]}"
        if n in R.vuln_nodes:
            h, v = R.vuln_nodes[n]
            return f"[{v.label} on {R.node_labels[h]}]"
        if n in ad.nodes:
            return f"{ad.nodes[n][0].lower()} {ad.nodes[n][1]}"
        return n

    def crossings(path):
        return sum(1 for e in zip(path, path[1:]) if info.get(e, ("",))[0] == "cross")

    def explain(path, steps=None):
        rows = []
        for i, (u, v) in enumerate(zip(path, path[1:])):
            if steps:
                kind, layer, cost, note, why = steps[i]
            else:
                (layer, kind, cost, note), why = info.get((u, v), ("?", "?", 0, "")), ""
            rows.append(f"      [{layer:<7}] {name(u)}  --{kind} ({cost:g})-->  {name(v)}"
                        + (f"   ; {note}" if note else "") + (f"   ; {why}" if why else ""))
        return rows

    def hop_name(p):
        """Plain node name as the network script's path explanation uses it."""
        if p == g.SOURCE:
            return "INTERNET"
        if p in R.vuln_nodes:
            h, v = R.vuln_nodes[p]
            return f"[{v.short} on {R.node_labels[h]}]"
        return R.node_labels.get(p, R.segment_nodes.get(p, (p,))[0])

    def step_why(u, v, st):
        """Why the step u -> v (st = (kind, layer, cost, note, gate reason)) is possible and
        what it gives, from the rules that allowed the edge."""
        kind, layer, _cost, note, gate_why = st
        if layer == "network":
            try:
                text = g.explain_edge(R, u, v, hop_name)
            except (KeyError, TypeError, AttributeError):
                text = note or f"network edge {kind}"
        elif layer == "ad":
            text = step_why_ad(kind, name(u), name(v))
        else:                                   # cross-layer and privilege edges carry their rule
            text = note or kind
            if kind == "LocalPrivEsc" and u in pe_nodes and g.C.COST_MODEL != "cvss":
                text += f"; {g.epss_text(pe_nodes[u][1].epss)}"
        if gate_why:
            text += f"; network position: {gate_why}"
        return text

    def record(kind, start, target, rank, res):
        cost, states, steps = res
        nodes = [n for n, _p in states]
        return SimpleNamespace(kind=kind, start=start, target=target, rank=rank, cost=cost,
                               nodes=nodes, positions=[pos for _n, pos in states], steps=steps,
                               edges=list(zip(nodes, nodes[1:])))

    domains = [n for n, (k, *_r) in ad.nodes.items() if k == "Domain"]
    report, all_paths = [], []
    K = max(1, L.TOP_PATHS)

    def show(rec, header):
        layers = sorted({s[1] for s in rec.steps})
        report.append(f"{header}cost {rec.cost:.2f}  layers {'+'.join(layers)}  "
                      f"layer crossings {crossings(rec.nodes)}, {len(rec.steps)} steps")
        report.extend(explain(rec.nodes, rec.steps))

    internet_edges, internet_paths = set(), []
    report.append(f"== INTERNET -> targets (both layers), up to {K} path(s) each ==")
    for t in sorted(R.high_value, key=lambda k: R.node_labels[k]) + domains:
        found = top_paths((g.SOURCE, g.SOURCE), t, K)
        if not found:
            report.append(f"  {name(t)}: NO PATH")
            continue
        for i, res in enumerate(found, 1):
            rec = record("internet", g.SOURCE, t, i, res)
            all_paths.append(rec)
            show(rec, f"  {name(t)}  #{i}: " if K > 1 else f"  {name(t)}: ")
        best = all_paths[-len(found)]
        internet_edges |= set(best.edges)
        internet_paths.append((t, best.cost, best.nodes))

    breach_edges, breach_paths = set(), []
    N = max(1, L.BREACH_WORST_HOSTS)
    rows = []
    for h in R.node_labels:                       # every host as the breached one
        res = [(t, r) for t in domains for r in [search((h, h), t)] if r]
        if res:
            t, r = min(res, key=lambda x: x[1][0])
            rows.append((r[0], R.node_labels[h], h, t, r))
    rows.sort(key=lambda r: (r[0], r[1]))
    # at most one host per segment: hosts on the same segment(s) form a group, the worst one
    # stands for it
    groups = defaultdict(list)
    for r in rows:
        groups[frozenset(segs[r[2]])].append(r)
    ranked = sorted(groups.items(), key=lambda g: (g[1][0][0], g[1][0][1]))

    def seg_text(key):
        return ", ".join(sorted(seg_name(x) for x in key)) or "no segment on record"

    report.append(f"\n== Assume breach: the {min(N, len(ranked))} worst segment(s) to have a host "
                  f"breached in ({len(rows)} / {len(R.node_labels)} hosts, in {len(ranked)} "
                  f"segment group(s), have a path to a domain) ==")
    for i, (key, members) in enumerate(ranked[:N], 1):
        cost, _lbl, h, t, res = members[0]
        rec = record("breach", h, t, 1, res)
        rec.worst = i
        same = sum(1 for m in members if abs(m[0] - cost) < 1e-6)   # same cost as the worst
        rec.group = f"segment {seg_text(key)}: applies to {same} host(s) at this cost"
        all_paths.append(rec)
        show(rec, f"  #{i} {name(h)} -> {name(t)}  ({rec.group}): ")
        breach_edges |= set(rec.edges)
        breach_paths.append((h, t, rec.cost, rec.nodes))
    if len(ranked) > N:
        report.append("  next: " + ", ".join(
            f"{m[0][1]} ({m[0][0]:.2f}, {len(m)} host(s) on {seg_text(k)})" for k, m in ranked[N:N + 8])
            + (" ..." if len(ranked) > N + 8 else ""))

    # drawing: an edge on a best path shows the kind that path actually used
    for rec in all_paths:
        if rec.rank == 1:
            for (u, v), st in zip(rec.edges, rec.steps):
                info[(u, v)] = (st[1], st[0], st[2], st[3])

    report.append("\n== Credential edges dropped: account is in Protected Users ==")
    if not dropped_protected:
        report.append("  none")
    for h, u, srcs in sorted(dropped_protected, key=lambda d: (name(d[0]), name(d[1]))):
        report.append(f"  {name(h)} -x-> {name(u)}   ({', '.join(sorted(srcs))})")

    report.append("\n== AD layer only: enabled users that reach a domain (no network position) ==")
    for n, (k, nm, o) in sorted(ad.nodes.items(), key=lambda e: e[1][1]):
        if k != "User" or not o["Properties"].get("enabled"):
            continue
        best = min((r[0] for t in domains for r in [search((n, None), t)] if r), default=None)
        if best is not None:
            report.append(f"  {nm:<45} cost {best:.2f}" + ("  (Tier-0)" if ad.is_tier0(n) else ""))

    report.append("\n== Privilege on hosts (user -> SYSTEM; identity-linked hosts and hosts "
                  "with a way to SYSTEM) ==")
    if not L.PRIVILEGE_LEVELS:
        report.append("  off (C.PRIVILEGE_LEVELS): control of a host counts as SYSTEM")
    sys_ways = defaultdict(list)
    for e in priv:
        if is_sys(e[1]) and e[2] != "UserLevel":
            sys_ways[host_of(e[1])].append(e)
    for h in sorted(linked_hosts | set(sys_ways), key=lambda k: R.node_labels[k]):
        ways = sys_ways.get(h, [])
        report.append(f"  {name(h)}" + (" (identity-linked)" if h in linked_hosts else "") + ": "
                      + ("no way to SYSTEM from Qualys data (only AdminTo / other AD control "
                         "of the computer)" if not ways else ""))
        for u, _v, k, c, note in sorted(ways, key=lambda e: e[3]):
            report.append(f"      {k} ({c:.2f}) via {name(u)}: {note}")
    for h, key, why_not in sorted(priv_skipped, key=lambda e: (R.node_labels[e[0]], e[1])):
        report.append(f"  {name(h)}: QID {key} never a step: {why_not}")

    report.append("\n== Network gating of remote AD actions ==")
    if not L.NETWORK_GATING:
        report.append("  off (C.NETWORK_GATING): AD actions need no network access")
    else:
        n_map = len(comp_host)
        n_comp = sum(1 for _n, (k, *_r) in ad.nodes.items() if k == "Computer")
        report.append(f"  {n_map} of {n_comp} AD computers have a Qualys host (a known network "
                      f"place); routes: {len(routes)} segment pair(s)"
                      + ("" if reachability else " (no --reachability: only same segment)"))
        gated = [(rec, st) for rec in all_paths for st in rec.steps if st[4]]
        assumed = [(rec, st) for rec, st in gated if "assumed reachable" in st[4]]
        report.append(f"  gated steps on the paths above: {len(gated)}, of which {len(assumed)} "
                      f"rely on C.UNMAPPED_REACHABLE")

    return SimpleNamespace(g=g, R=R, ad=ad, cross=cross, priv=priv, pe_nodes=pe_nodes,
                           info=info, name=name, explain=explain,
                           crossings=crossings, comp_host=comp_host, reach=reach,
                           assets=assets, keys=keys, domains=domains, report=report,
                           internet_edges=internet_edges, internet_paths=internet_paths,
                           breach_edges=breach_edges, breach_paths=breach_paths,
                           top_paths=all_paths, cost_model=g.C.COST_MODEL, why=step_why,
                           ad_step_cost=ad_cost(L.AD_STEP_COST))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Multi-layer (network + AD) attack graph")
    ap.add_argument("--reachability", help="segment reachability / routing JSON")
    ap.add_argument("--style", choices=["default", "clean"], default="clean",
                    help="clean = only what is of interest (see docstring); default = everything")
    ap.add_argument("--cost-model", choices=["risk", "epss", "cvss"], default=None,
                    help="exploit step cost: risk = (10 / CVSS) ** 2 x f(EPSS), "
                         "epss = -ln(EPSS x CVSS / 10), cvss = (10 / CVSS) ** 2 "
                         "(default: C.COST_MODEL of the network script)")
    args = ap.parse_args(argv)

    M = build_model(args.reachability, cost_model=args.cost_model)
    g, R, ad, cross, info = M.g, M.R, M.ad, M.cross, M.info
    report, internet_edges, breach_edges = M.report, M.internet_edges, M.breach_edges

    # ---- drawing -----------------------------------------------------------
    # network part: let the network module draw it (with combined-path network edges
    # highlighted), then wrap it in a "Network layer" cluster
    R.path_edges_to_highlight |= {e for e in internet_edges if info.get(e, ("",))[0] == "network"}
    # an exploit giving SYSTEM is drawn as the normal exploit edge [vuln] -> host
    R.path_edges_to_highlight |= {(u, host_of(v)) for u, v in internet_edges
                                  if info.get((u, v), ("", ""))[1] == "ExploitToSystem"}
    fd, tmp = tempfile.mkstemp(suffix=".dot")
    os.close(fd)
    with contextlib.redirect_stdout(io.StringIO()):
        g.write_dot(R, tmp, style=args.style)
    with open(tmp, encoding="utf-8") as f:
        net_lines = f.read().splitlines()
    os.remove(tmp)
    i_start = next(i for i, l in enumerate(net_lines) if l.lstrip().startswith(f'"{g.SOURCE}" ['))
    i_legend = next(i for i, l in enumerate(net_lines) if "subgraph cluster_legend" in l)
    drawn_net = {l.strip().split('"')[1] for l in net_lines[i_start + 1:i_legend]
                 if l.strip().startswith('"') and '" [' in l and "->" not in l}

    # a cross edge is drawn only when its network host is drawn (clean style hides some)
    cross_drawn = [e for e in cross if all(host_of(n) in drawn_net or n in ad.nodes for n in e[:2])]
    hidden = {host_of(n) for e in cross for n in e[:2]
              if host_of(n) in R.node_labels and host_of(n) not in drawn_net}
    pe_drawn = sorted(n for n, (h, _pe) in M.pe_nodes.items() if h in drawn_net)
    if hidden:
        print(f"WARNING: {len(hidden)} identity-linked host(s) not drawn by --style {args.style}")

    if args.style == "clean":
        # identity layer, clean: only what an attacker can reach from the drawn network
        # hosts -- the AD nodes linked to them plus everything reachable onward over
        # traversable AD edges. The walk stops at a domain or a Tier-0 node: owning one
        # already means owning everything (Contains), so drawing all of it adds nothing.
        # Nodes on the found paths are always kept.
        keep = clean_ad_nodes(ad, [v for u, v, *_r in cross_drawn if u in drawn_net and v in ad.nodes],
                              internet_edges | breach_edges)
        ad_edges = [e for e in ad.edges if e[0] in keep and e[1] in keep]
        ad_drawn = set(keep)
    else:
        hide = admin_only_nodes(ad, internet_edges | breach_edges)
        ad_edges = [e for e in ad.edges if e[0] not in hide and e[1] not in hide]
        ad_drawn = {n for u, v, *_r in ad_edges for n in (u, v)}
    ad_drawn |= {n for u, v, *_r in cross_drawn for n in (u, v) if n in ad.nodes}

    out = net_lines[:i_start + 1] + ["", "  subgraph cluster_layer_network {",
                                     '    label="NETWORK LAYER (Qualys)"; fontsize=16; '
                                     'style=bold; color="steelblue";']
    out += ["  " + l if l else l for l in net_lines[i_start + 1:i_legend]]
    out += ["", "    // -- local privilege escalation: loop host -> [QID] -> host (= SYSTEM) --"]
    for pid in pe_drawn:
        h, pe = M.pe_nodes[pid]
        sysn = sys_node(h)
        out.append(f'    "{pid}" [label="{esc(pe.short)}\\nlocal priv. esc.\\nCVSS {pe.score:g}  cost {pe.cost:.2f}", '
                   f'shape=box, style="rounded,filled", fontsize=9, fillcolor="{g.severity_color(pe.score)}", '
                   f'color="red3", tooltip="{esc(pe.label)} (AV:{pe.av}): {esc(pe.why)}'
                   f'{"; " + esc(pe.title) if pe.title else ""}"];')
        for u, v, k, note in ((h, pid, "LocalAccess", "local access as a user"),
                              (pid, sysn, "LocalPrivEsc", "gives SYSTEM / local admin")):
            hl = HL_INTERNET if (u, v) in internet_edges else HL_BREACH if (u, v) in breach_edges else None
            color = hl or EDGE_COLOR[k]
            attrs = [f'color="{color}"', f'fontcolor="{color}"', f"penwidth={4 if hl else 1.4}",
                     f'tooltip="{esc(note)}"']
            attrs += ['label="SYSTEM"'] if k == "LocalPrivEsc" else ["style=dashed", "arrowhead=none"]
            out.append(f'    "{host_of(u)}" -> "{host_of(v)}" [{", ".join(attrs)}];')
    out += ["  }", "", "  subgraph cluster_layer_ad {",
            '    label="IDENTITY LAYER (BloodHound / Active Directory)"; fontsize=16; '
            'style=bold; color="darkgreen";']
    for n in sorted(ad_drawn, key=lambda x: (ad.nodes[x][0], ad.nodes[x][1])):
        kind, nm, o = ad.nodes[n]
        attrs = [f'label="{esc(kind)}\\n{esc(nm)}"', f"shape={AD_SHAPE.get(kind, 'box')}", "style=filled",
                 f'fillcolor="{AD_FILL.get(kind, "#ffffff")}"']
        if kind == "Domain":
            attrs += ["fontcolor=white", 'color="gold"', "penwidth=4"]
        elif ad.is_tier0(n):
            attrs += ['color="gold"', "penwidth=3"]
        if kind == "User" and not o["Properties"].get("enabled", True):
            attrs.append('fontcolor="gray50"')
        out.append(f'    "{n}" [{", ".join(attrs)}];')
    for dom, target, direction, ttype, sidf in ad.trusts:
        tid = f"ad:trust:{target}"
        out.append(f'    "{tid}" [label="Domain\\n{esc(target)}\\n(not collected)", '
                   f'shape=doubleoctagon, style=dashed];')
        out.append(f'    "{dom}" -> "{tid}" [label="{esc(ttype)} trust\\n{esc(direction)}'
                   f'{", SID filtering" if sidf else ""}", color="{EDGE_COLOR["Trust"]}", '
                   f'style=dotted, dir=both];')
    out.append("")
    for u, v, k, c in sorted(ad_edges, key=lambda e: (e[2], e[0], e[1])):
        hl = HL_INTERNET if (u, v) in internet_edges else HL_BREACH if (u, v) in breach_edges else None
        if hl and info.get((u, v), ("", ""))[1] != k:
            hl = None                    # of several edges on a path pair, highlight the one used
        color = hl or ("gray70" if k in NON_TRAVERSABLE else EDGE_COLOR.get(k, "firebrick"))
        attrs = [f'label="{esc(k)}"', f'color="{color}"', f'fontcolor="{color}"',
                 f"penwidth={4 if hl else (1 if k == 'MemberOf' else 1.6)}",
                 f'tooltip="{esc(k)}: {esc(ad.nodes[u][1])} -> {esc(ad.nodes[v][1])}  cost {c:g}"']
        if k in STRUCTURAL_KINDS and not hl:
            attrs.append("style=dashed")
        elif k in NON_TRAVERSABLE and not hl:
            attrs.append("style=dotted")
        out.append(f'    "{u}" -> "{v}" [{", ".join(attrs)}];')
    out += ["  }", "", "  // -- cross-layer edges (network host <-> AD) --"]
    for u, v, k, c, note in cross_drawn:
        hl = HL_INTERNET if (u, v) in internet_edges else HL_BREACH if (u, v) in breach_edges else None
        admin = k == "SameMachine" and u in ad.nodes          # AD control -> admin on the host
        color = hl or (SAME_MACHINE_ADMIN_COLOR if admin else EDGE_COLOR.get(k, "darkgreen"))
        attrs = [f'color="{color}"', f"penwidth={4 if hl else 2}",
                 "style=dashed" if k == "CredAccountList" and not hl else "style=bold",
                 f'label="{esc(k)}' + ('\\n(admin on host)' if admin else "") + '"',
                 f'fontcolor="{color}"', f'tooltip="{esc(note)}  cost {c:g}"', "constraint=false"]
        if admin:
            attrs.append("arrowhead=normalnormal")
        out.append(f'  "{host_of(u)}" -> "{host_of(v)}" [{", ".join(attrs)}];')
    for key in sorted({host_of(u) for u, *_r in cross_drawn if host_of(u) in R.node_labels}):
        comp = next((v for u, v, k, *_r in cross_drawn if host_of(u) == key and k == "SameMachine"), None)
        if comp:
            out.append(f'  "{key}" [xlabel="AD: {esc(ad.nodes[comp][1].split(".")[0])}", '
                       f'peripheries=2, color="purple"];')
    out += [""] + net_lines[i_legend:-1] + [
        "  subgraph cluster_legend_ad {",
        '    label="Legend: identity layer"; fontsize=12; color="black"; style=dashed;',
        f'    lad_user [label="User", shape=ellipse, style=filled, fillcolor="{AD_FILL["User"]}"];',
        f'    lad_group [label="Group", shape=box, style=filled, fillcolor="{AD_FILL["Group"]}"];',
        f'    lad_comp [label="Computer", shape=box3d, style=filled, fillcolor="{AD_FILL["Computer"]}"];',
        '    lad_dom [label="Domain (Tier-0 target)", shape=doubleoctagon, style=filled, '
        'fillcolor="#333333", fontcolor=white, color="gold", penwidth=4];',
        '    lad_host [label="network host\\n(linked to AD)", peripheries=2, color="purple"];',
        '    lad_pe [label="QID\\nlocal priv. esc.", shape=box, style=rounded, color="red3"];',
        '    lad_host -> lad_pe [color="gray55", style=dashed, arrowhead=none];',
        '    lad_pe -> lad_host [label="SYSTEM", color="red3"];',
        '    lad_host -> lad_comp [label="SameMachine\\n(needs SYSTEM on host)", color="purple", style=bold];',
        f'    lad_comp -> lad_host [label="SameMachine\\n(admin on host)", color="{SAME_MACHINE_ADMIN_COLOR}", style=bold, arrowhead=normalnormal];',
        f'    lad_host -> lad_user [label="CredLastLogon\\n(lastLoggedOnUser, needs SYSTEM;\\noff: C.USE_LAST_LOGGED_ON_USER)", color="{EDGE_COLOR["CredLastLogon"]}", style=bold];',
        f'    lad_host -> lad_user [label="CredAccountList\\n(userAccountList only, needs SYSTEM)", color="{EDGE_COLOR["CredAccountList"]}", style=dashed];',
        '    lad_pu [label="Protected Users member:\\nno credential edge", shape=note];',
        '    lad_user -> lad_group [label="MemberOf", color="gray40", style=dashed];',
        '    lad_group -> lad_comp [label="AdminTo / ACE", color="red3"];',
        '    lad_comp -> lad_dom [label="DCFor", color="gold3", style=dashed];',
        '    lad_ou [label="OU / Container", shape=folder, style=filled, fillcolor="#e1bee7"];',
        '    lad_ou -> lad_user [label="Contains (cost 0)", color="gray55", style=dashed];',
        '    lad_group -> lad_ou [label="Enroll / GetChanges / ...\\n(not traversable)", color="gray70", style=dotted];',
        f'    lad_x [label="magenta = assume-breach path\\norange = path from INTERNET", shape=note];',
        "  }", "}"]

    with open(L.OUTPUT_PATH, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")

    text = "\n".join(report)
    print("\n" + text)
    if L.ANALYSIS_TXT_PATH:
        with open(L.ANALYSIS_TXT_PATH, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    if L.BH_QUERIES_PATH:
        with open(L.BH_QUERIES_PATH, "w", encoding="utf-8") as f:
            f.write(bloodhound_queries(M) + "\n")
    print(f"\nDrawn: {len(drawn_net)} network nodes, {len(ad_drawn)} AD nodes, "
          f"{len(ad_edges)} AD edges, {len(cross_drawn)} cross-layer edges, "
          f"{len(pe_drawn)} local privilege escalation node(s)")
    print(f"Output: {L.OUTPUT_PATH}")


if __name__ == "__main__":
    main()
