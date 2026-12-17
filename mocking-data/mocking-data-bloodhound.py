"""
Mock the Qualys <-> BloodHound identity link for attack-graph research.

Why this exists
  The Qualys export and the BloodHound (SharpHound) collection come from
  environments that are not joined in the test data: none of the Qualys hosts
  is a member of the BloodHound domain, so bloodhound-combine.py has nothing to
  match on.

What it does
  For every asset id in MOCK_HOSTS it overwrites the Qualys-native identity
  fields with what a Qualys agent on a domain-joined Windows host would report:
      fqdn              "highgarden.sevenkingdoms.local"
      dnsName           "highgarden"
      netbiosName       "HIGHGARDEN"
      domainRole        "Member Workstation" / "Primary Domain Controller"
      lastLoggedOnUser  "SEVENKINGDOMS\\tywin.lannister"
      users             [{"name": "<samaccountname>"}, ...]   (added to any existing list)
  and adds  "mockedIdentity": {"computer": ..., "fields": [...]}  so mocked
  records can always be told apart from real data.

  Users are taken from the BloodHound data where possible ("auto"): users with a
  privileged session on the computer and users that are direct members of its
  local Administrators group. EXTRA_USERS adds named users on top. Built-in
  local accounts (Administrator, DefaultAccount, ...) are added for member
  hosts so the correlator's "local account != domain account" rule is exercised.

The mocked hosts are chosen from the hosts drawn in the clean-style network
graph (api-attack-graph-servers-28-test.dot), so the identity layer attaches to
hosts that are actually in the network attack graph. Nothing else on the asset
(detections, network, ports) is changed. Input and BloodHound files are only read.

Run order:
  python mocking-data/mocking-data-bloodhound.py
  python bloodhound-combine.py
"""

import copy
import glob
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent      # .../mocking-data
ROOT = HERE.parent                          # project root
JSON_DIR = ROOT / "json-files"

INPUT_PATH = JSON_DIR / "api-combined-network-assessment-servers-test-7.json"
OUTPUT_PATH = JSON_DIR / "api-combined-network-assessment-mocked-domain.json"
BLOODHOUND_DIR = ROOT / "bloodhound"

# Qualys asset id -> how it joins the domain.
#   computer          BloodHound computer Properties.name (FQDN) it becomes, or None for a
#                     domain member that is not in the BloodHound collection (it gets an fqdn
#                     in DOMAIN and domain user accounts, but no AD computer object)
#   domainRole        Qualys domainRole string
#   lastLoggedOnUser  samaccountname, or "auto" (first privileged session user)
#   auto_users        derive users from BloodHound sessions / local admins
#   extra_users       samaccountnames added on top
#   local_builtins    local accounts a Qualys agent would list on this host
#
# Scenario (all hosts are drawn in the clean network graph). Users are spread over several
# segments so attack paths cross between the layers more than once:
#   430834525  192.168.253.151  Comp 5, entry      member, tywin (local admin on HIGHGARDEN)
#   504336118  192.168.1.67     Comp 4             HIGHGARDEN; tyron logged on
#   457075255  192.168.252.50   Comp 5             KINGSLANDING (DC)
#   448604279  10.1.0.4         Subnet 1, HV       CASTERLYROCK (Linux joined via SSSD/realmd)
#   466045130  192.168.1.212    Comp 5, entry      member, bloodhound-srv (no AD path)
#   457162206  192.168.73.17    Comp 6, entry      member, secrethound-srv (no AD path)
#   413604021  192.168.0.30     Comp 3             member, maester.pycelle (AD path, host not reachable)
# Intended cheapest path to the high-value host 10.1.0.4 (4 layer crossings):
#   INTERNET -> .253.151 -> tywin -> AdminTo HIGHGARDEN -> host .1.67 -> tyron -> Small Council
#   chain -> domain -> CASTERLYROCK -> host 10.1.0.4
DOMAIN = "SEVENKINGDOMS.LOCAL"
MEMBER_BUILTINS = ["Administrator", "DefaultAccount", "WDAGUtilityAccount", "Guest"]
MOCK_HOSTS = {
    457075255: {
        "computer": "KINGSLANDING.SEVENKINGDOMS.LOCAL",
        "domainRole": "Primary Domain Controller",
        "lastLoggedOnUser": "cersei.lannister",
        "auto_users": False,          # DC "local" admins = whole domain admin set
        "extra_users": ["Administrator", "cersei.lannister", "robert.baratheon"],
        "local_builtins": [],         # a DC has no local SAM accounts
    },
    504336118: {
        "computer": "HIGHGARDEN.SEVENKINGDOMS.LOCAL",
        "domainRole": "Member Workstation",
        "lastLoggedOnUser": "tyron.lannister",
        "auto_users": True,           # tywin (session + local admin), jaime (local admin)
        "extra_users": ["tyron.lannister"],
        "local_builtins": MEMBER_BUILTINS,
    },
    448604279: {
        "computer": "CASTERLYROCK.SEVENKINGDOMS.LOCAL",
        "domainRole": "Member Server",
        "lastLoggedOnUser": "joffrey.baratheon",
        "auto_users": True,           # no local groups collected -> extra_users only
        "extra_users": ["joffrey.baratheon"],
        "local_builtins": [],
    },
    430834525: {
        "computer": None,
        "domainRole": "Member Workstation",
        "lastLoggedOnUser": "tywin.lannister",
        "auto_users": False,
        "extra_users": ["tywin.lannister"],
        "local_builtins": MEMBER_BUILTINS,
    },
    466045130: {
        "computer": None,
        "domainRole": "Member Workstation",
        "lastLoggedOnUser": "bloodhound-srv",
        "auto_users": False,
        "extra_users": ["bloodhound-srv"],
        "local_builtins": MEMBER_BUILTINS,
    },
    457162206: {
        "computer": None,
        "domainRole": "Member Workstation",
        "lastLoggedOnUser": "secrethound-srv",
        "auto_users": False,
        "extra_users": ["secrethound-srv"],
        "local_builtins": [],
    },
    413604021: {
        "computer": None,
        "domainRole": "Member Workstation",
        "lastLoggedOnUser": "maester.pycelle",
        "auto_users": False,
        "extra_users": ["maester.pycelle"],
        "local_builtins": MEMBER_BUILTINS,
    },
}


# ---------------------------------------------------------------------------
# BloodHound loading
# ---------------------------------------------------------------------------

def load_bh(kind):
    """All objects of one type (computers, users, domains, ...) from every dump in BLOODHOUND_DIR."""
    out = []
    for path in sorted(glob.glob(str(BLOODHOUND_DIR / f"*_{kind}.json"))):
        with open(path, encoding="utf-8-sig") as f:
            out.extend(json.load(f).get("data") or [])
    return out


def auto_users(computer, users_by_sid):
    """samaccountnames of privileged-session users and direct local-admin users."""
    names = []
    for s in (computer.get("PrivilegedSessions") or {}).get("Results") or []:
        u = users_by_sid.get(s.get("UserSID"))
        if u:
            names.append(u["Properties"]["samaccountname"])
    for lg in computer.get("LocalGroups") or []:
        if not str(lg.get("ObjectIdentifier", "")).endswith("-544"):
            continue
        for m in lg.get("Results") or []:
            u = users_by_sid.get(m.get("ObjectIdentifier")) if m.get("ObjectType") == "User" else None
            if u:
                names.append(u["Properties"]["samaccountname"])
    return names


def first_session_user(computer, users_by_sid):
    for key in ("Sessions", "PrivilegedSessions"):
        for s in (computer.get(key) or {}).get("Results") or []:
            u = users_by_sid.get(s.get("UserSID"))
            if u:
                return u["Properties"]["samaccountname"]
    return None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    with open(INPUT_PATH, encoding="utf-8") as f:
        assets = json.load(f)

    computers = {c["Properties"]["name"].upper(): c for c in load_bh("computers")}
    users_by_sid = {u["ObjectIdentifier"]: u for u in load_bh("users")}
    netbios_by_domain = {d["Properties"]["name"].upper(): d["Properties"].get("netbios")
                         for d in load_bh("domains")}

    out, mocked = [], 0
    for asset in assets:
        asset = copy.deepcopy(asset)
        spec = MOCK_HOSTS.get(asset.get("id"))
        if not spec:
            out.append(asset)
            continue

        if spec["computer"]:
            comp = computers.get(spec["computer"].upper())
            if comp is None:
                print(f"[WARN] {spec['computer']} not in BloodHound data, {asset.get('id')} left unchanged")
                out.append(asset)
                continue
            fqdn = comp["Properties"]["name"].lower()
            domain = comp["Properties"]["domain"].upper()
        else:                         # domain member without a BloodHound computer object
            comp = None
            short_name = (asset.get("netbiosName") or asset.get("ip", "host").replace(".", "-")).lower()
            fqdn = f"{short_name}.{DOMAIN.lower()}"
            domain = DOMAIN
        short = fqdn.split(".")[0]
        dom_netbios = netbios_by_domain.get(domain) or domain.split(".")[0]

        names = list(spec["local_builtins"])
        if spec["auto_users"] and comp:
            names += auto_users(comp, users_by_sid)
        names += spec["extra_users"]

        existing = {(u.get("name") or "").lower() for u in asset.get("users") or []}
        users = list(asset.get("users") or [])
        for n in names:
            if n.lower() not in existing:
                existing.add(n.lower())
                users.append({"name": n})

        last = spec["lastLoggedOnUser"]
        if last == "auto":
            last = first_session_user(comp, users_by_sid) if comp else None

        asset["fqdn"] = fqdn
        asset["dnsName"] = short
        asset["netbiosName"] = short.upper()
        asset["domainRole"] = spec["domainRole"]
        asset["lastLoggedOnUser"] = f"{dom_netbios}\\{last}" if last else None
        asset["users"] = users
        asset["mockedIdentity"] = {
            "computer": comp["Properties"]["name"] if comp else None,
            "fields": ["fqdn", "dnsName", "netbiosName", "domainRole", "lastLoggedOnUser", "users"],
        }
        out.append(asset)
        mocked += 1
        print(f"[MOCK] {asset['id']} {asset.get('ip'):<15} -> "
              f"{comp['Properties']['name'] if comp else 'member of ' + domain + ' (no AD object)'} "
              f"users={[u['name'] for u in users]} last={asset['lastLoggedOnUser']}")

    missing = set(MOCK_HOSTS) - {a.get("id") for a in assets}
    if missing:
        print(f"[WARN] asset id(s) not in input: {sorted(missing)}")
    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    print(f"\n{mocked} asset(s) mocked, {len(out)} written to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
