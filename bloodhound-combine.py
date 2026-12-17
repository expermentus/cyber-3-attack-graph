"""
Attach BloodHound (SharpHound) identity data to the combined Qualys asset file.

Works on real data and on the output of mocking-data/mocking-data-bloodhound.py;
nothing in here is mock-specific.

Inputs
  INPUT_PATH      combined per-asset JSON (output of json-sorting / mocking)
  ASSETS_PATH     raw Qualys asset export. Optional fallback for fqdn, dnsName,
                  domainRole and lastLoggedOnUser, which the combiner drops.
                  Values already on the combined record win.
  BLOODHOUND_DIR  SharpHound JSON files (*_computers.json, *_users.json,
                  *_groups.json, *_domains.json). Several dumps / domains are fine.

Asset -> BloodHound computer (one rule):
  fqdn == computer Properties.name
  There is no match on a short name (netbios / dnsName) plus a domain: it can pick the wrong
  computer (duplicate names across domains, lastLoggedOnUser from another domain) and
  therefore misrepresents the asset. An asset without a matching fqdn is not linked.

Qualys accounts are not linked at all for now: userAccountList lists local accounts and
lastLoggedOnUser is not fresh, so "accounts" is always []. The rules below are kept for
when a list of AD users per asset is added.
Qualys account -> BloodHound user
  Qualys reports the account name only, i.e. BloodHound Properties.samaccountname.
  The domain is taken from the account itself ("DOMAIN\\user", "user@domain"),
  else from the matched computer. Well-known local account names (Administrator,
  Guest, DefaultAccount, ...) on a host that is NOT a domain controller are local
  SAM accounts with their own SID, so they are reported as "local" and not linked
  to the domain account of the same name. On a DC there is no local SAM, so they
  are matched.

Output: the input list unchanged, each asset with an added "identity" block:
  {
    "domain", "fqdn", "domainRole", "lastLoggedOnUser",
    "computer":   {objectId, name, samaccountname, isDC, os, enabled, haslaps,
                   unconstrainedDelegation, matchedBy}   or None
    "accounts":   (empty for now) [{qualysName, source, status, objectId, name, enabled,
                    admincount, hasspn, dontreqpreauth, privileged,
                    groups, isLocalAdmin}]
    "localAdmins":[{objectId, name, type, via}]   users with admin rights on the host
    "sessions":   [{objectId, name, source}]
  }
  status: "matched" | "local" (built-in local account) | "unmatched"
"""

import copy
import glob
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
INPUT_PATH = ROOT / "json-files" / "api-combined-network-assessment-mocked-domain.json"
ASSETS_PATH = ROOT / "json-files" / "api-assets.json"      # set to None to skip
BLOODHOUND_DIR = ROOT / "bloodhound"
OUTPUT_PATH = ROOT / "json-files" / "api-combined-with-bloodhound.json"

# Names that exist by default / are the usual admin names. Never compared with domain users.
DEFAULT_ACCOUNT_NAMES = {
    "administrator", "guest", "defaultaccount", "wdagutilityaccount",
    "defaultuser0", "defaultuser1", "admin", "root", "krbtgt", "system", "localadmin",
    "localadministrator", "superuser", "sysadmin", "support", "helpdesk", "user",
    # Administrator in other Windows languages
    "administrateur", "administrador", "administratör", "administrator", "administratør",
    "beheerder", "järjestelmänvalvoja", "rendszergazda", "администратор", "管理员", "管理員",
    "システム管理者", "관리자",
}


def is_default_account(name):
    """Default or common admin account name (also admin1, svc_admin, Administrator2, ...);
    support_388945a0 style names are the Windows Remote Assistance / vendor accounts."""
    n = low(name)
    if n in DEFAULT_ACCOUNT_NAMES:
        return True
    return bool(re.fullmatch(r"(admin|administrator|root)[\W_]*\d*|(local|domain|sys)[_.-]?admin\w*"
                             r"|support_[0-9a-f]{8}", n))


NON_DOMAIN_PREFIXES = {"azuread", "workgroup", "nt authority", "builtin", "."}

# RIDs / well-known SIDs whose (transitive) members are considered privileged.
PRIVILEGED_RIDS = {"512", "516", "518", "519", "520", "544", "548", "549", "551"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def low(v):
    return (v or "").strip().lower()


def as_list(v):
    if v is None or v == "":
        return []
    return v if isinstance(v, list) else [v]


def rid(sid):
    return str(sid).rsplit("-", 1)[-1]


def load_bh(kind):
    out = []
    for path in sorted(glob.glob(str(BLOODHOUND_DIR / f"*_{kind}.json"))):
        with open(path, encoding="utf-8-sig") as f:
            out.extend(json.load(f).get("data") or [])
    return out


def split_account(raw):
    """'DOM\\user' -> ('dom', 'user'); 'user@dom.local' -> ('dom.local', 'user'); 'user' -> (None, 'user')."""
    raw = (raw or "").strip()
    if "\\" in raw:
        dom, user = raw.split("\\", 1)
        return low(dom), user
    if "@" in raw:
        user, dom = raw.rsplit("@", 1)
        return low(dom), user
    return None, raw


# ---------------------------------------------------------------------------
# BloodHound index
# ---------------------------------------------------------------------------

class BloodHound:
    def __init__(self):
        self.computers = load_bh("computers")
        self.users = load_bh("users")
        self.groups = load_bh("groups")
        self.domains = load_bh("domains")

        self.by_sid = {}
        for kind, objs in (("Computer", self.computers), ("User", self.users), ("Group", self.groups)):
            for o in objs:
                self.by_sid[o["ObjectIdentifier"]] = (kind, o)

        # domain aliases: FQDN and NetBIOS name -> FQDN (upper)
        self.domain_alias = {}
        for d in self.domains:
            fq = d["Properties"]["name"].upper()
            self.domain_alias[fq.lower()] = fq
            if d["Properties"].get("netbios"):
                self.domain_alias[d["Properties"]["netbios"].lower()] = fq
        for o in self.computers + self.users:            # domains seen without a domains.json
            fq = o["Properties"]["domain"].upper()
            self.domain_alias.setdefault(fq.lower(), fq)
            self.domain_alias.setdefault(fq.split(".")[0].lower(), fq)

        self.comp_by_fqdn = {low(c["Properties"]["name"]): c for c in self.computers}

        self.user_by_dom_sam = {}
        self.user_by_sam = {}
        for u in self.users:
            sam = low(u["Properties"].get("samaccountname"))
            self.user_by_dom_sam[(u["Properties"]["domain"].upper(), sam)] = u
            self.user_by_sam.setdefault(sam, []).append(u)

        # reverse membership: member SID -> [group SID]
        self.member_of = {}
        for g in self.groups:
            for m in g.get("Members") or []:
                self.member_of.setdefault(m["ObjectIdentifier"], []).append(g["ObjectIdentifier"])

    def resolve_domain(self, text):
        return self.domain_alias.get(low(text)) if text else None

    def name_of(self, sid):
        hit = self.by_sid.get(sid)
        return hit[1]["Properties"].get("name") if hit else None

    def groups_of(self, sid):
        """Transitive group SIDs of a principal."""
        seen, stack = set(), [sid]
        while stack:
            for g in self.member_of.get(stack.pop(), []):
                if g not in seen:
                    seen.add(g)
                    stack.append(g)
        return seen

    def expand(self, sid, via=None, seen=None):
        """Members of a group, recursively -> [(sid, type, via)]; non-groups return themselves."""
        seen = seen if seen is not None else set()
        if sid in seen:
            return []
        seen.add(sid)
        hit = self.by_sid.get(sid)
        if not hit or hit[0] != "Group":
            return [(sid, hit[0] if hit else "Unknown", via)]
        out = []
        for m in hit[1].get("Members") or []:
            out += self.expand(m["ObjectIdentifier"], via or hit[1]["Properties"]["name"], seen)
        return out

    def match_computer(self, fqdn):
        if fqdn and low(fqdn) in self.comp_by_fqdn:
            return self.comp_by_fqdn[low(fqdn)], "fqdn"
        return None, None


# ---------------------------------------------------------------------------
# Per-asset identity
# ---------------------------------------------------------------------------

def qualys_fields(asset, raw):
    """fqdn / dnsName / domainRole / lastLoggedOnUser, combined record first, raw export second."""
    out = {}
    for k in ("fqdn", "dnsName", "domainRole", "lastLoggedOnUser", "netbiosName"):
        v = asset.get(k)
        if v in (None, "") and raw:
            v = raw.get(k)
        out[k] = v or None
    return out


def asset_domain(bh, q):
    """Domain FQDN (upper) from the fqdn suffix."""
    fqdn = low(q["fqdn"])
    if "." in fqdn:
        d = bh.resolve_domain(fqdn.split(".", 1)[1])
        if d:
            return d
    return None


def local_admins(bh, comp):
    out, seen = [], set()
    for lg in comp.get("LocalGroups") or []:
        if not str(lg.get("ObjectIdentifier", "")).endswith("-544"):
            continue
        for m in lg.get("Results") or []:
            for sid, kind, via in bh.expand(m["ObjectIdentifier"]):
                if sid not in seen:
                    seen.add(sid)
                    out.append({"objectId": sid, "name": bh.name_of(sid), "type": kind,
                                "via": via or "direct"})
    return out


def sessions(bh, comp):
    out, seen = [], set()
    for key in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
        for s in (comp.get(key) or {}).get("Results") or []:
            sid = s.get("UserSID")
            if sid and (sid, key) not in seen:
                seen.add((sid, key))
                out.append({"objectId": sid, "name": bh.name_of(sid), "source": key})
    return out


def account_entry(bh, qualys_name, source, domain, is_dc, admin_sids):
    dom_txt, sam = split_account(qualys_name)
    entry = {"qualysName": qualys_name, "source": source, "status": "unmatched",
             "objectId": None, "name": None}

    explicit_dom = None
    if dom_txt:
        if dom_txt in NON_DOMAIN_PREFIXES:
            entry["status"] = "local"
            return entry
        explicit_dom = bh.resolve_domain(dom_txt)
        if explicit_dom is None:
            return entry                       # domain BloodHound does not know
    if is_default_account(sam):
        entry["status"] = "local"
        return entry

    look_dom = explicit_dom or domain
    u = bh.user_by_dom_sam.get((look_dom, low(sam))) if look_dom else None
    if u is None and not look_dom:
        cands = bh.user_by_sam.get(low(sam), [])
        u = cands[0] if len(cands) == 1 else None
    if u is None:
        return entry

    sid = u["ObjectIdentifier"]
    p = u["Properties"]
    grp = bh.groups_of(sid)
    entry.update({
        "status": "matched",
        "objectId": sid,
        "name": p.get("name"),
        "enabled": p.get("enabled"),
        "admincount": p.get("admincount"),
        "hasspn": p.get("hasspn"),
        "dontreqpreauth": p.get("dontreqpreauth"),
        "unconstrainedDelegation": p.get("unconstraineddelegation"),
        "privileged": bool(p.get("admincount")) or any(rid(g) in PRIVILEGED_RIDS for g in grp),
        "groups": sorted(filter(None, (bh.name_of(g) for g in grp))),
        "isLocalAdmin": sid in admin_sids,
    })
    return entry


def build_identity(bh, asset, raw):
    q = qualys_fields(asset, raw)
    domain = asset_domain(bh, q)
    comp, how = bh.match_computer(q["fqdn"])
    if comp and not domain:
        domain = comp["Properties"]["domain"].upper()

    admins = local_admins(bh, comp) if comp else []
    admin_sids = {a["objectId"] for a in admins}
    is_dc = bool(comp and comp.get("IsDC")) or "domain controller" in low(q["domainRole"])

    # Qualys userAccountList and lastLoggedOnUser are NOT used: they are local accounts / a
    # stale last logon, not AD users. "accounts" stays empty until a source of AD users per
    # asset exists (see account_entry, kept for that).
    accounts = []

    p = comp["Properties"] if comp else {}
    return {
        "domain": domain,
        "fqdn": q["fqdn"],
        "domainRole": q["domainRole"],
        "computer": {
            "objectId": comp["ObjectIdentifier"],
            "name": p.get("name"),
            "samaccountname": p.get("samaccountname"),
            "isDC": comp.get("IsDC"),
            "os": p.get("operatingsystem"),
            "enabled": p.get("enabled"),
            "haslaps": p.get("haslaps"),
            "unconstrainedDelegation": p.get("unconstraineddelegation"),
            "matchedBy": how,
        } if comp else None,
        "accounts": accounts,
        "localAdmins": admins,
        "sessions": sessions(bh, comp) if comp else [],
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    with open(INPUT_PATH, encoding="utf-8") as f:
        assets = json.load(f)

    raw_by_id = {}
    if ASSETS_PATH and Path(ASSETS_PATH).exists():
        with open(ASSETS_PATH, encoding="utf-8") as f:
            raw_by_id = {str(r.get("assetId")): r for r in json.load(f)}

    bh = BloodHound()
    print(f"BloodHound: {len(bh.computers)} computers, {len(bh.users)} users, "
          f"{len(bh.groups)} groups, domains {sorted(set(bh.domain_alias.values()))}")

    stats = Counter()
    out = []
    for asset in assets:
        asset = copy.deepcopy(asset)
        ident = build_identity(bh, asset, raw_by_id.get(str(asset.get("id"))))
        asset["identity"] = ident
        out.append(asset)

        stats["assets"] += 1
        if ident["computer"]:
            stats[f"computer matched ({ident['computer']['matchedBy']})"] += 1
        for a in ident["accounts"]:
            stats[f"accounts {a['status']}"] += 1
        if ident["computer"] or any(a["status"] == "matched" for a in ident["accounts"]):
            matched = [a["qualysName"] for a in ident["accounts"] if a["status"] == "matched"]
            print(f"  {asset.get('id')} {asset.get('ip'):<15} "
                  f"{(ident['computer'] or {}).get('name')} accounts={matched} "
                  f"admins={len(ident['localAdmins'])} sessions={len(ident['sessions'])}")

    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)

    for k, v in sorted(stats.items()):
        print(f"{k:<40} {v}")
    print(f"Written to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
