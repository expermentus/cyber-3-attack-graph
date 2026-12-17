#!/usr/bin/env python3
"""EPSS (FIRST.org) for the detections of a combined per-asset JSON.

EPSS = probability that a CVE is exploited in the wild in the next 30 days, one value per
CVE. A detection with several CVEs gets the highest one (worst offender).

Fields written on every detection:
  EPSS          raw EPSS 0..1, or None when the detection has no CVE / FIRST does not know it
  EPSS_CVE      the CVE the value came from
  EPSS_DATE     FIRST model date
  EPSS_SOURCE   "epss" | "none"
  EPSS_P5       5th percentile of the EPSS of ALL CVEs (daily FIRST file), EPSS_P95 the 95th
  EPSS_BOUNDS_DATE  score date of that file
                (the bounds of the likelihood factor, see C.COST_MODEL "risk" in the graph)
The raw value is stored on purpose. The floor for "none" and the threat-intel multiplier are
applied by the graph (combined_graph_servers_28.py C.EPSS_FLOOR / C.EPSS_EASY_EXPLOIT_MULT),
so they can be tuned without fetching again.

Used by json-sorting-10.py, or on its own for any combined JSON:
    python epss.py json-files/api-combined-with-bloodhound.json            (in place)
    python epss.py json-files/in.json json-files/out.json
Scores are cached in json-files/epss-cache.json (refetched when older than a day); without
network access the cache is used as it is.
"""
import csv
import gzip
import io
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone

EPSS_API = "https://api.first.org/data/v1/epss"
EPSS_DAILY_CSV = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"   # all CVEs, today
LOW_PERCENTILE, HIGH_PERCENTILE = 0.05, 0.95    # bounds of the likelihood factor
BATCH = 100                                     # CVEs per request (the API limit)
CACHE_PATH = "json-files/epss-cache.json"       # {"date", "fetched", "scores", "not_in_epss"}
CACHE_MAX_AGE_DAYS = 1                          # refetch when older; None = never
TIMEOUT = 30


def _parse_ts(v):
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _fetch(cves):
    """{CVE: (epss, model date)} for the CVEs FIRST knows (unknown CVEs are absent)."""
    out = {}
    cves = sorted(cves)
    for i in range(0, len(cves), BATCH):
        url = EPSS_API + "?" + urllib.parse.urlencode({"cve": ",".join(cves[i:i + BATCH])})
        with urllib.request.urlopen(url, timeout=TIMEOUT) as r:
            body = json.load(r)
        for row in body.get("data", []):
            try:
                out[row["cve"].upper()] = (float(row["epss"]), row.get("date"))
            except (KeyError, TypeError, ValueError):
                continue
    return out


def load_epss(cves):
    """-> ({CVE: epss} for the given CVEs that FIRST knows, model date or None)."""
    cves = {str(c).upper() for c in cves if c}
    cache = {}
    if os.path.exists(CACHE_PATH):
        with open(CACHE_PATH, encoding="utf-8") as f:
            cache = json.load(f)
    scores = dict(cache.get("scores") or {})
    asked = set(scores) | set(cache.get("not_in_epss") or [])
    fetched = _parse_ts(cache.get("fetched"))
    stale = (CACHE_MAX_AGE_DAYS is not None and fetched is not None
             and datetime.now(timezone.utc) - fetched > timedelta(days=CACHE_MAX_AGE_DAYS))
    todo = cves if (stale or not cache) else cves - asked
    if todo:
        try:
            got = _fetch(todo)
        except (urllib.error.URLError, OSError, ValueError) as e:
            print(f"EPSS: could not reach {EPSS_API} ({e}); using the cache only")
        else:
            dates = [d for _s, d in got.values() if d]
            cache["date"] = max(dates) if dates else cache.get("date")
            cache["fetched"] = datetime.now(timezone.utc).isoformat()
            scores.update({c: s for c, (s, _d) in got.items()})
            cache["scores"] = scores
            cache["not_in_epss"] = sorted((set(cache.get("not_in_epss") or []) | todo) - set(got))
            os.makedirs(os.path.dirname(CACHE_PATH) or ".", exist_ok=True)
            with open(CACHE_PATH, "w", encoding="utf-8") as f:
                json.dump(cache, f, indent=1)
    return {c: scores[c] for c in cves if c in scores}, cache.get("date")


def _quantile(sorted_values, p):
    return sorted_values[min(len(sorted_values) - 1, int(p * len(sorted_values)))]


def load_bounds():
    """-> (P5, P95, score date) of the EPSS of all CVEs in FIRST's daily file, or None.
    Cached in the same cache file (refetched when older than CACHE_MAX_AGE_DAYS); without
    network access the cached bounds are used."""
    cache = {}
    if os.path.exists(CACHE_PATH):
        with open(CACHE_PATH, encoding="utf-8") as f:
            cache = json.load(f)
    b = cache.get("bounds") or {}
    fetched = _parse_ts(b.get("fetched"))
    fresh = (b and fetched is not None and (CACHE_MAX_AGE_DAYS is None or
             datetime.now(timezone.utc) - fetched <= timedelta(days=CACHE_MAX_AGE_DAYS)))
    if not fresh:
        try:
            with urllib.request.urlopen(EPSS_DAILY_CSV, timeout=TIMEOUT * 4) as r:
                text = gzip.decompress(r.read()).decode("utf-8")
            lines = text.splitlines()
            header = lines[0]                                  # "#model_version:...,score_date:..."
            date = header.split("score_date:")[-1].strip() if "score_date:" in header else None
            values = sorted(float(row["epss"]) for row in csv.DictReader(lines[1:]))
            b = {"p5": _quantile(values, LOW_PERCENTILE), "p95": _quantile(values, HIGH_PERCENTILE),
                 "score_date": date, "n_cves": len(values),
                 "fetched": datetime.now(timezone.utc).isoformat()}
            cache["bounds"] = b
            os.makedirs(os.path.dirname(CACHE_PATH) or ".", exist_ok=True)
            with open(CACHE_PATH, "w", encoding="utf-8") as f:
                json.dump(cache, f, indent=1)
        except (urllib.error.URLError, OSError, ValueError, KeyError, IndexError) as e:
            print(f"EPSS: could not read {EPSS_DAILY_CSV} ({e}); "
                  + ("using the cached bounds" if b else "no bounds, the graph uses its defaults"))
    return (b["p5"], b["p95"], b.get("score_date")) if b else None


def epss_of(cves, scores):
    """-> (EPSS, CVE it came from): the highest EPSS of the CVEs, or (None, None)."""
    best = None
    for c in cves or []:
        s = scores.get(str(c).upper())
        if s is not None and (best is None or s > best[0]):
            best = (s, str(c).upper())
    return best if best else (None, None)


def add_epss(assets):
    """Write the EPSS fields on every detection of the assets. -> (Counter, model date)."""
    dets = [d for a in assets for d in (a.get("detections") or []) if isinstance(d, dict)]
    cve_list = lambda d: [c for c in (d.get("CVE") or []) if c]
    scores, date = load_epss({c for d in dets for c in cve_list(d)})
    stats = Counter()
    for d in dets:
        value, from_cve = epss_of(cve_list(d), scores)
        d["EPSS"], d["EPSS_CVE"] = value, from_cve
        d["EPSS_DATE"] = date if value is not None else None
        d["EPSS_SOURCE"] = "epss" if value is not None else "none"
        stats["with EPSS" if value is not None else
              ("no EPSS: CVE not in EPSS" if cve_list(d) else "no EPSS: no CVE")] += 1
    bounds = load_bounds()
    for d in dets:
        d["EPSS_P5"], d["EPSS_P95"], d["EPSS_BOUNDS_DATE"] = bounds if bounds else (None, None, None)
    if bounds:
        print(f"EPSS bounds (all CVEs, {bounds[2]}): P5 {bounds[0]:.5f}, P95 {bounds[1]:.5f}")
    return stats, date


def print_stats(stats, date):
    print(f"EPSS (FIRST.org model date {date}), detections:")
    for k in ("with EPSS", "no EPSS: CVE not in EPSS", "no EPSS: no CVE"):
        print(f"  {k:42s} {stats[k]}")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or len(argv) > 2:
        sys.exit(__doc__)
    src, dst = argv[0], argv[-1]
    with open(src, encoding="utf-8") as f:
        assets = json.load(f)
    stats, date = add_epss(assets)
    print_stats(stats, date)
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(assets, f, indent=2)
    print(f"Output: {dst}")


if __name__ == "__main__":
    main()
