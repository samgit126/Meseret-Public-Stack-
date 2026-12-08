#!/usr/bin/env python3
"""
Meseret / Public Stack: classification and scoring.

Reads capture records, fills in who owns each third party host, and computes the two
published scores. Capture records what happened; this file is where the judgement lives,
so it can be argued with and re-run without re-scanning anything.

Usage:
  python3 scanner/classify.py
  python3 scanner/classify.py --scans data/scans.jsonl other/scans.jsonl
  python3 scanner/classify.py --refresh-upstream      # update library release dates
  python3 scanner/classify.py --home-country ET

Outputs:
  data/scores.json          both scores per institution per vantage, with components
  data/scores.csv           flat export
  data/third_parties.csv    every third party host seen, with owner and category
  data/unknown_hosts.txt    hosts owners.json does not cover yet
"""
import argparse, collections, csv, datetime, json, os, re, socket, subprocess, sys, urllib.request

METHOD_VERSION = "0.1"

# Weights. Declared here, published in METHOD.md, versioned with method_version, and
# never changed without bumping it. Each component is normalised to 0..1 first.
W_DEPENDENCY = {
    "foreign_blocking_share":          0.30,
    "distinct_foreign_owners":         0.20,
    "origin_outside_home_country":     0.20,
    "third_party_on_auth_surface":     0.20,
    "ai_api_present":                  0.10,
}
W_CONTINUITY = {
    "ct_issued_but_unresolved":        0.25,
    "tls_expired_or_expiring":         0.20,
    "unmaintained_components":         0.20,
    "broken_references":               0.20,
    "max_years_since_upstream":        0.15,
}
UNMAINTAINED_YEARS = 5.0      # a component with no upstream release in this long
NPM = {"jquery": "jquery", "bootstrap": "bootstrap", "react": "react", "vue": "vue",
       "angular": "angular", "moment": "moment", "lodash": "lodash",
       "chart.js": "chart.js", "swiper": "swiper", "slick": "slick-carousel",
       "d3": "d3", "owl.carousel": "owl.carousel",
       "fontawesome": "@fortawesome/fontawesome-free"}

# ---------------------------------------------------------------- host country
def host_country(host, cache):
    """Country of an unclassified host, measured rather than guessed.

    Resolves the host and reads the origin country from Team Cymru's DNS lookup, the same
    source the capture uses for origins. Cached in the repository so a re-run is
    reproducible and does not repeat the lookups.
    """
    if host in cache:
        return cache[host]
    out = None
    try:
        ip = host if re.match(r"^\d+\.\d+\.\d+\.\d+$", host) else socket.gethostbyname(host)
        rev = ".".join(reversed(ip.split(".")))
        r = subprocess.run(["dig", "+short", "+time=4", "+tries=2", "TXT",
                            f"{rev}.origin.asn.cymru.com"],
                           capture_output=True, text=True, timeout=14).stdout
        for line in r.strip().splitlines():
            f = [x.strip() for x in line.strip().strip('"').split("|")]
            if len(f) >= 3 and f[2]:
                out = {"ip": ip, "asn": f[0].split()[0], "country": f[2]}
                break
    except Exception:
        out = None
    cache[host] = out
    return out

def load_owners(path):
    d = json.load(open(path, encoding="utf-8"))
    exact = {r["match"]: r for r in d["rules"] if "match" in r}
    suffix = sorted([r for r in d["rules"] if "suffix" in r],
                    key=lambda r: -len(r["suffix"]))
    return exact, suffix

def owner_of(host, exact, suffix):
    h = (host or "").lower()
    if h in exact:
        return exact[h]
    for r in suffix:                       # longest suffix first
        if h == r["suffix"] or h.endswith("." + r["suffix"]):
            return r
    return None

# ---------------------------------------------------------------- upstream dates
def upstream_table(path, refresh):
    tbl = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else {
        "note": "Last upstream release date per library version, from the npm registry. "
                "Used as a PROXY for maintenance, never as a maintainer count.",
        "fetched": None, "versions": {}}
    if not refresh:
        return tbl
    for lib, pkg in NPM.items():
        try:
            with urllib.request.urlopen(
                    urllib.request.Request(f"https://registry.npmjs.org/{pkg}",
                                           headers={"Accept": "application/json"}),
                    timeout=25) as r:
                meta = json.load(r)
            times = {v: t[:10] for v, t in (meta.get("time") or {}).items()
                     if re.match(r"^\d+\.\d+\.\d+$", v)}
            tbl["versions"][lib] = times
            latest = (meta.get("dist-tags") or {}).get("latest")
            tbl.setdefault("latest", {})[lib] = latest
            print(f"  {lib:<14} {len(times)} versions, latest {latest}")
        except Exception as e:
            print(f"  {lib:<14} failed: {type(e).__name__}", file=sys.stderr)
    tbl["fetched"] = datetime.date.today().isoformat()
    json.dump(tbl, open(path, "w", encoding="utf-8"), indent=2)
    return tbl

def years_since(lib, version, tbl):
    """Years since this exact version was released upstream. None when unknown."""
    v = (tbl.get("versions") or {}).get(lib, {})
    d = v.get(version)
    if not d and version:                       # x.y -> first matching x.y.z
        pre = [k for k in v if k.startswith(version + ".")]
        d = v[sorted(pre)[0]] if pre else None
    if not d:
        return None
    rel = datetime.date.fromisoformat(d)
    return round((datetime.date.today() - rel).days / 365.25, 1)

# ---------------------------------------------------------------- scoring
def clamp(x):
    return max(0.0, min(1.0, x))

def score(components, weights):
    used = {k: v for k, v in components.items() if v is not None}
    if not used:
        return None, 0.0
    wsum = sum(weights[k] for k in used)
    val = sum(weights[k] * clamp(used[k]) for k in used) / wsum
    return round(val, 3), round(wsum, 2)      # coverage: how much weight was measurable

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scans", nargs="+", default=["data/scans.jsonl"])
    ap.add_argument("--registry", default="institutions.json")
    ap.add_argument("--owners", default="data/owners.json")
    ap.add_argument("--upstream", default="data/library_upstream.json")
    ap.add_argument("--home-country", default="ET")
    ap.add_argument("--refresh-upstream", action="store_true")
    ap.add_argument("--outdir", default="data")
    args = ap.parse_args()

    exact, suffix = load_owners(args.owners)
    if args.refresh_upstream:
        print("refreshing library release dates from the npm registry")
    up = upstream_table(args.upstream, args.refresh_upstream)
    insts = {i["id"]: i for i in json.load(open(args.registry, encoding="utf-8"))}

    # newest record per (url, vantage): a scan is a time series, a score is a snapshot
    newest = {}
    total = 0
    for p in args.scans:
        if not os.path.exists(p):
            print(f"  missing: {p}", file=sys.stderr)
            continue
        for line in open(p, encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            total += 1
            k = (r.get("url"), r.get("vantage"))
            if k not in newest or r.get("fetched_at", "") > newest[k].get("fetched_at", ""):
                newest[k] = r
    print(f"read {total} records, {len(newest)} unique url+vantage")

    unknown = collections.Counter()
    cpath = os.path.join(args.outdir, "host_country_cache.json")
    country_cache = json.load(open(cpath, encoding="utf-8")) if os.path.exists(cpath) else {}
    tp_rows, by = [], collections.defaultdict(list)
    for (url, vantage), r in newest.items():
        for t in r.get("third_party_requests", []):
            rule = owner_of(t["host"], exact, suffix)
            if rule:
                t["owner"] = rule["owner"]
                t["owner_country"] = rule["owner_country"]
                t["category"] = rule["category"]
                t["alternative"] = rule.get("alternative")
            else:
                unknown[t["host"]] += 1
                m = host_country(t["host"], country_cache)
                if m:
                    t["owner_country"] = m["country"]
                    t["category"] = "unclassified"
                    t["owner_country_source"] = f"measured, AS{m['asn']}"
            tp_rows.append({"institution_id": r["institution_id"], "vantage": vantage,
                            "surface_kind": r.get("surface_kind"), "url": url,
                            "host": t["host"], "owner": t.get("owner") or "",
                            "owner_country": t.get("owner_country") or "",
                            "category": t.get("category") or "", "requests": t["requests"],
                            "blocking": t["blocking"], "broken": t.get("broken", False),
                            "on_authenticated_surface": t.get("on_authenticated_surface", False)})
        by[(r["institution_id"], vantage)].append(r)

    results = []
    for (iid, vantage), recs in sorted(by.items()):
        inst = insts.get(iid, {"name": iid, "city": None, "region": None})
        foreign_blocking = home_blocking = 0
        owners_foreign, auth_hosts, ai = set(), set(), False
        unresolved = broken = 0
        tls_bad = tls_seen = 0
        stale, max_years = 0, None
        for r in recs:
            if r.get("ct_issued_but_unresolved"):
                unresolved += 1
            broken += len(r.get("broken_references") or [])
            t = r.get("tls") or {}
            if t.get("reachable"):
                tls_seen += 1
                d = t.get("days_to_expiry")
                if t.get("valid_chain") is False or (d is not None and d < 30):
                    tls_bad += 1
            home_blocking += r.get("first_party_requests", 0)
            for tp in r.get("third_party_requests", []):
                if tp.get("blocking"):
                    if (tp.get("owner_country") or "").upper() == args.home_country:
                        home_blocking += tp["requests"]
                    else:
                        foreign_blocking += tp["requests"]
                if (tp.get("owner_country") or "ZZ").upper() != args.home_country:
                    owners_foreign.add(tp.get("owner") or tp["host"])
                if tp.get("category") == "ai_api":
                    ai = True
                if tp.get("on_authenticated_surface"):
                    auth_hosts.add(tp["host"])
            for lib in r.get("libraries", []):
                y = years_since(lib["name"], lib.get("version"), up)
                if y is None:
                    continue
                max_years = y if max_years is None else max(max_years, y)
                if y > UNMAINTAINED_YEARS:
                    stale += 1
        origins = [(r.get("origin") or {}).get("country") for r in recs
                   if (r.get("origin") or {}).get("country")]
        outside = (sum(1 for c in origins if c.upper() != args.home_country) / len(origins)
                   if origins else None)
        blocking_total = foreign_blocking + home_blocking

        dep = {"foreign_blocking_share": (foreign_blocking / blocking_total) if blocking_total else None,
               "distinct_foreign_owners": len(owners_foreign) / 8,
               "origin_outside_home_country": outside,
               "third_party_on_auth_surface": len(auth_hosts) / 5,
               "ai_api_present": 1.0 if ai else 0.0}
        con = {"ct_issued_but_unresolved": unresolved / 3,
               "tls_expired_or_expiring": (tls_bad / tls_seen) if tls_seen else None,
               "unmaintained_components": stale / 5,
               "broken_references": broken / 3,
               "max_years_since_upstream": (max_years / 10) if max_years is not None else None}
        ds, dcov = score(dep, W_DEPENDENCY)
        cs, ccov = score(con, W_CONTINUITY)
        results.append({
            "institution_id": iid, "institution_name": inst.get("name"),
            "city": inst.get("city"), "region": inst.get("region"),
            "vantage": vantage, "surfaces_scored": len(recs),
            "method_version": METHOD_VERSION, "home_country": args.home_country,
            "external_dependency": {"score": ds, "weight_coverage": dcov, "components": {
                "foreign_blocking_requests": foreign_blocking,
                "home_blocking_requests": home_blocking,
                "distinct_foreign_owners": sorted(owners_foreign),
                "origin_outside_home_country_share": outside,
                "third_party_hosts_on_authenticated_surfaces": sorted(auth_hosts),
                "ai_api_present": ai}},
            "continuity_risk": {"score": cs, "weight_coverage": ccov, "components": {
                "ct_issued_but_unresolved": unresolved,
                "tls_expired_or_expiring_30d": tls_bad, "tls_surfaces_checked": tls_seen,
                "unmaintained_components": stale,
                "max_years_since_upstream_release": max_years,
                "broken_references": broken}}})

    os.makedirs(args.outdir, exist_ok=True)
    json.dump({"method_version": METHOD_VERSION, "generated": datetime.date.today().isoformat(),
               "weights": {"external_dependency": W_DEPENDENCY, "continuity_risk": W_CONTINUITY},
               "unmaintained_threshold_years": UNMAINTAINED_YEARS,
               "home_country": args.home_country, "institutions": results},
              open(f"{args.outdir}/scores.json", "w", encoding="utf-8"),
              indent=2, ensure_ascii=False)

    with open(f"{args.outdir}/scores.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["institution_id", "institution_name", "city", "region", "vantage",
                    "surfaces_scored", "external_dependency", "dep_weight_coverage",
                    "continuity_risk", "con_weight_coverage", "distinct_foreign_owners",
                    "ai_api_present", "ct_issued_but_unresolved", "unmaintained_components"])
        for r in results:
            d, c = r["external_dependency"], r["continuity_risk"]
            w.writerow([r["institution_id"], r["institution_name"], r["city"], r["region"],
                        r["vantage"], r["surfaces_scored"], d["score"], d["weight_coverage"],
                        c["score"], c["weight_coverage"],
                        len(d["components"]["distinct_foreign_owners"]),
                        d["components"]["ai_api_present"],
                        c["components"]["ct_issued_but_unresolved"],
                        c["components"]["unmaintained_components"]])

    with open(f"{args.outdir}/third_parties.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(tp_rows[0].keys()) if tp_rows else ["host"])
        w.writeheader()
        w.writerows(tp_rows)

    json.dump(country_cache, open(cpath, "w", encoding="utf-8"), indent=2, sort_keys=True)
    with open(f"{args.outdir}/unknown_hosts.txt", "w", encoding="utf-8") as f:
        f.write("# hosts with no owners.json rule. country is measured where possible,\n"
                "# but owner and category still need a human judgement.\n")
        for h, n in unknown.most_common():
            m = country_cache.get(h) or {}
            f.write(f"{n}\t{h}\t{m.get('country') or '?'}\tAS{m.get('asn') or '?'}\n")

    scored = [r for r in results if r["external_dependency"]["score"] is not None]
    print(f"scored {len(results)} institution+vantage pairs")
    print(f"unknown hosts needing an owners.json rule: {len(unknown)}")
    if unknown:
        print("  top: " + ", ".join(h for h, _ in unknown.most_common(8)))
    if scored:
        top = sorted(scored, key=lambda r: -(r["external_dependency"]["score"] or 0))[:8]
        print("\nhighest external dependency:")
        for r in top:
            print(f"  {r['external_dependency']['score']:.3f}  {r['institution_name']} "
                  f"({r['vantage']}, {r['surfaces_scored']} surfaces)")

if __name__ == "__main__":
    main()
