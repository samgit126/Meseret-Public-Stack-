#!/usr/bin/env python3
"""
Build docs/data.json, with the publication policy applied in code.

Two rules, both enforced here rather than left to whoever edits the page:

  1. An institution is named only if it appears in NAMED_INSTITUTIONS, which means
     it has seen its own findings. Everything else keeps its region and loses its
     name. Notify an institution, add its id, rebuild.

  2. A third party host is named only if owners.json has a rule for it, which means a
     human has looked at it and decided what it is. Unreviewed hosts are counted but
     never named, so a suspected injection or a lookalike domain cannot reach the
     dashboard by accident.

Usage:
  python3 docs/build_data.py
  python3 docs/build_data.py --vantage ET/Dessie/EthioTelecom
"""
import argparse, collections, csv, json, os

NAMED_INSTITUTIONS = ["wollo-university"]      # add ids as institutions are notified

def load_owner_hosts(path):
    d = json.load(open(path, encoding="utf-8"))
    exact = {r["match"] for r in d["rules"] if "match" in r}
    suffix = [r["suffix"] for r in d["rules"] if "suffix" in r]
    alt = {}
    for r in d["rules"]:
        k = r.get("match") or r.get("suffix")
        alt[k] = r
    return exact, suffix, alt

def reviewed(host, exact, suffix):
    h = (host or "").lower()
    if h in exact:
        return True
    return any(h == s or h.endswith("." + s) for s in suffix)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vantage", default="ET/Dessie/EthioTelecom")
    ap.add_argument("--scans", nargs="+", default=["data/scans.jsonl"])
    ap.add_argument("--out", default="docs/data.json")
    args = ap.parse_args()

    exact, suffix, rules = load_owner_hosts("data/owners.json")
    scores = json.load(open("data/scores.json", encoding="utf-8"))
    insts = {i["id"]: i for i in json.load(open("institutions.json", encoding="utf-8"))}

    recs = {}
    for p in args.scans:
        for line in open(p, encoding="utf-8"):
            r = json.loads(line)
            if r.get("vantage") != args.vantage:
                continue
            k = r["url"]
            if k not in recs or r["fetched_at"] > recs[k]["fetched_at"]:
                recs[k] = r
    recs = list(recs.values())

    # ---------------- aggregate, every institution, no names needed
    agg = {"vantage": args.vantage, "surfaces": len(recs),
           "institutions": len({r["institution_id"] for r in recs}),
           "http_200": sum(1 for r in recs if r.get("http_status") == 200),
           "unresolved": sum(1 for r in recs if r.get("resolution") in ("nxdomain", "dns_error")),
           "cert_issued_but_gone": sum(1 for r in recs if r.get("ct_issued_but_unresolved")),
           "robots_blocked": sum(1 for r in recs if r.get("skipped") == "robots.txt"),
           "withheld_by_policy": sum(
               1 for i in insts.values() for s in i.get("surfaces", [])
               if not s.get("publish", True) or s.get("kind") == "infrastructure_control")}

    tls_seen = [r for r in recs if (r.get("tls") or {}).get("reachable")]
    agg["tls_checked"] = len(tls_seen)
    agg["tls_invalid_or_expiring"] = sum(
        1 for r in tls_seen
        if r["tls"].get("valid_chain") is False
        or (r["tls"].get("days_to_expiry") is not None and r["tls"]["days_to_expiry"] < 30))

    # ---------------- third parties
    owners = collections.Counter()
    cats = collections.Counter()
    hosts = collections.Counter()
    unreviewed = collections.Counter()
    auth_inst, ai_hosts = set(), set()
    inst_foreign = collections.defaultdict(set)
    for r in recs:
        for t in r.get("third_party_requests", []):
            h = t["host"]
            if not reviewed(h, exact, suffix):
                unreviewed[r["institution_id"]] += 1
                owners["Unreviewed, name withheld"] += 1
                cats["unclassified"] += 1
                continue
            rule = rules.get(h.lower()) or next(
                (rules[s] for s in suffix if h.lower() == s or h.lower().endswith("." + s)), None)
            owners[rule["owner"]] += 1
            cats[rule["category"]] += 1
            hosts[h] += 1
            if rule["owner_country"] != "ET":
                inst_foreign[r["institution_id"]].add(rule["owner"])
            if rule["category"] == "ai_api":
                ai_hosts.add(h)
            if t.get("on_authenticated_surface"):
                auth_inst.add(r["institution_id"])
    agg["third_party_observations"] = sum(owners.values())
    agg["named_hosts"] = len(hosts)
    agg["institutions_with_foreign_third_party"] = len(inst_foreign)
    agg["institutions_with_third_party_on_auth_surface"] = len(auth_inst)
    agg["ai_api_hosts"] = sorted(ai_hosts)
    top_owner = owners.most_common(1)
    agg["largest_owner"] = {"owner": top_owner[0][0], "observations": top_owner[0][1],
                            "share": round(top_owner[0][1] / sum(owners.values()), 3)} if top_owner else None

    # ---------------- hosting: in Ethiopia or not, by surface kind
    by_kind = collections.defaultdict(lambda: {"ET": 0, "abroad": 0})
    for r in recs:
        c = (r.get("origin") or {}).get("country")
        if not c:
            continue
        by_kind[r.get("surface_kind") or "other"]["ET" if c == "ET" else "abroad"] += 1
    hosting = sorted(({"kind": k, **v, "total": v["ET"] + v["abroad"]}
                      for k, v in by_kind.items()), key=lambda x: -x["total"])

    # ---------------- per institution rows
    sc = {s["institution_id"]: s for s in scores["institutions"] if s["vantage"] == args.vantage}
    rows = []
    for n, (iid, s) in enumerate(sorted(sc.items()), 1):
        inst = insts.get(iid, {})
        named = iid in NAMED_INSTITUTIONS
        rows.append({
            "id": iid if named else f"inst-{n:02d}",
            "label": inst.get("name") if named else f"Institution {n:02d}",
            "named": named,
            "region": inst.get("region"),
            "surfaces_scored": s["surfaces_scored"],
            "dependency": s["external_dependency"]["score"],
            "dependency_coverage": s["external_dependency"]["weight_coverage"],
            "continuity": s["continuity_risk"]["score"],
            "continuity_coverage": s["continuity_risk"]["weight_coverage"],
            "foreign_owners": len(s["external_dependency"]["components"]["distinct_foreign_owners"]),
            "cert_issued_but_gone": s["continuity_risk"]["components"]["ct_issued_but_unresolved"],
            "unreviewed_hosts": unreviewed.get(iid, 0),
        })

    # ---------------- the named case study
    case = None
    cid = NAMED_INSTITUTIONS[0] if NAMED_INSTITUTIONS else None
    if cid and cid in sc:
        crecs = [r for r in recs if r["institution_id"] == cid]
        case = {"id": cid, "name": insts[cid]["name"],
                "region": insts[cid].get("region"), "city": insts[cid].get("city"),
                "score": sc[cid], "surfaces": []}
        for r in sorted(crecs, key=lambda r: r["url"]):
            case["surfaces"].append({
                "url": r["url"], "kind": r.get("surface_kind"),
                "status": r.get("http_status"), "resolution": r.get("resolution"),
                "skipped": r.get("skipped"),
                "cert_issued_but_gone": bool(r.get("ct_issued_but_unresolved")),
                "origin_country": (r.get("origin") or {}).get("country"),
                "origin_asn_org": (r.get("origin") or {}).get("asn_org"),
                "tls_days": (r.get("tls") or {}).get("days_to_expiry"),
                "tls_issuer": (r.get("tls") or {}).get("issuer"),
                "platform": (r.get("platform") or {}).get("name"),
                "libraries": r.get("libraries") or [],
                "third_parties": [
                    {"host": t["host"],
                     "owner": (rules.get(t["host"].lower()) or {}).get("owner"),
                     "category": (rules.get(t["host"].lower()) or {}).get("category"),
                     "alternative": (rules.get(t["host"].lower()) or {}).get("alternative"),
                     "blocking": t["blocking"], "requests": t["requests"]}
                    for t in r.get("third_party_requests", [])
                    if reviewed(t["host"], exact, suffix)],
                "unreviewed_third_parties": sum(
                    1 for t in r.get("third_party_requests", [])
                    if not reviewed(t["host"], exact, suffix)),
            })

    # ---------------- what to do about the commonest dependencies
    fixes = []
    for h, n in hosts.most_common(12):
        rule = rules.get(h.lower()) or next(
            (rules[s] for s in suffix if h.lower() == s or h.lower().endswith("." + s)), {})
        fixes.append({"host": h, "institutions": n, "owner": rule.get("owner"),
                      "owner_country": rule.get("owner_country"),
                      "category": rule.get("category"),
                      "alternative": rule.get("alternative")})

    out = {"generated": scores.get("generated"),
           "method_version": scores.get("method_version"),
           "weights": scores.get("weights"),
           "aggregate": agg,
           "owners": [{"owner": k, "observations": v} for k, v in owners.most_common()],
           "categories": [{"category": k, "observations": v} for k, v in cats.most_common()],
           "hosting_by_kind": hosting,
           "institutions": rows,
           "case_study": case,
           "fixes": fixes,
           "policy": {
               "named_institutions": NAMED_INSTITUTIONS,
               "institutions_withheld": sum(1 for r in rows if not r["named"]),
               "surfaces_withheld_by_policy": agg["withheld_by_policy"],
               "unreviewed_observations": owners.get("Unreviewed, name withheld", 0)}}

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    json.dump(out, open(args.out, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    # also as a script, so the page works from a file:// path with no server
    with open(os.path.splitext(args.out)[0] + ".js", "w", encoding="utf-8") as f:
        f.write("window.MESERET = ")
        json.dump(out, f, ensure_ascii=False)
        f.write(";\n")
    print(f"wrote {args.out} and data.js")
    print(f"  {agg['institutions']} institutions, {agg['surfaces']} surfaces, "
          f"{agg['third_party_observations']} third party observations")
    print(f"  named: {len(NAMED_INSTITUTIONS)}, withheld: {out['policy']['institutions_withheld']}")
    print(f"  unreviewed observations withheld from naming: {out['policy']['unreviewed_observations']}")
    print(f"  largest owner: {agg['largest_owner']}")

if __name__ == "__main__":
    main()
