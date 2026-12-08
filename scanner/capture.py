#!/usr/bin/env python3
"""
Meseret / Public Stack: surface capture.

Loads each verified surface from the registry in a headless browser and records what the
page asks a visitor's browser to fetch, from where, and what the server discloses about
itself. One page load per surface. Nothing else.

What this never does, by construction:
  - no login attempts, no form submission, no credential testing
  - no port scanning, no directory or file brute forcing, no vulnerability probing
  - no link following: exactly the URL in the registry is loaded
  - no capture of surfaces whose kind is infrastructure_control

Usage:
  python3 scanner/capture.py --vantage "ET/Dessie/EthioTelecom"
  python3 scanner/capture.py --vantage "..." --only wollo --delay 2
  python3 scanner/capture.py --vantage "..." --dry-run

Install:
  pip install playwright && playwright install chromium
"""
import argparse, collections, datetime, hashlib, json, os, re, socket, ssl, subprocess
import sys, threading, time, urllib.parse, urllib.robotparser

SCANNER_VERSION = "0.1.0"
METHOD_VERSION  = "0.1"
PROJECT_URL     = "https://github.com/samgit126/Meseret-Public-Stack-"
UA = (f"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      f"Chrome/131.0.0.0 Safari/537.36 Meseret-PublicStack/{SCANNER_VERSION} "
      f"(+{PROJECT_URL}/blob/main/DISCLOSURE.md)")

# Resource types treated as render blocking. This is a heuristic, declared as one in
# METHOD.md: a page cannot finish rendering as intended without these.
BLOCKING_TYPES = {"document", "stylesheet", "script", "font"}

SKIP_KINDS = {"infrastructure_control"}

# Protocol endpoints, not web pages. The finding is in DNS and the certificate, so
# loading them in a browser only buys a timeout.
DNS_ONLY_KINDS = {"autodiscover"}

LIB_FROM_URL = [
    (r"jquery[.-]?(?:min\.)?(\d+\.\d+(?:\.\d+)?)", "jquery"),
    (r"bootstrap[./-](\d+\.\d+(?:\.\d+)?)", "bootstrap"),
    (r"react(?:-dom)?[@/-](\d+\.\d+(?:\.\d+)?)", "react"),
    (r"vue[@/-](\d+\.\d+(?:\.\d+)?)", "vue"),
    (r"angular[./-](\d+\.\d+(?:\.\d+)?)", "angular"),
    (r"font-?awesome[./-](\d+\.\d+(?:\.\d+)?)", "fontawesome"),
    (r"swiper[@/-](\d+\.\d+(?:\.\d+)?)", "swiper"),
    (r"owl\.carousel[./-]?(\d+\.\d+(?:\.\d+)?)", "owl.carousel"),
    (r"slick[./-](\d+\.\d+(?:\.\d+)?)", "slick"),
    (r"moment[@/-](\d+\.\d+(?:\.\d+)?)", "moment"),
    (r"lodash[@/-](\d+\.\d+(?:\.\d+)?)", "lodash"),
    (r"chart\.?js[@/-](\d+\.\d+(?:\.\d+)?)", "chart.js"),
]

# Read from the live page. Values the page itself reports, nothing inferred.
PROBE_JS = r"""() => {
  const out = {libs: [], generator: null, forms: [], storage: {}};
  const g = document.querySelector('meta[name="generator"]');
  if (g) out.generator = (g.getAttribute('content') || '').slice(0, 120);
  const add = (n, v) => { if (v) out.libs.push({name: n, version: String(v).slice(0, 24)}); };
  try { add('jquery', window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery); } catch (e) {}
  try { add('vue', window.Vue && window.Vue.version); } catch (e) {}
  try { add('react', window.React && window.React.version); } catch (e) {}
  try { add('angular', window.angular && window.angular.version && window.angular.version.full); } catch (e) {}
  try { add('bootstrap', window.bootstrap && window.bootstrap.Tooltip && window.bootstrap.Tooltip.VERSION); } catch (e) {}
  try { add('moment', window.moment && window.moment.version); } catch (e) {}
  try { add('d3', window.d3 && window.d3.version); } catch (e) {}
  for (const f of document.querySelectorAll('form[action]')) {
    const a = f.getAttribute('action') || '';
    if (/^https?:\/\//i.test(a)) out.forms.push(a.slice(0, 200));
  }
  try { out.storage.localStorage = window.localStorage.length; } catch (e) {}
  return out;
}"""

def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()

def registrable(host):
    p = host.lower().split(".")
    return ".".join(p[-3:]) if len(p) >= 3 else host.lower()

# ---------------------------------------------------------------- robots
class Robots:
    def __init__(self):
        self.cache, self.lock = {}, threading.Lock()
    def allowed(self, url):
        pr = urllib.parse.urlparse(url)
        key = (pr.scheme, pr.netloc)
        with self.lock:
            rp = self.cache.get(key)
        if rp is None:
            rp = urllib.robotparser.RobotFileParser()
            rp.set_url(f"{pr.scheme}://{pr.netloc}/robots.txt")
            try:
                rp.read()
            except Exception:
                rp.allow_all = True          # unreachable robots.txt is not a prohibition
            with self.lock:
                self.cache[key] = rp
        try:
            return rp.can_fetch(UA, url)
        except Exception:
            return True

# ---------------------------------------------------------------- tls
def tls_info(host, port=443, timeout=12):
    out = {"checked": True, "reachable": False, "valid_chain": None, "error": None}
    try:                                     # verified: does the chain actually validate
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ssl.create_default_context().wrap_socket(s, server_hostname=host) as ss:
                out.update(reachable=True, valid_chain=True, protocol=ss.version())
                cert = ss.getpeercert()
    except ssl.SSLCertVerificationError as e:
        out.update(reachable=True, valid_chain=False, error=str(e.verify_message or e)[:160])
        cert = None
    except Exception as e:
        out.update(error=f"{type(e).__name__}: {e}"[:160])
        return out
    if cert is None:                         # chain failed, still read what was served
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as s:
                with ctx.wrap_socket(s, server_hostname=host) as ss:
                    out["protocol"] = ss.version()
                    der = ss.getpeercert(binary_form=True)
            cert = _cert_from_der(der)
        except Exception as e:
            out["error"] = (out.get("error") or "") + f" | reread: {type(e).__name__}"
            return out
    if cert:
        flat = lambda f: {k: v for t in cert.get(f, ()) for (k, v) in t}
        out["issuer"]  = flat("issuer").get("organizationName") or flat("issuer").get("commonName")
        out["subject"] = flat("subject").get("commonName")
        out["not_before"], out["not_after"] = cert.get("notBefore"), cert.get("notAfter")
        out["self_signed"] = bool(out["issuer"]) and out["issuer"] == (
            flat("subject").get("organizationName") or flat("subject").get("commonName"))
        try:
            exp = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z") \
                      .replace(tzinfo=datetime.timezone.utc)
            out["days_to_expiry"] = (exp - datetime.datetime.now(datetime.timezone.utc)).days
        except Exception:
            pass
        sans = [v for (t, v) in cert.get("subjectAltName", ()) if t == "DNS"]
        out["san_count"] = len(sans)
    return out

def _cert_from_der(der):
    """Parse a DER cert without a third party dependency, via openssl if present."""
    try:
        p = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-subject",
                            "-issuer", "-enddate", "-startdate"],
                           input=der, capture_output=True, timeout=10)
        txt = p.stdout.decode("utf-8", "replace")
        g = lambda k: (re.search(rf"^{k}=(.*)$", txt, re.M) or [None, None])[1]
        cn = lambda s: (re.search(r"CN\s*=\s*([^,/]+)", s or "") or [None, None])[1]
        on = lambda s: (re.search(r"O\s*=\s*([^,/]+)", s or "") or [None, None])[1]
        subj, iss = g("subject"), g("issuer")
        return {"subject": ((("commonName", cn(subj)),),),
                "issuer":  ((("organizationName", on(iss)), ("commonName", cn(iss))),),
                "notAfter": (g("notAfter") or "").strip(),
                "notBefore": (g("notBefore") or "").strip()}
    except Exception:
        return None

# ---------------------------------------------------------------- origin network
_asn_cache, _asn_lock = {}, threading.Lock()
def origin_info(host):
    """IP, ASN, AS name and country. Team Cymru DNS, so no API key and no HTTP call."""
    try:
        ip = socket.gethostbyname(host)
    except Exception as e:
        return {"ip": None, "error": type(e).__name__}
    with _asn_lock:
        if ip in _asn_cache:
            return dict(_asn_cache[ip])
    out = {"ip": ip}
    def txt(name):
        try:
            r = subprocess.run(["dig", "+short", "+time=4", "+tries=2", "TXT", name],
                               capture_output=True, text=True, timeout=14).stdout
            return r.strip().strip('"')
        except Exception:
            return ""
    rev = ".".join(reversed(ip.split(".")))
    f = [x.strip() for x in txt(f"{rev}.origin.asn.cymru.com").split("|")]
    if len(f) >= 3 and re.fullmatch(r"\d+", f[0].split()[0] if f[0] else ""):
        out.update(asn=f[0].split()[0], prefix=f[1], country=f[2] or None)
        g = [x.strip() for x in txt(f"AS{out['asn']}.asn.cymru.com").split("|")]
        if len(g) >= 5:
            out["asn_org"] = g[4]
    elif len(f) >= 3 and f[2]:
        out["country"] = f[2]
    with _asn_lock:
        _asn_cache[ip] = dict(out)
    return out

# ---------------------------------------------------------------- platform
def platform_from(headers, generator, body_hint):
    for key, src in (("x-powered-by", "header"), ("x-generator", "header")):
        if headers.get(key):
            return {"name": headers[key][:60], "version": None, "source": src}
    if generator:
        m = re.match(r"([A-Za-z][\w .+-]*?)\s*v?(\d+(?:\.\d+)*)?\s*$", generator.strip())
        if m:
            return {"name": m.group(1).strip()[:60], "version": m.group(2), "source": "generator_meta"}
        return {"name": generator[:60], "version": None, "source": "generator_meta"}
    if body_hint:
        return {"name": body_hint, "version": None, "source": "path_pattern"}
    return {"name": None, "version": None, "source": None}

# ---------------------------------------------------------------- capture
class Capturer:
    def __init__(self, args):
        self.args, self.robots = args, Robots()
        self.wlock = threading.Lock()
        self.done = self._already_done()

    def _already_done(self):
        done = set()
        if self.args.skip_done and os.path.exists(self.args.out):
            today = utcnow()[:10]
            for line in open(self.args.out, encoding="utf-8"):
                try:
                    r = json.loads(line)
                    if r.get("fetched_at", "")[:10] == today:
                        done.add(r.get("url"))
                except Exception:
                    pass
        return done

    def write(self, rec):
        with self.wlock:
            with open(self.args.out, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def capture(self, page, inst, surf):
        url = surf["url"]
        rec = {
            "scan_id": hashlib.sha1(f"{utcnow()}|{url}".encode()).hexdigest()[:16],
            "institution_id": inst["id"], "institution_name": inst["name"],
            "surface_kind": surf.get("kind"), "url": url,
            "fetched_at": utcnow(), "vantage": self.args.vantage,
            "scanner_version": SCANNER_VERSION, "method_version": METHOD_VERSION,
            "robots_allowed": True, "error": None,
        }
        if not self.robots.allowed(url):
            rec.update(robots_allowed=False, skipped="robots.txt")
            return rec

        first_host0 = urllib.parse.urlparse(url).hostname or ""
        rec["origin"] = origin_info(first_host0)
        rec["surface_scheme"] = urllib.parse.urlparse(url).scheme

        # A hostname that no longer resolves but once held a certificate is a finding in
        # its own right: the service existed, and nothing cleaned up after it.
        if not rec["origin"].get("ip"):
            rec["resolution"] = "nxdomain" if rec["origin"].get("error") == "gaierror" else "dns_error"
            rec["ct_issued_but_unresolved"] = surf.get("discovered_via") == "certificate_transparency"
            rec["skipped"] = "does not resolve"
            rec["tls"] = {"checked": False, "reason": "host does not resolve"}
            return rec
        rec["resolution"] = "resolved"

        if surf.get("kind") in DNS_ONLY_KINDS:
            rec["skipped"] = "protocol endpoint, resolved and TLS read but not loaded"
            rec["tls"] = tls_info(first_host0)
            rec["tls"]["attempted_on"] = f"{first_host0}:443"
            return rec

        reqs, failed, resp_headers, redirects = [], collections.Counter(), {}, []
        first_host = urllib.parse.urlparse(url).hostname or ""
        apex = registrable(first_host)
        own = {registrable(d) for d in inst.get("domains", [])} | {apex}
        loaded = {"done": False}

        def on_request(r):
            try:
                pr = urllib.parse.urlparse(r.url)
                h = pr.hostname or ""
                if pr.scheme not in ("http", "https") or not h:
                    return          # data:, blob: and about: are not dependencies
                reqs.append({"host": h, "registrable": registrable(h),
                             "path": (pr.path or "") + ("?" + pr.query if pr.query else ""),
                             "resource_type": r.resource_type, "method": r.method,
                             "third_party": registrable(h) not in own,
                             "blocking": r.resource_type in BLOCKING_TYPES,
                             "before_load": not loaded["done"],
                             "scheme": pr.scheme})
            except Exception:
                pass

        def on_failed(r):
            try:
                h = urllib.parse.urlparse(r.url).hostname or ""
                if h:
                    failed[h] += 1
            except Exception:
                pass

        page.on("request", on_request)
        page.on("requestfailed", on_failed)
        try:
            resp = page.goto(url, wait_until="load", timeout=self.args.timeout * 1000)
            loaded["done"] = True
            try:
                page.wait_for_timeout(self.args.settle * 1000)
            except Exception:
                pass
            if resp:
                rec["http_status"] = resp.status
                resp_headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
                r0 = resp.request
                while r0.redirected_from:
                    r0 = r0.redirected_from
                    redirects.append(r0.url)
            rec["final_url"] = page.url
            probe = page.evaluate(PROBE_JS)
        except Exception as e:
            rec["error"] = f"{type(e).__name__}: {e}"[:200]
            probe = {"libs": [], "generator": None, "forms": [], "storage": {}}
        finally:
            page.remove_listener("request", on_request)
            page.remove_listener("requestfailed", on_failed)

        # third party hosts, aggregated
        agg = collections.defaultdict(lambda: {"requests": 0, "blocking": 0, "types": set()})
        for r in reqs:
            if not r["third_party"]:
                continue
            a = agg[r["host"]]
            a["requests"] += 1
            a["blocking"] += int(r["blocking"])
            a["types"].add(r["resource_type"])
        rec["third_party_requests"] = [
            {"host": h, "registrable": registrable(h), "requests": v["requests"],
             "failed_requests": failed.get(h, 0),
             # referenced by the page but unreachable: a broken dependency, not a live one
             "broken": failed.get(h, 0) >= v["requests"],
             "blocking": v["blocking"] > 0, "resource_types": sorted(v["types"]),
             # owner, owner_country and category are filled by the classifier, not here
             "owner": None, "owner_country": None, "category": None,
             "on_authenticated_surface": surf.get("kind") in (
                 "student_portal", "staff_portal", "email_login", "payment")}
            for h, v in sorted(agg.items())]
        rec["first_party_requests"] = sum(
            1 for r in reqs if registrable(r["host"]) == apex)
        rec["broken_references"] = sorted({
            r["host"] for r in reqs if failed.get(r["host"], 0) >= 1
            and failed.get(r["host"], 0) >= sum(1 for q in reqs if q["host"] == r["host"])})
        rec["related_party_requests"] = sorted({
            r["host"] for r in reqs
            if not r["third_party"] and registrable(r["host"]) != apex})
        rec["insecure_subresources"] = sum(
            1 for r in reqs if r["scheme"] == "http" and r["resource_type"] != "document")

        # libraries: page globals first, then versioned filenames
        libs = {(l["name"], l["version"]): {"name": l["name"], "version": l["version"],
                                            "source": "page_global"}
                for l in probe.get("libs", []) if l.get("name")}
        for r in reqs:
            if r["resource_type"] not in ("script", "stylesheet"):
                continue
            for rx, name in LIB_FROM_URL:
                m = re.search(rx, r["host"] + "/" + r.get("path", ""), re.I)
                if m and (name, m.group(1)) not in libs:
                    libs[(name, m.group(1))] = {"name": name, "version": m.group(1),
                                                "source": "filename"}
        rec["libraries"] = list(libs.values())

        rec["headers"] = {k: resp_headers.get(k) for k in (
            "server", "x-powered-by", "content-security-policy",
            "strict-transport-security", "x-frame-options", "referrer-policy")}
        hint = "WordPress" if any("wp-content" in (r["host"] or "") for r in reqs) else None
        rec["platform"] = platform_from(resp_headers, probe.get("generator"), hint)
        rec["offsite_form_targets"] = [
            a for a in probe.get("forms", [])
            if registrable(urllib.parse.urlparse(a).hostname or "") != apex]
        # Attempt TLS on the surface host even when the registry URL is http: "no TLS at
        # all" and "serves http while 443 answers" are different facts.
        rec["tls"] = tls_info(first_host)
        rec["tls"]["attempted_on"] = f"{first_host}:443"
        rec["redirect_chain"] = list(reversed(redirects))
        return rec

    def run_worker(self, chunk):
        """Each thread owns its own Playwright instance: the sync API is not thread safe."""
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--disable-dev-shm-usage"])
            try:
                for inst, surfaces in chunk:
                    self.run_group(browser, inst, surfaces)
            finally:
                browser.close()

    def run_group(self, browser, inst, surfaces):
        ctx = browser.new_context(user_agent=UA, viewport={"width": 1366, "height": 900},
                                  ignore_https_errors=True, java_script_enabled=True)
        ctx.set_default_navigation_timeout(self.args.timeout * 1000)
        page = ctx.new_page()
        for i, s in enumerate(surfaces):
            if i:
                time.sleep(self.args.delay)      # politeness: same host, one at a time
            rec = self.capture(page, inst, s)
            self.write(rec)
            print(f"  {rec.get('http_status') or rec.get('skipped') or 'ERR':>6}  "
                  f"{len(rec.get('third_party_requests', [])):>3} 3p  {s['url']}", flush=True)
        ctx.close()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", default="institutions.json")
    ap.add_argument("--out", default="data/scans.jsonl")
    ap.add_argument("--vantage", required=True,
                    help='where this ran, e.g. "ET/Dessie/EthioTelecom". Recorded on every scan.')
    ap.add_argument("--only", help="substring filter on institution id or name")
    ap.add_argument("--kinds", help="comma separated surface kinds to include")
    ap.add_argument("--delay", type=float, default=3.0, help="seconds between pages on one host")
    ap.add_argument("--settle", type=float, default=2.0, help="seconds to keep recording after load")
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--workers", type=int, default=3, help="institutions in parallel, never hosts")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--skip-done", action="store_true", help="skip URLs already scanned today")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    insts = json.load(open(args.registry, encoding="utf-8"))
    kinds = set(args.kinds.split(",")) if args.kinds else None
    groups = []
    for inst in insts:
        if args.only and args.only.lower() not in (inst["id"] + inst["name"]).lower():
            continue
        surfs = [s for s in inst.get("surfaces", [])
                 if s.get("publish", True)
                 and s.get("kind") not in SKIP_KINDS
                 and (kinds is None or s.get("kind") in kinds)]
        if surfs:
            groups.append((inst, surfs))
    if args.limit:
        groups = groups[:args.limit]

    n = sum(len(s) for _, s in groups)
    skipped = sum(1 for i in insts for s in i.get("surfaces", [])
                  if s.get("kind") in SKIP_KINDS or not s.get("publish", True))
    print(f"{len(groups)} institutions, {n} surfaces to capture, {skipped} withheld by policy")
    print(f"vantage: {args.vantage}   out: {args.out}   delay: {args.delay}s/page/host")
    if args.dry_run:
        for inst, surfs in groups:
            print(f"\n{inst['name']}")
            for s in surfs:
                print(f"  {s.get('kind'):<22} {s['url']}")
        return

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    from concurrent.futures import ThreadPoolExecutor
    cap = Capturer(args)
    t0 = time.time()
    w = max(1, min(args.workers, len(groups)))
    chunks = [groups[i::w] for i in range(w)]          # institutions spread across workers
    if w == 1:
        cap.run_worker(chunks[0])
    else:
        with ThreadPoolExecutor(max_workers=w) as ex:
            list(ex.map(cap.run_worker, chunks))
    print(f"\ndone in {time.time()-t0:.0f}s. appended to {args.out}")

if __name__ == "__main__":
    main()
