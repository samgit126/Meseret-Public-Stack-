# Method

`method_version: 0.1`. The weights below are the ones `scanner/classify.py` computes and the
dashboard publishes. They are versioned with the method and never changed without bumping it.

Every record in the dataset carries the `method_version` it was computed under. The
version is never changed silently.

## 1. Registry

`institutions.json`. One entry per institution: `id`, `name`, `type`, `city`, `region`,
`domains`, `surfaces`.

Each surface carries a `kind`, which is the most load bearing field in the dataset:

`public_site`, `student_portal`, `staff_portal`, `elearning`, `library`, `email_login`,
`payment`, `journal`, `research`, `scheduling`, `other`.

The reason for the distinction: a foreign analytics script on a marketing page is untidy.
The same script on a student portal, where a student has no choice but to authenticate,
is the finding.

Surfaces are discovered two ways and the source is recorded per surface in
`discovered_via`:

- `certificate_transparency`: public certificate transparency logs for `.edu.et` and
  `.gov.et`, which list hostnames that have been issued certificates.
- `convention`: the apex domain and `www`.

Every discovered surface is then verified by request. Unverified hostnames do not enter
the dataset.

## 2. Capture

Each surface is loaded in a headless browser, once, with no link following and no form
submission. Recorded per request: host, registrable domain, resource type, method,
whether the request was made before the load event, and whether it blocks rendering.

`blocking` is a **declared heuristic**, not a browser measurement: a request is counted
as blocking when its resource type is `document`, `stylesheet`, `script` or `font`, on
the grounds that the page cannot render as its authors intended without it. Request
initiator chains are not recorded, because the capture cannot establish them reliably,
and nothing in the dataset claims them. Recorded per surface: HTTP status, final
URL after redirects, response headers, TLS issuer and expiry and chain validity, origin
network and country, and platform and version where the page discloses them.

TLS is attempted on port 443 of the surface host even when the surface itself is served
over http, so that "serves http and has no TLS at all" and "serves http while 443
answers" remain distinguishable.

Origin network, ASN and country come from Team Cymru's DNS based lookup, so the scanner
needs no API key and makes no HTTP call to a third party to classify a third party.

Every record carries the `vantage` it was captured from. Reachability is a property of a
pair, the service and the network it was reached from, and is never recorded as a
property of the service alone.

Captures are appended, never overwritten, so the dataset is a time series.

## 3. Classification

A hand curated table maps each third party host to an owner, an owner country and a
category. The table lives in this repository and corrections are welcome.

Categories: `fonts`, `cdn`, `analytics`, `ads`, `social_embed`, `chat_widget`,
`ai_api`, `captcha`, `payment`, `map`, `video`, `tag_manager`, `other`.

`ai_api` covers model providers, inference hosts and AI chat widget vendors, and is
tracked separately because it is a dependency layer that did not exist when most of
these services were built.

## 4. Scores

Two scores per institution, each published with its components.

Each component is normalised to 0..1, then weighted. A component that could not be
measured is dropped and the remaining weights are renormalised, and every score is
published with the `weight_coverage` that survived. **Scores are not comparable across
institutions with very different coverage.**

**External dependency**

| Component | Weight | Normalisation |
|---|---|---|
| foreign blocking share | 0.30 | foreign blocking requests / all blocking requests |
| distinct foreign owners | 0.20 | n / 8, capped at 1 |
| origin outside home country | 0.20 | share of surfaces whose origin country is not ET |
| third party on authenticated surface | 0.20 | distinct hosts / 5, capped at 1 |
| ai_api present | 0.10 | 1 if any, else 0 |

**Continuity risk**

| Component | Weight | Normalisation |
|---|---|---|
| certificate issued, host no longer resolves | 0.25 | n / 3, capped at 1 |
| TLS invalid or expiring within 30 days | 0.20 | share of reachable TLS surfaces |
| unmaintained components | 0.20 | n / 5, capped at 1, where unmaintained means no upstream release in over 5 years |
| broken references | 0.20 | n / 3, capped at 1 |
| max years since upstream release | 0.15 | y / 10, capped at 1 |

Library release dates come from the npm registry and are cached in
`data/library_upstream.json`, so the age of a component is measured against real release
history rather than asserted.

## 5. Limitations, stated plainly

- Years since upstream release is a **proxy** for maintainer fragility. Maintainer counts
  are not measured and are not claimed.
- Version detection depends on what a page discloses. A page that discloses nothing is
  recorded as unknown, not as current.
- Reachability is measured from a named vantage point and recorded with it. A service
  that does not answer from one network is not therefore offline.
- Certificate transparency only lists hostnames that were issued logged certificates, so
  the surface list is a lower bound and never a complete inventory.
- **Coverage gap from robots.txt.** Some surfaces disallow automated access and are
  therefore never loaded. This includes student portals and whole institutional sites.
  Those institutions are scored on fewer surfaces, or not at all, and every score carries
  a `weight_coverage` figure saying how much of the formula was measurable. The project
  honours robots.txt without exception: compliance is worth more than coverage, and the
  size of the gap is published as a number rather than quietly closed. Where a blocked
  surface matters, the route is to ask that institution's ICT directorate for permission,
  which is the same relationship the publication policy already requires.
- A score is not comparable across institutions with very different `weight_coverage`.
  Read the components, not the ranking.
- Unknown ownership counts as foreign in the dependency score, which is deliberately
  conservative. Where a host's country can be measured it is, and the measurement is
  recorded with its source.

## 6. What is published, and what is held back

The dataset under `data/` is published in full and names every institution measured. The
dashboard is a narrower view: it names only institutions that have seen their own findings,
and names a third party host only once a human has reviewed it and written a rule for it in
`data/owners.json`.

Security findings are different in kind from dependency findings and are treated differently
everywhere. Surfaces whose kind is `infrastructure_control` are never captured, their observed
state is withheld from the registry as well as from the dashboard, and anything of that nature
goes privately to the institution concerned. No exceptions, and no publication of exploitable
detail anywhere in this repository.

Institutions are being notified in sequence. Two were contacted directly on 9 December 2026.
Any institution that wants a finding discussed, corrected or withheld should write to the
contact in `DISCLOSURE.md`.
