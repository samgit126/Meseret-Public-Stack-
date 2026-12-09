# Meseret / Public Stack

An open map of what Ethiopia's public digital services depend on, and a path to
depending on less.

Ethiopian public institutions run their web services on infrastructure they do not own.
Fonts, analytics, chat widgets, content delivery, captchas and now AI endpoints are
served from companies in other countries, on pages that students and civil servants are
required to use. Nobody has measured it. This project measures it, publishes the method
and the data, and for every dependency it finds, names the self hostable alternative and
tracks whether institutions actually move.

Two numbers per institution:

- **External dependency**: how much of the service is somebody else's infrastructure,
  and whose.
- **Continuity risk**: how much of it is unmaintained, single vendor, or expiring.

## Status

Prototype. Registry of 41 institutions, 115 verified service surfaces, 8 withheld by publication policy.
Dashboard: https://samgit126.github.io/Meseret-Public-Stack-/
Dataset: [link to the release]
Method: [METHOD.md](METHOD.md)
Scanning boundary: [DISCLOSURE.md](DISCLOSURE.md)

## Disclosure

I work at Wollo University and I am a member of the university website development team
and the scheduling system team. The Wollo case study therefore includes systems I help
maintain, and the first findings published are my own institution's. Wollo's ICT
Directorate reviews Wollo's findings before publication.

Every institution measured is named in the dataset under `data/`. The dashboard names
only institutions that have seen their own findings, and shows the rest by region. Two
institutions have been notified directly so far, on 9 December 2026, and the others are
being contacted in sequence. If you are responsible for one of them and want to discuss
or correct what is published, write to the address at the end of this file and it will
be actioned.

## What is published, and what is not

The dashboard applies two rules, enforced in `docs/build_data.py` rather than left to
whoever edits the page:

1. An institution is named on the dashboard only after it has seen its own findings.
   Everything else keeps its region and loses its name. The dataset under `data/` is
   published in full, so the dashboard is the narrower view, not the complete one.
2. A third party host is named only once `data/owners.json` has a reviewed rule for it.
   Unreviewed hosts are counted but never named, so a suspected injection or a lookalike
   domain cannot reach the dashboard by accident. It goes to the institution instead.

This project publishes dependency and continuity facts. **Security findings go privately
to the affected institution and appear nowhere in this repository, including in the raw
dataset.** Surfaces whose kind is `infrastructure_control` are never captured, and their
observed state is withheld from the registry as well. That rule holds everywhere, with no
exceptions, and it is the part of this policy that protects people rather than
reputations.

## How it works

1. `institutions.json` is the registry: institution, city, region, domains, and the
   service surfaces under each domain with a `kind` on every surface.
2. The scanner loads each surface in a headless browser and records what the page asks
   the visitor's browser to fetch, from where, and whether it blocks rendering.
3. Classification maps each third party host to an owner, an owner country and a
   category, including `ai_api` as a first class category.
4. Scoring is computed from the published formula in `METHOD.md`, with every component
   stored next to the score so it can be acted on and not just ranked.

Surfaces are discovered from public certificate transparency logs and from each
institution's own home page, then verified by request. Nothing is guessed.

## This site depends on nothing foreign

The dashboard self hosts its fonts, styles and scripts. A dashboard about dependency
that needed a foreign content delivery network to render would prove the opposite of its
own argument.

## Licences

- Scanner, classifier, dashboard and method: **AGPL-3.0**, in [LICENSE](LICENSE).
  Anyone may run it, and anyone who runs it as a service shares their changes back. For a
  project whose argument is against closed infrastructure, copyleft is the consistent choice.
- The dataset in `data/`: **CC BY 4.0**, in [data/LICENSE](data/LICENSE). Reusable by
  journalists, researchers and the institutions themselves, with attribution.

## Contact

Samuel Temesgen Yimer, Wollo University. samuel.temesgen@wu.edu.et
