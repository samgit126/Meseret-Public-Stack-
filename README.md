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
Dashboard: [URL]
Dataset: [link to the release]
Method: [METHOD.md](METHOD.md)
Scanning boundary: [DISCLOSURE.md](DISCLOSURE.md)

## Disclosure

I work at Wollo University and I am a member of the university website development team
and the scheduling system team. The Wollo case study therefore includes systems I help
maintain, and the first findings published are my own institution's. Wollo's ICT
Directorate reviews Wollo's findings before publication. Other institutions are
published in aggregate until they have been notified individually.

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

Code: [choose and add]
Data in `data/`: [choose and add]

## Contact

[name], Wollo University. [email]
