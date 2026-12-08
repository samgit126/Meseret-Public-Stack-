# Scanning disclosure and boundary

If you found this project in your server logs, this file explains what it is doing and
how to reach the person responsible.

## What this project does

It records what a public web page asks a visitor's browser to fetch: third party hosts,
library names and versions disclosed in the page, response headers, TLS certificate
metadata, and the network and country the page is served from. Nothing more.

## What it does not do, ever

- No login attempts and no credential testing
- No port scanning
- No directory or file brute forcing
- No vulnerability probing or exploitation
- No access to any endpoint that a member of the public cannot already open
- No publication of exploitable detail

Anything beyond passive observation of public pages, at any institution, requires that
institution's written permission first.

## How it behaves

- One request at a time per host, with a delay between pages
- `robots.txt` honoured
- A User-Agent that names this project and links to this file
- Raw captures retained so any published number can be reproduced

## Wollo University

The author is a member of the Wollo University website development team and the
scheduling system team, and has legitimate access there. Any observation at Wollo that
goes beyond what a public visitor can see is carried out only with the written
authorisation of the ICT Directorate, and that authorisation is recorded in this
repository.

## Publication

Findings are dependency and continuity facts, not security findings. Each institution
receives its own findings before its name is published. Until then it appears only in
aggregate.

## Contact and removal

Samuel Temesgen Yimer, samuel.temesgen@wu.edu.et, Wollo University. If you are responsible for an institution listed here
and you want its findings corrected, discussed or withheld, write to that address and it
will be actioned.
