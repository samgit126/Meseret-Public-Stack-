# Scanner

One page load per surface. No link following, no form submission, no logins, no port
scanning, no vulnerability probing. See [DISCLOSURE.md](../DISCLOSURE.md).

## Install

    pip install -r scanner/requirements.txt
    playwright install chromium

## Run

Dry run first, always. It prints exactly which URLs would be loaded and nothing is fetched:

    python3 scanner/capture.py --vantage "ET/Dessie/EthioTelecom" --dry-run

One institution, to check the output before a full run:

    python3 scanner/capture.py --vantage "ET/Dessie/EthioTelecom" --only wollo

Everything:

    python3 scanner/capture.py --vantage "ET/Dessie/EthioTelecom" --workers 3

## The vantage flag is required on purpose

Every record carries the network it was captured from. A service that does not answer
from one network is not offline, it is unreachable from there. Runs from inside Ethiopia
and from outside are both useful, and they are only useful if you can tell them apart
later.

## Options

    --only STR        substring match on institution id or name
    --kinds LIST      restrict to surface kinds, e.g. student_portal,email_login
    --delay N         seconds between pages on the same host (default 3)
    --settle N        seconds to keep recording after the load event (default 2)
    --workers N       institutions in parallel. Never hosts in parallel (default 3)
    --skip-done       skip URLs already captured today
    --limit N         first N institutions only
    --dry-run         list the targets and exit

## Politeness, built in rather than bolted on

- One page at a time per host, with `--delay` between pages
- `robots.txt` fetched once per host and honoured. A disallowed URL is recorded as
  skipped, with the reason, rather than fetched anyway
- A User-Agent naming the project and linking to DISCLOSURE.md
- Surfaces whose kind is `infrastructure_control` are never captured, and the run prints
  how many were withheld

## Output

Appends one JSON object per surface to `data/scans.jsonl`. Never overwrites, so the file
is a time series. `owner`, `owner_country` and `category` on each third party host are
left null here and filled by the classifier, so capture and judgement stay separate.
