# Dataset

Released under **CC BY 4.0**. See [LICENSE](LICENSE) in this directory.

Files:

- `institutions.json`  the registry: institutions, domains and verified surfaces
- `scans.jsonl`        one appended record per surface per run, never overwritten
- `owners.json`        host to owner, owner country and category lookup table
- `scores.json`        both scores per institution, with every component
- `*.csv`              flat exports of the above

Every number published anywhere in this project is derivable from these files. If one is
not, it is a bug, so please open an issue.
