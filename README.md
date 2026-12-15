# Named Vulnerabilities Dataset

Named security vulnerabilities (Heartbleed, Log4Shell, Certifried and so on) mapped to their CVE IDs, with CISA Known Exploited Vulnerabilities (KEV) status, known ransomware use and sourced evidence of real-world use. Names that have no CVE yet are listed separately, grouped by the evidence of real-world use.

The tables and statistics are published at [PenTestIT.com](https://pentestit.com/named-vulnerabilities/). The page reads `dist/named-vulnerabilities.json` from this repository through the Named Vulnerabilities Dataset WordPress plugin.

## Layout

| Path | What it holds |
|---|---|
| `data/named_cves_merged.json` | One row per name and CVE pair. |
| `data/named_vulns_no_cve.json` | One row per name with no CVE. |
| `data/metadata.json` | Data date and the KEV catalog version used for the KEV fields. |
| `schema/` | JSON schemas for the three data files. |
| `scripts/named_vulns.py` | Validation, KEV refresh and bundle build. |
| `dist/named-vulnerabilities.json` | The bundle the website reads. Built from `data/`; do not edit it by hand. |
| `.github/workflows/validate.yml` | Runs validation on every push and pull request, and a weekly KEV comparison. |

## Commands

```
python3 -m pip install -r requirements.txt

python3 scripts/named_vulns.py validate          # schema, CVE ID format, duplicates, source rules, KEV consistency
python3 scripts/named_vulns.py validate --fix    # also rewrite look-alike dashes in CVE IDs
python3 scripts/named_vulns.py kev               # refresh KEV fields from the live CISA catalog
python3 scripts/named_vulns.py kev --catalog known_exploited_vulnerabilities.json   # or from a downloaded copy
python3 scripts/named_vulns.py build             # write dist/named-vulnerabilities.json
```

`build` sets `data_as_of` in `data/metadata.json` to the current date when the rows have changed. `kev` records the catalog version and release date.

## Adding a vulnerability

1. Add the row to the right file in `data/` (see `CONTRIBUTING.md` for the fields and source rules).
2. Run `validate`, then `build`.
3. Commit the data change and the rebuilt `dist/named-vulnerabilities.json` together.

The website picks up the change when its cache expires, or straight away with Refresh now on the plugin's settings page.

## Statistics definitions

Counts are per unique CVE, because one CVE can carry several names.

- **In CISA KEV:** the CVE is in the KEV catalog version named in `data/metadata.json`.
- **Known ransomware use:** KEV marks the CVE as known to be used in ransomware campaigns. The share is of the KEV entries.
- **Real-world use recorded from a source:** any row for the CVE has the classification table marked Yes, or an exploitation status of exploited in the wild (directly or through linked CVEs). A flag set for a whole family of names does not count; each CVE needs a source of its own. Rows that no one has checked for exploitation count as not recorded, so this figure is a lower bound.

The two measures are kept apart and never combined into one "exploited" figure.

## Protecting the main branch

Outside contributors work through pull requests. In the repository settings, add a branch protection rule (or ruleset) for `main` that:

1. Requires a pull request before merging, with at least one approving review.
2. Requires the `validate` status check to pass, with the branch up to date before merging.
3. Blocks force pushes and branch deletion.

The workflow runs with read-only permissions and does not use `pull_request_target`, so code in a pull request from a fork never runs with write access or secrets.

## Licence

The data in `data/` and `dist/` is licensed under the Creative Commons Attribution-ShareAlike 4.0 International licence (CC BY-SA 4.0). See `LICENSE-DATA.md`.

The data builds on Vulnerability Garden by Shellsharks (https://vulnerability.garden), licensed under CC BY-SA 4.0. KEV fields come from the CISA Known Exploited Vulnerabilities catalog. Both credits are recorded in `data/metadata.json`, and the WordPress plugin shows them under the data.
