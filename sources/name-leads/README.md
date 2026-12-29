# Name leads

Leads for newly named vulnerabilities, found without Vulnerability Garden by `.github/workflows/name-leads.yml` every 6 hours.

A lead is not data. Before a row goes into `data/`, confirm the name and every CVE from the researcher's write-up or the vendor advisory, as `CONTRIBUTING.md` asks. News sites and PoC repositories are leads only: PoC authors sometimes coin names of their own.

## Where the workflow looks

| Source | What it reads |
| --- | --- |
| CVE records | Every record created or updated since the last run, from `cves/deltaLog.json` in [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5). Only the changed records are downloaded. |
| New PoC repositories | Repositories created since the last run, as listed per CVE in [nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) for this year and last year. |
| Researcher, vendor and mailing list feeds | The feeds in `feeds.json`. |
| News feeds | The copies in `sources/helpnetsecurity`, `sources/bleepingcomputer` and `sources/securityweek`, kept by the sources mirror. |

## Files

| File | What it holds |
| --- | --- |
| `leads.json` | One entry per name: `status` (`new_name`, or `known_name_new_cve` for a name already in the data that a source ties to a CVE the data lacks), `confidence`, `cves`, `first_seen`, `last_seen` and every source with the matched text. Kept 60 days after a name was last seen. |
| `feeds.json` | The feeds to read. Set `enabled` to `false` to stop one. |
| `ignore.json` | Words the finder should not report, such as product names that look like vulnerability names. Add a name when a lead turns out to be wrong. |
| `state.json` | Where the last run stopped, and when each name was first seen (names in the data included), for the Garden comparison. |
| `last_checked.json` | The last run's counts, and the feeds that failed. |

## Confidence

- **high:** a naming phrase ("dubbed", "called", "codenamed" and the like next to a word such as vulnerability or attack), or the same name from two or more sources.
- **medium:** a quoted name next to such a word, a coined-looking word right before one, a name next to a CVE ID, or a researcher post whose title starts with the name.
- **low:** a word built like other names in the data (Log4Shell, Heartbleed), or a coined-looking word in a researcher post's title.

## Comparing with the Garden

```
python3 scripts/name_leads.py compare --garden sources/vulnerability-garden/vulns.json \
  --leads sources/name-leads/leads.json --state sources/name-leads/state.json --since 2026-12-29
```

The workflow writes this table to its run summary for the last 30 days. It only means something while the Garden copy is still changing.
