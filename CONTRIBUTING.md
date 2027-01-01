# Contributing

Thank you for helping keep this dataset accurate. Every entry is a claim that someone will rely on, so every claim needs a source that a reader can open.

## What every entry needs

1. **A source for the name.** `reference_url` must point to a page that uses the name: the researcher's write-up, the vendor advisory, a conference talk or the CVE record.
2. **A source for the name and CVE pairing.**
   - If the reference page itself gives the CVE, set `cve_link_basis` to `stated_by_source`.
   - If the CVE was assigned after the name was published, set `cve_link_basis` to `assigned_later_cve_record`, list the pages that make the link in `cve_link_sources`, and set `cve_link_relation` (for example `same_issue` or `instance_of_technique`).
   - If you only suspect a CVE, do not put it in `cve`. Put it in `unconfirmed_candidate_cves` (rows with a CVE) or `later_cve_unconfirmed_candidates` (rows with no CVE).
3. **A source for every real-world use claim.** Set `exploitation_status` to what the source says, and list the pages in `exploitation_sources`. "Exploited in the wild" needs a report of an actual attack, not a proof of concept or a vendor statement that exploitation is possible.
4. **Exact names.** Write the name as the original researchers wrote it, including capital letters and punctuation.

## Sources this dataset does not accept

- thehackernews.com, including its posts on X. The validator rejects links to it.
- Pages that only repeat another page. Link the original instead.

## Fields you should not edit by hand

`in_kev`, `kev_date_added` and `kev_ransomware` come from the CISA Known Exploited Vulnerabilities catalog. The KEV workflow (`.github/workflows/kev-mirror.yml`) refreshes them every 4 hours from its stored copy of the catalog and opens an issue listing the rows it changed. It does not touch `exploitation_status`, `exploitation_note` or `exploitation_sources`; a person rereads those. To refresh by hand:

```
python3 scripts/named_vulns.py kev
```

## Fields the workflows write

`exploitation_catalogs` comes from CIRCL Vulnerability-Lookup's KEV API, written by `.github/workflows/exploitation-evidence.yml`. Do not edit it by hand. The same workflow fills `exploitation_status`, `exploitation_sources`, `first_seen_exploitation` and `exploitation_note` only where a row said nothing yet, and puts one sentence in front of a note a person wrote when it changes that row; it never changes any other status a person set, and never takes a status back.

`cvss`, `cve_products`, `cve_description`, `cve_published`, `cve_record_state` and `cve_record_checked` come from the CVE record in CVEProject/cvelistV5, written by `scripts/cve_records.py` in the same workflow. Do not edit them by hand. `cvss` holds the CNA's scores first, then ADP scores such as CISA-ADP, newest CVSS version first; NVD's primary score, from the fkie-cad/nvd-json-data-feeds mirror, is used only when the record has none. `cve_record_state` appears only on a row whose CVE ID was rejected (REJECTED) or has no published record (NOT_PUBLISHED); such a row needs a person to find the right CVE ID.

`sources/kevin/leads.json` lists threat actor and malware names that KEVin (kevin.gtfkd.com) gives for a CISA KEV CVE and that no row of that CVE names yet. KEVin stores them from AlienVault OTX, where anyone can publish, and only its curated adversaries and malwareFamiles fields are read. A lead goes into `threat_actors` or `malware_or_tools` only with a source that ties it to the CVE. To stop a lead coming back, add its name to `sources/kevin/dismissed.json`.

Rows whose `checked_by` says "Added automatically by the name leads workflow" were added by `.github/workflows/after-leads.yml` and are not reviewed yet. To take one out, delete it: `sources/name-leads/auto_added.json` keeps the name from coming back.

## How date_added is set

`date_added` is the UTC day a row entered the dataset and `added_at` the UTC time, recorded from 14 and 15 December 2026 on. Rows that entered earlier keep both empty; the Vulnerability Garden listing date goes in `feed_listed_date`, never in `date_added`.

Leave both empty in a new row. After each upload to `main`, `.github/workflows/stamp-dates.yml` fills them with the time of the commit that first had the row, rebuilds `dist/named-vulnerabilities.json`, runs the checks and commits. It does not date a renamed row, a row moved from the no-CVE file, or any no-CVE row when a no-CVE name has gone (it cannot tell a rename from a new entry); it lists those in its run summary for a date by hand. A row that already has a date is left as it is.

## Where entries go

- A name with a CVE goes in `data/named_cves_merged.json`, one row per name and CVE pair. A name that covers three CVEs takes three rows.
- A name with no CVE goes in `data/named_vulns_no_cve.json`, with `cve` set to `null`.
- When a no-CVE entry gets a CVE, move it to `data/named_cves_merged.json` and remove it from the no-CVE file.
- Tools, malware families and generic attack techniques without a product flaw are out of scope.

The JSON schemas in `schema/` list every field and the values each one accepts.

## Before you open a pull request

```
python3 -m pip install -r requirements.txt
python3 scripts/named_vulns.py validate
python3 scripts/named_vulns.py build
```

`validate` checks CVE ID format (and can rewrite look-alike dashes with `--fix`), duplicate rows, required fields, source rules and KEV consistency. `build` writes `dist/named-vulnerabilities.json`, the file the website reads. Commit it with your change; the pull request check fails when it is out of date.

## Licence

By contributing, you agree that your contribution is published under the Creative Commons Attribution-ShareAlike 4.0 International licence (CC BY-SA 4.0), the same licence as the rest of the data. See `LICENSE-DATA.md`.
