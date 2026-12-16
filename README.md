# Named Vulnerabilities Dataset

Named security vulnerabilities (Heartbleed, Log4Shell, Certifried and so on) mapped to their CVE IDs, with CISA Known Exploited Vulnerabilities (KEV) status, known ransomware use and sourced evidence of real-world use. Names that have no CVE yet are listed separately, grouped by the evidence of real-world use.

The tables and statistics are published on [PenTestIT.com](https://pentestit.com/). The page reads `dist/named-vulnerabilities.json` from this repository through the Named Vulnerabilities Dataset WordPress plugin.

## Layout

| Path                              | What it holds                                                                   |
| --------------------------------- | ------------------------------------------------------------------------------- |
| `data/named_cves_merged.json`     | One row per name and CVE pair.                                                  |
| `data/named_vulns_no_cve.json`    | One row per name with no CVE.                                                   |
| `data/metadata.json`              | Data date and the KEV catalog version used for the KEV fields.                  |
| `schema/`                         | JSON schemas for the three data files.                                          |
| `scripts/named_vulns.py`          | Validation, KEV refresh and bundle build.                                       |
| `tests/`                          | Tests for the validator and the bundle build.                                   |
| `dist/named-vulnerabilities.json` | The bundle the website reads. Built from `data/` ; do not edit it by hand.      |
| `CITATION.cff`                    | How to cite the dataset. GitHub builds its "Cite this repository" link from it. |
| `.zenodo.json`                    | The record Zenodo uses when it archives a release.                              |
| `.github/workflows/validate.yml`  | Runs validation on every push and pull request, and a weekly KEV comparison.    |

## Commands

```
python3 -m pip install -r requirements.txt

python3 scripts/named_vulns.py validate          # schema, CVE ID format, duplicates, source rules, KEV consistency
python3 scripts/named_vulns.py validate --fix    # also rewrite look-alike dashes in CVE IDs
python3 scripts/named_vulns.py kev               # refresh KEV fields from the live CISA catalog
python3 scripts/named_vulns.py kev --catalog known_exploited_vulnerabilities.json   # or from a downloaded copy
python3 scripts/named_vulns.py build             # write dist/named-vulnerabilities.json
python3 -m unittest discover -s tests -v         # run the tests
```

`build` sets `data_as_of` in `data/metadata.json` to the current date when the rows have changed, and sets the version and release date in `CITATION.cff` and `.zenodo.json` to match. `kev` records the catalog version and release date.

## Adding a vulnerability

1. Add the row to the right file in `data/` (see `CONTRIBUTING.md` for the fields, the source rules, public reports and how `date_added` and the optional `added_at` are set).
2. Run `validate`, then `build`.
3. Commit the data change and the rebuilt `dist/named-vulnerabilities.json` together.

The website picks up the change when its cache expires, or straight away with Refresh now on the plugin's settings page.

## How to cite

Cite the version you used. GitHub shows a "Cite this repository" link in the sidebar of this repository, built from `CITATION.cff`, with APA and BibTeX forms ready to copy.

**DOI:** not assigned yet. After the first release is archived on Zenodo, the concept DOI (the one that stands for all versions) goes here and on the `doi` line of `CITATION.cff`.

Plain text, for version 2026.12.15:

```
PenTestIT.com. (2026). Named Vulnerabilities Dataset (Version 2026.12.15) [Data set]. https://github.com/mayur-esh/named-vulnerabilities
```

BibTeX, for version 2026.12.15:

```
@misc{named_vulnerabilities_dataset,
  author  = {{PenTestIT.com}},
  title   = {Named Vulnerabilities Dataset},
  year    = {2026},
  version = {2026.12.15},
  url     = {https://github.com/mayur-esh/named-vulnerabilities},
  note    = {Data set, licensed under CC BY-SA 4.0}
}
```

When you cite the data, also credit the sources it builds on, as `LICENSE-DATA.md` asks.

### Versions and releases

Each release is named after the data date, `data_as_of` in `data/metadata.json`. Data dated 15 December 2026 is version `2026.12.15`, released under the tag `v2026.12.15`. A second release of the same data adds a number: `2026.12.15.1`, then `2026.12.15.2`.

`build` keeps `version` and `date-released` in `CITATION.cff`, and `version` and `publication_date` in `.zenodo.json`, in step with the data date. A release number you add by hand, such as `.1`, is kept. `build --check` fails, locally and in the workflow, when either file does not match, and `validate` refuses a `doi` line that is not a bare DOI in quotes.

To release:

1. Run `validate`, then `build`, and commit the result.
2. On GitHub, draft a new release with the tag `v` plus the version in `CITATION.cff`, for example `v2026.12.15`, on the `main` branch.
3. Publish the release. When the repository is switched on in Zenodo, Zenodo archives the release and gives it a DOI.

If the repository holds both `.zenodo.json` and `CITATION.cff`, Zenodo uses only `.zenodo.json`, so a change to the title, author, description or licence goes into both files.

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

The data builds on Vulnerability Garden by Shellsharks (vulnerability.garden), licensed under CC BY-SA 4.0. KEV fields come from the CISA Known Exploited Vulnerabilities catalog. Both credits are recorded in `data/metadata.json`, and the WordPress plugin shows them under the data.
