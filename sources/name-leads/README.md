# Name leads

Leads for newly named vulnerabilities, by `.github/workflows/name-leads.yml` every 6 hours.

A lead is not data. Before a row goes into `data/`, confirm the name and every CVE from the researcher's write-up or the vendor advisory, as `CONTRIBUTING.md` asks. News sites and PoC repositories are leads only: PoC authors sometimes coin names of their own.

## Where the workflow looks

| Source | What it reads |
| --- | --- |
| CVE records | Every record created or updated since the last run, from `cves/deltaLog.json` in [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5). Only the changed records are downloaded. |
| New PoC repositories | Repositories created since the last run, as listed per CVE in [nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) for this year and last year. |
| Researcher, vendor and mailing list feeds | The feeds in `feeds.json`. |
| Name trackers | Curated lists of named vulnerabilities with their CVEs: the [something2shell](https://github.com/4rthurAI/something2shell) table and the [x2shell.dev](https://x2shell.dev/) directory (`kind` `name_tracker` in `feeds.json`). Every entry is read each run; entries already in the data are skipped. |
| News pages without a feed | Sites that list their posts on a news page but offer no RSS or Atom feed, such as [Ikotas Labs](https://ikotaslabs.com/en/news) (`format` `html_index` in `feeds.json`). Each link to a post is read as one item. A page that shows no such link is reported in `feeds_failed`, so a changed layout does not go unnoticed. |
| Hacker News | Stories submitted to [news.ycombinator.com](https://news.ycombinator.com/) with vulnerability, flaw, exploit or CVE in the title, from its search API (`kind` `community`). Only titles are read. Stories that link to thehackernews.com, a different site, are skipped. |
| Conference talks | Talk titles from [media.ccc.de](https://media.ccc.de/) recordings, the 100 newest across Chaos Computer Club events (`kind` `conference`). A title such as "frag8: How One WiFi Driver Bug Hits Every Router That Ships It" gives the name before the colon, even in lower case with digits. |
| Mastodon | Posts tagged [#0day on mastodon.social](https://mastodon.social/tags/0day) (`kind` `community`, `format` `mastodon_rss`). Posts have no titles, so the start of each post stands in for one, and only clear naming phrases such as "dubbed" count. The feed holds only the 20 newest posts, so busy hashtags such as #CVE are left out: their posts are mostly automated and turn over in under an hour. |
| News feeds | The copies in `sources/helpnetsecurity`, `sources/bleepingcomputer` and `sources/securityweek`, kept by the sources mirror. |

## Files

| File | What it holds |
| --- | --- |
| `leads.json` | One entry per name: `status` (`new_name`; `known_name_new_cve` for a name already in the data that a source ties to a CVE the data lacks; `other_name_known_cve` for a name the data lacks on CVEs the data has under another name, given in `known_as`: either another name for the same flaw or a conflict to settle), `confidence`, `cves`, `first_seen`, `last_seen` and every source with the matched text. Kept 60 days after a name was last seen. |
| `feeds.json` | The feeds to read. Set `enabled` to `false` to stop one. |
| `ignore.json` | Words the finder should not report, such as product names that look like vulnerability names. Add a name when a lead turns out to be wrong. |
| `state.json` | Where the last run stopped, and when each name was first seen (names in the data included), for the Garden comparison. |
| `last_checked.json` | The last run's counts, the feeds that failed and why (`feed_errors`), and the leads settled this run (`leads_settled`). |

## Settled leads

Each run takes out the leads that are settled: names now in the data with every CVE the lead gave, names on the ignore list, dates such as "28th December", and a feed's own name. A name now in the data that still lacks some of the lead's CVEs stays, as `known_name_new_cve` with only the missing CVEs. The run summary and `last_checked.json` list what was taken out and why. To reject a lead for good, add its name to `ignore.json`.

## Confidence

- **Names with symbols or capitals:** after "dubbed", "nicknamed", "codenamed" or "christened", a name keeps symbols and capitals (glib*hit, "THE TCP RCE").
- **high:** a naming phrase ("dubbed", "called", "codenamed" and the like next to a word such as vulnerability or attack), or the same name from two or more sources.
- **medium:** an entry in a name tracker, a quoted name next to such a word, a coined-looking word right before one, a name next to a CVE ID, or a researcher post whose title starts with the name.
- **low:** a word built like other names in the data (Log4Shell, Heartbleed), or a coined-looking word in a researcher post's title.

## Comparing with the Garden

```
python3 scripts/name_leads.py compare --garden sources/vulnerability-garden/vulns.json \
  --leads sources/name-leads/leads.json --state sources/name-leads/state.json --since 2026-12-29
```

The workflow writes this table to its run summary for the last 30 days. It only means something while the Garden copy is still changing.
