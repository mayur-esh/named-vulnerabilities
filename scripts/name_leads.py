#!/usr/bin/env python3
"""Find leads for newly named vulnerabilities without Vulnerability Garden.

Leads are not data. Every lead still needs a primary source (the researcher's
write-up or the vendor advisory) before a row goes into data/.

Commands:
  scan --deltalog FILE --cvelist DIR --feeds FILE --out DIR [--mirror FILE ...]
       [--feed-cache DIR] [--no-download]
        Read the CVE records created or updated since the last scan, as listed in
        cvelistV5's cves/deltaLog.json (the last 30 days), from a partial clone of
        cvelistV5 (DIR), download the
        researcher and vendor feeds listed in FILE, read the news feed copies already in
        sources/, and write DIR/leads.json, DIR/state.json and DIR/last_checked.json.
        Names already in data/ are not leads, unless the source names a CVE the dataset
        does not have for that name.
  compare --garden FILE --leads FILE --since YYYY-MM-DD
        List Vulnerability Garden entries added on or after the date and whether the
        leads found each one. For side-by-side runs while the Garden is still online.

Standard library only.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import html
import html.parser
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
KEEP_DAYS = 60
MAX_FEED_BYTES = 10 * 1024 * 1024
FEED_TIMEOUT = 60
FEED_WORKERS = 8
USER_AGENT = "named-vulnerabilities-data (+https://github.com/{repo})"
BANNED_HOSTS = ("thehackernews.com",)

DASHES = dict.fromkeys(map(ord, "‐‑‒–—―−﹘﹣－"), "-")
CVE_ANY = re.compile(r"CVE[‐‑‒–—―−﹘﹣－-]\d{4}[‐‑‒–—―−﹘﹣－-]\d{4,}", re.I)
TAG = re.compile(r"<[^>]+>")

# Words that make a quoted or phrased name about a security flaw.
VULN_NOUN = (r"(?:vulnerabilit(?:y|ies)|flaws?|bugs?|attacks?|exploits?|exploit chain|issues?|weakness(?:es)?|"
             r"technique|chain|zero[- ]days?|0[- ]days?|bypass(?:es)?|vulns?|side[- ]channel|"
             r"RCE|remote code execution|privilege escalation|security hole)")
# A name: up to four words, each starting with a capital letter or digit, or a lower-case
# first word with a capital inside it (vBulletin2Shell, iLeakage).
NAME_WORD = r"(?:[A-Z0-9][A-Za-z0-9]*(?:[-'][A-Za-z0-9]+)*|[a-z]+[A-Z0-9][A-Za-z0-9]*)"
NAME = rf"{NAME_WORD}(?:\s{NAME_WORD}){{0,3}}"
Q_OPEN, Q_CLOSE = "\"'“‘«", "\"'”’»"
def quoted(group: str) -> str:
    return rf"[{Q_OPEN}](?P<{group}>{NAME})[{Q_CLOSE}]"
PHRASE_VERBS = (r"dubbed|nicknamed|codenamed|code-named|code named|christened|branded|named|called|"
                r"known as|referred to as|aka|a\.k\.a\.")
# "named" and "called" also introduce functions, files and parameters in CVE text.
CODE_WORDS = ("file", "files", "function", "method", "parameter", "argument", "variable", "field",
              "directory", "folder", "endpoint", "key", "header", "cookie", "class", "module", "package",
              "plugin", "property", "attribute", "option", "setting", "column", "table", "user", "account",
              "group", "role", "service", "process", "script", "command", "binary", "library", "component",
              "object", "element", "struct", "macro", "action", "hook", "route", "path", "value", "tag",
              "template", "page", "app", "application", "extension", "theme", "device", "product", "tool")
PHRASE = re.compile(rf"\b(?P<verb>(?i:{PHRASE_VERBS}))\s+(?:the\s+|a\s+|an\s+)?(?:{quoted('q')}|(?P<bare>{NAME}))")
# A quoted name next to a word such as vulnerability or attack. Not CWE titles, which CVE records
# quote in brackets: ('SQL Injection').
# After a strong naming verb, a name may hold symbols or be in capitals: dubbed glib*hit, dubbed "THE TCP RCE".
STRONG_PHRASE = re.compile(r"\b(?i:dubbed|nicknamed|codenamed|code-named|christened)\s+(?:the\s+|a\s+|an\s+)?"
                           r"(?:(?i:flaw|bug|vulnerability|issue|attack|exploit|chain)\s+)?"
                           rf"(?:[{Q_OPEN}](?P<sq>[^\n{Q_OPEN}{Q_CLOSE}]{{2,40}})[{Q_CLOSE}]|"
                           r"(?P<sb>[A-Za-z0-9][A-Za-z0-9*!@&+.'-]*[*!@&+][A-Za-z0-9*!@&+.'-]*[A-Za-z0-9!]))")
QUOTED_NEAR = re.compile(rf"(?<!\(){quoted('a')}(?!\))(?=[^.\n]{{0,40}}\b(?i:{VULN_NOUN})\b)|"
                         rf"\b(?i:{VULN_NOUN})\b[^.\n]{{0,25}}(?<!\(){quoted('b')}(?!\))")
TOKEN = re.compile(r"\b[A-Za-z][A-Za-z0-9]*[A-Z0-9][A-Za-z0-9]*\b")
ID_LIKE = re.compile(r"^(?:CVE|GHSA|CWE|CAPEC|ZDI|KB|MS\d|RHSA|DSA|USN|JVN|BDU|TALOS|VU|OSV|PYSEC|SNYK|SA|ID)\b|"
                     r"^[A-Z]{2,6}-\d|^\d+(?:\.\d+)*$|^v?\d+(?:\.\d+)+", re.I)
# Name parts that also occur in ordinary product and code words.
WEAK_PARTS = {"of", "the", "to", "a", "do", "me", "re", "no", "not", "out", "over", "big", "red", "http",
              "dns", "xss", "git", "log", "key", "cookie", "proxy", "agent", "injection", "cache", "reset",
              "attack", "blue", "copy", "branch", "door", "drop", "bit", "air", "dark", "pipe", "gate",
              "citrix", "nginx", "frag", "fault", "server", "web", "net", "app", "data", "file", "user"}


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso(t: dt.datetime) -> str:
    return t.isoformat().replace("+00:00", "Z")


def parse_iso(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(dt.timezone.utc)


def name_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKC", name).casefold())


def normalize_cve(value: str) -> str:
    return unicodedata.normalize("NFKC", value).translate(DASHES).strip().upper()


def cves_in(text: str) -> list[str]:
    return sorted({normalize_cve(m) for m in CVE_ANY.findall(text or "")})


def plain(raw: str) -> str:
    return " ".join(html.unescape(TAG.sub(" ", raw or "")).split())


def is_banned(url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
    return any(host == h or host.endswith("." + h) for h in BANNED_HOSTS)


def load_json(path: Path, default=None):
    if not path.exists():
        return default
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def dump_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


# ---------------------------------------------------------------- what the dataset already has

class Known:
    """Names in data/, the CVEs each one has, and names on the ignore list."""

    def __init__(self, data_dir: Path, ignore_file: Path | None):
        self.cves: dict[str, set[str]] = {}
        self.label: dict[str, str] = {}
        self.parts_of_aliases: set[str] = set()
        # CVEs a row already records as possibly its own (unconfirmed_candidate_cves,
        # later_cve_unconfirmed_candidates). They are not news for that name, so they raise no
        # known_name_new_cve lead, but they do not count as the name's CVEs anywhere else.
        self.listed: dict[str, set[str]] = {}
        for fname in ("named_cves_merged.json", "named_vulns_no_cve.json"):
            for r in load_json(data_dir / fname, []):
                alias = r.get("alias") or ""
                # "PHP2Shell (PHPocalypse)" and "A / B" carry two names. The parts only stop a name
                # being reported as new; they are not used for new-CVE leads ("Foo (macOS)").
                self.parts_of_aliases.update(name_key(x) for x in re.split(r"\s*[()/]\s*", alias))
                names = [alias] + list(r.get("other_names_same_cve") or [])
                for n in names:
                    k = name_key(n)
                    if not k:
                        continue
                    self.label.setdefault(k, n)
                    s = self.cves.setdefault(k, set())
                    if r.get("cve"):
                        s.add(normalize_cve(r["cve"]))
                    for c in (r.get("unconfirmed_candidate_cves") or []) + (r.get("later_cve_unconfirmed_candidates") or []):
                        self.listed.setdefault(k, set()).add(normalize_cve(c))
        self.by_cve: dict[str, set[str]] = {}
        for k, cves in self.cves.items():
            for c in cves:
                self.by_cve.setdefault(c, set()).add(self.label[k])
        ignore = load_json(ignore_file, {}) if ignore_file else {}
        self.ignored = {name_key(n) for n in ignore.get("names", [])}
        self.parts = self._name_parts()
        self.products: set[str] = set()

    def add_products(self, names) -> None:
        """Vendor and product names, whole and word by word, which are not vulnerability names."""
        for n in names:
            if not isinstance(n, str):
                continue
            self.products.add(name_key(n))
            for w in re.split(r"[^A-Za-z0-9.+-]+", n):
                if len(w) >= 3:
                    self.products.add(name_key(w))
        self.products -= set(self.cves)  # a dataset name is never treated as a product
        self.products.discard("")

    def _name_parts(self) -> set[str]:
        """Parts that recur in the dataset's one-word names (shell, bleed, jack, pwn and so on)."""
        count = Counter()
        for label in self.label.values():
            if " " in label.strip():
                continue
            for p in {p.lower() for p in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", label)}:
                count[p] += 1
        return {p for p, n in count.items() if n >= 4 and len(p) >= 3 and p not in WEAK_PARTS}


# ---------------------------------------------------------------- finding names in text

def good_name(name: str, known: Known, strong: bool = False) -> bool:
    """strong is True after a naming verb such as dubbed, where a name in capitals is still a name."""
    words = name.split()
    if not 2 <= len(name) <= 40 or len(words) > 4:
        return False
    if ID_LIKE.search(name) or name_key(name) in known.ignored:
        return False
    if len(words) == 1 and name.isupper() and len(name) <= 3:
        return False  # RCE, XSS, SQL and the like
    if not strong and len(words) > 1 and all(w.isupper() for w in words):
        return False  # headings and product codes in capitals
    return bool(name_key(name))


CODE_SUFFIXES = ("error", "exception", "failure", "failed", "impl", "manager", "handler", "adapter", "tool",
                 "helper", "service", "bridge", "dispatcher", "acceptor", "checker", "input", "queue",
                 "directory", "path", "tree", "config", "policy", "util", "utils", "factory", "provider",
                 "controller", "plugin", "module", "parser", "context", "client", "server", "data", "badge")


def camel_parts(token: str) -> list[str]:
    return [p.lower() for p in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", token)]


def name_shaped(token: str, parts: set[str]) -> bool:
    """A one-word name built like Log4Shell or Heartbleed: a recurring name part, joined to another
    part by a capital letter or a digit. Code identifiers and long CamelCase words are left out."""
    if not re.search(r"[a-z]", token) or not re.search(r"[A-Z0-9]", token[1:]):
        return False
    if re.fullmatch(r"[0-9a-f]{8,}", token, re.I):
        return False  # commit hashes and addresses
    split = camel_parts(token)
    if not 2 <= len(split) <= 3 or split[-1] in CODE_SUFFIXES:
        return False
    if token[0].islower() and not re.search(r"\d(?:shell|bleed)$", token, re.I):
        return False  # camelCase identifiers such as escapeHtml; vBulletin2Shell still counts
    return any(p in parts for p in split)


def looks_like_code(text: str, start: int, end: int) -> bool:
    """A word joined to code punctuation: Foo(), Foo.bar, <Foo>, $Foo, Foo::Bar, Foo= and so on."""
    before, after = text[max(0, start - 2):start], text[end:end + 2]
    return bool(re.search(r"[.:<$/\\_{@#%-]$", before) or re.match(r"[(.:<>{=_\[/\\]|::", after))


def snippet(text: str, start: int, end: int, width: int = 110) -> str:
    a, b = max(0, start - width), min(len(text), end + width)
    return ("…" if a else "") + text[a:b].strip() + ("…" if b < len(text) else "")


# Names given to malware, tools and groups, which are out of scope.
NOT_FLAW = re.compile(r"\b(?:malware|wiper|ransomware|botnet|backdoor|trojan|stealer|infostealer|loader|"
                      r"dropper|rootkit|implant|spyware|RAT|worm|framework|toolkit|tool|campaign|group|"
                      r"actor|gang|operation|crew|APT|cluster|kit|family|variant|strain|payload)s?\W*"
                      r"(?:(?:dubbed|called|named|nicknamed|codenamed|known as|tracked as)\W*)?$", re.I)
NAME_BEFORE_NOUN = re.compile(rf"\b(?P<n>{NAME_WORD})(?:\s(?:\w+\s)?)?(?=(?i:{VULN_NOUN})\b)")
CVE_PAIR = re.compile(rf"(?P<n1>{NAME})\s*\(\s*CVE[‐‑‒–—―−-]\d{{4}}[‐‑‒–—―−-]\d{{4,}}|"
                      rf"CVE[‐‑‒–—―−-]\d{{4}}[‐‑‒–—―−-]\d{{4,}}\s*(?:\(\s*|[—–:-]+\s*)(?P<n2>{NAME})")
MONTHS = {"january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
          "november", "december"}
ORDINAL = re.compile(r"\d{1,2}(?:st|nd|rd|th)", re.I)
TITLE_LEAD = re.compile(rf"^(?P<n>{NAME_WORD}(?:\s{NAME_WORD})?)\s*[:–—|]\s")


def distinctive(token: str, known: Known) -> bool:
    """One word that reads as a coined name: Log4Shell, NemesIIS, PickBucket, BADFRIEND, 1Leak.
    Product and vendor names from the KEV catalog and the CVE records read are left out."""
    if " " in token or "-" in token or not 4 <= len(token) <= 30 or name_key(token) in known.products:
        return False
    if re.fullmatch(r"[0-9a-f]{8,}", token, re.I) or ID_LIKE.search(token):
        return False
    if token.isupper():
        return token.isalpha() and len(token) >= 5
    if re.fullmatch(r"[a-z]+\d+[a-z]?", token):
        return False  # kernel4, arm64, oracle19c
    if re.fullmatch(r"\d+(?:st|nd|rd|th|s)", token, re.I):
        return False  # 28th, 1990s
    inner = token[1:]
    return bool(re.search(r"[A-Z0-9]", inner) and re.search(r"[a-z]", token))


def find_names(text: str, known: Known, prose: bool = True, title: str | None = None,
               title_names: bool = False, talk_title: bool = False) -> list[dict]:
    """Candidate names in one piece of text, strongest evidence first.

    prose is True for news and blog posts and False for CVE records, whose text is full of
    function, parameter and product names, so only the clearest patterns count there.
    title_names also reports any coined-looking word in the title of a post about a flaw; it is
    meant for researcher and vendor blogs, whose titles often carry the name and little else.
    talk_title is for conference talk titles, where "frag8: How One WiFi Driver Bug..." gives the name
    before the colon even when it is written in lower case with digits, which other text does not."""
    found: dict[str, dict] = {}
    ranks = {"naming_phrase": 0, "name_cve_pair": 1, "title_lead": 1, "quoted_name": 1, "name_before_noun": 2,
             "title_name": 3, "name_shape": 3}

    def add(name, kind, m, where=text, strong=False):
        name = name.strip(" .,;:'\"")
        if not good_name(name, known, strong):
            return
        k = name_key(name)
        if k not in found or ranks[kind] < found[k]["rank"]:
            found[k] = {"name": name, "pattern": kind, "rank": ranks[kind],
                        "evidence": snippet(where, m.start(), m.end())}

    def flaw_context(start, end):
        """A word such as vulnerability or attack nearby, and the thing named is not malware."""
        if NOT_FLAW.search(text[max(0, start - 40):start]):
            return False
        return bool(re.search(rf"\b{VULN_NOUN}\b", text[max(0, start - 90):end + 90], re.I))

    for m in PHRASE.finditer(text):
        verb, q, bare = m.group("verb").lower(), m.group("q"), m.group("bare")
        name = q or bare
        before = text[max(0, m.start() - 30):m.start()].lower().split()
        if before and before[-1].strip(",") in CODE_WORDS:
            continue
        if not flaw_context(m.start(), m.end()):
            continue
        if bare and looks_like_code(text, m.start("bare"), m.end("bare")):
            continue
        if bare and text[m.end("bare"):m.end("bare") + 1] in ("*", "!", "@", "&", "+"):
            continue  # the start of a name with a symbol in it, which STRONG_PHRASE reads whole
        strong_verb = verb in ("dubbed", "nicknamed", "codenamed", "code-named", "code named", "christened")
        if not prose:
            # CVE records: "aka", "known as" and "named" mostly give product aliases or code names.
            follows_noun = bool(q) and re.match(rf"\W{{0,3}}{VULN_NOUN}\b", text[m.end():m.end() + 25], re.I)
            if not (strong_verb or follows_noun or (bare and name_shaped(bare, known.parts))):
                continue
        elif bare and not strong_verb and not (distinctive(bare, known) or name_shaped(bare, known.parts)
                                                or name_key(bare) in known.cves):
            continue  # "a flaw called Remote Desktop" and similar ordinary words
        add(name, "naming_phrase", m)

    for m in STRONG_PHRASE.finditer(text):
        name = (m.group("sq") or m.group("sb")).strip()
        if prose and flaw_context(m.start(), m.end()) and not looks_like_code(text, m.start(), m.end()):
            add(name, "naming_phrase", m, strong=True)

    if prose:
        if title and flaw_context(0, min(len(text), 400)):
            m = TITLE_LEAD.match(title)
            lead = m.group("n") if m else ""
            talk_lead = talk_title and len(lead) >= 4 and re.fullmatch(r"[a-z]+\d+[a-z0-9]*", lead) \
                and name_key(lead) not in known.products
            if m and not MONTHS & {w.lower() for w in lead.split()} \
                    and (distinctive(lead.split()[0], known) or name_shaped(lead, known.parts) or talk_lead):
                add(lead, "title_lead", m, title)
            for m in re.finditer(r"[A-Za-z0-9][\w!]*", title if title_names else ""):
                tok = m.group(0).rstrip("!")
                if re.match(r"-(?:SA|ADV|VU|\d)", title[m.end():m.end() + 4], re.I):
                    continue  # advisory IDs such as SCHUTZWERK-SA-2026-002
                if distinctive(tok, known) and not NOT_FLAW.search(title[max(0, m.start() - 40):m.start()]):
                    add(tok, "title_name", m, title)
        for m in CVE_PAIR.finditer(text):
            words = (m.group("n1") or m.group("n2")).split()
            # The words next to the CVE ID: one coined word, or two capitalised words such as Dirty Wrap.
            near = words[-2:] if m.group("n1") else words[:2]
            one = near[-1] if m.group("n1") else near[0]
            if distinctive(one, known) or name_shaped(one, known.parts):
                add(one, "name_cve_pair", m)
            elif (m.group("n1") and len(near) == 2 and all(w[:1].isupper() and w[1:].islower() for w in near)
                  and name_key(" ".join(near)) not in known.products
                  and not any(name_key(w) in known.products for w in near)):
                add(" ".join(near), "name_cve_pair", m)
        for m in QUOTED_NEAR.finditer(text):
            if not NOT_FLAW.search(text[max(0, m.start() - 40):m.start()]):
                add(m.group("a") or m.group("b"), "quoted_name", m)
        for m in NAME_BEFORE_NOUN.finditer(text):
            n = m.group("n")
            if distinctive(n, known) and not looks_like_code(text, m.start("n"), m.end("n")) \
                    and not NOT_FLAW.search(text[max(0, m.start() - 40):m.start()]):
                add(n, "name_before_noun", m)
    for m in TOKEN.finditer(text):
        tok = m.group(0)
        if not name_shaped(tok, known.parts) or looks_like_code(text, m.start(), m.end()) \
                or name_key(tok) in known.products:
            continue
        if not prose and not re.search(r"[A-Za-z]\d+[A-Za-z]", tok):
            continue  # CVE records: only joined names such as Halo2Shell; DirtyBit and the like are code
        if prose and NOT_FLAW.search(text[max(0, m.start() - 40):m.start()]):
            continue
        add(tok, "name_shape", m)
    out = sorted(found.values(), key=lambda f: f["rank"])
    for f in out:
        f.pop("rank")
    return out


# ---------------------------------------------------------------- CVE records

def record_path(cve: str) -> str:
    year, num = re.fullmatch(r"CVE-(\d{4})-(\d+)", cve).groups()
    return f"cves/{year}/{num[:-3]}xxx/CVE-{year}-{num}.json"


def changed_since(deltalog: list, cursor: str | None) -> tuple[dict[str, str], str | None, bool]:
    """CVE IDs changed after cursor, the newest fetchTime, and whether the log reaches back to cursor."""
    times = [e["fetchTime"] for e in deltalog if e.get("fetchTime")]
    if not times:
        return {}, cursor, True
    newest, oldest = max(times), min(times)
    since = parse_iso(cursor) if cursor else None
    covered = since is None or parse_iso(oldest) <= since
    ids: dict[str, str] = {}
    for e in deltalog:
        if since and parse_iso(e["fetchTime"]) <= since:
            continue
        for kind in ("new", "updated"):
            for x in e.get(kind) or []:
                cve = normalize_cve(x.get("cveId", ""))
                if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
                    ids.setdefault(cve, kind)
    return ids, newest, covered


def record_text(doc: dict) -> tuple[str, list[str]]:
    """Title, descriptions and reference names of the CNA and ADP containers, and reference URLs."""
    parts, urls = [], []
    containers = doc.get("containers") or {}
    for c in [containers.get("cna") or {}] + list(containers.get("adp") or []):
        if c.get("title"):
            parts.append(c["title"])
        for d in c.get("descriptions") or []:
            if (d.get("lang") or "en").lower().startswith("en"):
                parts.append(d.get("value") or "")
        for r in c.get("references") or []:
            if r.get("name"):
                parts.append(r["name"])
            if r.get("url"):
                urls.append(r["url"])
    return "\n".join(p for p in parts if p), urls


def read_records(cvelist: Path, cves: list[str]) -> tuple[dict[str, bytes], int]:
    """Read CVE records from a partial clone of cvelistV5 (git clone --depth 1 --filter=blob:none
    --no-checkout). Fetches only the changed records, in one request. Returns the records and the
    number of IDs not in the tree."""
    git = ["git", "-C", str(cvelist)]
    tree = subprocess.run(git + ["ls-tree", "-r", "--format=%(objectname) %(path)", "HEAD", "cves"],
                          check=True, capture_output=True, text=True).stdout
    oid_of = {}
    for line in tree.splitlines():
        oid, _, path = line.partition(" ")
        oid_of[path] = oid
    wanted = {c: oid_of.get(record_path(c)) for c in cves}
    oids = sorted({o for o in wanted.values() if o})
    if oids:
        subprocess.run(git + ["-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "--no-tags",
                              "--no-write-fetch-head", "--filter=blob:none", "origin", "--stdin"],
                       input="\n".join(oids) + "\n", check=True, text=True)
    blobs = {}
    proc = subprocess.run(git + ["cat-file", "--batch"], input=("\n".join(oids) + "\n").encode(),
                          check=True, capture_output=True)
    out, pos = proc.stdout, 0
    while pos < len(out):
        nl = out.index(b"\n", pos)
        header = out[pos:nl].split()
        if len(header) < 3:  # "<oid> missing"
            pos = nl + 1
            continue
        size = int(header[2])
        blobs[header[0].decode()] = out[nl + 1:nl + 1 + size]
        pos = nl + 1 + size + 1
    records = {c: blobs[o] for c, o in wanted.items() if o and o in blobs}
    return records, len(cves) - len(records)


def load_records(cvelist: Path, cves: set[str], known: Known) -> tuple[dict[str, dict], int]:
    """Parse the records and add their vendor and product names to known.products."""
    records, missing = read_records(cvelist, sorted(cves)) if cves else ({}, 0)
    docs = {}
    for cve, raw in records.items():
        try:
            docs[cve] = json.loads(raw)
        except ValueError:
            missing += 1
    for doc in docs.values():
        cna = (doc.get("containers") or {}).get("cna") or {}
        known.add_products(x.get(k) for x in cna.get("affected") or [] for k in ("vendor", "product"))
    return docs, missing


def scan_records(ids: dict[str, str], docs: dict[str, dict], known: Known) -> list[dict]:
    hits = []
    for cve in sorted(ids):
        doc = docs.get(cve)
        if doc is None or (doc.get("cveMetadata") or {}).get("state") == "REJECTED":
            continue
        text, _urls = record_text(doc)
        published = (doc.get("cveMetadata") or {}).get("datePublished")
        for f in find_names(text, known, prose=False):
            hits.append({**f, "cves": [cve], "kind": "cve_record", "source": "CVE record",
                         "url": f"https://www.cve.org/CVERecord?id={cve}", "published": published,
                         "record_change": ids[cve]})
    return hits


# ---------------------------------------------------------------- feeds

def fetch(url: str, repo: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError("only https feeds are read")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT.format(repo=repo),
                                               "Accept": "application/rss+xml, application/atom+xml, "
                                                         "application/xml;q=0.9, */*;q=0.5"})
    # Each feed gets its own cookie jar: some sites set a cookie and redirect to the same address,
    # which loops forever without one.
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    with opener.open(req, timeout=FEED_TIMEOUT) as resp:
        if not resp.geturl().startswith("https://"):
            raise ValueError("redirected away from https")
        body = resp.read(MAX_FEED_BYTES + 1)
    if len(body) > MAX_FEED_BYTES:
        raise ValueError("feed larger than 10 MB")
    return body


def parse_feed(body: bytes, untitled: bool = False) -> list[dict]:
    """Items of an RSS 2.0, RSS 1.0 or Atom feed: title, link, published, text.

    untitled is for feeds whose items have no title, such as a Mastodon hashtag feed (format
    mastodon_rss): the first 200 characters of the post stand in for the title."""
    root = ET.fromstring(body)
    local = lambda el: el.tag.rsplit("}", 1)[-1]
    items = []
    for el in root.iter():
        if local(el) not in ("item", "entry"):
            continue
        fields = {local(c): c for c in el}
        title = plain((fields.get("title").text if fields.get("title") is not None else "") or "")
        link = ""
        # Atom entries can carry several links (self, replies, enclosure); take the page itself.
        for c in el:
            if local(c) == "link" and c.get("rel", "alternate") == "alternate":
                link = (c.text or c.get("href") or "").strip()
                if link:
                    break
        if not link and el.get("{http://www.w3.org/1999/02/22-rdf-syntax-ns#}about"):
            link = el.get("{http://www.w3.org/1999/02/22-rdf-syntax-ns#}about")
        body_text = ""
        for k in ("description", "summary", "encoded", "content"):
            if fields.get(k) is not None and (fields[k].text or "").strip():
                body_text = plain(fields[k].text)[:4000]
                break
        when = None
        for k in ("pubDate", "published", "updated", "date"):
            if fields.get(k) is not None and (fields[k].text or "").strip():
                when = parse_date_any(fields[k].text.strip())
                if when:
                    break
        if not title and untitled:
            title = body_text[:200]
        if title and link.startswith("https://"):
            items.append({"title": title, "link": link, "published": iso(when) if when else None,
                          "text": body_text})
    return items


def parse_hn_search(body: bytes) -> list[dict]:
    """Stories from the Hacker News search API (hn.algolia.com, format hn_search_json), one title each.

    A story without an https address gives its discussion page on news.ycombinator.com. Stories that
    link to a banned site are left out here, before that fallback could hide the address."""
    hits = json.loads(body)["hits"]
    items = []
    for h in hits:
        title, url, sid = plain(h.get("title") or ""), (h.get("url") or "").strip(), str(h.get("objectID") or "")
        if not title or not sid.isdigit() or is_banned(url):
            continue
        when = parse_date_any(h.get("created_at") or "")
        items.append({"title": title, "published": iso(when) if when else None, "text": "",
                      "link": url if url.startswith("https://") else f"https://news.ycombinator.com/item?id={sid}"})
    return items


class _LinkBlocks(html.parser.HTMLParser):
    """Collects every <a> element's address and the text pieces inside it, with the tag of each piece."""

    BLOCK = {"h1", "h2", "h3", "h4", "h5", "h6", "p", "div", "span", "time", "li", "strong", "em"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self._open, self._tags = [], None, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and self._open is None:
            self._open = {"href": a.get("href") or "", "pieces": [], "datetime": None}
            self._tags = []
        elif self._open is not None:
            if tag == "time" and a.get("datetime") and not self._open["datetime"]:
                self._open["datetime"] = a["datetime"]
            if tag in self.BLOCK:
                self._tags.append(tag)

    def handle_endtag(self, tag):
        if tag == "a" and self._open is not None:
            self.links.append(self._open)
            self._open = None
        elif self._open is not None and self._tags and self._tags[-1] == tag:
            self._tags.pop()

    def handle_data(self, data):
        if self._open is not None and data.strip():
            self._open["pieces"].append((self._tags[-1] if self._tags else "", " ".join(data.split())))


ISO_DAY = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")


def parse_html_index(body: bytes, feed: dict) -> list[dict]:
    """News posts from a site that has a news page but no feed (format html_index).

    Every link on the page's own host whose path matches feed["item_path"] is one post. Inside the link, the text of the
    first heading is the title; without a heading, the first piece of text that is not the date, a
    label in feed["labels"] or "Read more". The rest of the link's text is the summary. The date comes
    from a <time datetime> element, a YYYY-MM-DD in the text, or one in the address. A page with no
    matching link raises an error, so a changed layout shows in feeds_failed instead of as silence."""
    page = _LinkBlocks()
    page.feed(body.decode("utf-8", "replace"))
    item_path = re.compile(feed["item_path"])
    labels = {name_key(x) for x in feed.get("labels", [])} | {name_key("Read more")}
    host = urllib.parse.urlsplit(feed["url"]).hostname
    items, seen = [], set()
    for link in page.links:
        url = urllib.parse.urljoin(feed["url"], link["href"].strip())
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or parts.hostname != host or not item_path.fullmatch(parts.path) or url in seen:
            continue
        seen.add(url)
        pieces = [(tag, text) for tag, text in link["pieces"] if text.strip("↗→ ")]
        heading = next((t for tag, t in pieces if tag in {"h1", "h2", "h3", "h4", "h5", "h6"}), None)
        rest = [t for _, t in pieces if not ISO_DAY.fullmatch(t) and name_key(t.strip("↗→ ")) not in labels]
        title = heading or (rest[0] if rest else "")
        if not title:
            continue
        summary = " ".join(t for t in rest if t != title)
        m = ISO_DAY.search(link["datetime"] or "") or ISO_DAY.search(" ".join(t for _, t in pieces)) or ISO_DAY.search(parts.path)
        when = None
        if m:
            try:
                when = dt.datetime(int(m[1]), int(m[2]), int(m[3]), tzinfo=dt.timezone.utc)
            except ValueError:
                when = None
        items.append({"title": title, "link": url, "published": iso(when) if when else None, "text": summary})
    if not items:
        raise ValueError(f"no links matching {feed['item_path']} on the page; its layout may have changed")
    return items


TRACKER_ROW = re.compile(r"^\|\s*\[(?P<name>[^\]]+)\]\((?P<anchor>#[^)\s]+)\)\s*\|(?P<product>[^|]*)\|(?P<cve>[^|]*)\|"
                         r"(?P<date>[^|]*)\|", re.M)
CVE_RANGE = re.compile(r"(CVE-\d{4}-)(\d{4,})\s+(?:through|to)\s+CVE-\d{4}-(\d{4,})", re.I)


def cves_with_ranges(text: str) -> list[str]:
    """CVE IDs in text, with "CVE-2026-77876 through CVE-2026-77881" written out (50 IDs at most)."""
    out = cves_in(text)
    for m in CVE_RANGE.finditer(text.translate(DASHES)):
        a, b = int(m.group(2)), int(m.group(3))
        if 0 < b - a <= 50:
            out += [f"{m.group(1).upper()}{n}" for n in range(a, b + 1)]
    return sorted(set(out))


def parse_tracker(body: bytes, feed: dict) -> list[dict]:
    """Entries of a curated list of named vulnerabilities: name, other names, CVEs, link, date.

    format markdown_table reads a README table whose rows start "| [Name](#anchor) | product | CVE |
    date |", with the full CVE list from the entry's "- **CVEs:**" line. format x2shell_json reads
    {"vulnerabilities": [{"slug", "name", "aliases", "cves", "disclosedDate"}]}.
    """
    fmt, url = feed.get("format"), feed["url"]
    items = []
    if fmt == "markdown_table":
        text = body.decode("utf-8", "replace")
        page = feed.get("page_url") or url
        for m in TRACKER_ROW.finditer(text):
            name, anchor = m.group("name").strip(), m.group("anchor")
            cves = cves_with_ranges(m.group("cve"))
            sec = re.search(rf"^###\s+{re.escape(name)}\s*$(?P<body>.*?)(?=^###\s|\Z)", text, re.M | re.S)
            line = re.search(r"^- \*\*CVEs?:\*\*(?P<l>.*)$", sec.group("body"), re.M) if sec else None
            if line:
                cves = sorted(set(cves) | set(cves_with_ranges(line.group("l"))))
            items.append({"name": name, "aliases": [], "cves": cves, "link": page + anchor,
                          "published": (parse_date_any(m.group("date").strip()) or None),
                          "title": f"{name}: {m.group('product').strip()}"})
    elif fmt == "x2shell_json":
        doc = json.loads(body)
        for v in doc.get("vulnerabilities", []) if isinstance(doc, dict) else []:
            if not isinstance(v, dict) or not isinstance(v.get("name"), str):
                continue
            cves = sorted({c for x in v.get("cves") or [] if isinstance(x, str) for c in cves_with_ranges(x)})
            items.append({"name": v["name"].strip(), "aliases": [a for a in v.get("aliases") or [] if isinstance(a, str)],
                          "cves": cves, "link": f"{feed.get('page_url') or url}#{v.get('slug') or name_key(v['name'])}",
                          "published": parse_date_any(str(v.get("disclosedDate") or "")),
                          "title": f"{v['name']}: {v.get('component') or ''}".strip(": ")})
    else:
        raise ValueError(f"unknown tracker format {fmt!r}")
    for it in items:
        it["published"] = iso(it["published"]) if it["published"] else None
    return items


def tracker_hits(items: list[dict], meta: dict, known: Known) -> list[dict]:
    """One hit per tracker entry, under the name the data already uses when one of its names is known."""
    hits = []
    for it in items:
        names = [it["name"]] + it.get("aliases", [])
        shown = next((n for n in names if name_key(n) in known.cves), it["name"])
        if not good_name(shown, known, strong=True):
            continue
        also = [n for n in names if n != shown]
        cves = ", ".join(it["cves"]) or "no CVE"
        hits.append({"name": shown, "cves": it["cves"], "url": it["link"], "kind": "name_tracker",
                     "source": meta.get("source", meta.get("id")), "pattern": "tracker_entry",
                     "evidence": f"{it['title']} ({cves})" + (f"; also called {', '.join(also)}" if also else ""),
                     "title": it["title"], "published": it.get("published")})
    return hits


def parse_date_any(value: str) -> dt.datetime | None:
    from email.utils import parsedate_to_datetime
    for f in (parsedate_to_datetime, parse_iso):
        try:
            t = f(value)
            if t.tzinfo is None:
                t = t.replace(tzinfo=dt.timezone.utc)
            return t.astimezone(dt.timezone.utc)
        except (TypeError, ValueError, IndexError):
            continue
    return None


def download_feeds(feeds: list[dict], repo: str, cache: Path | None, offline: bool):
    """Download every feed in parallel. Returns {id: (items, error)}."""
    def one(f):
        cached = cache / f"{f['id']}.xml" if cache else None
        try:
            if offline:
                if not cached or not cached.exists():
                    return f["id"], [], "no cached copy"
                body = cached.read_bytes()
            else:
                body = fetch(f["url"], repo)
                if cached:
                    cached.parent.mkdir(parents=True, exist_ok=True)
                    cached.write_bytes(body)
            if f.get("format") == "html_index":
                return f["id"], parse_html_index(body, f), None
            head = body.lstrip()[:300].lower()
            if head.startswith(b"<!doctype html") or head.startswith(b"<html"):
                raise ValueError("the site sent a web page, not a feed (often a bot check or an error page)")
            if f.get("kind") == "name_tracker":
                return f["id"], parse_tracker(body, f), None
            if f.get("format") == "hn_search_json":
                return f["id"], parse_hn_search(body), None
            return f["id"], parse_feed(body, untitled=f.get("format") == "mastodon_rss"), None
        except Exception as e:  # one broken feed must not stop the others
            reason = getattr(e, "reason", None)
            detail = f"{e}" if not isinstance(e, urllib.error.URLError) or isinstance(e, urllib.error.HTTPError) \
                else f"{reason!r}"
            return f["id"], [], " ".join(f"{type(e).__name__}: {detail}".split())[:300]

    with cf.ThreadPoolExecutor(max_workers=FEED_WORKERS) as pool:
        return {fid: (items, err) for fid, items, err in pool.map(one, feeds)}


def scan_items(items: list[dict], meta: dict, since: dt.datetime | None, known: Known) -> list[dict]:
    hits = []
    # A blog's or advisory list's own name in its titles (VulnCheck, SCHUTZWERK-SA-…) is not a lead.
    own = {name_key(w) for w in re.findall(r"[A-Za-z0-9]+", f"{meta.get('source', '')} {meta.get('id', '')}")}
    for it in items:
        if is_banned(it["link"]):
            continue
        if since and it.get("published") and parse_iso(it["published"]) < since:
            continue
        text = f"{it['title']}\n{it.get('text') or it.get('excerpt') or ''}"
        for f in find_names(text, known, prose=True, title=it["title"],
                            title_names=meta["kind"] in ("researcher_feed", "mailing_list", "conference"),
                            talk_title=meta["kind"] == "conference"):
            if name_key(f["name"]) in own or name_key(f["name"].split("-")[0]) in own:
                continue
            hits.append({**f, "cves": sorted(set(it.get("cves") or []) | set(cves_in(text))),
                         "kind": meta["kind"], "source": meta["source"],
                         "url": it["link"], "published": it.get("published"), "title": it["title"]})
    return hits


def poc_items(poc_dir: Path, since: dt.datetime) -> list[dict]:
    """Repositories in a sparse checkout of nomi-sec/PoC-in-GitHub (one JSON file per CVE) created
    after since. Repository names and descriptions often carry the flaw's name next to its CVE."""
    items = []
    for f in sorted(poc_dir.glob("[12][0-9][0-9][0-9]/CVE-*.json")):
        cve = normalize_cve(f.stem)
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            continue
        try:
            repos = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for r in repos if isinstance(repos, list) else []:
            created, url = r.get("created_at"), r.get("html_url") or ""
            if not created or not url.startswith("https://github.com/") or parse_iso(created) <= since:
                continue
            items.append({"title": (r.get("name") or "").replace("_", " "), "link": url, "published": created,
                          "text": r.get("description") or "", "cves": [cve]})
    return items


# ---------------------------------------------------------------- leads file

def merge(hits: list[dict], leads: dict, known: Known, now: dt.datetime, seen: dict | None = None) -> list[dict]:
    """Fold hits into leads.json. Returns the leads that are new or gained a source this run.
    seen records when each name was first found, names already in the dataset included, so that
    compare can tell whether the finder or Vulnerability Garden had a name first."""
    by_key = {l["key"]: l for l in leads.get("leads", [])}
    touched = []
    for h in hits:
        k = name_key(h["name"])
        if seen is not None:
            seen.setdefault(k, {"name": h["name"], "first_seen": iso(now), "source": h["url"]})
        has = known.cves.get(k)
        if has is None and k in known.parts_of_aliases:
            continue  # part of a longer name in the data, such as PHPocalypse in "PHP2Shell (PHPocalypse)"
        known_as = []
        if has is not None:
            extra = [c for c in h["cves"] if c not in has and c not in known.listed.get(k, ())]
            if not extra:
                continue  # already in the dataset with these CVEs
            status = "known_name_new_cve"
        elif h["cves"] and all(c in known.by_cve for c in h["cves"]):
            if h["pattern"] not in ("tracker_entry", "naming_phrase"):
                continue  # most often the product name next to a CVE the data already has
            extra = list(h["cves"])
            status = "other_name_known_cve"
            known_as = sorted({n for c in h["cves"] for n in known.by_cve[c]})
        else:
            extra = list(h["cves"])
            status = "new_name"
        lead = by_key.get(k)
        if lead is None:
            lead = by_key[k] = {"key": k, "name": h["name"], "status": status, "cves": [],
                                "first_seen": iso(now), "last_seen": iso(now), "sources": []}
        if any(s["url"] == h["url"] for s in lead["sources"]):
            continue
        lead["status"] = status
        if known_as:
            lead["known_as"] = known_as
        else:
            lead.pop("known_as", None)
        lead["cves"] = sorted(set(lead["cves"]) | set(extra))
        lead["last_seen"] = iso(now)
        src = {k2: h[k2] for k2 in ("kind", "source", "url", "published", "pattern", "evidence", "title")
               if h.get(k2)}
        src["found_at"] = iso(now)
        lead["sources"].append(src)
        lead["confidence"] = confidence(lead)
        if lead not in touched:
            touched.append(lead)
    cutoff = now - dt.timedelta(days=KEEP_DAYS)
    kept = [l for l in by_key.values() if parse_iso(l["last_seen"]) >= cutoff]
    order = {"high": 0, "medium": 1, "low": 2}
    kept.sort(key=lambda l: (l["last_seen"], -order[l["confidence"]], l["key"]), reverse=True)
    leads["leads"] = kept
    return touched


def settle(leads: dict, known: Known) -> list[dict]:
    """Take out the leads that the data or the ignore list has settled since they were found.

    A lead is settled when its name is on the ignore list, or when the data now has the name with
    every CVE the lead gave. A name now in the data that still lacks some of the lead's CVEs stays,
    as known_name_new_cve with only the missing CVEs. Returns the leads taken out, each with why.
    """
    kept, settled = [], []
    for lead in leads.get("leads", []):
        k = lead["key"]
        if k in known.ignored:
            settled.append({"name": lead["name"], "why": "on the ignore list"})
            continue
        words = {w.lower() for w in lead["name"].split()}
        if words & MONTHS or ORDINAL.fullmatch(lead["name"]):
            settled.append({"name": lead["name"], "why": "a date, not a name"})
            continue
        own = {name_key(w) for src in lead.get("sources", []) for w in re.findall(r"[A-Za-z0-9]+", src.get("source", ""))}
        if lead.get("sources") and k in own:
            settled.append({"name": lead["name"], "why": "the name of the feed it came from"})
            continue
        has = known.cves.get(k)
        if has is None and k in known.parts_of_aliases:
            settled.append({"name": lead["name"], "why": "part of a longer name in the data"})
            continue
        if has is not None:
            missing = sorted(c for c in lead.get("cves", []) if c not in has and c not in known.listed.get(k, ()))
            if not missing:
                settled.append({"name": lead["name"], "why": "in the data with these CVEs"})
                continue
            lead["status"], lead["cves"] = "known_name_new_cve", missing
        kept.append(lead)
    leads["leads"] = kept
    return settled


def confidence(lead: dict) -> str:
    patterns = {s["pattern"] for s in lead["sources"]}
    places = {s["source"] for s in lead["sources"]}
    if "naming_phrase" in patterns or len(places) >= 2:
        return "high"
    if patterns & {"quoted_name", "title_lead", "name_before_noun", "tracker_entry"}:
        return "medium"
    return "low"


def summary_md(touched, feed_status, stats) -> str:
    lines = ["# Name leads", "",
             f"CVE records read: {stats['records_read']} of {stats['records_changed']} changed "
             f"({stats['records_missing']} not in the checkout).", ""]
    if not stats["deltalog_covers_gap"]:
        lines += ["**The CVE change log no longer reaches back to the last scan, so some record changes "
                  "were not read.**", ""]
    lines += ["| Feed | Items | Result |", "| --- | --- | --- |"]
    for fid, (n, err) in sorted(feed_status.items()):
        lines.append(f"| {fid} | {n} | {'failed: ' + err if err else 'read'} |")
    lines += ["", f"## New or changed leads: {len(touched)}", ""]
    for l in touched[:200]:
        s = l["sources"][-1]
        cves = ", ".join(l["cves"]) or "no CVE given"
        lines.append(f"- **{l['name']}** ({l['status'].replace('_', ' ')}, {l['confidence']}): {cves}. "
                     f"{s['source']}: {s['url']}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- commands

def cmd_scan(a) -> int:
    now = utc_now()
    out = Path(a.out)
    known = Known(Path(a.data), Path(a.ignore) if a.ignore else out / "ignore.json")
    if a.kev:
        kev = load_json(Path(a.kev), {}) or {}
        known.add_products(v.get(k) for v in kev.get("vulnerabilities", []) for k in ("vendorProject", "product"))
    state = load_json(out / "state.json", {}) or {}
    leads = load_json(out / "leads.json", {}) or {}
    repo = os.environ.get("GITHUB_REPOSITORY", "mayur-esh/named-vulnerabilities")

    ids, newest, covered = changed_since(load_json(Path(a.deltalog), []), state.get("cvelist_cursor"))

    if a.feeds_since:
        since = parse_iso(a.feeds_since)
    elif state.get("feeds_since"):
        since = parse_iso(state["feeds_since"])
    else:
        since = now - dt.timedelta(days=2)
    feeds = load_json(Path(a.feeds), {}).get("feeds", [])
    feeds = [f for f in feeds if f.get("enabled", True) and not is_banned(f["url"])]
    results = download_feeds(feeds, repo, Path(a.feed_cache) if a.feed_cache else None, a.no_download)
    sets, feed_status = [], {}  # (items, meta)
    tracker_sets = []
    for f in feeds:
        items, err = results[f["id"]]
        feed_status[f["id"]] = (len(items), err)
        (tracker_sets if f.get("kind") == "name_tracker" else sets).append((items, f))
    for m in a.mirror or []:
        doc = load_json(Path(m), {}) or {}
        items = doc.get("items", [])
        feed_status[f"mirror:{Path(m).parent.name}"] = (len(items), None if items else "no items")
        sets.append((items, {"kind": "news_feed", "source": doc.get("source", m)}))
    if a.poc_dir:
        items = poc_items(Path(a.poc_dir), since)
        feed_status["PoC-in-GitHub"] = (len(items), None)
        sets.append((items, {"kind": "poc_repository", "source": "PoC-in-GitHub"}))

    # Read the changed records, and the records of CVEs the feeds mention, so that their product
    # names are known before names are looked for.
    mentioned = {c for items, _ in sets for it in items for c in (it.get("cves") or [])
                 + cves_in(f"{it.get('title', '')} {it.get('text') or it.get('excerpt') or ''}")}
    docs, missing = load_records(Path(a.cvelist), set(ids) | mentioned, known)
    read = sum(1 for c in ids if c in docs)
    rec_hits = scan_records(ids, docs, known)
    feed_hits = [h for items, meta in sets for h in scan_items(items, meta, since, known)]
    feed_hits += [h for items, meta in tracker_sets for h in tracker_hits(items, meta, known)]
    seen = state.get("seen_names") or {}
    settled = settle(leads, known)
    touched = merge(rec_hits + feed_hits, leads, known, now, seen)
    cutoff = now - dt.timedelta(days=KEEP_DAYS)
    state["seen_names"] = {k: v for k, v in sorted(seen.items()) if parse_iso(v["first_seen"]) >= cutoff}
    leads.update({
        "note": "Leads for named vulnerabilities, found without Vulnerability Garden. A lead is not data: "
                "confirm the name and every CVE from the researcher's write-up or the vendor advisory "
                "before adding a row. News sites are leads only. Kept for 60 days after last seen.",
        "generated_at": iso(now),
    })
    dump_json(out / "leads.json", leads)
    failed = sorted(fid for fid, (_, err) in feed_status.items() if err)
    state.update({"cvelist_cursor": newest or state.get("cvelist_cursor"), "feeds_since": iso(now)})
    dump_json(out / "state.json", state)
    stats = {"records_changed": len(ids), "records_read": read, "records_missing": len(ids) - read,
             "deltalog_covers_gap": covered}
    dump_json(out / "last_checked.json", {
        "checked_at": iso(now), "cve_records_changed": len(ids), "cve_records_read": read,
        "cve_records_not_found": len(ids) - read, "deltalog_reaches_last_scan": covered,
        "feeds_read": len(feed_status) - len(failed), "feeds_failed": failed,
        "feed_errors": {fid: feed_status[fid][1] for fid in failed},
        "new_or_changed_leads": len(touched), "leads_kept": len(leads["leads"]),
        "leads_settled": settled,
        "run_url": (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{repo}/actions/runs/"
                    f"{os.environ['GITHUB_RUN_ID']}" if os.environ.get("GITHUB_RUN_ID") else None),
    })
    md = summary_md(touched, feed_status, stats)
    if settled:
        md += "\n## Leads settled since the last run\n\n" + "".join(
            f"- {x['name']}: {x['why']}\n" for x in settled)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(md)
    else:
        print(md)
    for fid in failed:
        print(f"::warning::Feed {fid} failed: {feed_status[fid][1]}")
    print(f"{len(touched)} new or changed lead(s); {len(settled)} settled; {len(leads['leads'])} kept.")
    return 0


def garden_entries(path: Path) -> list[dict]:
    """Entries of the Garden's vulns.json, read leniently (the file is not strict JSON)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    out = []
    for block in re.findall(r"\{(.*?)\n\s*\}", text, re.S):
        name = re.search(r'"name":\s*"(.*?)",\s*\n', block)
        added = re.search(r'"date-added":\s*"(\d{2})/(\d{2})/(\d{2})"', block)
        if not name:
            continue
        date = None
        if added:
            m, d, y = map(int, added.groups())
            date = dt.date(2000 + y, m, d)
        out.append({"name": name.group(1), "date_added": date, "cves": cves_in(block)})
    return out


def cmd_compare(a) -> int:
    since = dt.date.fromisoformat(a.since)
    leads = load_json(Path(a.leads), {}) or {}
    found = {l["key"]: l["first_seen"] for l in leads.get("leads", [])}
    if a.state:
        for k2, v in ((load_json(Path(a.state), {}) or {}).get("seen_names") or {}).items():
            found.setdefault(k2, v["first_seen"])
    known = Known(Path(a.data), None)
    rows, hit = [], 0
    for e in garden_entries(Path(a.garden)):
        if not e["date_added"] or e["date_added"] < since:
            continue
        k = name_key(e["name"])
        if k in found:
            how = f"found {found[k][:10]}"
        else:
            how = "already in data" if k in known.cves else "missed"
        hit += how.startswith("found")
        rows.append((e["date_added"].isoformat(), e["name"], ", ".join(e["cves"]) or "-", how))
    print("| Garden date added | Name | CVEs | Leads |\n| --- | --- | --- | --- |")
    for r in sorted(rows, reverse=True):
        print("| " + " | ".join(r) + " |")
    new = [r for r in rows if r[3] != "already in data"]
    print(f"\nFound {hit} of {len(new)} Garden names that were not already in the data.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--data", default=str(DATA), help="data folder (default: data/)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--deltalog", required=True)
    s.add_argument("--cvelist", required=True)
    s.add_argument("--feeds", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--mirror", action="append")
    s.add_argument("--feed-cache")
    s.add_argument("--no-download", action="store_true", help="read feeds from --feed-cache only")
    s.add_argument("--poc-dir", help="sparse checkout of nomi-sec/PoC-in-GitHub (year folders)")
    s.add_argument("--kev", help="CISA KEV JSON; its vendor and product names are not leads")
    s.add_argument("--ignore", help="ignore list (default: OUT/ignore.json)")
    s.add_argument("--feeds-since", help="read feed items published after this UTC time (default: last scan)")
    k = sub.add_parser("compare")
    k.add_argument("--garden", required=True)
    k.add_argument("--leads", required=True)
    k.add_argument("--state", help="state.json, whose seen_names also count names already in the data")
    k.add_argument("--since", required=True)
    a = p.parse_args()
    return {"scan": cmd_scan, "compare": cmd_compare}[a.cmd](a)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, ET.ParseError, subprocess.CalledProcessError) as e:
        print(f"::error::{type(e).__name__}: {e}")
        sys.exit(1)
