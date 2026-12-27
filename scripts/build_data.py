"""Build the website into _site/.

Steps:
  1. Download the public breach list from Have I Been Pwned (HIBP).
  2. Download the last 12 months of incidents from Incident Details.
  3. Read the incidents added by hand in data/incidents.yml.
  4. Check and clean everything, remove duplicates, then merge, newest first.
  5. Copy site/ to _site/ and write breaches.json, advice.json and feed.xml in it.

If anything looks wrong, the script stops with an error before writing anything.
The deployment then fails, and the previous version of the site stays online.
"""

import argparse
import json
import os
import re
import shutil
import sys
import time
import unicodedata
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta, timezone
from email.utils import format_datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

import yaml

ROOT = Path(__file__).resolve().parent.parent
HIBP_URL = "https://haveibeenpwned.com/api/v3/breaches"
HIBP_PAGE = "https://haveibeenpwned.com/Breach/"
MIN_BREACHES = 800  # HIBP listed 1,065 breaches in December 2026
DETAILS_URL = "https://www.incidentdetails.com/api/v1/incidents"
DETAILS_PERIOD = timedelta(days=365)
DETAILS_PAGE_SIZE = 200  # the most the API accepts
MIN_DETAILS = 500  # about 1,700 incidents in December 2026
MAX_DETAILS = 10_000  # per query; more means the filters no longer work
DUPLICATE_PERIOD = timedelta(days=90)
MAX_DOWNLOAD_BYTES = 20_000_000
FEED_SIZE = 50


class BuildError(Exception):
    """The data cannot be trusted, so the build must stop."""


# --- Cleaning untrusted input -------------------------------------------------


class TextExtractor(HTMLParser):
    """Keep the text of an HTML fragment and drop the tags."""

    IGNORED = {"script", "style"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.ignored_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.IGNORED:
            self.ignored_depth += 1

    def handle_endtag(self, tag):
        if tag in self.IGNORED and self.ignored_depth:
            self.ignored_depth -= 1

    def handle_data(self, data):
        if not self.ignored_depth:
            self.parts.append(data)


def clean_text(value):
    """Return one line of text without control characters or extra spaces."""
    if not isinstance(value, str):
        raise ValueError(f"expected text, got {value!r}")
    printable = "".join(c if c.isprintable() else " " for c in value)
    return " ".join(printable.split())


def required_text(value, field):
    text = clean_text(value)
    if not text:
        raise ValueError(f"{field} is empty")
    return text


def strip_html(value):
    parser = TextExtractor()
    parser.feed(value)
    parser.close()
    return clean_text("".join(parser.parts))


def is_https_url(value):
    """Accept only plain https links. This rejects http:, javascript:, data:..."""
    if not isinstance(value, str) or re.search(r"\s", value):
        return False
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return parts.scheme == "https" and bool(parts.hostname) and "@" not in parts.netloc


def clean_date(value):
    """Return YYYY-MM-DD from a date, or from text that starts with a date."""
    if isinstance(value, date):  # YAML turns 2026-01-10 into a date
        return value.strftime("%Y-%m-%d")
    if not isinstance(value, str):
        raise ValueError(f"expected a date, got {value!r}")
    return date.fromisoformat(value[:10]).isoformat()


def clean_count(value):
    # bool is a kind of int in Python, so it needs its own check.
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"expected a number, zero or more, got {value!r}")
    return value


def clean_types(value):
    if not isinstance(value, list) or not value:
        raise ValueError("data types must be a list with at least one item")
    return [required_text(item, "data type") for item in value]


# --- Download -----------------------------------------------------------------


def user_agent():
    """Tell the source which project is calling, as HIBP's documentation asks."""
    repository = os.environ.get("GITHUB_REPOSITORY")  # set by GitHub Actions
    link = f" (+https://github.com/{repository})" if repository else ""
    return f"breach-watch/1.0{link}"


def fetch_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": user_agent()})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            if not is_https_url(response.geturl()):
                raise BuildError(f"{url} redirected to an insecure address")
            body = response.read(MAX_DOWNLOAD_BYTES + 1)
    except OSError as error:  # network errors, timeouts and HTTP error codes
        raise BuildError(f"could not download {url}: {error}") from error
    if len(body) > MAX_DOWNLOAD_BYTES:
        raise BuildError(f"the answer from {url} is far bigger than expected")
    return parse_json(body)


def parse_json(body):
    try:
        return json.loads(body)
    except ValueError as error:
        raise BuildError(f"a source did not answer with valid JSON: {error}") from error


# --- Have I Been Pwned --------------------------------------------------------


def is_excluded(raw):
    """Fabricated, retired and spam list entries are not real, current breaches."""
    return any(raw.get(flag) for flag in ("IsFabricated", "IsRetired", "IsSpamList"))


def convert_hibp(raw):
    """Turn one HIBP breach into our own format."""
    name = required_text(raw["Name"], "Name")
    sources = [HIBP_PAGE + quote(name, safe="")]
    if is_https_url(raw.get("DisclosureUrl")):
        sources.append(raw["DisclosureUrl"])

    labels = []
    if raw.get("IsStealerLog"):
        labels.append("stealer-log")
    if raw.get("IsMalware"):
        labels.append("malware")

    return {
        "id": f"hibp-{name}",
        "origin": "hibp",
        "name": required_text(raw["Title"], "Title"),
        "domain": clean_text(raw["Domain"]),
        "incident_date": clean_date(raw["BreachDate"]),
        "added_date": clean_date(raw["AddedDate"]),
        "affected": clean_count(raw["PwnCount"]),
        "data_types": clean_types(raw["DataClasses"]),
        # Only an explicit true counts as confirmed.
        "status": "confirmed" if raw.get("IsVerified") is True else "unconfirmed",
        "labels": labels,
        "summary": {"en": strip_html(raw["Description"])},
        "sources": sources,
    }


def load_hibp(raw_list, min_breaches=MIN_BREACHES):
    if not isinstance(raw_list, list):
        raise BuildError("the HIBP list does not have the expected format")
    breaches = []
    for raw in raw_list:
        try:
            if not is_excluded(raw):
                breaches.append(convert_hibp(raw))
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            # One bad entry is skipped. Many bad entries trip the check below.
            print(f"warning: skipped an invalid HIBP entry: {error!r}", file=sys.stderr)
    if len(breaches) < min_breaches:
        raise BuildError(
            f"only {len(breaches)} valid HIBP breaches, expected at least {min_breaches}"
        )
    return breaches


# --- Incident Details ---------------------------------------------------------


def fetch_details(language):
    """Download every page of recent data incidents, in one language.

    We never ask for "claimed" incidents, which only the attackers talk about.
    """
    since = (date.today() - DETAILS_PERIOD).isoformat()
    items = []
    for confidence in ("confirmed", "reported"):
        for impact in ("data-theft", "exposure"):
            offset, total = 0, 1
            while offset < total:
                query = urlencode({
                    "since": since, "confidence": confidence, "impact": impact,
                    "lang": language, "limit": DETAILS_PAGE_SIZE, "offset": offset,
                })
                page = fetch_json(f"{DETAILS_URL}?{query}")
                try:
                    total = page["total"]
                    items.extend(page["items"])
                    offset += DETAILS_PAGE_SIZE
                    if total > MAX_DETAILS:
                        raise BuildError("Incident Details returned far too many incidents")
                except (KeyError, TypeError) as error:
                    raise BuildError("Incident Details changed its format") from error
                time.sleep(0.2)  # be gentle with a free service
    return items


def convert_details(raw, french):
    """Turn one Incident Details record into our own format.

    The source does not list the types of data. We leave the list empty rather
    than guess it: summaries also name data that did NOT leak.
    """
    if not re.fullmatch(r"INC-\d{4}-\d+", raw["id"]):
        raise ValueError(f"unexpected id: {raw['id']!r}")
    # The API ignores filters it does not understand, so check the answer too.
    if raw["confidence"] not in ("confirmed", "reported"):
        raise ValueError(f"{raw['id']} is only a claim")
    if not is_https_url(raw["url"]):
        raise ValueError(f"{raw['id']} has no https link")

    texts = {"en": raw}
    if french:
        texts["fr"] = french
    return {
        "id": raw["id"],
        "origin": "incident-details",
        "name": required_text(raw["victim"], "victim"),
        "headline": {lang: strip_html(text["title"]) for lang, text in texts.items()},
        "domain": "",
        "incident_date": None,  # the API only gives the date it became public
        "added_date": clean_date(raw["disclosed"]),
        "affected": None,
        "data_types": [],
        "status": "confirmed" if raw["confidence"] == "confirmed" else "unconfirmed",
        "labels": [],
        "summary": {lang: strip_html(text["summary"]) for lang, text in texts.items()},
        "sources": [raw["url"]],
    }


def load_details(english, french, min_incidents=MIN_DETAILS):
    incidents = {}  # by id, because a record can move to the next page meanwhile
    try:
        french_by_id = {raw["id"]: raw for raw in french}
        for raw in english:
            try:
                incidents[raw["id"]] = convert_details(raw, french_by_id.get(raw["id"]))
            except (KeyError, TypeError, ValueError) as error:
                print(f"warning: skipped an Incident Details entry: {error!r}",
                      file=sys.stderr)
    except (KeyError, TypeError) as error:
        raise BuildError("Incident Details changed its format") from error
    if len(incidents) < min_incidents:
        raise BuildError(
            f"only {len(incidents)} valid incidents from Incident Details, "
            f"expected at least {min_incidents}"
        )
    return list(incidents.values())


# --- Incidents added by hand --------------------------------------------------


def convert_incident(raw):
    """Turn one entry of incidents.yml into our own format."""
    incident_id = required_text(raw["id"], "id")
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", incident_id):
        raise ValueError("id may only contain lowercase letters, digits and dashes")
    if raw["status"] not in ("confirmed", "unconfirmed"):
        raise ValueError("status must be confirmed or unconfirmed")

    sources = raw["sources"]
    if not isinstance(sources, list) or not sources:
        raise ValueError("at least one source is required")
    for url in sources:
        if not is_https_url(url):
            raise ValueError(f"source is not an https link: {url!r}")

    incident_date = clean_date(raw["incident_date"])
    added_date = clean_date(raw["added_date"])
    if incident_date > added_date:
        raise ValueError("incident_date is after added_date")

    affected = raw.get("affected")
    return {
        "id": f"manual-{incident_id}",
        "origin": "manual",
        "name": required_text(raw["title"], "title"),
        "domain": clean_text(raw["domain"]),
        "incident_date": incident_date,
        "added_date": added_date,
        "affected": None if affected is None else clean_count(affected),
        "data_types": clean_types(raw["data_types"]),
        "status": raw["status"],
        "labels": [],
        "summary": {
            language: required_text(strip_html(raw["summary"][language]), "summary")
            for language in ("en", "fr")
        },
        "sources": sources,
    }


def load_incidents(text):
    """Read incidents.yml. We write this file, so any mistake stops the build."""
    try:
        document = yaml.safe_load(text)  # safe_load cannot run code, unlike load
    except yaml.YAMLError as error:
        raise BuildError(f"incidents.yml is not valid YAML: {error}") from error
    if not isinstance(document, dict) or not isinstance(document.get("incidents"), list):
        raise BuildError("incidents.yml must contain a list called incidents")

    incidents = []
    for number, raw in enumerate(document["incidents"], start=1):
        try:
            incidents.append(convert_incident(raw))
        except KeyError as error:
            raise BuildError(f"incident {number}: missing field {error}") from error
        except (AttributeError, TypeError, ValueError) as error:
            raise BuildError(f"incident {number}: {error}") from error
    return incidents


# --- Merge and advice ---------------------------------------------------------


def company_key(name):
    """Simplify a name to compare it: "DoorDash (2026)" becomes "doordash"."""
    without_notes = re.sub(r"\(.*?\)", "", name)
    letters = unicodedata.normalize("NFKD", without_notes)  # splits é into e + accent
    return "".join(c for c in letters if c.isalnum()).lower()


def remove_duplicates(details, others):
    """Drop the Incident Details entries that another source already covers.

    Two entries are the same breach when the company is the same and the dates are
    close. The other entry stays, because it lists the types of data. An older
    breach of the same company is a different one, so both stay.
    """
    known_dates = {}
    for breach in others:
        site_name = breach["domain"].rpartition(".")[0]  # adobe.com gives adobe
        for key in {company_key(breach["name"]), company_key(site_name)} - {""}:
            dates = known_dates.setdefault(key, [])
            dates += [breach["incident_date"], breach["added_date"]]

    def is_duplicate(incident):
        day = date.fromisoformat(incident["added_date"])
        return any(abs(day - date.fromisoformat(other)) <= DUPLICATE_PERIOD
                   for other in known_dates.get(company_key(incident["name"]), []))

    return [incident for incident in details if not is_duplicate(incident)]


def merge(hibp, details, incidents):
    """Put the lists together, most recently added first."""
    others = hibp + incidents
    breaches = others + remove_duplicates(details, others)
    ids = [breach["id"] for breach in breaches]
    if len(ids) != len(set(ids)):
        raise BuildError("two entries have the same id")
    return sorted(breaches, key=lambda b: (b["added_date"], b["id"]), reverse=True)


def add_advice(breach, advice):
    """List the advice for a breach, most urgent first.

    The rules in advice.json are written in order of urgency, so keeping that
    order is enough.
    """
    leaked = set(breach["data_types"])
    from_malware = bool(breach["labels"])
    matching = [rule for rule in advice["rules"] if leaked & set(rule["types"])]
    known_types = {name for rule in advice["rules"] for name in rule["types"]}

    ids = [rule["id"] for rule in matching]
    if from_malware:
        ids.insert(0, "malware")
    if leaked - known_types:
        ids.append("fallback")
    if not leaked:
        ids.append("unlisted")  # the source does not say which types of data

    # Malware lists and HIBP entries without a domain are not about one company,
    # so there is no company name to warn about.
    about_company = bool(breach["domain"]) or breach["origin"] == "incident-details"
    contact_leaked = not leaked or any(rule["contact"] for rule in matching)
    warn = contact_leaked and about_company and not from_malware
    return {**breach, "advice": ids, "phishing_warning": warn}


# --- Output -------------------------------------------------------------------


def build_feed(breaches, site_url):
    """Return the RSS feed. ElementTree escapes special characters for us."""
    rss = ET.Element("rss", version="2.0")
    channel = ET.SubElement(rss, "channel")
    ET.SubElement(channel, "title").text = "Breach Watch"
    ET.SubElement(channel, "link").text = site_url
    ET.SubElement(channel, "description").text = (
        "Recently added data breaches. Data from Have I Been Pwned "
        "(haveibeenpwned.com) and Incident Details (incidentdetails.com), both "
        "CC BY 4.0, and incidents added by hand."
    )
    for breach in breaches[:FEED_SIZE]:
        added = datetime.fromisoformat(breach["added_date"]).replace(tzinfo=timezone.utc)
        unconfirmed = " (unconfirmed)" if breach["status"] == "unconfirmed" else ""
        item = ET.SubElement(channel, "item")
        ET.SubElement(item, "title").text = breach["name"] + unconfirmed
        ET.SubElement(item, "link").text = breach["sources"][0]
        ET.SubElement(item, "guid", isPermaLink="false").text = breach["id"]
        ET.SubElement(item, "pubDate").text = format_datetime(added, usegmt=True)
        ET.SubElement(item, "description").text = (
            f"Incident date: {breach['incident_date'] or 'unknown'}. "
            f"Date added: {breach['added_date']}. {breach['summary']['en']}"
        )
    ET.indent(rss)
    return ET.tostring(rss, encoding="utf-8", xml_declaration=True)


def write_site(output, breaches, advice, feed):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if output.exists():
        shutil.rmtree(output)
    shutil.copytree(ROOT / "site", output)
    write_json(output / "breaches.json", {"generated": now, "breaches": breaches})
    write_json(output / "advice.json", advice)
    (output / "feed.xml").write_bytes(feed)


def write_json(path, content):
    text = json.dumps(content, ensure_ascii=False, separators=(",", ":"))
    path.write_text(text, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Build the website into _site/")
    parser.add_argument("--sample", action="store_true",
                        help="use the small local test samples instead of the real APIs")
    parser.add_argument("--site-url", default="http://localhost:8000/",
                        help="public address of the site, used in the RSS feed")
    args = parser.parse_args()

    try:
        if args.sample:
            samples = ROOT / "tests" / "fixtures"
            hibp = load_hibp(parse_json((samples / "hibp_sample.json").read_bytes()), 1)
            raw = parse_json((samples / "details_sample.json").read_bytes())
            details = load_details(raw["en"], raw["fr"], 1)
        else:
            hibp = load_hibp(fetch_json(HIBP_URL))
            details = load_details(fetch_details("en"), fetch_details("fr"))
        incidents = load_incidents((ROOT / "data" / "incidents.yml").read_text("utf-8"))
        advice = json.loads((ROOT / "data" / "advice.json").read_text("utf-8"))
        breaches = [add_advice(breach, advice) for breach in merge(hibp, details, incidents)]
        feed = build_feed(breaches, args.site_url)
        # Everything is ready and valid: only now do we write files.
        write_site(ROOT / "_site", breaches, advice, feed)
    except BuildError as error:
        sys.exit(f"error: {error}")
    print(f"built _site/ with {len(breaches)} breaches")


if __name__ == "__main__":
    main()
