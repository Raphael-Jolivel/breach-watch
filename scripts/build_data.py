"""Build the website into _site/.

Steps:
  1. Download the public breach list from Have I Been Pwned (HIBP).
  2. Read the incidents added by hand in data/incidents.yml.
  3. Check and clean both, then merge them, newest first.
  4. Copy site/ to _site/ and write breaches.json, advice.json and feed.xml in it.

If anything looks wrong, the script stops with an error before writing anything.
The deployment then fails, and the previous version of the site stays online.
"""

import argparse
import json
import os
import re
import shutil
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime, timezone
from email.utils import format_datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, urlsplit

import yaml

ROOT = Path(__file__).resolve().parent.parent
HIBP_URL = "https://haveibeenpwned.com/api/v3/breaches"
HIBP_PAGE = "https://haveibeenpwned.com/Breach/"
MIN_BREACHES = 800  # HIBP listed 1,065 breaches in December 2026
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


# --- Have I Been Pwned --------------------------------------------------------


def user_agent():
    """Tell HIBP which project is calling, as its documentation asks."""
    repository = os.environ.get("GITHUB_REPOSITORY")  # set by GitHub Actions
    link = f" (+https://github.com/{repository})" if repository else ""
    return f"breach-watch/1.0{link}"


def fetch_hibp():
    request = urllib.request.Request(HIBP_URL, headers={"User-Agent": user_agent()})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            if not is_https_url(response.geturl()):
                raise BuildError("Have I Been Pwned redirected to an insecure address")
            body = response.read(MAX_DOWNLOAD_BYTES + 1)
    except OSError as error:  # network errors, timeouts and HTTP error codes
        raise BuildError(f"could not download the HIBP list: {error}") from error
    if len(body) > MAX_DOWNLOAD_BYTES:
        raise BuildError("the HIBP list is far bigger than expected")
    return parse_json(body)


def parse_json(body):
    try:
        return json.loads(body)
    except ValueError as error:
        raise BuildError(f"the HIBP list is not valid JSON: {error}") from error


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


def merge(hibp, incidents):
    """Put both lists together, most recently added first."""
    breaches = hibp + incidents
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

    # Malware lists and entries without a domain are not about one company, so
    # there is no company name to warn about.
    contact_leaked = any(rule["contact"] for rule in matching)
    warn = contact_leaked and bool(breach["domain"]) and not from_malware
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
        "(haveibeenpwned.com), CC BY 4.0, and incidents added by hand."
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
            f"Incident date: {breach['incident_date']}. "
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
                        help="use the small local test sample instead of the real API")
    parser.add_argument("--site-url", default="http://localhost:8000/",
                        help="public address of the site, used in the RSS feed")
    args = parser.parse_args()

    try:
        if args.sample:
            sample = ROOT / "tests" / "fixtures" / "hibp_sample.json"
            hibp = load_hibp(parse_json(sample.read_bytes()), min_breaches=1)
        else:
            hibp = load_hibp(fetch_hibp())
        incidents = load_incidents((ROOT / "data" / "incidents.yml").read_text("utf-8"))
        advice = json.loads((ROOT / "data" / "advice.json").read_text("utf-8"))
        breaches = [add_advice(breach, advice) for breach in merge(hibp, incidents)]
        feed = build_feed(breaches, args.site_url)
        # Everything is ready and valid: only now do we write files.
        write_site(ROOT / "_site", breaches, advice, feed)
    except BuildError as error:
        sys.exit(f"error: {error}")
    print(f"built _site/ with {len(breaches)} breaches")


if __name__ == "__main__":
    main()
