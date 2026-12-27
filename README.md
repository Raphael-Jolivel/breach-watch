# Breach Watch

A free website that lists recent data breaches and explains, in plain English or
French, what to do about each one. It is made for people who are not technical.

- **No tracking:** no cookies, no analytics, no accounts.
- **No cost:** it runs on GitHub Pages and GitHub Actions, without a server or a database.
- **No stolen data:** only public facts about incidents, with links to their sources.

> Screenshot: add an image as `docs/screenshot.png`, then replace this line with
> `![The Breach Watch website](docs/screenshot.png)`.

## How it works

```mermaid
flowchart LR
    hibp["Have I Been Pwned<br>public breach list"] --> script
    details["Incident Details<br>last 12 months"] --> script
    yaml["data/incidents.yml<br>added by hand"] --> script
    advice["data/advice.json<br>what to do"] --> script
    pages["site/<br>HTML, CSS, JS"] --> script
    script["scripts/build_data.py<br>check, clean, merge,<br>remove duplicates"] --> output["_site/"]
    output --> deploy["GitHub Pages"]
    deploy --> browser["Visitor's browser"]
```

Twice a day, GitHub Actions runs `scripts/build_data.py`. The script downloads both
public lists, removes entries that are fabricated, retired or spam lists, cleans the
text, adds the advice and writes the complete website into `_site/`. That folder is
generated, so it is never committed.

If a download fails, or a list is far too short (under 800 breaches from Have I Been
Pwned or 500 from Incident Details), the script stops with an error. Nothing is deployed
and the previous version stays online.

### The two lists

| | Have I Been Pwned | Incident Details |
|---|---|---|
| Used for | All its breaches | Data incidents of the last 12 months |
| Types of leaked data | Listed, so the advice is specific | Not listed, so the advice is general |
| Descriptions | English | English and French |
| "Unconfirmed" means | Not verified by Have I Been Pwned | Reported by the press or researchers, not confirmed by the company or an authority |

Incidents that only the attackers talk about ("claimed") are left out.

**Duplicates:** an Incident Details entry is dropped when another source has the same
company name (or website name) with a date less than 90 days apart. The Have I Been Pwned
card stays, because it lists the types of data. An older breach of the same company is a
different one, so it keeps its own card.

| Path | Role |
|---|---|
| `scripts/build_data.py` | Downloads, checks and merges the data, and writes the RSS feed |
| `data/incidents.yml` | Incidents added by hand |
| `data/advice.json` | Advice for each type of data, **most urgent first** |
| `site/index.html`, `site/style.css` | Structure and appearance of the page |
| `site/app.js` | Cards, search, filters, "My services" |
| `site/i18n.js` | Interface text in English and French |
| `tests/` | Tests, using small made-up samples |

## Run it on your computer

You need Python 3.10 or newer.

```sh
python -m venv .venv
.venv\Scripts\activate            # Windows
source .venv/bin/activate         # macOS and Linux
python -m pip install -r requirements.txt

python -m unittest discover tests      # run the tests (no network needed)
python scripts/build_data.py           # build with the real lists
python -m http.server 8000 -d _site    # then open http://localhost:8000
```

To work offline, `python scripts/build_data.py --sample` uses made-up test data.
Opening `index.html` directly does not work: browsers block it from loading the data.

## Put it online

1. Create a **public** repository on GitHub and push this folder to its `main` branch.
2. In **Settings > Pages**, set **Source** to **GitHub Actions**.
3. In the **Actions** tab, open **Build and deploy** and choose **Run workflow**.
   The first automatic run may have failed if it started before step 2.
4. In the repository's security settings, turn on private vulnerability reporting,
   which `SECURITY.md` relies on, and Dependabot alerts.

The site is then at `https://YOUR-NAME.github.io/YOUR-REPOSITORY/`.

### If the updates stop

GitHub turns off scheduled workflows in public repositories after 60 days without
activity in the repository. The site stays online, but its list is no longer updated.
The date at the bottom of the page shows the last update.

To turn the schedule back on, open the **Actions** tab, select **Build and deploy** and
choose **Enable workflow**. See the
[GitHub documentation](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/disable-and-enable-workflows).

## Add an incident

1. Read at least one trustworthy source: an official statement or a news article.
   Never link to stolen data.
2. Edit `data/incidents.yml`. The comments in the file show an example.
3. Use the same English names for data types as `data/advice.json`, so that the right
   advice appears.
4. Run the tests and the build. Any mistake stops the build with a message that says
   which incident is wrong.

## Sources and licences

- Breach data and descriptions come from [Have I Been Pwned](https://haveibeenpwned.com/),
  under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Changes: HTML is removed
  from the descriptions, some entries are left out, and advice is added.
- Recent incidents and their summaries come from
  [Incident Details](https://www.incidentdetails.com/), also under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Each card links to the original
  record and gives its ID. Changes: only some fields and incidents are kept, and advice is added.
- The code is under the [MIT licence](LICENSE).

## Limitations

- The list is not complete. A service that is not listed is not necessarily safe.
- The site lists breaches of companies. It cannot say whether *you* are affected.
- Have I Been Pwned counts email addresses, not people, and its incident dates can be
  approximate.
- Its descriptions, and the rarest data types, are only in English.
- Incident Details does not say which types of data leaked, so its cards never appear when
  the list is filtered by data type. The script does not guess: summaries also name data
  that did *not* leak.
- A breach can appear twice if the two sources use different names for the company.
- "My services" compares names. "Orange" also matches "Orange Romania", for example.
- The advice is general and does not replace help from your bank or the police.
