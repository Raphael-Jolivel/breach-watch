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
    yaml["data/incidents.yml<br>added by hand"] --> script
    advice["data/advice.json<br>what to do"] --> script
    pages["site/<br>HTML, CSS, JS"] --> script
    script["scripts/build_data.py<br>check, clean, merge"] --> output["_site/"]
    output --> deploy["GitHub Pages"]
    deploy --> browser["Visitor's browser"]
```

Twice a day, GitHub Actions runs `scripts/build_data.py`. The script downloads the
public list, removes entries that are fabricated, retired or spam lists, cleans the
text, adds the advice and writes the complete website into `_site/`. That folder is
generated, so it is never committed.

If the download fails, or returns fewer than 800 breaches, the script stops with an
error. Nothing is deployed and the previous version stays online.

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
python scripts/build_data.py           # build with the real list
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
- The code is under the [MIT licence](LICENSE).

## Limitations

- The list is not complete. A service that is not listed is not necessarily safe.
- The site lists breaches of companies. It cannot say whether *you* are affected.
- Have I Been Pwned counts email addresses, not people, and its incident dates can be
  approximate.
- Its descriptions, and the rarest data types, are only in English.
- "My services" compares names. "Orange" also matches "Orange Romania", for example.
- The advice is general and does not replace help from your bank or the police.
