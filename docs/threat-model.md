# Threat model

## What we protect

1. **Visitors:** the page must not run hostile code or send them to a dangerous site.
2. **Their privacy:** the list of services they use must stay in their browser.
3. **The information:** the list must not show false, broken or empty data.
4. **The repository and the deployment:** nobody else may change the site.

The site stores no password, email address or account, so there is nothing of that kind
to steal.

## Where untrusted data comes in

- The Have I Been Pwned and Incident Details lists, downloaded by the build script
- Incidents proposed by other people in pull requests
- Text typed by the visitor, and what is saved in `localStorage`
- GitHub Actions and Python packages written by others

## Threats and protections

| Threat | Protection |
|---|---|
| The breach list contains HTML or JavaScript (cross-site scripting) | The script removes HTML. The page inserts text as text, never with `innerHTML`. The Content Security Policy blocks any script that is not ours. |
| A link uses `javascript:` or leads to an insecure page | Only `https` links pass, checked in the script and again in the page. |
| The download fails, or returns an empty or cut list | The script stops with an error and the previous version stays online. |
| `incidents.yml` contains YAML that runs code | `yaml.safe_load` only creates simple values. |
| A visitor's services leak | They are only in `localStorage`. The page contacts no other site, and the Content Security Policy blocks it from doing so. |
| A GitHub Action is replaced by hostile code | Actions are pinned to an exact commit. Dependabot proposes updates for review. |
| A stolen workflow token changes the repository | Each job gets minimal permissions. The build job can only read. |
| A pull request runs hostile code in the workflow | The test workflow has a read-only token, no secrets, and cannot deploy. |

## What remains possible

- **False information at the source.** We trust Have I Been Pwned and Incident Details for the facts, and
  incidents added by hand depend on a careful review.
- **A dangerous destination.** An `https` link can still lead to a site that was hacked later.
- **A shared computer.** Other users of the same browser profile can see "My services".
- **Shared address.** All sites under the same `NAME.github.io` share their `localStorage`,
  so another site of the same owner could read it.
- **Framing.** GitHub Pages cannot send the header that stops other sites from showing this
  page in a frame. The page has no account or sensitive button, so the risk is low.
- **GitHub account theft.** Whoever controls the account controls the site. Two-factor
  authentication is essential.
