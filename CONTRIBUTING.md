# Contributing

Create a branch and open a pull request for changes to `main`, including
Dependabot updates. Review the diff, the shim and Home Assistant test matrix,
and hassfest before merging. HACS catalog validation runs when the repository
is public.

## Repository setup

1. In GitHub **Settings → Rules → Rulesets**, import
   [the main-branch ruleset](.github/rulesets/main.json) and verify that it is
   active. It requires a pull request and passing checks, blocks direct,
   forced and deletion pushes, and accommodates a single maintainer.
2. Add `OPENAI_API_KEY` as a GitHub Actions repository secret. Codex reviews
   same-repository pull requests by maintainers and writes findings to the
   Actions job summary. Fork and Dependabot pull requests still run the
   ordinary tests. A maintainer can run Codex review manually against a
   trusted ref. Review the pinned Codex CLI version when updating its action.
3. Enable the dependency graph, Dependabot alerts, and Dependabot security
   updates in GitHub **Settings → Advanced Security**. The
   [Dependabot configuration](.github/dependabot.yml) opens weekly update
   pull requests for both pip lock locations and the GitHub Actions pins.

Review all dependency updates through a pull request. CI installs the Python
locks with hash verification enabled.

## CI and live testing

GitHub Actions tests use synthetic fixtures and local test servers. Run live
Verisure checks through the shim on the operator's installation. Keep Verisure
credentials and sessions, shim tokens, alarm PINs, and actual device and site
data out of GitHub, including Actions secrets and artifacts. The Codex review
workflow uses the separate `OPENAI_API_KEY` Actions secret.
