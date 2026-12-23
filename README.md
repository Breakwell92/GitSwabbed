<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/gitswabbed-logo-dark.svg">
    <img alt="GitSwabbed" src=".github/assets/gitswabbed-logo-light.svg" width="440">
  </picture>
</h1>

### Get swabbed. Every day. Before your dependencies give you something.

**A GitHub Action that tests your repo's dependencies daily against newly published security advisories,<br>works out which ones matter, and breaks the news where your team already works.**

[![Latest release](https://img.shields.io/github/v/release/Breakwell92/GitSwabbed?label=release&color=e8457a)](https://github.com/Breakwell92/GitSwabbed/releases)
[![CI](https://github.com/Breakwell92/GitSwabbed/actions/workflows/ci.yml/badge.svg)](https://github.com/Breakwell92/GitSwabbed/actions/workflows/ci.yml)
![Testing](https://img.shields.io/badge/testing-daily-2ea44f)
![Judgement](https://img.shields.io/badge/judgement-none-8a63d2)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-1f2937)](LICENSE)

[Quick start](#quick-start) ·
[What's in the kit](#whats-in-the-kit) ·
[Settings](#settings-reference) ·
[Usage counts](#usage-counts) ·
[Side effects](#side-effects-and-small-print)

</div>

---

Your project has been getting around. Hundreds of packages, most of which you
never personally met, all bringing their own dependencies to the party. Any one
of them could have picked up something nasty, and new advisories are published
every day.

There's no shame in it. It happens to the best repos. The responsible thing is
to get tested regularly, know your status, and deal with anything early.

**GitSwabbed is your repo's walk-in clinic.** Every morning it:

1. 🧪 **Swabs every lockfile** with Google's [OSV-Scanner](https://github.com/google/osv-scanner):
   npm, Composer, Python, Go, Rust, Ruby, Java, .NET and more, plus container
   images if you like.
2. 🔍 **Looks for anything new**: advisories published in the last 7 days,
   old advisories on packages that turned up since yesterday, and malware,
   whatever its age.
3. 🚨 **Works out what's serious**, using CISA's list of flaws known to be
   exploited and their EPSS scores, so the urgent ones come first.
4. 🩺 **Gets a second opinion** from an AI, if you want one, using your own
   provider.
5. 💊 **Writes the prescription**: a pull request that updates what can be
   updated.
6. 📣 **Tells the people who need to know**: Slack, Jira, Linear, email, a
   GitHub issue, a webhook or a Google Sheet.

No AI is needed. With none, you still get the full results, as a plain list.

> [!NOTE]
> **Early release.** GitSwabbed has run in sandbox repos and been
> benchmarked on popular public projects, but not every channel has been
> tried against its real service yet. Try it in a scratch repo before relying
> on it.

> [!IMPORTANT]
> **Sends anonymous usage counts by default.** Each run sends one count: a hash
> of the repo's ID, the version, how many advisories it reported, and its AI
> tokens and cost. Never names, advisories, code or prompts.
> [Exactly what's sent](#usage-counts), and `telemetry: false`
> to turn it off.

## Why get swabbed?

| Benefit | What it means |
| --- | --- |
| **Know your status** | A daily check, not whenever someone remembers. New advisories are caught within a day. |
| **No awkward catch-up** | Each advisory is reported once. You're not shown the same results every morning. |
| **Even the old ones** | A new dependency is tested against advisories of any age, so a years-old flaw shows up the day the package arrives. |
| **Malware gets no grace period** | Packages reported as malicious are always flagged, however old the report. |
| **Most serious first** | Known exploitation and EPSS scores put the real risk at the top of the list. |
| **Treatment, not just a diagnosis** | Optional fix pull requests, and an optional AI that fixes what a plain update can't. |
| **Results where you'll see them** | Slack, Jira, Linear, email, GitHub issues, webhooks, Google Sheets or the Security tab. No new dashboard to forget about. |
| **Discreet** | Runs inside your own GitHub Actions, and results go only to the channels you set up. [What else leaves the runner](#side-effects-and-small-print). |
| **Your own repo's packages aren't on trial** | A package your lockfile installs from a local path is never matched against registry advisories, so a squatter using its name can't get your own code flagged. |

### How it compares

Plenty of tools will test you. Here's where GitSwabbed's bedside manner
differs, as of December 2026:

- **Next to Dependabot alerts.** Dependabot alerts live on GitHub: the
  Security tab, GitHub notifications and email. Getting them into Slack, Jira
  or Linear means a separate app or a workflow of your own. GitSwabbed sends to
  those itself and, by default, reports each advisory once, as a daily "here's
  what's new", rather than a list of open alerts to dismiss. The two get on
  fine: keep Dependabot's update PRs and let GitSwabbed break the news.
- **Next to update bots.** Renovate opens a pull request and leaves you to
  work out whether it matters. Dependabot now marks whether vulnerable code is
  reachable, for JavaScript and TypeScript
  ([in preview](https://docs.github.com/en/code-security/concepts/supply-chain-security/about-reachability-analysis-for-dependabot-alerts)),
  as a verdict on the alert. GitSwabbed's optional AI writes a short opinion on
  how worried to be and what to do, and sends it with the notification. For npm
  and Composer it looks at the lines of your code that use each affected
  package. With Claude Code it reads the repo itself, in any ecosystem.
- **Next to hosted scanners such as Snyk.** Their repo integrations need an
  account and give a third party read access to your code, and free plans cap
  private-repo tests ([Snyk Free: 200 Open Source tests](https://snyk.io/plans/)).
  GitSwabbed runs in your own GitHub Actions, daily, with no account, no test
  quota and no licence fee. The AI is optional and uses your own key or
  subscription.
- **Across an organisation.** One workflow and one token scan every private
  repo the token can reach, plus the public ones you list (up to 256 a run),
  with nothing added to each one and no GitHub App to approve.
- **Inside your containers too.** `images` scans the OS and language packages
  inside your container images, not just the lockfiles in the repo.
- **Your choice of AI, or none.** Anthropic, OpenAI, Gemini or any
  OpenAI-compatible service, including a model you host yourself, so the code
  context can stay on your network. GitHub's own route, assigning an alert to
  an AI agent, needs
  [Copilot and GitHub Code Security](https://github.blog/changelog/2026-04-07-dependabot-alerts-are-now-assignable-to-ai-agents-for-remediation/).
- **Works with the coding agent you already use.** `agent-prompt` adds a
  ready-made brief to each notification for whichever agent you like, with no
  AI needed in GitSwabbed itself.
- **Your records, and the bill.** Google Sheets keeps a log you own, and the
  webhook can feed your own. When AI is used, each notification ends with its
  tokens and, for Claude Code or Anthropic's API, what it cost.

**When to see a specialist instead:** GitSwabbed checks dependencies only. It
doesn't scan your own code (SAST), check licences or enforce policies, and
it isn't built to gate merges, although `fail-on-findings` can fail the
job. If you need those, a full security platform is the right
referral, and GitSwabbed still works alongside it.

## What's in the kit

Every feature by how you connect an AI. Pick the level of bedside manner you
want.

| Feature | No AI | AI API key<br><sub>Anthropic, OpenAI, Gemini, or OpenAI-compatible</sub> | Claude Code<br><sub>Claude subscription or Anthropic API key</sub> |
| --- | :---: | :---: | :---: |
| Daily lockfile scan (OSV-Scanner) | ✅ | ✅ | ✅ |
| Container image scan (`images`) | ✅ | ✅ | ✅ |
| New advisories, new dependencies, malware, first-run baseline | ✅ | ✅ | ✅ |
| Exploit signals (CISA KEV, EPSS) and urgency ranking | ✅ | ✅ | ✅ |
| Local and workspace packages skipped | ✅ | ✅ | ✅ |
| All notification channels | ✅ plain list | ✅ | ✅ |
| Ready-made prompt for your own coding agent (`agent-prompt`) | ✅ | ✅ | ✅ |
| Alerts in the Security tab (`upload-sarif`) | ✅ | ✅ | ✅ |
| Fix pull request for npm and Composer dependencies (`create-pr`) | ✅ | ✅ | ✅ |
| Written triage: what's urgent, likely exposure, what to do | — | ✅ | ✅ |
| Sees the lines of your code that use each affected package (`ai-code-context`) | — | ✅ npm and Composer | ✅ npm and Composer |
| Reads the repo itself to confirm whether you're exposed | — | — | ✅ |
| AI fix for what a lockfile update can't solve: version constraints and broken code (`ai-fix`) | — | — | ✅ |
| Tokens and cost shown on every notification | — | ✅ cost for Anthropic's own API; tokens only for others | ✅ |
| Credential tested by the live setup check | — | ✅ except services with no model list | API key only |
| What it costs you | Nothing | Your provider's per-token price | Your subscription, or API usage |

**In short:**
- **No AI:** a reliable test with clear results.
- **API key:** adds a specialist's written opinion.
- **Claude Code:** an agent that examines the repo and can write the fix.

## Quick start

### The two-minute way: the GitHub CLI

From inside a local copy of the repo you want tested:

```bash
gh extension install Breakwell92/gh-git-swabbed
```

```bash
gh git-swabbed init
```

It asks which channels and which AI you want, writes the workflow and a
starter settings file with your answers, and offers to set each secret
through the CLI, so no token is typed into it or stored locally. Then commit,
push, and check the setup:

```bash
gh workflow run git-swabbed.yml -f check-setup=true
```

[More about the installer](#the-installer-in-detail).

### The hands-on way: copy the files

1. Copy [`example-workflow.yml`](example-workflow.yml) to
   `.github/workflows/git-swabbed.yml`.
2. Optionally copy [`example-config.yml`](example-config.yml) to
   `.github/git-swabbed.yml` and uncomment what you want. Without it, the
   defaults apply.
3. Add a `SWAB_SLACK_WEBHOOK_URL` secret, or the details for another channel.
4. Run the workflow by hand with **check-setup** set to `true`, then for real.

The smallest working workflow:

```yaml
name: GitSwabbed
on:
  schedule:
    - cron: "17 6 * * *" # every day at 06:17 UTC
  workflow_dispatch:

permissions:
  contents: read

jobs:
  watch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: Breakwell92/GitSwabbed@v1
        with:
          notify: slack
          slack-webhook-url: ${{ secrets.SWAB_SLACK_WEBHOOK_URL }}
```

Every secret and variable in the examples and the installer starts with
`SWAB_`, so it won't clash with one your repo or organisation already has.
The names are only suggestions: each secret is passed to an input, so any
name works.

### The whole practice: every repo in an organisation

Use the template repo,
[Breakwell92/git-swabbed-template](https://github.com/Breakwell92/git-swabbed-template):
click **Use this template**, make the copy private, add a token and the
channel secrets, and run its setup check. Its README walks through each step.
[More below](#across-a-whole-organisation).

## How a check-up works

```mermaid
flowchart LR
    A[Lockfiles and images] --> B[OSV-Scanner]
    B --> C{New since<br>last visit?}
    C -- no --> Z[Nothing to report]
    C -- yes --> D[Exploit signals<br>KEV and EPSS]
    D --> E[AI triage<br>optional]
    E --> F[Fix pull request<br>optional]
    F --> G[Notify your channels]
    B -.-> H[Security tab<br>optional]
```

### Which advisories are reported

- **Normal runs** report advisories published in the last `lookback-days`
  (default 7) that haven't been reported before, and installed malware
  whatever its age.
- **New dependencies.** A package or version added since the last run is
  checked against advisories of any age (`new-dependency-check`, on by
  default), or as far back as `new-dependency-lookback`. These are labelled
  "NEW DEPENDENCY", and the title counts them.
- **The first run** reports every current advisory once, whatever its age,
  so existing problems show up at install. This is the `baseline` setting:
  - `auto` (the default) does it when there's no package snapshot from an
    earlier run;
  - `false` never does;
  - `true` does it on every run while set, so set it for one run to
    re-baseline.

  The title says "first scan" or "baseline scan". A re-baseline still leaves
  out what was reported in the last 30 days.
- **Repeats.** The list of reported advisories and the package snapshot live
  in the Actions cache, which is only saved when the job succeeds. So an
  occasional repeat is expected:
  - after a failed delivery;
  - when the cache is evicted after 7 days without a run, which also makes
    the next run a first run that reports everything again.

  **Renaming the repo** keeps the list: it's cached under the repo's numeric
  ID, and a list cached under the name before v1.1.3 is picked up on the
  first run. An organisation-wide workflow looks the ID up with its
  `github-token`; if the token can't see the repo, it warns and caches the
  list under the name. A temporary failure (a rate limit or a server error)
  is retried three times and then fails the job rather than run without the
  list.
- **`fail-on-findings`** fails the job whenever something is reported, so
  nothing is cached and the same alert repeats on every run: a recent
  advisory until it's older than `lookback-days`, and an old advisory in a new
  dependency until it's fixed. The job's error says how many advisories made
  it fail.
  - **On a first run** it fails only for what a normal run would report (a
    recent advisory, malware or a new dependency), so the cache is still
    saved.
  - While one of those is present, each run fails, the cache isn't saved, and
    the whole first-run report repeats.
- **A first run with nothing to send to** still counts as the first run.
  That covers a run with no notification channel configured, and one before
  the repo has any lockfiles. Lockfiles added later are checked as new
  dependencies.

## Bedside manner: connecting an AI

| Route | Settings | What the AI does |
| --- | --- | --- |
| API key | `ai-provider: anthropic`, `openai` or `gemini`, with `ai-model` and `ai-api-key` | **Advisor.** Sees the findings and a few lines of your code. Ranks urgency, estimates exposure, writes the summary. |
| OpenAI-compatible service (Azure, OpenRouter, self-hosted) | `ai-provider: openai` with `ai-base-url` | Advisor, as above. |
| Claude subscription | `ai-provider: claude-code` with `claude-code-oauth-token` (from `claude setup-token`) | **Agent.** Runs on the runner, reads the repo to confirm exposure, and with `ai-fix` writes the fix. |
| Claude Code with an API key | `ai-provider: claude-code` with `ai-api-key` | Agent, as above. |

**What the AI sees, and how much it says:**
- The triage, the AI fix and the agent prompt cover the 30 most urgent findings at most.
- The triage aims for about 200 words, never more than 300. It covers at most 5
  packages, plus any malware, most urgent first, and names any it left out.
- If the provider says its reply stopped early, the triage is marked: "cut
  short" for the length limit, "incomplete" for a content filter or a
  refusal.
- An empty reply falls back to the plain list.

**`agent-prompt: true`** adds a ready-made investigation prompt to each
notification, for handing the work to a coding agent of your own. It covers
up to 30 advisories, leaving out any the fix pull request resolves. It's never
cut: if a message has no room for it, a pointer to the run summary, which
always has it, takes its place.

### What the AI costs

Every run that uses AI adds an **AI usage** table to the job summary. It has
separate rows for triage and for AI fixes, each giving:
- the model and the number of calls;
- input, output and cache tokens;
- the cost in USD and the time taken.

The `ai-tokens` and `ai-cost-usd` outputs give the run's totals.

- **Tokens** are what each service reports. Gathering code context makes no
  AI call of its own: the lines it adds are counted in triage's input.
- **Costs:**
  - Claude Code reports its own.
  - For Anthropic's API, the cost is worked out from the list prices in
    `AI_PRICES` in `git_swabbed.py`, dated in `AI_PRICES_AS_OF`.
  - Any other model, or an `ai-base-url` address, shows its tokens and an
    unknown cost.

**In the notifications.** Each one from a run that used AI ends with a line
like `AI: 5.7k tokens, about $0.02 (claude-sonnet-5-5)`, summing triage and
any AI fix. A message cut to fit a channel keeps the line. Elsewhere:
- the webhook gets an `ai_usage` field;
- the Google Sheets log gets "AI tokens for this run" and "AI cost for this
  run (USD)" columns. They hold the run's totals, repeated on each of its
  rows, so sum one row per run;
- a fix pull request names what its AI fix used.

On a public repo, a GitHub issue shows the model, tokens and cost to anyone.
Set `ai.usage-in-notifications: false` to leave all of this out.

## Treatment: fix pull requests

`create-pr: true` does the following:
1. Updates npm (`package-lock.json`) and Composer (`composer.lock`) lockfiles
   within your existing version ranges.
2. Re-scans.
3. For each advisory that cleared on a direct dependency, raises its minimum
   version in `package.json` or `composer.json` to the version now locked, so
   the manifest no longer allows the affected versions. `^4.17.0` becomes
   `^4.17.21`, keeping its operator.
4. Opens a pull request, but only if an advisory was cleared. The pull request
   lists each minimum version it raised.

On a first run the pull request covers every fixable advisory. Advisories in
other ecosystems, and in container images, are reported but not fixed.

How the minimum versions are raised:
- **Where:** in the manifest that declares the dependency, which in an npm
  workspace may be a workspace package's own `package.json`. Only the version
  string changes, and the lockfile is brought back in step without changing
  any locked version.
- **Transitive dependencies** get the lockfile update alone.
- **With `ai-fix`,** this happens after the AI's changes, and a manifest the AI
  changed is left as the AI left it.
- **npm `overrides`:** a package the root's `overrides` also sets is left alone,
  because npm rejects an override that differs from the requirement.
- **Left as they are:** anything that isn't a plain version range, such as
  `*`, a tag, git, `file:` or `workspace:`. Also a range that can't be raised
  cleanly, such as an `||` range where it isn't clear which alternatives to
  keep, a raise that would lower the range's maximum, or an exact version
  whose fix is a new major version. The pull request says why.
- **No re-scan, no change:** without one, nothing is known to be fixed, so the
  manifests are left alone.
- **No pull request, no change:** if it can't be opened, the checkout is put
  back as it was.

**`ai-fix: true`** (Claude Code only) then lets the AI change version
constraints, and any code the upgrade breaks, for whatever is left. The pull
request lists the files it changed.

- **Permissions:** the job needs `contents: write` and `pull-requests: write`,
  and the repo must allow GitHub Actions to create pull requests.
- **CI:** pull requests opened with the default token don't trigger it.
- **Commands:** by default the AI can read and edit files, but can't run
  commands or use the web, so it can't run your tests.
  `ai-fix-allowed-tools` changes that. Adding `Bash` lets it run your tests,
  at the cost of running AI-chosen commands on the runner.
- **`.github`:** the AI never changes anything under it.

## Partner notification

Who gets told, and how. Pick channels with `notify` (a list), or
`notify: auto` for every channel whose settings are present (`github-issue`
must always be named).

| Channel | What arrives | Hand-off hooks for your own automation |
| --- | --- | --- |
| **Slack** | A short overview: counts by severity, the fix PR, ticket links, then the AI triage or one line per affected package (up to 10), a link to the run, and the agent prompt (or a pointer to the run summary if it doesn't fit). With `slack-format: brief`, only one line per CVE and the links | `slack-mention` pings a person or a bot |
| **Jira** | One issue per run: counts, the fix PR, the AI triage, the 5 most urgent advisories, a link to the rest, the agent prompt | `jira-assignee-account-id` (a person or an AI agent account), `jira-labels`, `jira-sprint` |
| **Linear** | One issue per run, like Jira | `linear-assignee`, `linear-labels`, `linear-state`, `linear-priority` |
| **GitHub issue** | One issue per run, like Jira | `issue-assignees`, `issue-labels`, `issue-mention` |
| **Email** | Every finding | none |
| **Webhook** | Every finding as JSON, with the agent prompt, ticket links and `ai_usage` | Anything that takes a POST: Zapier, n8n, Make, an agent |
| **Google Sheets** | One row per finding, as a running log | none |
| **Run summary** | Every finding, always | none |

**The ticket channels come first.** When Jira, Linear or `github-issue` is in
`notify`, those channels send first, and the others link to what they opened.
- Slack, the email and the run summary get a line such as
  `Linear ticket: GIT-1 https://linear.app/...`.
- The webhook gets a `tickets` list.
- A Slack Workflow Builder trigger gets `ticket_url`.

If a ticket channel fails, the others still send, without its link. Google
Sheets doesn't get a link, and the ticket channels don't link to each other.

**Which advisories make the short overview.** Jira, Linear and GitHub issues
list the 5 most urgent, in this order: those still needing work before those
the pull request fixes; then malware; then actively exploited; then new
before old on a first or baseline run; then severity. Outside GitHub Actions,
with no run to link to, every advisory is listed.

<details>
<summary><b>Slack Workflow Builder triggers</b></summary>

`slack-webhook-url` can also be a Workflow Builder webhook trigger
(`hooks.slack.com/triggers/...`). Its message step takes far less text than an
incoming webhook, so the message is cut to 2500 characters with a link to the
run. `slack-max-length` changes that, from 200 to 39000. The trigger also gets
these text variables to place in the message:

- `text`: the whole message, mention and title included. Use it alone.
- `title` and `summary`: the title, and the message without the mention and
  title, for a message that lays out `{title}` itself.
- `repository`, `count`, `run_url`, `pull_request_url` and `ticket_url`, each
  empty when there is none.

Keep your own wording around the variables short: the message step's limit
(about 3000 characters) counts it too. A message step that fails inside Slack
isn't reported back to the action.

</details>

<details>
<summary><b>Setting up Linear</b></summary>

1. In Linear, open **Settings > Security & access > Personal API keys** and
   create a key with **Read** and **Create issues** (you can limit it to the
   team). An OAuth app token with the `read` and `issues:create` scopes works
   too.
2. Add it as a secret and pass it to the action:

   ```bash
   gh secret set SWAB_LINEAR_API_KEY
   ```

   ```yaml
   with:
     notify: linear
     linear-api-key: ${{ secrets.SWAB_LINEAR_API_KEY }}
     linear-team: SEC
   ```

**When something isn't found:**
- A team, project, state or assignee that can't be found fails the Linear
  channel with a message naming the setting. The other channels still send.
- A missing label is only warned about.

Names are looked up when the issue is created, so renaming one in Linear
needs the setting changed too.

</details>

### Alerts in the Security tab

With `upload-sarif: true`, each run also uploads every advisory currently in
the repo's lockfiles to GitHub code scanning. They show as alerts under the
repo's **Security** tab, with the tool name "GitSwabbed". This sits alongside
the notifications:

- **What it shows.** Notifications report what's new; the Security tab shows
  what's open now. An alert closes on its own once a later run no longer
  finds it.
- **Each alert** points at the lockfile, with the severity, the fixed versions
  and a link to osv.dev. Alerts can be filtered, assigned and dismissed in
  GitHub's own screens, and show on pull requests.
- **Permissions.** The job needs `security-events: write`. A personal access
  token needs the `security_events` scope; for a fine-grained token, that's
  Code scanning alerts, read and write.
- **Cost.** Code scanning is free on public repos. Private repos need GitHub
  Code Security; without it, or without the permission, the run warns and
  carries on.
- **What isn't uploaded:**
  - Container image advisories, since an alert needs a file in the repo to
    point at.
  - Runs from the organisation-wide workflow and from pull requests from
    forks, which skip the upload with a notice.
- **`scan-path`.** Each one keeps its own set of alerts. After changing it,
  the old path's alerts stay open until you delete its configuration on the
  repo's code scanning tool status page.
- **`sarif-file` output.** The SARIF file, for uploading elsewhere.

## Checking the setup

Run with `check-setup: true` to check a setup instead of scanning:

```bash
gh workflow run git-swabbed.yml -f check-setup=true
```

The job summary covers every setting your setup needs:
- Each one is marked pass, fail, not needed or not checked.
- Each failure says what to add and where, for example
  "Add the secret SWAB_JIRA_API_TOKEN and pass it as jira-api-token".
- Config file errors are listed too.
- With `notify: auto`, a channel with only some of its settings is flagged.

The job fails if anything needed is missing.

**`live`** also tests each credential, with calls that only read:

| What | How |
| --- | --- |
| Jira | Signs in and finds the project, and the active sprint if `jira-sprint` is set |
| Linear | Finds the team, and the project, state, assignee and labels if set |
| Email | Connects and logs in, then quits with nothing sent |
| Google Sheets | Reads the sheet's title (share it with the service account as an editor, since writing isn't tested) |
| AI | Asks the provider about the model. For claude-code with an API key it checks only the key. A Claude subscription token, and an OpenAI-compatible service with no model list, can't be tested this way. |
| GitHub token | Reads the repo, then sends an empty request for each write the setup needs, which GitHub refuses either way, so nothing is created. It also reads whether Actions may open pull requests. |
| Slack, webhook | URL format only: nothing is sent |

Either way nothing is scanned, sent, opened or saved, and secrets are only
reported as present or missing.

## Across a whole organisation

The quickest way is the template repo,
[Breakwell92/git-swabbed-template](https://github.com/Breakwell92/git-swabbed-template).

**To set it up by hand**, use
[`example-org-workflow.yml`](example-org-workflow.yml) in one central repo;
the other repos need no changes. It also works on a personal account. In an
organisation you can also offer the single-repo workflow as a template: put
it in the organisation's `.github` repo under `workflow-templates`.

**Which repos are tested:**

- **Private repos are chosen by the token.** Every private repo the token can
  reach is scanned (internal repos too, on GitHub Enterprise).
  - Use a fine-grained personal access token, which reaches only the repos
    you picked. A classic token reaches every repo its user can.
  - GitHub App tokens aren't supported yet.
- **Public repos are opt-in.** A fine-grained token can read every public
  repo, so you choose them in the central repo's `.github/git-swabbed.yml`:

  ```yaml
  organisation:
    public-repos: all                       # every public repo of the owner
    # public-repos: [your-org/site, sdk]    # or just these (a bare name is the owner's)
    # missing-repos: fail                   # fail when a listed repo isn't found (default: warn)
  ```

  How the list is read:
  - A listed repo that isn't found is warned about and skipped.
  - A listed repo is scanned even if it's a fork or another owner's; only an
    archived one is skipped.
  - `none` and `all` go on their own, not in a list.
- **Archived repos and forks are skipped**, unless listed in `public-repos`.
- **Issues and fix pull requests need write access.** When `github-issue` or
  `create-pr` is on, the list step warns about repos where the token's
  account can only read. It can't see what a fine-grained token was granted,
  so no warning doesn't mean the token can write: give it Issues and Pull
  requests write access, plus Contents write for fix pull requests.

The list job's summary shows what it found and skipped, and why. One run
scans at most 256 repos, GitHub's limit for a matrix. An owner with 4000 or
more repos of one visibility that the token can see fails the list rather
than silently missing some.

The list comes from the `Breakwell92/GitSwabbed/list-repos@v1` action:

| Input | Default | What it does |
| --- | --- | --- |
| `token` | required | The token that reaches the repos. Private repos are chosen by it. |
| `owner` | the workflow's owner | The organisation or user whose repos to list. |
| `config-file` | `.github/git-swabbed.yml` | The central repo's config file, read for its `organisation:` section. `none` ignores it. |
| `public-repos` | the file's value, or `none` | `none`, `all`, or `owner/name` values. Wins over the file. |
| `missing-repos` | `warn` | `warn` or `fail` when a listed public repo isn't found. Wins over the file. |
| `notify`, `create-pr` | | The values given to the scan, so repos the token can only read are warned about. |

**Each repo's own settings file still counts.** The organisation-wide
workflow reads each watched repo's own settings file and uses it with the
central workflow's secrets and token. So anyone who can merge into a watched
repo can change its settings. Set the ones that matter as inputs in the
central workflow.

## Settings reference

Credentials go in GitHub secrets and are passed to the action as inputs.
Everything else can be an input, or live in `.github/git-swabbed.yml`:

```yaml
notify: [slack, jira]

scanning:
  lookback-days: 7
  # fail-on-findings: true

slack:
  mention: "<@U012ABCDEF>"

jira:
  project-key: SEC
  labels: [security]
```

**The rules:**
- A non-empty input always wins over the file.
- **Naming.** Inside a section the service's name is dropped: `slack.mention`
  is the `slack-mention` input.
- **Lists** can be a YAML list or a comma-separated string.
- **Values.** Only `true`, `false` and empty values are read as anything but
  text, so a Jira key of `NO` or an ID of `0123` stays as written.
- **On/off settings** take `true` or `false` only: `yes` or `on` is an error.
- **Each setting and section** can appear once.

[`example-config.yml`](example-config.yml) shows every setting.

**Some settings are inputs only,** so nobody who can edit the file can
redirect or weaken a credential:
- credentials, and the addresses they're sent to (including `telemetry-url`
  and `telemetry-key`);
- `email.smtp-tls`, which decides whether the SMTP password is encrypted;
- `check-setup`, and the settings the action needs before it reads the file:
  `scan-path`, `osv-scanner-version`, `repository` and `config-file`.

A refused, unknown, misplaced or repeated setting, or a file that isn't valid
YAML, fails the job with an error naming it (for example `slack.mentoin`).
A failed job doesn't save the cache, so alerts then repeat.

In the tables, a ✗ under **Config file** means input only.

### General

| Input | Config file | Default | What it does |
| --- | --- | --- | --- |
| `notify` | `notify` | | Channels: `slack`, `jira`, `linear`, `email`, `webhook`, `github-issue`, `google-sheets`, or `auto` (every channel whose settings are present, except `github-issue`). |
| `agent-prompt` | `agent-prompt` | `false` | Adds a ready-made prompt for a coding agent to each notification. |
| `check-setup` | ✗ | `false` | `true` checks the setup instead of scanning; `live` also tests each credential. |
| `github-token` | ✗ | `${{ github.token }}` | Token for issues, fix pull requests and the Security tab. |
| `repository` | ✗ | `${{ github.repository }}` | The repo that was checked out. Only set by a central workflow scanning other repos. |
| `config-file` | ✗ | `.github/git-swabbed.yml` | Where the settings file lives. |
| `telemetry` | `telemetry` | `true` | Anonymous usage counts. [What's sent](#usage-counts). |
| `telemetry-url` | ✗ | PostHog EU | Where the usage counts go. |
| `telemetry-key` | ✗ | GitSwabbed's public key | The PostHog project key, which can send events but not read them. |

### Scanning (`scanning:`)

| Input | Config file | Default | What it does |
| --- | --- | --- | --- |
| `lookback-days` | `lookback-days` | `7` | Report advisories published in the last N days. |
| `new-dependency-check` | `new-dependency-check` | `true` | Check packages added since the last run against advisories of any age. |
| `new-dependency-lookback` | `new-dependency-lookback` | `all` | How far back that check looks: `all` or a number of days. A new package always gets at least `lookback-days`. |
| `baseline` | `baseline` | `auto` | Report every current advisory: `auto` (first run only), `true` (every run while set) or `false`. |
| `images` | `images` | | Container images to scan as well, pulled with Docker. Log in to private registries in an earlier step. |
| `exploit-signals` | `exploit-signals` | `true` | Add CISA KEV and EPSS data, and put the most dangerous first. |
| `fail-on-findings` | `fail-on-findings` | `false` | Fail the job when something is reported. [Read this first](#which-advisories-are-reported). |
| `scan-path` | ✗ | `.` | Folder to search for lockfiles. |
| `osv-scanner-version` | ✗ | `v2.7.1` | osv-scanner release, or `latest`. Checked against its published SHA-256 sums either way. |

### AI (`ai:`)

| Input | Config file | Default | What it does |
| --- | --- | --- | --- |
| `ai-provider` | `provider` | none | `anthropic`, `openai`, `gemini` or `claude-code`. |
| `ai-model` | `model` | | Model name. Optional for `claude-code`. |
| `ai-api-key` | ✗ | | The provider's API key, from a secret. |
| `claude-code-oauth-token` | ✗ | | A Claude Pro or Max subscription token from `claude setup-token`, from a secret. |
| `ai-base-url` | ✗ | | Another API address: Azure, OpenRouter, a proxy or a self-hosted model. |
| `ai-code-context` | `code-context` | `true` | Send the AI a few lines of the code that uses each affected package (npm and Composer). |
| `ai-usage-in-notifications` | `usage-in-notifications` | `true` | End each notification with the run's AI tokens and cost. |

### Fixes (`fixes:`)

| Input | Config file | Default | What it does |
| --- | --- | --- | --- |
| `create-pr` | `create-pr` | `false` | Open a pull request updating npm and Composer lockfiles, and raising direct dependencies' minimum versions to match. |
| `ai-fix` | `ai-fix` | `false` | Let Claude Code fix constraints and code for what's left (needs `create-pr` and `claude-code`). |
| `ai-fix-allowed-tools` | `ai-fix-allowed-tools` | `Read,Grep,Glob,Edit,Write` | Claude Code tools the AI fix may use. Adding `Bash` lets it run commands. |

### Slack (`slack:`)

| Input | Config file | Default | What it does |
| --- | --- | --- | --- |
| `slack-webhook-url` | ✗ | | Incoming webhook or Workflow Builder trigger URL, from a secret. |
| `slack-mention` | `mention` | | Text at the start of the message, such as `<@U012ABCDEF>` or `<!here>`. |
| `slack-max-length` | `max-length` | 2500 for triggers, 39000 for webhooks | Longest message before it's cut with a link to the run (200 to 39000). |
| `slack-format` | `format` | `full` | `brief` sends one line per advisory (its CVE, severity and packages, up to 15) and the links to the fix PR, tickets and run, without the AI triage or agent prompt. |

### Jira (`jira:`)

| Input | Config file | Default | What it does |
| --- | --- | --- | --- |
| `jira-base-url` | ✗ | | For example `https://your-company.atlassian.net`. |
| `jira-email` | `email` | | Email of the account that owns the API token. |
| `jira-api-token` | ✗ | | Jira API token, from a secret. |
| `jira-project-key` | `project-key` | | Project to create the issue in. |
| `jira-issue-type` | `issue-type` | `Task` | Issue type name. |
| `jira-assignee-account-id` | `assignee-account-id` | | Atlassian account ID to assign: a person or an AI agent account. |
| `jira-labels` | `labels` | `security,gitswabbed` | Labels, useful as an automation trigger. |
| `jira-sprint` | `sprint` | | `active` adds the issue to the project's active sprint. If the project has several, use a board ID for that board's. Empty leaves it in the backlog. If it can't be added, the run warns and the issue stays in the backlog. |

### Linear (`linear:`)

| Input | Config file | Default | What it does |
| --- | --- | --- | --- |
| `linear-api-key` | ✗ | | Personal API key or OAuth token, from a secret. |
| `linear-team` | `team` | | Team key (`SEC`) or ID. Required. |
| `linear-project` | `project` | | Project name or ID. |
| `linear-labels` | `labels` | | Label names from the team or the workspace (not a parent team's). One that isn't found, a label group, or a second label from one group is warned about and left off. |
| `linear-assignee` | `assignee` | | User email or ID. |
| `linear-state` | `state` | the team's default | Workflow state name, such as `Triage` or `Todo`. |
| `linear-priority` | `priority` | `auto` | `auto` (malware and critical Urgent, high High, moderate Medium, low or unknown Low), `none`, or `0` to `4`. |

### Email (`email:`)

| Input | Config file | Default | What it does |
| --- | --- | --- | --- |
| `smtp-host` | ✗ | | SMTP server. |
| `smtp-port` | `smtp-port` | `587` | 465 uses TLS; other ports use STARTTLS when offered. |
| `smtp-tls` | ✗ | `auto` | `auto`, or `none` to never use TLS. [Details](#side-effects-and-small-print). |
| `smtp-username` | `smtp-username` | | SMTP user name. |
| `smtp-password` | ✗ | | SMTP password, from a secret. |
| `email-from` | `from` | `smtp-username` | From address. |
| `email-to` | `to` | | Recipients, comma separated. |

### GitHub issues (`github-issue:`)

| Input | Config file | Default | What it does |
| --- | --- | --- | --- |
| `issue-assignees` | `assignees` | | Logins to assign. |
| `issue-labels` | `labels` | | Labels to add. They must already exist. |
| `issue-mention` | `mention` | | Text at the end of the issue, such as a mention that starts a coding agent. |

### Webhook, Google Sheets and the Security tab

| Input | Config file | Default | What it does |
| --- | --- | --- | --- |
| `webhook-url` | ✗ | | Any URL to POST the findings to as JSON, from a secret. |
| `webhook-auth-header` | ✗ | | Value for the `Authorization` header. |
| `google-sheets-id` | `google-sheets.id` | | The sheet's ID, from its URL. Share the sheet with the service account. |
| `google-sheets-tab` | `google-sheets.tab` | `Sheet1` | Tab to append rows to. |
| `google-service-account-json` | ✗ | | The service account's full JSON key, from a secret. |
| `upload-sarif` | `security-tab.upload-sarif` | `false` | Upload advisories to the Security tab. Needs `security-events: write`. |

### Outputs

| Output | What it holds |
| --- | --- |
| `findings-count` | Advisories reported this run. |
| `pr-url` | The fix pull request, if one was opened. |
| `sarif-file` | With `upload-sarif`, the SARIF file's path. |
| `results-file` | A JSON file with this scan's counts and advisories, for comparing scans. |
| `ai-tokens` | Tokens the run's AI calls used, or 0. |
| `ai-cost-usd` | What they cost, to 4 decimal places. Empty when unknown. |

### Who can change the settings file

The settings file can't take credentials, but anyone who can edit it can
change how GitSwabbed behaves:
- which AI it uses, whether it opens fix pull requests, and whether the AI may
  change code;
- which tools the AI fix may use. Adding `Bash` lets it run commands on the
  runner;
- where results go, for channels whose credentials are set.

**To lock it down:**
1. Protect the default branch.
2. Require a review for changes under `.github/`: add a CODEOWNERS entry such
   as `/.github/ @your-org/security`, and turn on "Require review from Code
   Owners".
3. For tighter control, pass the settings that matter as inputs from
   repository or organisation variables. An input wins over the file, but
   only when it's set.

## Usage counts

Patient confidentiality applies. GitSwabbed sends its author one anonymous
count per run, so they can see how many repos use it, how many advisories it
flags, and what the AI costs. It's on by default, and
here's every field.

**Where it goes:** one event to [PostHog](https://posthog.com) (EU cloud),
after the notifications have gone out. A run that finds nothing still sends
it, so quiet repos count too. A test fails if a field is added without
updating this list.

```json
{
  "event": "gitswabbed run",
  "distinct_id": "<the same value as repo>",
  "properties": {
    "schema": 1,
    "repo": "3f9c…",
    "version": "v1",
    "advisories_flagged": 3,
    "ai": [
      {
        "use": "triage",
        "route": "api",
        "provider": "anthropic",
        "model": "claude-sonnet-5-5",
        "calls": 1,
        "input_tokens": 5120,
        "output_tokens": 610,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "cost_usd": 0.0163,
        "cost_source": "price-table",
        "seconds": 7.4
      }
    ],
    "$process_person_profile": false,
    "$geoip_disable": true
  }
}
```

**The fields:**
- **`repo`** is a SHA-256 hash of the repository's numeric ID with a fixed
  salt. It stays the same across runs and renames, but can't be turned back
  into a name. If the ID isn't known, nothing is sent.
- **`version`** is a release tag such as `v1` or `v1.2.0`, `main`, or a
  commit. Any other ref is sent as `other`, since a branch name could say
  whose it is.
- **`advisories_flagged`** is the `findings-count` output.
- **`ai`** has one entry each for triage and fix, with the figures from
  [What the AI costs](#what-the-ai-costs).
  - `provider` is `custom` for an `ai-base-url` address.
  - Neither that address nor its model name is sent, since a deployment is
    often named after the organisation.
  - Other model names are sent as configured. A fine-tuned model's ID can
    include your organisation's name, so turn the counts off if that
    matters.
  - `cost_source` is `price-table`, `claude-code` or `unknown`.
- **The two `$` fields** tell PostHog to create no person profile and to work
  out no location.

**Nothing else:** no repo, org or user names, no package or advisory names,
no code, prompts or replies, no run links. PostHog receives the runner's IP
address, as with any request, and the project is set to discard it.

**To turn it off:**
- `telemetry: "false"` in the workflow, or `telemetry: false` in the settings
  file.
- Any other value also sends nothing, with a warning; in the file it's an
  error.
- For a whole organisation: the examples and the installer pass
  `telemetry: ${{ vars.SWAB_TELEMETRY }}`, so the organisation variable
  `SWAB_TELEMETRY=false` turns it off everywhere at once.

**It's never sent:**
- from forks. Whether the repo is a fork comes from the run's event, or from
  GitHub when the event doesn't say; no answer counts as not a fork;
- from runs outside GitHub Actions;
- by `check-setup`;
- when a setting has an error.

Sending has a 5-second timeout, is never retried, and a failure never changes
the run.

## Side effects and small print

**What leaves the runner:**
- osv-scanner looks up your packages' names and versions in the OSV.dev
  database (api.osv.dev), as any online scan does.
- With `exploit-signals` on (the default), the CVE IDs of your findings are
  sent to FIRST's EPSS API (api.first.org) for their scores, and CISA's public
  list of exploited flaws is downloaded. That shows which CVEs affect the
  repo.
- With `ai-code-context` on (the default), a few lines of your source go to
  the AI provider.
- With a Claude subscription token, Claude Code also loads hooks and MCP
  servers configured in the scanned repo.

**False alarms:**
- Malware reports can be false positives; check a fresh one before acting.
- Local packages are never matched against registry advisories. A package
  your lockfile installs from a local path is one of these:
  - a `link:`, `file:`, `portal:` or `workspace:` package in `yarn.lock`,
    `package-lock.json`, `npm-shrinkwrap.json` or `pnpm-lock.yaml`;
  - a `path` repository in `composer.lock`.

  Each one skipped gets a line in the log. A registry copy of the same name,
  or a lockfile that can't be read, is checked as normal.
- Brand-new advisories often have no EPSS score for a day or so.

**Email security:**
- Email uses TLS on port 465 and STARTTLS on other ports when the server
  offers it, so a plain internal relay (for example port 25) works. The
  advisory list then crosses the network unencrypted.
- If the server doesn't offer STARTTLS and `smtp-username` is set, the email
  fails rather than send the password unencrypted, unless `smtp-tls` is
  `none`.
- The server's certificate isn't verified, so TLS protects against
  eavesdropping, not against someone impersonating the server.

**Where the full list goes:** the run summary, email, the webhook and Google
Sheets get every finding. Slack, Jira, Linear and GitHub issues get a short
overview that links to the run.

**Google Sheets columns:** the log has a "New dependency" column (O), then
"AI tokens for this run" (P) and "AI cost for this run (USD)" (Q). A sheet
that already had a header row doesn't get new headings: type them in.

**Pinned versions:**
- osv-scanner is pinned to v2.7.1, and Claude Code to 2.1.346.
- The action pins `actions/cache` v6.1.0, and the examples and the installer
  pin `actions/checkout` v7.0.1, each by commit SHA so a moved tag can't
  change them. Both run on Node.js 24, so self-hosted runners need Actions Runner
  2.327.1 or later.

**Why `persist-credentials: false`:** both example workflows check out with
it. Without it, `actions/checkout` leaves its token in `.git/config`, where
anything later in the job, including an AI fix, could read it. GitSwabbed
pushes fix pull requests with its own `github-token`.

**The settings file reader:** YAML is read with a bundled copy of PyYAML's
pure-Python reader (`vendor/`), so runs install and download nothing.
Everything else is Python's standard library.

## The installer in detail

`gh git-swabbed init` goes through these steps in order:
1. **Asks for the notification channels and the AI route.**
2. **Asks whether to open fix pull requests.** If yes, it offers to turn on
   "Allow GitHub Actions to create and approve pull requests" for the repo
   that `gh repo view` names. That needs admin access. Workflows in that repo
   can then approve pull requests too. The repo's default token permissions
   are left as they are. With several git remotes it asks only after
   `gh repo set-default`, since otherwise gh may pick the upstream repo.
3. **Asks about the agent prompt and the Security tab.**
4. **Writes two files:** `.github/workflows/git-swabbed.yml` and a starter
   `.github/git-swabbed.yml`, with your answers filled in and the rest
   commented out.
5. **Lists the secrets** that setup needs, and offers to set each one through
   the CLI.
6. **Asks whether to send usage counts.**
7. **Tells you how to check the setup.**

It won't overwrite an existing setup unless run with `--force`. Set
`GIT_SWABBED_ACTION` to set up your own copy of the action instead of
`Breakwell92/GitSwabbed@v1`. Update it with:

```bash
gh extension upgrade git-swabbed
```

## Formerly Clap Clinic

Same clinic, new name, since v1.1.0. Repos set up under the old name keep
working on `@v1`.

**What carries over:**
- `uses: Breakwell92/ClapClinic@v1` still works, through GitHub's redirect.
  That lasts only while no new repo takes the old name, so switch to
  `Breakwell92/GitSwabbed@v1` when you can.
- The list of reported advisories moves from `.clap-clinic` to
  `.git-swabbed` on the first run, so nothing is reported twice.
- The webhook `event` keeps its old form (`clap_clinic.findings`) until v2.
- The installer won't add a second workflow next to an old
  `.github/workflows/clap-clinic.yml`.

**What changed,** so check any filters or rules that match on these:
- Notification and fix pull request titles start with `GitSwabbed:`. That
  includes email subjects, Jira summaries, GitHub issue titles, and Slack's
  `title` and `text`.
- Fix branches are named `git-swabbed/fix-…`.
- The default Jira labels are `security,gitswabbed`.
- The old JSON config file (`.github/clap-clinic.json` or
  `.github/git-swabbed.json`) is no longer read: move its settings to
  `.github/git-swabbed.yml`.

## For maintainers

<details>
<summary><b>What's in this repo</b></summary>

| File | Purpose |
| --- | --- |
| `action.yml` | The action: every setting, with a description. |
| `git_swabbed.py` | The logic. Python standard library only, apart from `vendor/`. |
| `setup_check.py` | The setup check (`check-setup: true` or `live`). |
| `example-workflow.yml` | Add to a repo to have it watched. |
| `example-org-workflow.yml` | One workflow that watches every repo in an organisation. |
| `list-repos/action.yml`, `list_repos.py` | Lists the repos the organisation-wide workflow scans. |
| `example-config.yml` | Sample `.github/git-swabbed.yml`, with every setting. |
| `vendor/` | The bundled copy of PyYAML. |
| `installer/` | The GitHub CLI extension, its README and a copy of `LICENSE` (the extension repo is published on its own). |
| `.github/workflows/split-installer.yml` | Copies `installer/` to `Breakwell92/gh-git-swabbed`. |
| `org-template/` | The organisation-wide template repo; `build.sh` adds `example-org-workflow.yml` as its workflow. |
| `.github/workflows/split-template.yml` | Publishes the built `org-template/` to `Breakwell92/git-swabbed-template`. |
| `.github/workflows/benchmark.yml`, `benchmark/` | The benchmark. |
| `.github/assets/` | The logo, avatar, favicon and social preview card. `source/build.py` rebuilds the SVGs, with the text as outlines in the bundled Figtree font; the two PNGs are exported from their SVGs by hand (see the script's notes). |

</details>

<details>
<summary><b>Publishing</b></summary>

- **The action** is published from this repo, and workflows use
  `Breakwell92/GitSwabbed@v1`. To run your own copy, put `action.yml` and
  `git_swabbed.py` at the root of your own repo, tag a release `v1`, and use
  `<owner>/<repo>@v1`. For a private repo, allow access from other repos in
  its Actions settings.
- **The installer:** the GitHub CLI installs extensions only from a repo named
  `gh-<name>`. Edit it here, in `installer/`. `split-installer.yml` copies it
  to `Breakwell92/gh-git-swabbed` on every push to `main` that changes it.
- **The organisation-wide template** is published by `split-template.yml`
  from `org-template/` on each push to `main`. To set it up once:
  1. Create `Breakwell92/git-swabbed-template` as public and empty, and tick
     **Template repository**.
  2. Turn Actions off in it, so its schedule doesn't run there. Copies don't
     inherit this.
  3. Make a fine-grained token with Contents read and write on that repo
     only, and add it to this repo as a secret named `TEMPLATE_REPO_TOKEN`
     (GitSwabbed's own, like `INSTALLER_REPO_TOKEN`).
  4. Run **Split org template** by hand from this repo's Actions tab.

</details>

<details>
<summary><b>The benchmark</b></summary>

`.github/workflows/benchmark.yml` scans popular public repos with GitSwabbed
and counts what it flags, as a rough measure of coverage on real projects.
It's only run from another workflow. Call it from a **private** repo, because
its results list advisories in other people's projects. They stay in that
repo's artifacts. Nothing is notified, opened or uploaded, and no secret is
passed in.

```yaml
name: Benchmark
on:
  workflow_dispatch:
    inputs:
      count: {type: number, default: 50}
      repos: {type: string, default: ""}
jobs:
  benchmark:
    uses: Breakwell92/GitSwabbed/.github/workflows/benchmark.yml@v1
    with:
      # A run started by hand passes numbers as text: fromJSON turns them back.
      count: ${{ fromJSON(inputs.count) }}
      repos: ${{ inputs.repos }}
```

1. **Picking the repos.**
   - It takes the most-starred public repos in each language in `languages`:
     JavaScript, TypeScript, Python, PHP, Java, Go, Ruby, Rust and C# by
     default.
   - Each needs `min-stars` stars (1000), must not be a fork or archived, and
     must have been pushed to in the last 6 months.
   - It takes one repo per language in turn, up to `count` (50, at most 256),
     and keeps only repos that commit a lockfile.
   - Each repo is pinned to its current commit. To repeat a run, pass its
     `repos.json` list as `repos` (`owner/name@sha`).
2. **Scanning.**
   - One job per repo, `max-parallel` (10) at a time.
   - It runs the GitSwabbed version in `git-swabbed-ref` (default `v1`,
     v1.1.11 or later), with `baseline: true`.
   - A scan that fails, or takes longer than `scan-timeout-minutes` (20, at
     most 100), is listed as failed, never as clean.
3. **Results.** A table in the job summary, and `benchmark.csv`,
   `benchmark.json` and `repos.json` in the `benchmark` artifact.
   - Per repo: lockfiles, advisories by severity, malware, actively
     exploited, fixable and scan time.
   - Totals: repos with at least one advisory, advisories by ecosystem, and
     the median per repo.

The counts show how much GitSwabbed flags, not whether each advisory matters
to the code as used, or whether anything was missed.

</details>

## Not yet on the menu

Pull request checks, SBOM export, licence checks, leaked-secret scanning,
end-of-life version checks, severity thresholds and an ignore list,
time-to-fix tracking, and a weekly all-clear digest.

## Licence

[MIT](LICENSE). Use it, fork it, share it around; just keep the licence notice
with it. Bundled third-party files keep their own licences: PyYAML in
[`vendor/`](vendor/) (MIT) and the Figtree font in
[`.github/assets/source/`](.github/assets/source/) (SIL Open Font License).

---

<div align="center">

**Regular testing is just responsible coding.**<br>
<sub>GitSwabbed: because "it's probably fine" is not a security policy.</sub>

</div>
