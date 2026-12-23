"""The setup check: check-setup "true" or "live" (DEV-217).

Instead of scanning, works out what the chosen settings need and says, for
each, whether it is in place and how to fix it if not. It sends nothing,
opens nothing, writes nothing and saves no cache (action.yml skips the
scan and cache steps). Secrets are only ever reported as present or missing.

"live" also confirms each credential with calls that only read: Jira's
/myself, Linear's team (and project, state, assignee and labels), an SMTP
log-in with nothing sent, the Google Sheet's title, the AI
provider's model list. For GitHub write access it sends an empty request
(to create an issue, a pull request, a branch or a code scanning upload):
GitHub answers 403 when the token may not, and 422 (the request is
incomplete) when it may, so nothing is ever created.

Called from git_swabbed.run() with the git_swabbed module, so the settings
are read exactly as a real run reads them.
"""
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

PASS, FAIL, NOT_NEEDED, UNCHECKED = "pass", "fail", "not needed", "not checked"
MARK = {PASS: "✅", FAIL: "❌", NOT_NEEDED: "➖", UNCHECKED: "⚠️"}

# Inputs that hold credentials, whose values are never printed and which are
# fixed with a repository secret: the input-only settings (which a config
# file can't set) apart from these, plus the two logins the README keeps in
# secrets.
NOT_SECRET = {"ai-base-url", "jira-base-url", "smtp-host", "smtp-tls", "repository",
              "scan-path", "osv-scanner-version", "config-file", "check-setup",
              "telemetry-url", "telemetry-key"}
LOGINS = {"jira-email", "smtp-username"}


def secret_inputs(gs):
    return (gs.INPUT_ONLY - NOT_SECRET) | LOGINS
SLACK_URL = re.compile(r"^https://hooks\.slack\.com/(services|triggers|workflows)/\S+$")
# What each GitHub write needs, and an empty request that tests it.
WRITES = {
    "issues": ("Issues: Read and write", "issues"),
    "pull requests": ("Pull requests: Read and write", "pulls"),
    "contents": ("Contents: Read and write", "git/refs"),
    "code scanning": ("Code scanning alerts: Read and write (security-events: write)",
                      "code-scanning/sarifs"),
}
TIMEOUT = 30
REPO_NAME = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def gs_env(name):
    return (os.environ.get(name) or "").strip()


class Report:
    def __init__(self, gs):
        self.gs = gs
        self.rows = []

    def add(self, area, item, status, detail=""):
        self.rows.append((area, item, status, self.scrub(detail)))

    def scrub(self, text):
        """Removes any secret value from text, in case an error echoes one."""
        text = str(text)
        for name in secret_inputs(self.gs):
            value = self.gs.env(self.var(name))
            if len(value) < 4:
                continue
            # Also the escaped forms an exception's repr gives, as when a
            # header value holds a newline.
            for form in {value, repr(value)[1:-1], repr(value.encode())[2:-1]}:
                text = text.replace(form, "***")
        return text

    @staticmethod
    def var(name):
        return "GH_TOKEN" if name == "github-token" else name.upper().replace("-", "_")

    def failed(self):
        return [r for r in self.rows if r[2] == FAIL]


def fix(gs, var):
    """What to do about a missing setting, by its env var."""
    name = gs.input_name(var)
    if name == "github-token":
        return "Pass a token as github-token (the workflow's own token is the default)"
    if name in secret_inputs(gs):
        return f"Add the secret SWAB_{name.upper().replace('-', '_')} and pass it as {name}"
    if name in gs.FILE_SETTINGS:
        return f"Set {gs.config_key(name)} in the config file, or pass it as {name}"
    return f"Pass it as the {name} input"


def check_settings(gs, report):
    if gs.CONFIG_ERRORS:
        for err in gs.CONFIG_ERRORS:
            report.add("Settings", "config file and inputs", FAIL, err)
    else:
        report.add("Settings", "config file and inputs", PASS, "read with no errors")


def check_channels(gs, report):
    """Returns (the channels a real run would use, those of them whose
    settings are all present)."""
    wanted = [c.lower() for c in gs.csv("NOTIFY", "auto")]
    auto = not wanted or wanted == ["auto"]
    if "email" in wanted or auto:
        if gs.env("SMTP_USERNAME") and not gs.env("SMTP_PASSWORD"):
            report.add("email", "smtp-password", FAIL,
                       "smtp-username is set but the password is not. " + fix(gs, "SMTP_PASSWORD"))
    used = []
    for name, (required, _) in gs.CHANNELS.items():
        missing = [v for v in required if not gs.env(v)]
        if auto:
            if name in gs.EXPLICIT_ONLY:
                report.add(name, "channel", NOT_NEEDED, "auto never uses it; name it in notify")
            elif not missing:
                report.add(name, "channel", PASS, "all its settings are set, so auto uses it")
                used.append(name)
            elif len(missing) < len(required):
                # Half set up: auto would skip it without a word.
                for var in missing:
                    report.add(name, gs.input_name(var), FAIL,
                               "missing, so auto skips this channel. " + fix(gs, var))
            else:
                report.add(name, "channel", NOT_NEEDED, "no settings, so auto skips it")
        elif name in wanted:
            used.append(name)
            for var in required:
                if gs.env(var):
                    report.add(name, gs.input_name(var), PASS, "set")
                else:
                    report.add(name, gs.input_name(var), FAIL, "missing. " + fix(gs, var))
        else:
            report.add(name, "channel", NOT_NEEDED, "not in notify")
    if "auto" in wanted and len(wanted) > 1:
        # A real run reads that as a channel named auto, and fails.
        report.add("notify", "auto", FAIL, "auto can't be combined with channel names; "
                   "use auto on its own, or list the channels")
    for name in wanted:
        if name != "auto" and name not in gs.CHANNELS:
            report.add("notify", name, FAIL,
                       f"unknown channel; use {', '.join(gs.CHANNELS)} or auto")
    if auto and not used:
        report.add("notify", "auto", FAIL, "no channel has all its settings, so nothing "
                   "would be sent. Fill in one channel's settings, or set notify")
    return used, [n for n in used if not any(r[0] == n and r[2] == FAIL for r in report.rows)]


def check_ai(gs, report):
    """Returns the provider when its settings are all in place, else None."""
    provider = gs.env("AI_PROVIDER").lower()
    if not provider:
        report.add("AI", "ai-provider", NOT_NEEDED, "AI triage is off")
        return None
    if provider not in ("anthropic", "openai", "gemini", "claude-code"):
        report.add("AI", "ai-provider", FAIL,
                   f"unknown provider '{provider}'; use anthropic, openai, gemini or claude-code")
        return None
    ok = True
    if provider == "claude-code":
        if gs.env("AI_API_KEY") or gs.env("CLAUDE_CODE_OAUTH_TOKEN"):
            report.add("AI", "ai-api-key or claude-code-oauth-token", PASS, "set")
        else:
            ok = False
            report.add("AI", "ai-api-key or claude-code-oauth-token", FAIL,
                       "missing. Add the secret SWAB_CLAUDE_CODE_OAUTH_TOKEN (from "
                       "claude setup-token) and pass it as claude-code-oauth-token, "
                       "or pass an Anthropic key as ai-api-key")
    else:
        for var in ("AI_MODEL", "AI_API_KEY"):
            if gs.env(var):
                report.add("AI", gs.input_name(var), PASS, "set")
            else:
                ok = False
                report.add("AI", gs.input_name(var), FAIL, "missing. " + fix(gs, var))
    return provider if ok else None


def needed_writes(gs, channels):
    writes = []
    if "github-issue" in channels:
        writes.append("issues")
    if gs.env("CREATE_PR").lower() == "true":
        writes += ["contents", "pull requests"]
    if gs.env("UPLOAD_SARIF").lower() == "true":
        writes.append("code scanning")
    return writes


def check_fixes(gs, report, writes):
    if gs.env("CREATE_PR").lower() != "true":
        report.add("Fix PRs", "create-pr", NOT_NEEDED, "off")
    if gs.env("AI_FIX").lower() == "true":
        if gs.env("CREATE_PR").lower() != "true":
            report.add("Fix PRs", "ai-fix", FAIL, "needs create-pr: true as well")
        elif gs.env("AI_PROVIDER").lower() != "claude-code":
            report.add("Fix PRs", "ai-fix", FAIL,
                       "needs ai-provider claude-code with a credential")
        else:
            report.add("Fix PRs", "ai-fix", PASS, "claude-code is the provider")
    if gs.env("UPLOAD_SARIF").lower() != "true":
        report.add("Security tab", "upload-sarif", NOT_NEEDED, "off")
    if not writes:
        report.add("GitHub", "github-token", NOT_NEEDED,
                   "nothing is written to GitHub (no issues, fix PRs or Security tab)")
    elif not gs.env("GH_TOKEN"):
        if not any(r[1] == "github-token" and r[2] == FAIL for r in report.rows):
            report.add("GitHub", "github-token", FAIL, "missing. " + fix(gs, "GH_TOKEN"))
    else:
        report.add("GitHub", "github-token", PASS, "set")


# ------------------------------------------------------------- live checks --

def http_get(url, headers=None):
    """Returns (status, body). Raises OSError when the host can't be reached."""
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def gh_api(path, method="GET", payload=None):
    """Runs gh api against this server (GitHub Enterprise too) and returns
    (HTTP status or None, output)."""
    host = urllib.parse.urlparse(gs_env("GITHUB_SERVER_URL") or "https://github.com").hostname
    args = ["gh", "api", "--hostname", host or "github.com", "-X", method, path]
    if payload is not None:
        args += ["--input", "-"]
    try:
        result = subprocess.run(args, input=json.dumps(payload) if payload is not None else None,
                                capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return None, f"gh api timed out after {TIMEOUT}s"
    if result.returncode == 0:
        return 200, result.stdout
    match = re.search(r"HTTP (\d{3})", result.stderr)
    return (int(match.group(1)) if match else None), result.stderr.strip()


def live(report, area, item, call):
    """Runs one live check; call returns (status, detail)."""
    try:
        status, detail = call()
    except OSError as e:
        status, detail = FAIL, f"could not connect: {e}"
    except Exception as e:  # a live check must not stop the others
        status, detail = FAIL, f"{type(e).__name__}: {e}"
    report.add(area, item, status, detail)


def http_result(status, body, what, wrong):
    if 200 <= status < 300:
        return PASS, what
    if status in (401, 403):
        return FAIL, f"HTTP {status}: {wrong}"
    return FAIL, f"HTTP {status}: {body[:200]}"


def live_slack(gs):
    if SLACK_URL.match(gs.env("SLACK_WEBHOOK_URL")):
        return PASS, "a Slack webhook URL (Slack has no test call, so the format is all that's checked)"
    return FAIL, ("not a Slack webhook URL: it should start https://hooks.slack.com/. "
                  "Copy it again from the Slack app's Incoming Webhooks page")


def live_webhook(gs):
    url = urllib.parse.urlparse(gs.env("WEBHOOK_URL"))
    if url.scheme in ("http", "https") and url.netloc:
        return PASS, "a valid URL (nothing is sent to it)"
    return FAIL, "not an http(s) URL"


def live_jira(gs):
    base = gs.env("JIRA_BASE_URL").rstrip("/")
    auth = gs.base64.b64encode(f"{gs.env('JIRA_EMAIL')}:{gs.env('JIRA_API_TOKEN')}".encode()).decode()
    headers = {"Authorization": f"Basic {auth}", "Accept": "application/json"}
    status, body = http_get(f"{base}/rest/api/3/myself", headers)
    if not 200 <= status < 300:
        return http_result(status, body, "", "Jira refused the email and API token; check both")
    key = gs.env("JIRA_PROJECT_KEY")
    status, body = http_get(f"{base}/rest/api/3/project/{urllib.parse.quote(key)}", headers)
    if status == 404:
        return FAIL, f"signed in, but project {key} was not found or this account can't see it"
    if not 200 <= status < 300 or not gs.env("JIRA_SPRINT"):
        return http_result(status, body, f"signed in, and project {key} exists", "can't read the project")

    def get(path):
        status, body = http_get(f"{base}/rest/agile/1.0/{path}", headers)
        if not 200 <= status < 300:
            raise RuntimeError(f"HTTP {status}: {body[:200]}")
        return json.loads(body)
    try:
        sprint = gs.jira_active_sprint(get)
    except RuntimeError as e:
        return FAIL, f"signed in, and project {key} exists, but jira-sprint won't work: {e}"
    return PASS, f"signed in; project {key} exists, and its issues go to {sprint.get('name', sprint['id'])}"


def live_linear(gs):
    """Linear's lookups are the ones a real run makes, all queries."""
    try:
        _, found, warnings = gs.linear_resolve()
    except RuntimeError as e:
        return FAIL, str(e)
    return PASS, "signed in; found " + found + "".join(f". Warning: {w}" for w in warnings)


def live_email(gs):
    try:
        with gs.smtp_open():
            pass
    except gs.smtplib.SMTPAuthenticationError as e:
        return FAIL, f"the server refused the username and password ({e.smtp_code})"
    return PASS, ("connected and logged in; nothing sent" if gs.env("SMTP_USERNAME")
                  else "connected; nothing sent (no smtp-username, so no log-in)")


def live_sheets(gs):
    token = gs.google_access_token("https://www.googleapis.com/auth/spreadsheets.readonly")
    api = gs.env("GOOGLE_SHEETS_API", "https://sheets.googleapis.com/v4/spreadsheets")
    status, body = http_get(f"{api}/{urllib.parse.quote(gs.env('GOOGLE_SHEETS_ID'))}"
                            "?fields=properties.title", {"Authorization": f"Bearer {token}"})
    if status == 404:
        return FAIL, "the sheet was not found; check google-sheets-id"
    return http_result(status, body, "signed in and can read the sheet (writing to it "
                       "isn't tested, so share it with the service account as an editor)",
                       "share the sheet with the service account's email as an editor")


def live_ai(gs, provider):
    key, model = gs.env("AI_API_KEY"), gs.env("AI_MODEL")
    base = gs.env("AI_BASE_URL").rstrip("/")
    if provider == "claude-code":
        if gs.env("CLAUDE_CODE_OAUTH_TOKEN"):
            # A real run uses the subscription token when both are set.
            return UNCHECKED, "a claude-code-oauth-token can only be tested by running Claude Code"
        # Claude Code takes aliases such as sonnet, and ignores ai-base-url,
        # so only the key is tested.
        status, body = http_get("https://api.anthropic.com/v1/models",
                                {"x-api-key": key, "anthropic-version": "2023-06-01"})
        return http_result(status, body, "the Anthropic key works", "Anthropic refused the key")
    if provider == "anthropic":
        status, body = http_get(f"{base or 'https://api.anthropic.com'}/v1/models/"
                                f"{urllib.parse.quote(model)}",
                                {"x-api-key": key, "anthropic-version": "2023-06-01"})
    elif provider == "openai":
        status, body = http_get(f"{base or 'https://api.openai.com/v1'}/models",
                                {"Authorization": f"Bearer {key}"})
        if status == 404 and base:
            return UNCHECKED, (f"{base} has no /models list, as with many OpenAI-compatible "
                               "services, so the key couldn't be tested")
        return http_result(status, body, "the key works", "the provider refused the key")
    else:
        status, body = http_get(f"{base or 'https://generativelanguage.googleapis.com/v1beta'}"
                                f"/models/{urllib.parse.quote(model)}", {"x-goog-api-key": key})
    if status == 404:
        return FAIL, f"the key works, but model {model} was not found"
    return http_result(status, body, f"the key works and {model} exists",
                       "the provider refused the key")


def live_github(gs, report, writes):
    repo = gs.REPO
    if not REPO_NAME.match(repo):
        report.add("GitHub", "repository", FAIL, f"must be owner/name, not {repo!r}")
        return
    status, out = gh_api(f"repos/{repo}")
    if status is None or status >= 500:
        # A timeout or an outage says nothing about the token.
        report.add("GitHub", f"read {repo}", UNCHECKED, f"GitHub didn't answer clearly: {out[-200:]}")
        return
    if status != 200:
        report.add("GitHub", f"read {repo}", FAIL,
                   f"the token can't read the repo ({out[-200:]}). Give it access to {repo}")
        return
    report.add("GitHub", f"read {repo}", PASS, "the token can read the repo")
    for write in writes:
        permission, path = WRITES[write]
        # An empty request: 422 means allowed but incomplete, so nothing is made.
        status, out = gh_api(f"repos/{repo}/{path}", "POST", {})
        if status in (400, 422):
            report.add("GitHub", f"write {write}", PASS, "the token may (tested with an empty request)")
        elif status in (403, 404):
            hint = {
                "pull requests": "; with the workflow's own token, also turn on 'Allow GitHub "
                                 "Actions to create and approve pull requests'",
                "code scanning": "; a private repo also needs GitHub Code Security",
            }.get(write, "")
            report.add("GitHub", f"write {write}", FAIL,
                       f"the token may not ({out[-160:]}). Give it {permission}{hint}")
        else:
            report.add("GitHub", f"write {write}", UNCHECKED, f"no clear answer: {out[-160:]}")
    if "pull requests" in writes:
        status, out = gh_api(f"repos/{repo}/actions/permissions/workflow")
        try:
            allowed = json.loads(out).get("can_approve_pull_request_reviews") if status == 200 else None
        except ValueError:
            allowed = None
        if allowed is False:
            report.add("GitHub", "Actions may open pull requests", UNCHECKED,
                       "off in the repo's Actions settings. Needed when github-token is the "
                       "workflow's own token: turn on 'Allow GitHub Actions to create and "
                       "approve pull requests'")
        elif allowed:
            report.add("GitHub", "Actions may open pull requests", PASS, "on")
        else:
            report.add("GitHub", "Actions may open pull requests", UNCHECKED,
                       "the repo's Actions settings can't be read with this token (it needs "
                       "admin). With the workflow's own token, check 'Allow GitHub Actions to "
                       "create and approve pull requests' is on")


LIVE_CHANNELS = {"slack": live_slack, "webhook": live_webhook, "jira": live_jira,
                 "linear": live_linear,
                 "email": live_email, "google-sheets": live_sheets}


# ------------------------------------------------------------------ report --

def write_report(gs, report, mode):
    failed = report.failed()
    for area, item, status, detail in report.rows:
        line = f"{area}: {item}" + (f": {detail}" if detail else "")
        # workflow_data keeps a server's text from starting a workflow command.
        print(f"{status.upper():12} {gs.workflow_data(line)}")
    for area, item, _, detail in failed:
        print(f"::error::Setup check: {gs.workflow_data(f'{area} {item}: {detail}')}")
    summary = gs.env("GITHUB_STEP_SUMMARY")
    if summary:
        cell = lambda text: re.sub(r"[\r\n]+", " ", str(text)).replace("|", "\\|")
        with open(summary, "a", encoding="utf-8") as f:
            title = "live " if mode == "live" else ""
            verdict = f"{len(failed)} problem(s) to fix" if failed else "everything needed is in place"
            f.write(f"### GitSwabbed {title}setup check for {gs.REPO}: {verdict}\n\n")
            f.write("| | Area | Setting | Result |\n|---|---|---|---|\n")
            for area, item, status, detail in report.rows:
                f.write(f"| {MARK[status]} | {cell(area)} | {cell(item)} | "
                        f"{cell(status + (': ' + detail if detail else ''))} |\n")
            if mode != "live":
                f.write("\nRun with check-setup: live to also test each credential "
                        "(read-only calls; nothing is sent).\n")


def check(gs, mode):
    """Runs the setup check and returns the exit code: 1 if anything is missing."""
    if mode not in ("true", "live"):
        print(f"::error::check-setup must be false, true or live, not '{mode}'")
        return 1
    print(f"Setup check{' (live)' if mode == 'live' else ''} for {gs.REPO}: nothing is "
          "scanned, sent or saved.")
    report = Report(gs)
    check_settings(gs, report)
    used, channels = check_channels(gs, report)
    if "linear" in used:
        try:
            gs.linear_priority([])
        except RuntimeError as e:
            report.add("linear", "linear-priority", FAIL, str(e))
    provider = check_ai(gs, report)
    writes = needed_writes(gs, used)
    check_fixes(gs, report, writes)
    if mode == "live":
        for name in channels:
            if name in LIVE_CHANNELS:
                live(report, name, "live check", lambda name=name: LIVE_CHANNELS[name](gs))
        if provider:
            live(report, "AI", "live check", lambda: live_ai(gs, provider))
        if gs.env("GH_TOKEN"):
            try:
                live_github(gs, report, writes)
            except OSError as e:
                report.add("GitHub", "live check", FAIL, f"could not run gh: {e}")
    write_report(gs, report, mode)
    return 1 if report.failed() else 0
