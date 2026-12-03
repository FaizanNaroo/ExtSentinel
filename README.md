# ExtSentinel

**A security auditor for your Chrome extensions.** ExtSentinel downloads the code of every
extension you have installed, analyses it statically, and gives each one a **0–100 risk score
with a plain-language reason for every point**. It keeps watching them, and when an update
makes an extension riskier (for example after it was sold to a new owner), it alerts you.

> Information Security semester project. Everything runs on your own computer: the list of
> your extensions never leaves it.

---

## Contents

- [Why this project](#why-this-project)
- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [How the risk score is calculated](#how-the-risk-score-is-calculated)
- [Results](#results)
- [Getting started](#getting-started)
- [Using it](#using-it)
- [Tests](#tests)
- [Repository layout](#repository-layout)
- [Configuration](#configuration)
- [API](#api)
- [Security of ExtSentinel itself](#security-of-extsentinel-itself)
- [Limitations](#limitations)
- [Further documentation](#further-documentation)

---

## Why this project

Browser extensions can read every page you visit, your cookies, what you type and your browsing
history. Several well-known extensions have turned malicious after an update: a developer sells
the extension, and the new owner pushes code that steals data from millions of existing users.
Chrome updates extensions silently, so users never see the change.

Existing checks mostly look at **permissions** or search the code for **keywords** such as `eval`
or `document.cookie`. That flags almost every popular extension: password managers read
password fields, ad blockers read cookies, shortcut tools listen to key presses. Users learn to
ignore the warnings.

ExtSentinel asks a narrower question: **does sensitive data actually reach a place it should not,
or does code from an untrusted source actually get executed?** Every serious finding is backed
by a traced path through the code, from where the data is read to where it is sent.

| Situation in the code | Keyword scanner | ExtSentinel |
|---|---|---|
| `keydown` handler that checks `e.key === "k"` for a shortcut | "Keylogger" | Low: listener present, keys only compared |
| `buffer += e.key`, later sent with `fetch` | "Keylogger" | **Critical**, with the trace from `e.key` to `fetch` |
| `chrome.cookies.getAll` result used only to count cookies | "Steals cookies" | Info: read, never sent |
| same result passed to `navigator.sendBeacon("https://x…")` | "Steals cookies" | **Critical**, destination `x…` |
| `fetch(url).then(r => r.text()).then(eval)` | "eval" | **Critical**: runs downloaded code |
| `eval(x)` in a Manifest V3 service worker | "eval" | Info: Chrome's security policy blocks it |

## What it does

- **Lists your installed extensions** and audits every Chrome Web Store extension automatically.
- **Risk score 0–100** with a level (safe, low, medium, high, critical) and a breakdown that shows
  how every point was calculated.
- **Findings with evidence**: file, line and code snippet for each step of a data flow
  (for example *"Sends what you type to stats.example"*).
- **Network view**: every host the extension contacts, with domain age and reputation checks
  (blocklist, Google Safe Browsing, VirusTotal).
- **Publisher awareness**: data sent to the publisher's own long-standing domain counts much less
  than data sent to an unknown or newly registered domain.
- **Update monitoring**: re-checks watched extensions regularly, compares each new version with the
  previous one, and raises an alert when it became riskier or was removed from the Web Store.
- **Alerts in Chrome**: a notification, a red number on the toolbar icon, and a list on the dashboard.
- **Obfuscation detection** that tells normal minification apart from deliberately hidden code.

## How it works

ExtSentinel has three parts:

```
┌──────────────────────── Chrome ────────────────────────┐
│  ExtSentinel extension  (extension/)                   │
│  popup · dashboard · report page · alerts · settings   │
└───────────────┬────────────────────────────────────────┘
                │  HTTP, localhost only
┌───────────────▼────────────────────────────────────────┐
│  Risk engine  (backend/riskintel/)                     │
│  review ─► endpoints ─► threat intel ─► destination    │
│  trust ─► score   ·   version diff   ·   scans,        │
│  watchlist, scheduler, alerts                          │
└───────────────┬────────────────────────────────────────┘
                │  used as a library
┌───────────────▼────────────────────────────────────────┐
│  Static analyser  (backend/extsentinel/)               │
│  download from Web Store ─► safe unpack ─► manifest    │
│  analysis ─► JavaScript parsing ─► data-flow (taint)   │
│  analysis ─► obfuscation check ─► findings             │
└────────────────────────────────────────────────────────┘
```

### 1. Static analyser (`backend/extsentinel/`)

1. **Download and unpack.** The extension package (`.crx`) is downloaded from the Chrome Web Store
   and unpacked **in memory**. Nothing is written out as files; path-traversal entries are dropped;
   size and file-count limits protect against zip bombs.
2. **Manifest analysis.** Permissions, website access, Content Security Policy, update URL,
   externally connectable sites, declarative network rules, search-engine overrides.
3. **Script contexts.** Every script is classified: content script (runs inside web pages),
   background, extension page, web-accessible, or unknown. This matters: keystrokes and form
   input only exist in scripts that run inside web pages.
4. **Parsing.** JavaScript is parsed with **tree-sitter** (fast, error-tolerant, current syntax).
   If tree-sitter cannot load, the analyser falls back to **esprima** and says so in the report.
5. **Data-flow (taint) analysis.** A data-flow engine follows sensitive data (cookies, keystrokes,
   passwords, history, page URLs, …) from where it is read (*sources*) to where it leaves
   (*sinks*: `fetch`, `XMLHttpRequest`, `sendBeacon`, WebSocket, native messaging, `eval`, …).
   It follows variables, functions, closures, callbacks and promises, messages between the
   content script and the background, and `chrome.storage`. It also undoes simple hiding tricks
   such as `'coo' + 'kies'`, `atob('…')` and `String.fromCharCode(…)`.
6. **Reality checks.** Each finding is checked against what can actually work: is the needed
   permission declared? Does Chrome's security policy block `eval` there? Is the API removed in
   Manifest V3? Behaviour that cannot run is reported as information, with the reason.
7. **Findings.** Each finding has a severity (info → critical), a confidence
   (`confirmed`, `likely`, `possible`), a plain-language title, an explanation and evidence.

### 2. Risk engine (`backend/riskintel/`)

1. **Review.** Known analyser false-positive patterns are corrected visibly, with the reason
   recorded (for example a trace that runs through jQuery's script loader or through one line of
   minified code).
2. **Endpoints.** Every network host in the package is collected and merged with the traced data flows.
3. **Threat intelligence.** Domain age (RDAP), reputation (local blocklist, Google Safe Browsing,
   VirusTotal), and the publisher's website and e-mail from the Web Store page. Results are cached.
4. **Destination trust.** Each destination is rated: the publisher's own, a well-known service,
   unknown, or untrusted (flagged, registered less than 180 days ago, a data-drop service such as a
   Telegram bot or webhook, or a raw IP address).
5. **Score.** Findings become a 0–100 score (next section).
6. **Version diff.** Two audited versions are compared: new findings, new permissions, new website
   access, score change, and an alert level.
7. **Monitoring.** Background scans, a watchlist synced from the browser, a scheduler that re-scans
   watched extensions every 12 hours, and alerts.

Analysis runs in separate child processes, so the web server stays responsive while a large
extension is being analysed.

### 3. Chrome extension (`extension/`)

A Manifest V3 extension with no external dependencies:

- **Popup**: counts per risk level, the three riskiest extensions, *Scan now*, backend status.
- **Dashboard**: every installed extension with score and top reasons; search, filters, sorting; alerts.
- **Report page**: why this score (the full breakdown), findings with code evidence, network table,
  permissions, version history and how much of the code could be analysed.
- **Settings**: backend address (local only), notifications, automatic scans, delete stored data.
- **Background worker**: scans an extension as soon as Chrome installs or updates it, and collects
  alerts every 30 minutes.

## How the risk score is calculated

For each finding:

```
points = severity × confidence × destination factor
         severity:    critical 50 · high 25 · medium 10 · low 3
         confidence:  confirmed 1 · likely 0.6 · possible 0.3
```

Permission-only findings (a capability, not observed behaviour) count half, and a repeat of the
same rule counts half again. For data flows, the **destination** decides how much it matters:

| Where the data goes | Factor |
|---|---|
| Publisher's own domain (at least a year old, clean reputation) | 0.3 |
| Well-known service, or a desktop program the user installed | 0.5 |
| Address built at runtime | 0.5–0.6 |
| Unknown domain | 1.0 |
| Untrusted: flagged, newly registered, data-drop service, raw IP | 1.5 |

Then **diminishing points**: findings are sorted, the 1st counts 100 %, the 2nd 75 %, the
3rd 56 %, and so on; all permission findings together add at most 15. A confirmed critical
behaviour guarantees at least 75, a confirmed high one at least 50. The score is capped at 100.

| Level | Score |
|---|---|
| Safe | below 10 |
| Low | 10–24 |
| Medium | 25–49 |
| High | 50–74 |
| Critical | 75–100 |

Every point appears in the report's breakdown with its calculation, so a score can always be
checked by hand.

## Results

Measured on a test set of **59 Chrome Web Store extensions** (well-known, many users, no public
abuse reports) and **13 local samples**: 10 malicious extensions we wrote ourselves (real
malware is removed from the Web Store) and 3 clean ones.

| Measure | First version | Final |
|---|---|---|
| False alarms: trusted extensions shown as high or critical | 59 % | **5 % (3 of 56)** |
| Median score of trusted extensions | 75 | **13.5** |
| Detection: malicious samples shown as high or critical | – | **100 % (10 of 10)** |
| Clean samples shown as safe | – | 3 of 3 |

Malicious samples and their scores:

| Sample | Score |
|---|---|
| Cookie stealer → Telegram bot (also a minified version) | 99 critical |
| Keylogger → unknown server (also a minified version) | 75 critical |
| Remote code loader | 75 critical |
| History thief → webhook.site | 59 high |
| Password grabber → Discord webhook | 50 high |
| Obfuscated cookie thief | 50 high |
| Search-engine hijacker | 50 high |
| Ad injector | 50 high |

**Update test.** A clean note-taking extension (v1.0.0) and the same extension after a
"sold extension" update (v1.1.0: cookie permission, access to all sites, every cookie uploaded
to a new server):

```
Page Notes: 1.0.0 -> 1.1.0
Score 2 -> 75; alert: HIGH
  - New: Sends your browser cookies, including login sessions to sync.page-notes-cloud.example-sync.net
  - New permissions: cookies
  - New website access: <all_urls>
```

The end-to-end numbers above were measured with analyser version 0.1.3. The analyser was then
improved to 0.2.0 and measured on its own (before any scoring): trusted extensions with a
high finding dropped from 25 of 56 to 7 of 56, and malicious samples found rose from 8 to 9 of 10.
The full write-up of every fix and run is in
[backend/evaluation/findings.md](backend/evaluation/findings.md).

## Getting started

### Requirements

- **Python 3.12** (for the backend)
- **Google Chrome 120+**
- **Node.js 20+**, only for running the extension's tests
- Optional free API keys: Google Safe Browsing, VirusTotal

### 1. Start the backend

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate                 # Windows
# source .venv/bin/activate            # Linux / macOS
pip install -r requirements.txt -r requirements-riskintel.txt

copy .env.example .env                 # Linux/macOS: cp .env.example .env
# optional: put your Safe Browsing / VirusTotal keys in .env (it is never committed)

uvicorn riskintel.api:app --port 8000
```

The API is now at `http://localhost:8000` (interactive docs: `http://localhost:8000/docs`).

> **Windows note:** if `import tree_sitter` fails with *"An Application Control policy has blocked
> this file"*, Windows Smart App Control is blocking the compiled parser. ExtSentinel then falls back
> to the esprima parser automatically (slower, no error recovery). Running the backend in WSL or
> Linux avoids this.

### 2. Load the extension in Chrome

1. Open `chrome://extensions` and switch on **Developer mode** (top right).
2. Click **Load unpacked** and select the `extension/` folder.
3. Click the ExtSentinel icon in the toolbar. It should show **Backend connected**.

## Using it

1. Click **Scan now** in the popup. Each installed Web Store extension is downloaded and analysed.
   Small extensions take seconds; very large ones can take several minutes the first time.
   Results are cached and re-checks are cheap.
2. Open the **dashboard** to see all extensions sorted by risk, with their top reasons.
3. Click an extension's name to open its **report**: the score breakdown, every finding with code
   evidence, the network hosts it uses, its permissions and its version history.
4. Leave the backend running: watched extensions are re-checked every 12 hours, and you get a Chrome
   notification if one becomes riskier.

**Command line** (no browser needed):

```bash
cd backend
python -m extsentinel <web-store-extension-id>          # analyse a Web Store extension
python -m extsentinel path/to/unpacked-extension        # analyse a folder
python -m extsentinel suspicious.crx --json             # full JSON report
```

**Try an alert without waiting for a real update:**

```bash
cd backend
python tools/update_test.py --show-in-extension <id of an installed extension>
```

## Tests

| Command | Where | What it checks |
|---|---|---|
| `pytest -q` | `backend/` | Analyser and risk engine: data flows, evasion resistance, precision on benign look-alikes, scoring, threat intel, diff, scans, scheduler, alerts, API. Offline, no API keys needed. |
| `npm test` | `extension/` | Extension logic, plus security rules: minimal permissions, no inline or remote scripts, no `innerHTML` or `eval`. |
| `npm run test:browser` | `extension/` | Loads the extension into a headless Chrome and tests it end to end against the running backend. |
| `python tools/evaluate.py` | `backend/` | Accuracy on the full test set (false-alarm and detection rates). Backend must be running. |
| `python tools/update_test.py` | `backend/` | A malicious update must raise a HIGH alert. |

The **evasion tests** (`backend/tests/test_evasion.py`) contain 20 malicious variants that must
still be caught (aliases, `.call`/`.apply`/`.bind`, `Reflect.apply`, string splitting,
delayed triggers, relays through messages and storage, `[].constructor.constructor`) and
6 harmless look-alikes that must not be flagged.

A manual test checklist for real Chrome is in [extension/TESTING.md](extension/TESTING.md).

## Repository layout

```
ExtSentinel/
├── backend/
│   ├── extsentinel/          static analyser (download, unpack, manifest, parser, data-flow, obfuscation)
│   │   └── js/               JavaScript parsing, taint engine, source/sink catalogue, library detection
│   ├── riskintel/            risk engine (review, endpoints, threat intel, trust, scoring, diff,
│   │   │                     monitoring, scheduler, API)
│   │   ├── intel/            domain age, reputation, publisher lookup, cache
│   │   └── data/             known-good domains and blocklist
│   ├── tests/                analyser tests
│   ├── riskintel_tests/      risk engine tests
│   ├── tools/                evaluation, update test, demo alert
│   ├── evaluation/           test set, malicious/clean samples, results, findings
│   ├── requirements.txt
│   ├── requirements-riskintel.txt
│   └── .env.example          template for API keys
└── extension/
    ├── manifest.json         Manifest V3
    ├── src/
    │   ├── background.js     service worker: scans on install/update, alert polling
    │   ├── lib/              backend client, listing, scans, alerts, settings, safe DOM helpers
    │   ├── popup/            toolbar popup
    │   ├── dashboard/        all extensions
    │   ├── report/           one extension's report
    │   └── options/          settings page
    ├── icons/
    └── tests/                unit, structure/security and headless-browser tests
```

> **About `backend/evaluation/samples/`:** these are small fake malicious extensions (keylogger,
> cookie stealer, …) written for testing. They are only ever read as text by the analyser and
> should **never be loaded into a browser**: some of them point at real services (a Telegram bot
> URL, a Discord webhook, webhook.site) to imitate real malware.

## Configuration

Set in `backend/.env` or as environment variables. All are optional.

| Variable | Default | Purpose |
|---|---|---|
| `RISKINTEL_SAFE_BROWSING_KEY` | – | Google Safe Browsing API key |
| `RISKINTEL_VIRUSTOTAL_KEY` | – | VirusTotal API key (free tier: 4 lookups per minute) |
| `RISKINTEL_OFFLINE` | `0` | `1` = no network lookups at all |
| `RISKINTEL_SCHEDULER` | `1` | `0` = no regular re-scans |
| `RISKINTEL_SCAN_INTERVAL_HOURS` | `12` | how often watched extensions are re-checked |
| `RISKINTEL_SCAN_WORKERS` | `2` | parallel scans |
| `RISKINTEL_ANALYSIS_PROCESSES` | `3` | analysis child processes (keep at scan workers + 1) |
| `EXTSENTINEL_PARSER` | `auto` | `tree-sitter`, `esprima` or `auto` |
| `EXTSENTINEL_DATA_DIR` | `backend/data` | where packages, reports, scores and alerts are stored |

Without API keys, reputation checks use only the local blocklist. Everything else still works.
The full list is in [backend/riskintel/README.md](backend/riskintel/README.md#configuration-environment-variables).

## API

The extension talks to these routes. Interactive docs are at `/docs` while the backend runs.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/scans` | start background scans `{"extension_ids": [...]}`, returns a job at once |
| GET | `/api/scans/{job_id}` | progress and results of a scan job |
| GET | `/api/extensions/{id}/scored` | scored report of one extension |
| GET | `/api/extensions/{id}/diff` | compare two audited versions |
| POST | `/api/analyze/upload/scored` | score an uploaded `.crx` or `.zip` |
| GET / PUT | `/api/watchlist` | watched extensions |
| GET | `/api/alerts` | update and removal alerts |
| GET | `/api/extensions/{id}/report` | raw analyser report (no score) |
| GET | `/api/risk/health` | versions and scheduler status |

## Security of ExtSentinel itself

ExtSentinel handles code and text from possibly hostile extensions, so it is built defensively:

- **Untrusted packages** are unpacked in memory with path-traversal protection and size limits.
  Their code is only parsed, never run.
- **Untrusted text** (extension names, finding titles, code snippets) is always inserted into the
  page as text, never as HTML. Links from audited extensions are never made clickable.
- **Strict Content Security Policy**: no inline or remote scripts, no `eval`.
- **Minimal permissions**: `management`, `storage`, `alarms`, `notifications`, and access only to
  a backend on `localhost`. The settings page refuses any other address, so the list of your
  extensions cannot be sent elsewhere. ExtSentinel never injects anything into web pages.
- **Secrets** (API keys) live only in `backend/.env`, which is ignored by git.

Automated tests (`extension/tests/structure.test.js`) enforce these rules.

## Limitations

- **Static analysis only.** Code downloaded at runtime, or behaviour that depends on a server's
  answer, is not visible. ExtSentinel reports *that* remote code runs, not what it does.
  A clean score does not prove an extension is safe.
- **Implicit flows** are not tracked: `if (key === "a") send("a")` leaks data through control flow,
  not a data flow.
- **Minified bundles** make traces less precise; such findings are marked *likely* and count less.
- **Small, partly self-made test set.** The rates show the trend and catch regressions; they are
  not a guarantee for all extensions.
- **Ownership** of a company's other domains is only recognised when the extension or its store page
  links them (1Password → kolide.com counts as unknown).
- **Version history** starts with the first audit, because the Web Store serves only the latest version.
- **Single user.** One watchlist and one alert list per backend; re-scans run only while the backend runs.

## Further documentation

| Document | Contents |
|---|---|
| [backend/README.md](backend/README.md) | Static analyser in depth: taint engine, parsing, obfuscation, output format |
| [backend/riskintel/README.md](backend/riskintel/README.md) | Risk engine: modules, scoring rules, scanning, all routes and settings |
| [extension/README.md](extension/README.md) | Chrome extension: structure, security rules, alerts |
| [extension/TESTING.md](extension/TESTING.md) | Automated tests and the manual checklist |
| [backend/evaluation/README.md](backend/evaluation/README.md) | How the evaluation is run |
| [backend/evaluation/findings.md](backend/evaluation/findings.md) | Every evaluation run, what was wrong, what was fixed, final numbers |
