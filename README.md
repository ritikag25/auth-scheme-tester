# Auth Scheme Test Automation Service

Automated testing of all authentication schemes for CData drivers in the **JDBC, ODBC and
ADO.NET** editions (a Python backend exists but is turned off for now — `src/editions.py: ENABLED`). It can download and install the edition you need,
dynamically discovers auth schemes from the driver, generates every permutation of valid / missing / invalid credentials, executes them, and produces a color-coded Excel report.

---

## Architecture

```
auth-scheme-tester/
├── mcp_server.py          ← FastMCP server (VS Code / Claude integration)
├── src/
│   ├── api.py             ← FastAPI REST + WebSocket backend
│   ├── jar_inspector.py   ← Auto-detect schemes & properties from JAR
│   ├── credential_manager.py ← 1Password CLI + JSON override
│   ├── test_generator.py  ← Generate VALID / MISSING / INVALID permutations
│   ├── jdbc_tester.py     ← Execute JDBC connections via JPype
│   ├── reporter.py        ← Color-coded Excel + CSV export
│   └── models.py          ← Shared data models
├── frontend/
│   └── index.html         ← Single-page web UI
├── config/
│   ├── auth_schemes.json  ← Fallback scheme definitions (20 schemes)
│   └── credentials_override.example.json ← template for local credential overrides (copy to credentials_override.json)
├── jars/                  ← Drop your CData JDBC JARs here
├── results/               ← Excel/CSV outputs land here
├── .env.example           ← Environment variable template
├── .vscode/mcp.json       ← VS Code MCP extension config
├── requirements.txt
└── setup.bat              ← One-command Windows setup
```

---

## Prerequisites

| Tool | Minimum Version | Install |
|------|----------------|---------|
| Python | 3.10+ | python.org |
| JDK | 11+ (21 recommended) | adoptium.net — JDBC edition |
| .NET Framework 4.x | (Windows built-in) | ADO.NET edition, via `pythonnet` |
| `pyodbc` | 5.x | `pip install pyodbc` — ODBC edition |
| `msal` (pip, in requirements.txt) | ≥1.28 | only for `download_driver` with `source="nightly"` (Microsoft sign-in) |
| 1Password CLI (`op`) | 2.x | developer.1password.com/docs/cli |
| VS Code | Any recent | Optional, for MCP integration |

---

## Quick Start (Windows)

```bat
cd auth-scheme-tester
setup.bat
```

Then:

1. Edit `.env` — set `JAVA_HOME` to your JDK path
2. Copy your CData JDBC JAR into `jars/`
3. Start the API:

```bat
.venv\Scripts\activate
uvicorn src.api:app --reload --port 8000
```

4. Open **http://localhost:8000** in your browser

---

## Step-by-Step Deployment

### 1. Install dependencies manually

```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure environment

```bat
copy .env.example .env
```

Edit `.env`:

```ini
JAVA_HOME=C:\Program Files\Eclipse Adoptium\jdk-21.0.3.9-hotspot
OP_VAULT=                    # leave empty for default vault
HOST=127.0.0.1
PORT=8000
MAX_WORKERS=4
```

### 3. Set up credentials

**Option A — 1Password (recommended)**

Create one item per driver+scheme, named: `CData-<DriverName>-<SchemeName>`

Example for SharePoint OAuth:
```
Item name:  CData-SharePoint-OAuth
Fields:     OAuthClientId, OAuthClientSecret, AzureTenant, SharepointURL
```

Sign in to 1Password CLI first:
```bat
op signin
```

**Option B — JSON override (CI/CD / quick testing)**

Copy `config/credentials_override.example.json` to `config/credentials_override.json` (git-ignored) and edit it:
```json
{
  "OAuth": {
    "OAuthClientId": "...",
    "OAuthClientSecret": "...",
    "AzureTenant": "..."
  }
}
```

### 4. Start the server

```bat
uvicorn src.api:app --reload --host 127.0.0.1 --port 8000
```

API docs are available at **http://localhost:8000/docs**

---

## MCP Server (Claude Code)

### Use with Claude Code

1. Clone the repo and run the setup (creates `.venv` and installs `requirements.txt`):

   ```bat
   git clone https://github.com/ritikag25/auth-scheme-tester.git
   cd auth-scheme-tester
   setup.bat
   ```

2. Register the MCP server with Claude Code (user scope, so it's available in every project).
   Replace `<repo>` with the full path of the cloned folder:

   ```bat
   claude mcp add auth-scheme-tester -s user -- "<repo>\.venv\Scripts\python.exe" "<repo>\mcp_server.py"
   ```

   Check it with `claude mcp list`. The tools appear in the **next** Claude Code session.

3. Optional settings in `.env` (copy `.env.example`):
   - `JAVA_HOME` if Java isn't on `PATH` (JDBC drivers).
   - `AUTHTESTER_NIGHTLY_BASE`: CData's internal nightly build share, for the newest
     nightly/Beta/QA builds. Ask the tool's owner for it. Without it, `download_driver`
     uses CData's public build site (no sign-in), which has recent builds of many products
     but not every product or the very latest build.

4. Ask Claude in plain language, for example:
   - *"Test all auth schemes of the Sage Intacct ADO.NET driver using 1Password."*
   - *"Download the latest Jira JDBC driver and test Basic auth with this connection string: ..."*
   - *"Run the auth tests for every installed JDBC connector we have 1Password items for."*

   Claude asks before downloading or installing a driver (installing may show a Windows
   admin prompt), and before filing any Jira ticket. Expect one 1Password approval per run.

Prerequisites: Claude Code, Python 3.10+, a JDK (JDBC) or .NET Framework 4.x (ADO.NET),
and the 1Password CLI with access to your test vault (or type credentials / pass a
connection string instead).

### Guided workflow

1. **Driver** — ask which edition (JDBC default, ODBC, ADO.NET). `find_driver(product)`
   lists what's installed in every edition; if the wanted edition is missing,
   `download_driver(product, edition)` downloads the newest build (public site, or the nightly share if configured) and installs it
   (a Windows UAC prompt may appear). Then `load_driver(product=..., edition=...)`.
2. **Credentials** — 1Password (`find_1password_items` → `fetch_from_1password`) or a
   connection string (`run_tests(connection_string=...)`).
3. **Schemes** — all, only those with credentials (`schemes="with_credentials"`), or a list.
4. **Run** — `run_tests` returns verdicts plus `bug_candidates`.
5. **Jira** — `draft_jira_ticket(job_id, finding_id)`; file with the Atlassian MCP after the
   user confirms each ticket.

### Tools

| Tool | What it does |
|------|-------------|
| `find_driver` | Installed drivers for a product in every edition, with version |
| `download_driver` | Newest JDBC, ODBC or ADO.NET build, then installs it. Built in, no other program needed. `source="public"`: downloads.cdata.com, no sign-in (recent builds of many products). `source="nightly"`: CData's build share, newest build of every product incl. Beta/QA; one-time Microsoft sign-in in the browser, remembered encrypted (DPAPI) in `~/.auth-scheme-tester/`. `auto` (default) = nightly if signed in, else public. Product codes: `data/product_codes.json` |
| `install_driver` | Silent install of a CData `.exe`/`.msi` (JDBC, ODBC, ADO.NET; elevates via UAC if needed). Refuses installers not signed by CData Software or URLs off CData build hosts; set `AUTHTESTER_ALLOW_UNSIGNED_INSTALLERS=1` yourself to allow an unsigned internal build |
| `load_driver` | JAR / ADO.NET DLL / ODBC driver name, or `product`+`edition`: version, schemes, known props per scheme, per-scheme defaults |
| `find_1password_items` | Item **titles** matching product names (no values) |
| `fetch_from_1password` | One `op` call → item **sections and field labels only** |
| `run_tests` | Maps credentials per scheme, runs every case, detects bugs, exports Excel |
| `wire_check` | Which auth header the driver really sends per scheme: points the host property at a local HTTP server and connects with generated dummy credentials (no 1Password, nothing sent to the data source). See [Wire check](#wire-check) |
| `draft_jira_ticket` | Jira bug draft (summary + Markdown description, secrets masked) for one finding |
| `get_results` | Results for a job (filter by status) |
| `list_jobs` | Jobs run this session |

### Bug detection

| Category | Severity | Trigger |
|---|---|---|
| AUTH_BYPASS | Critical | A missing/invalid credential still returned data (control case passed) |
| SECRET_IN_ERROR | High | A supplied secret value appears in an error message |
| SECRET_IN_LOG | High | A secret or token is written unmasked to the driver log (every case runs with a temporary `Logfile` at `Verbosity=3`; the log is deleted after the scan) |
| DRIVER_CRASH | Medium | NPE / ClassCast / IndexOutOfBounds… instead of a clear auth error |
| HANG_ON_BAD_CREDS | Medium | Mutation timed out while the valid case was fast |
| UNCLEAR_ERROR | Low | Rejection with an empty or class-name-only message |
| VALID_REJECTED | Needs triage | Valid credentials failed (could be credentials, not the driver) |

Findings appear in `run_tests` output and in the Excel **Bug Candidates** sheet.

### Wire check

CData drivers mask the whole `Authorization` value in their logs (`Authorization: ******`,
even the Basic/Bearer word), so the header kind is checked on the wire instead.
`wire_check(driver_id, schemes="all")` runs each scheme against a local HTTP server that
records every request and answers 401:

| Result | Severity | Trigger |
|---|---|---|
| AUTH_HEADER_ON_NO_AUTH | High | `None`/`Anonymous` sent an Authorization header |
| WRONG_AUTH_HEADER | High | Header kind doesn't fit the scheme (Basic for `Basic`; Bearer for `PAT`/token/OAuth-family schemes; other schemes are recorded only, or set `expected_auth_header` in `config/drivers/<name>.json`) |
| CREDENTIAL_ALTERED | High | Header holds the supplied credential but changed (quotes, a suffix on the user name) |
| CREDENTIAL_NOT_SENT | High | Header present but holds none of the supplied credentials (`Bearer null`) |
| SECRET_IN_URL | High | A supplied secret appears in the request URL |
| NO_UPFRONT_VALIDATION | Low | An authenticated request was sent although a credential was missing |
| NOT_CHECKABLE | — | Nothing reached the server (fixed API host, certificate rejected, lazy driver) or the driver stopped before sending a credential; the note says why |

OAuth-family schemes are checked with `InitiateOAuth=OFF` and a dummy `OAuthAccessToken`.
`transport="auto"` (default) tries http first and retries a scheme over https when nothing
arrives (e.g. the driver insists on TLS). https uses a throwaway self-signed certificate for
127.0.0.1/localhost, trusted via `SSLServerCert=*`; key and certificate are deleted when the
check ends. Force one with `transport="http"` or `"https"`.
Pass `url_prop` when the host property isn't one of URL, BaseURL, ServerURL, InstanceURL,
Server or Host, and `base_props` for anything the driver asks for before authenticating.
The JSON report is saved under `results/`.

### Batch runs

```
python batch_run.py discover --products-file config/products.txt   # 1 approval
python batch_run.py run --max-items 2 --workers 4                    # 1 approval
python batch_run.py run --only Workday,Jira --interactive             # attended OAuth pass
python batch_run.py discover --edition adonet; python batch_run.py run --edition adonet   # other editions
```

### Exploratory queries (one connection)

`tools/query_session.py` keeps a single JDBC connection open for ad-hoc querying. It fetches credentials from 1Password once, so follow-up queries need no further approvals. Start it in the background:

```
python tools/query_session.py --jar "<path>\cdata.jdbc.sageintacct.jar" ^
    --driver-class cdata.jdbc.sageintacct.SageIntacctDriver --url-prefix sageintacct ^
    --props "{\"AuthScheme\":\"Basic\",\"Schema\":\"SageIntacct\"}" ^
    --op-item "Sage Intacct" ^
    --op-map "{\"User\":\">username\",\"Password\":\">password\",\"CompanyID\":\">Company ID\"}" ^
    --dir C:\temp\session
```

`--op-map` maps each driver property to `<section>><field label>` in the 1Password item (empty section = fields outside any section). Put any logging properties (`Logfile`, `Verbosity`) in `--props` up front, since changing them means reconnecting.

Then drop work files into the session folder:

| File | Result |
|---|---|
| `<name>.sql` | Runs the query and writes `<name>.json`: column names and types, plus rows with SQL NULL as `null` (distinct from `""`) |
| `<name>.py` | Runs the snippet with `conn` (the `java.sql.Connection`) and `out` (a list to append to) in scope, for checks like `getObject`/`wasNull`; writes `<name>.json` |
| `stop` | Closes the connection and exits |

`_status.json` in the folder shows `ready` once connected. Credential values are never printed or written to result files.

### Editions

| Edition | Connects with | Loaded from | Metadata |
|---|---|---|---|
| JDBC | JPype (JVM per case) | `cdata.jdbc.<x>.jar` | `getPropertyInfo()` |
| ODBC | `pyodbc`, DSN-less `DRIVER={...}` | registered ODBC driver name | `sys_connection_props` |
| ADO.NET | `pythonnet` (CLR per case) | `lib\System.Data.CData.<X>.dll` | `sys_connection_props` |
| Python (off) | the connector's DB-API `connect()` | module `cdata.<x>` in this venv | `sys_connection_props` |

Mapping, test cases, verdicts, bug detection and reports are shared. Per-driver config
(`config/drivers/<name>.json`) applies to every edition. Database drivers that log in on
connect (e.g. SQL Server ODBC) can't report metadata without credentials: the tester uses the
same product's JDBC driver instead, or `load_driver(connection_string=...)`. ADO.NET rejects
connection keywords the provider doesn't have, where JDBC ignores them.

### `run_tests` inputs

- `op_item_names` — 1Password items. Fields are mapped **per section**: `op_sections`
  (`{"Basic":"(none)","OAuthISU":"ISU AuthScheme"}`) → a section whose name contains the
  scheme name → the whole item restricted to the scheme's known props. If a property has two
  different candidate values, the scheme is **SKIPPED** with the candidates listed — never guessed.
  `Key: value` / `Key = value` lines in the item's **notes** count as fields too (shown as
  `notes › Key`), and a notes line holding a connection string is parsed like one. A notes key
  that disagrees with a real field is ambiguous, not overridden.
- `credentials` — `{"Basic":{"User":"..","Password":".."}}`; overrides 1Password per prop.
- Per-driver config `config/drivers/<name>.json`: `scheme_defaults` (e.g. Sage Intacct Basic →
  `Schema=SageIntacct`), `op_sections` (usual 1Password section per scheme) and `scheme_props`
  (credential props per scheme). A needed prop in another section is used only when the item
  has exactly one value for it.
- `base_props` — flat (all schemes) or `{"*":{..},"OAuth":{"ConnectionType":"WQL"}}`.
  Merged over `config/drivers/<driver>.json` → `scheme_defaults`. Beats 1Password values.
- `connection_string` — `AuthScheme=Basic;User=..;Password=..` or `{"Basic":"..","OAuth":".."}`.
  Works for **any** scheme the driver offers, including ones with no built-in property list.
  The driver's own `sys_connection_props` (read without logging in) decides which properties
  are credentials. Those in an Authentication/OAuth/SSO/JWT/Kerberos category, or flagged
  sensitive, and that apply to that AuthScheme get Missing/Invalid cases. Settings (page size,
  include flags, on/off switches, proxy/firewall/SSL) and address properties (URL, tenant,
  company) are sent unchanged. The output lists both per scheme.
- `schemes` — `all`, `with_credentials`, or a comma list; `interactive=False` skips browser OAuth.
- `log_scan` — on by default: logs every case and reports secrets or tokens written unmasked. A `Logfile` you pass is scanned and kept.
- `probe_query` — optional; otherwise discovered from `sys_tables` on the VALID case.

1Password approval is per calling process. All `op` calls go through the MCP server process
and are cached, so expect **one approval per server session**.

---

## Test Case Logic

### Isolation

Every case runs in its own Python + JVM process (`src/case_worker.py`), so driver static
state (in-memory OAuth tokens, sessions, metadata caches) can never leak between cases.
Properties are passed as `java.util.Properties` (no connection-string escaping issues).

### Permutation Strategy

For each **scheme × catalog × schema** combination:

1. **VALID** — all supplied properties. Must connect *and* run a probe query that returns data.
   OAuth VALID uses a persistent per-credential token cache in `oauth_cache/`.
2. **CONTROL** (OAuth only) — VALID props with an **empty** token cache. Proves a mutation's
   rejection is not just "no token available".
3. **MISSING\_\*** / **INVALID\_\*** — drop / corrupt one supplied credential at a time
   (routing props like URL, CallbackURL, ConnectionType are never mutated). Same probe query.

**Interactive (browser) OAuth signs in once per run.** CONTROL and mutation cases reuse the
VALID sign-in's refresh token (`InitiateOAuth=REFRESH`) or, when the provider issues none
(e.g. Mailchimp), its access token (`InitiateOAuth=OFF`). An extra **Invalid
OAuthAccessToken** case checks that a bad token is refused. The browser never opens a second time.

### Verdicts

| Status | Meaning |
|--------|---------|
| **PASS** | VALID/CONTROL worked, or a mutation was rejected with an auth/config error |
| **FAIL** | VALID failed, or a mutation connected and returned data → **security finding** |
| **ERROR** | Timeout / DNS / connection refused / 5xx — no verdict |
| **INCONCLUSIVE** | VALID or CONTROL failed, so mutation results prove nothing |
| **SKIPPED** | No credentials, or ambiguous 1Password mapping |

Exception: with a token from the sign-in present (refresh or access token), a connected
INVALID/MISSING `OAuthClientId`/`OAuthClientSecret` is expected (PASS) — the driver uses the
token directly.

---

## Excel Report

| Sheet | Content |
|-------|---------|
| **Summary** | Driver class/version/JAR, counts per status, per-scheme table |
| **Results** | One row per case: status, error, observation (reason), probe query |
| **By Scheme** | Counts by scheme × mutation type × status |

Colors: green = PASS (valid), yellow = PASS (mutation rejected), red = FAIL,
orange = ERROR, purple = INCONCLUSIVE, blue = SKIPPED.

### Tests

```
.venv\Scripts\python -m unittest discover -s tests -v
```

---

## Driver Inspection Strategy

ODBC / ADO.NET: `sys_connection_props` read without credentials (gives schemes,
default scheme and the driver's own SENSITIVE/PASSWORD flags) → the same product's JDBC driver →
a connection string you supply. JDBC uses a three-tier fallback:

1. **`sys_connectionprops` table** (most complete — requires minimal test connection)
2. **JPype `driver.getPropertyInfo()`** (no connection needed, Java-level metadata)
3. **`config/auth_schemes.json`** (bundled fallback with all 20 standard CData schemes)

---

## Supported Auth Schemes (20 total)

`None`, `Basic`, `Digest`, `NTLM`, `Negotiate`, `Kerberos`, `Forms`, `ADFS`, `STS`, `AzureAD`, `AzureADPassword`, `AzureServicePrincipalCert`, `AzureServicePrincipalSecret`, `AzureMSI`, `SharePointOAuth`, `OAuth`, `OAuthJWT`, `PingFederate`, `OneLogin`, `Okta`

---

## Troubleshooting

**`JVMNotFoundException`** — Set `JAVA_HOME` in `.env` to your JDK directory (not JRE).

**`ClassNotFoundException`** — Verify `driver_class` matches the JAR's actual driver class name (check the JAR's `META-INF/services/java.sql.Driver`).

**1Password not found** — Use `config/credentials_override.json` instead, or install `op` and run `op signin`.

**No schemes detected** — The JAR inspection fell back to the bundled `config/auth_schemes.json`. This is normal when no test connection props are provided. Provide minimal connection props (e.g., `SharepointURL`) to enable `sys_connectionprops` discovery.

**WebSocket progress not updating** — The UI falls back to REST polling automatically. No action needed.

---

## REST API Reference

| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/drivers/load` | Load a JAR file |
| GET | `/api/drivers` | List loaded drivers |
| GET | `/api/drivers/{id}` | Driver details + all properties |
| GET | `/api/drivers/{id}/schemes/{scheme}/template` | 1Password template |
| POST | `/api/jobs` | Create test job |
| POST | `/api/jobs/{id}/run` | Start job |
| GET | `/api/jobs/{id}` | Job status + progress |
| GET | `/api/jobs/{id}/results` | All test results |
| GET | `/api/jobs/{id}/export/excel` | Download Excel report |
| GET | `/api/jobs/{id}/export/csv` | Download CSV |
| POST | `/api/proxy` | Configure proxy |
| POST | `/api/ssl` | Configure SSL |
| WS | `/ws/{job_id}` | Real-time progress stream |

Full interactive docs: **http://localhost:8000/docs**
