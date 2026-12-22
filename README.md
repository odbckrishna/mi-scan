# MI-Scan

**Service principal to managed identity migration scanner.** MI-Scan reads Azure DevOps repositories (one branch
each, current files only) and finds every place a **service principal** signs in: Databricks jobs, bundles and
notebooks, Data Factory and Synapse linked services and pipelines, CI/CD pipelines, Terraform / Bicep / ARM,
application code and configuration files. For each place (a *change point*) it says whether it **needs change**, is
**partially migrated** or is already **migrated** to a managed identity, what to change, what else to do (role
assignments, Key Vault clean-up), and roughly how much work it is.

You get:

* an **Excel workbook** (`MI-Migration-Scan_<YYYY-MM-DD_HHMM>.xlsx`) to plan and track the work: a Summary sheet with
  live formulas, one sheet per category with every change point, a workflow inventory with dependencies, every
  service principal found, and what was scanned or skipped;
* an on-screen **management dashboard** with the same figures, which prints cleanly (A4 or Letter, landscape);
* a list of **past scans**, so a dashboard or workbook can be opened again later.

MI-Scan is **read-only** towards Azure DevOps (GET requests and a read-only git download), **rule-based** (no AI or
LLM calls; nothing is sent to third parties), **masks every secret value** it shows (`abcd…[n chars]`) and keeps
access tokens **in memory only**. Client, tenant and object IDs are identifiers and are shown in full.

---

## Contents

1. [Quick start](#quick-start)
2. [Signing in to Azure DevOps](#signing-in-to-azure-devops)
3. [Using the web app](#using-the-web-app)
4. [Command line](#command-line)
5. [Settings](#settings)
6. [What MI-Scan detects, and how](#what-mi-scan-detects-and-how)
7. [Effort estimation](#effort-estimation)
8. [The Excel workbook](#the-excel-workbook)
9. [Adding or changing a rule](#adding-or-changing-a-rule)
10. [Docker](#docker)
11. [Development and tests](#development-and-tests)
12. [Limitations](#limitations)

---

## Quick start

Requirements: **Python 3.11+**, **[uv](https://docs.astral.sh/uv/)** and **git** on the PATH.

```bash
uv sync

# Try it without Azure DevOps: a fictitious organization "acme-demo" with three repositories
uv run mi-scan demo            # scans it and writes the workbook
uv run mi-scan demo --serve    # ...then opens the web app on http://127.0.0.1:8080 with the demo organization

# Real use: sign in with the Azure CLI, then start the web app (listens on 127.0.0.1)
az login
uv run mi-scan serve --azure-cli
```

Open <http://localhost:8080>. Everything in the demo (organizations, repositories, names, IDs and secrets) is fake.

## Signing in to Azure DevOps

No personal access token (PAT) is needed. Choose one of:

| Where | How | What to do |
|---|---|---|
| Your own computer | **Azure CLI** | `az login`, then `uv run mi-scan serve --azure-cli` (or `MI_AZURE_CLI=1`). MI-Scan asks the Azure CLI for an Azure DevOps token when it needs one and keeps it in memory. It listens on `127.0.0.1` only, unless you set `--host` / `MI_HOST`: anyone who can reach the port acts as your account, so add `MI_BASIC_AUTH` if you open it up. |
| A shared server | **Microsoft Entra sign-in in the browser** (PKCE) | Register an application in Microsoft Entra ID: platform *Single-page application* with redirect URI `http://localhost:8080/` (or your server's address), and the delegated API permission *Azure DevOps → user_impersonation*. Set `MI_AZURE_CLIENT_ID` and `MI_AZURE_TENANT_ID` (DDF-Scan's `DDF_AZURE_CLIENT_ID` / `DDF_AZURE_TENANT_ID` also work, so the same registration can be reused). Users click **Sign in**; the token stays in that browser tab and is sent only to MI-Scan. |
| Azure Pipelines | **`SYSTEM_ACCESSTOKEN`** | Map `$(System.AccessToken)` into the step's environment (see [Command line](#command-line)). The build identity needs read access to the repositories. |

Permissions used (all read): *Code (Read)* to download branches, *Project and Team (Read)* to list projects and
repositories, and optionally *Service Connections (Read)* so MI-Scan can tell whether a pipeline's service connection
uses a secret, a certificate, workload identity federation or a managed identity. Without that permission the
service connection's sign-in type is reported as *not verified*.

## Using the web app

1. **Choose repositories.** Pick an **organization** (discovered from your sign-in, configured with `MI_AZURE_ORGS`,
   or typed), tick **projects**, then tick **repositories** (grouped by project, with search and *Select all*).
   Disabled and empty repositories cannot be selected. You can also **paste repository URLs**
   (`https://dev.azure.com/{org}/{project}/_git/{repo}`; a `?version=GB<branch>` in the URL pre-selects that branch)
   and, when the server was started with `--allow-local`, add **local folders**.
2. **Choose a branch for each repository.** Every repository gets a branch list with its default branch
   pre-selected. **Start scan** stays disabled until every repository has a branch. You can give the scan a name.
3. **Watch the progress.** Each repository shows *Waiting*, *Downloading*, *Scanning*, *Done* or *Failed* with the
   reason. Repositories are scanned in parallel (`MI_WORKERS`); a failing repository does not stop the others.
   You can leave the page: the scan carries on.
4. **Read the dashboard.** Headline totals, the status split, Small / Medium / Large counts with the rough estimate
   in days, a chart per repository, and tables per repository and per category: the same figures as the workbook's
   Summary sheet. **Print** prints it (landscape, with the report name, date, *CONFIDENTIAL* and page numbers);
   **Download Excel** gives the workbook.
5. **Past scans** lists every run: open its dashboard, download its workbook again (rebuilt from the stored result),
   or delete it.

## Command line

```bash
# Scan repositories (branch after @; without it the default branch is used) and write the workbook
uv run mi-scan scan https://dev.azure.com/contoso/Data/_git/lakehouse@main \
                    https://dev.azure.com/contoso/Data/_git/adf@develop --out report.xlsx

# Local folders work too: a git repository with a branch, or "(working folder)" for the files as they are
uv run mi-scan scan "C:\code\lakehouse@main" --out reports/

uv run mi-scan rules                  # every detection rule (--json for details)
uv run mi-scan effort-template        # an effort file to edit (all rules with their default sizes)
uv run mi-scan serve --help           # web app options
```

`scan` options: `--out` (a file, or a folder for the standard file name), `--json` (every change point as JSON),
`--name`, `--effort <file>`, `--no-login` (no Azure DevOps sign-in), `--no-store` (do not keep the run for the web
app's *Past scans*). Sign-in order: `SYSTEM_ACCESSTOKEN` (Azure Pipelines), else Microsoft sign-in in the browser
when `MI_AZURE_CLIENT_ID` is set, else your Azure CLI sign-in. Exit code 0 when every repository was scanned, 1 when
at least one failed (the workbook is still written), 2 for usage or sign-in errors.

In Azure Pipelines:

```yaml
steps:
  - script: |
      pip install uv
      uv sync --no-dev
      uv run mi-scan scan "https://dev.azure.com/contoso/Data/_git/lakehouse@main" \
        --out "$(Build.ArtifactStagingDirectory)/" --no-store
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
  - publish: $(Build.ArtifactStagingDirectory)
    artifact: mi-scan
```

## Settings

All settings are environment variables (a `.env` file is not read; set them in your shell, service or compose file).

| Variable | Default | Meaning |
|---|---|---|
| `MI_HOST` / `MI_PORT` | `0.0.0.0` / `8080` | Where the web app listens. `--azure-cli`, `--allow-local` and `demo --serve` switch to `127.0.0.1` unless `MI_HOST` is set. |
| `MI_DATA_DIR` | `.mi_data` | Data folder: the SQLite database of past scans (`mi_scan.sqlite3`, secrets already masked) and the temporary downloads (`work/`, deleted after each scan). |
| `MI_AZURE_CLI` | off | `1`: use the Azure CLI sign-in of the account running MI-Scan (same as `--azure-cli`). |
| `MI_AZURE_CLIENT_ID`, `MI_AZURE_TENANT_ID`, `MI_AZURE_REDIRECT_URI` | none, `organizations`, `http://localhost:<port>/` | Microsoft Entra sign-in in the browser. The `DDF_AZURE_*` names are accepted too. |
| `MI_AZURE_ORGS` | discover | Comma-separated organizations to offer (and the only ones allowed). Empty: the organizations of the signed-in user. |
| `MI_ALLOWED_HOSTS` | `dev.azure.com,*.visualstudio.com` | Hosts that may be scanned. Add your Azure DevOps Server host for on-premises repositories. |
| `MI_ALLOW_PRIVATE_HOSTS` | off | Allow hosts that resolve to private addresses (normally refused, as protection against request forgery). Needed for an on-premises server. |
| `MI_ALLOW_LOCAL`, `MI_LOCAL_ROOTS` | off, any | `1`: offer *Local folder* (same as `--allow-local`). `MI_LOCAL_ROOTS` limits it to these comma-separated folders. |
| `MI_WORKERS` | `3` | Repositories scanned at the same time. |
| `MI_CLONE_TIMEOUT`, `MI_HTTP_TIMEOUT` | `900`, `30` | Seconds allowed for a branch download and for an Azure DevOps API call. Downloads that are cut off are retried. |
| `MI_MAX_FILE_BYTES` | `5000000` | Larger files are skipped (and listed on the Scan Info sheet). |
| `MI_MAX_SCAN_BYTES` | `500000000` | Most bytes of files read per repository; files beyond it are listed as skipped. |
| `MI_SKIP_DIRS` | `node_modules, vendor, dist, .venv, …` | Folders never scanned (vendored, generated or tooling files); listed as skipped. |
| `MI_LOOKUP_SERVICE_CONNECTIONS` | on | Read how the pipelines' service connections sign in (GET only). `0` to turn off. |
| `MI_EFFORT_CONFIG` | built-in | Your effort rules file (see [Effort estimation](#effort-estimation)). |
| `MI_KEEP_CLONES` | off | `1`: keep the downloaded branches in `work/` (for troubleshooting). |
| `MI_VERIFY_TLS` | on | `0` only for a test server with a self-signed certificate. |
| `MI_BASIC_AUTH` | none | `user:password`: put the web app and its API behind HTTP Basic authentication. |
| `MI_DEMO` | off | `1`: offer the fictitious organization `acme-demo` in the web app (same as `serve --demo`). |
| `MI_REPORT_LOGO` | Mars logo | A PNG or JPEG to show instead of the bundled logo (web app and workbook). `DDF_REPORT_LOGO` works too. |

## What MI-Scan detects, and how

MI-Scan downloads only the latest commit of the chosen branch (`git fetch --depth=1` into a bare repository in the
data folder, deleted afterwards; no checkout, no hooks) and reads every file in it. Binary files, files over the size
limit, symbolic links, submodules and vendored folders are skipped and listed on the **Scan Info** sheet.

Each file is read in two ways:

* **Structural detectors** parse the file and understand it: Databricks job JSON and Terraform `databricks_job`,
  Databricks Asset Bundles (`databricks.yml`, `resources/*.yml`), Data Factory / Synapse linked services, datasets,
  pipelines, triggers, credentials and ARM templates for factories, Azure Pipelines YAML (including templates and
  their parameters), classic pipeline exports, GitHub Actions, Terraform (HCL), Bicep and ARM templates, and
  configuration files (JSON, YAML, `.env`, `.properties`, `appsettings*.json`).
* **Line rules** (regular expressions) find sign-ins in code and scripts: Python and notebooks (`.ipynb` and
  Databricks source notebooks), SQL, Scala, C#, Java, JavaScript / TypeScript, PowerShell and Bash. Comments and
  import lines are ignored where that matters.

Findings close together that describe one sign-in (for example a Spark configuration's client ID, secret and
endpoint) are merged into **one change point**. Every change point gets a **status**:

* **Needs change**: a service principal signs in with a secret or certificate.
* **Partially migrated**: a managed identity is already used, but the service principal is still there too (for
  example code uses `ManagedIdentityCredential` while the pipeline still passes `AZURE_CLIENT_SECRET`, or a linked
  service has both).
* **Migrated**: a managed identity or workload identity federation is used (`ManagedIdentityCredential`,
  `DefaultAzureCredential` without service principal variables, linked services with `MSI` or a user-assigned
  identity credential, Unity Catalog access connectors, service connections using workload identity federation).

The recommendation says what to change in that file, and the follow-ups say what else is needed: role assignments
for the managed identity, deleting the client secret and its Key Vault secret, removing the app registration.

MI-Scan also builds a **workflow inventory**: Databricks jobs and their tasks (`depends_on`, `run_job_task`), Data
Factory pipelines (`ExecutePipeline`, triggers) and Azure Pipelines (templates, `resources.repositories`). Each change
point shows which workflow it belongs to and what depends on it (*Depends on / Used by*), so the order of the work is
visible.

The **service principals** found (by client ID, or by the service connection or setting name when no ID is in the code) are listed with
their tenant, how they sign in, and every repository and file that uses them. When a pipeline names a service
connection, MI-Scan asks Azure DevOps (read-only) how that connection signs in: one that already uses workload
identity federation or a managed identity is *Migrated*.

## Effort estimation

Every change point that is not migrated gets an effort of **Small**, **Medium** or **Large**. The sizes come from
`src/mi_scan/effort.yaml`, one editable file:

```yaml
days:                  # rough person-days per change point (shown as an estimate, never as a plan)
  Small: 0.5
  Medium: 2
  Large: 5
partially_migrated: one_smaller   # partially migrated work is one size smaller ('same' to keep it)
paths:                 # first matching glob wins
  - pattern: "**/docs/**"
    effort: Small
categories: {}         # e.g. ADF: Medium
rules:                 # the size per rule
  DBX-002: Large       # Storage mounted with service principal credentials
```

Precedence: **paths** (first match) > **categories** > **rules** > the rule's built-in default. To change it, run
`uv run mi-scan effort-template --out effort.yaml`, edit the copy, and point `MI_EFFORT_CONFIG` (or `scan --effort`)
at it. The file is checked when MI-Scan starts; a mistake stops it with a message saying what to fix.

*Estimated days* = Small × days per Small + Medium × days per Medium + Large × days per Large. The workbook's Summary
sheet has these three numbers in **Assumptions** cells (blue on yellow): change them there and every total follows.

## The Excel workbook

`MI-Migration-Scan_<YYYY-MM-DD_HHMM>.xlsx` has no protected sheets or locked cells. Every table has frozen headers,
filters and wrapped text, and prints landscape, one page wide, with *CONFIDENTIAL*, the report name, the date and
*Page k of n*.

| Sheet | What is on it |
|---|---|
| **Summary** | Scan date, who ran it, the repositories and branches; totals (change points; Needs change / Partially migrated / Migrated; Small / Medium / Large; estimated days; % migrated); tables per repository and per category. Everything is a formula over the detail sheets, so changing a Status or Effort there updates the Summary. The **Assumptions** cells hold the days per Small / Medium / Large. |
| **Databricks**, **ADF**, **CI-CD Pipelines**, **Infrastructure**, **Application Code**, **Configuration**, **Other** | One row per change point (a sheet only appears when it has rows): Repository, Branch, Workflow / Component, File path, Line(s), Current code (secrets masked), Auth type found, Status, Recommended change, Effort, Depends on / Used by, Rule ID, Link (opens the file at that line in Azure DevOps), and four columns for your team: **Owner**, **Review status** (Not started / In progress / Done / Not applicable), **Notes**. |
| **Workflow Inventory** | Every Databricks job, Data Factory pipeline and CI/CD pipeline found, with what it depends on, what uses it, and its change points by status. |
| **Service Principals** | Each distinct service principal: tenant, how it signs in, status, and every repository and file that uses it. |
| **Scan Info** | Repositories, branches and commit IDs scanned, scan settings, repositories that failed and files that were skipped (with the reason), and the rules used with their version. |

Status and effort cells are coloured *and* carry their label, so they read in black and white too. The Summary's
*How to use this workbook* section lists which cells are meant to be edited and shows an example row.

## Adding or changing a rule

Rules live in `src/mi_scan/rules/`: line rules in `lines.py`, structural detectors in `databricks.py`, `adf.py`,
`cicd.py`, `iac.py` and `config.py`. Every rule has an ID, a category, a title, the authentication it means, a
status, a default effort and a recommended change:

```python
rule("APP-011", AUTO, "Example SDK signs in with a client secret",
     "Service principal + client secret (Example SDK)", NEEDS, MEDIUM,
     """Use the SDK's managed identity option instead (ManagedIdentityCredential), give the identity the roles the
     service principal has, then delete the client secret.""",
     pattern=r"\bExampleClient\.with_secret\(", kinds=CODE, credential=SECRET)
```

* `AUTO` takes the category from the file (a notebook is *Databricks*, a pipeline script *CI-CD Pipelines*, other
  code *Application Code*); use a fixed category when the rule only makes sense in one.
* A rule for something already migrated uses status `MIGRATED` and effort `NONE` (IDs end in `-Mnn`); add
  `evidence=True` when its presence makes other service principal uses in the same file *Partially migrated*.
* For a file format, write or extend a structural detector: it gets the parsed document with line numbers and adds
  findings with `result.findings.append(make(ctx, "RULE-ID", line, end_line, ...))`; declare its rules with
  `rule(...)` without a `pattern`, and call the detector from `_structural()` in `src/mi_scan/scanner.py`.

Then add the rule's size to `effort.yaml` (`uv run mi-scan effort-template` prints the full list), add positive,
negative and migrated examples to `tests/test_rules.py`, raise `RULES_VERSION` in `src/mi_scan/__init__.py` (it is
printed on the Scan Info sheet), and run the tests.

## Docker

```bash
docker compose up --build        # http://localhost:8080
```

The image runs as a non-root user with a read-only file system; scan data lives in the `mi-data` volume. Configure
it with the `MI_*` variables in `docker-compose.yml` (for example `MI_AZURE_CLIENT_ID` for Microsoft sign-in,
`MI_BASIC_AUTH`, `MI_DEMO=1`). The Azure CLI sign-in is meant for your own computer, not the container.

## Development and tests

```bash
uv sync                          # includes pytest
uv run pytest                    # rules, parsers, masking, effort, workbook, web API, command line, demo
uv run mi-scan demo --serve      # see the UI with the demo organization
```

The tests open the generated workbooks, check the sheets, column headers, filters, frozen panes and validations, and
evaluate the Summary formulas to check they match the scan totals (including after a Status is changed). The web
UI is plain HTML, CSS and JavaScript in `src/mi_scan/web/` (no build step, no CDN). Colours, fonts and sizes are
defined once in `src/mi_scan/theme.py` and served to the UI as CSS variables (`/api/theme.css`), so the workbook,
the dashboard and its print-out stay consistent.

## Limitations

* MI-Scan reads the files of one branch per repository as they are now. It does not read history, other branches,
  pipeline variables or variable groups kept in Azure DevOps (only what the repository contains), Key Vault
  contents, or the Azure resources themselves. Classic (non-YAML) pipelines are only seen when their JSON export is
  in the repository.
* Detection is rule-based: unusual code can be missed and some lines may be flagged that are not real sign-ins.
  The workbook's *Review status* column is there to record that judgement.
* Azure DevOps Server (on-premises): branches are typed rather than listed, and the service connection lookup is
  not available.
* The estimate in days is deliberately rough: three numbers per size, which you can change.
* Printing the dashboard: Chrome and Edge print the page header and footer (report name, date, *CONFIDENTIAL*,
  page numbers); Firefox prints the same pages without them.
