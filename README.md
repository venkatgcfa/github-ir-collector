# GitHub IR Collector: user guide

`github_ir.py`, version 1.2.0

This script collects evidence from a GitHub organization for incident response: the audit log, commits, Actions activity and anything that could give an attacker lasting access. It saves the raw data, makes CSV files and an Excel workbook, and hashes every file.

It does not change anything in the organization. API calls are read-only (HTTP GET), and `git` is only used to download history.

## 1. What you need

| Need | Details |
|---|---|
| Python | 3.8 or newer |
| GitHub account | An **organization owner**. Other accounts get only part of the data |
| GitHub plan | **Enterprise Cloud** for the audit log API. Without it, see [section 7](#7-if-the-audit-log-api-is-not-available) |
| GitHub CLI (`gh`) | For login. You can use a token instead |
| Git 2.31 or newer | For full commit history. Without git, the script uses the API and gets less |
| openpyxl | Only for the Excel workbook: `pip install openpyxl` |

The examples use `python`. On Mac or Linux, use `python3`.

## 2. Log in

```bash
gh auth login
```

Then add the permissions the collector needs:

```bash
gh auth refresh -h github.com -s read:audit_log,admin:org,admin:org_hook,repo,read:packages
```

| Permission | Used for |
|---|---|
| `read:audit_log` | Audit log |
| `admin:org` | Members, runners, secret names, organization settings |
| `admin:org_hook` | Organization webhooks |
| `repo` | Private repositories, commits, Actions |
| `read:packages` | Package list |

`admin:org`, `admin:org_hook` and `repo` also allow changes, so protect this login. The script itself never uses them to change anything. When the case is over, remove them:

```bash
gh auth refresh -h github.com --reset-scopes
```

**Using a token instead:** put it in the `GITHUB_TOKEN` environment variable. If the organization uses SAML SSO, authorize the token for it on GitHub first. The script never writes the token to disk or prints it.

## 3. Collect

Replace `ORG` with the organization name only. For `github.com/my-company`, that is `my-company`.

**Step 1. Check access**

```bash
python github_ir.py check --org ORG
```

This says whether the audit log API works and, if it doesn't, the likely reason. It also says whether **IP addresses are visible**.

**Step 2. Save the audit log right away**

```bash
python github_ir.py collect --org ORG --audit-only -o case-01
```

Do this first. GitHub deletes clone, fetch and push events after **7 days**.

**Step 3. Collect everything else into the same folder**

```bash
python github_ir.py collect --org ORG --since 2026-12-01 --run-logs -o case-01
```

Set `--since` to the day the incident started. It does not limit what is collected, except run logs. It marks what was created or changed after that date.

**Step 4. Check what is missing**

Open `case-01/csv/errors_and_gaps.csv` before you draw any conclusion. See [section 6](#6-check-for-gaps).

### IP addresses: the script checks first

GitHub hides actor IPs in the audit log unless an owner turns them on. `collect` checks this before it collects anything. If no IPs are visible, it stops and asks.

To turn them on, an organization owner:

1. Opens `https://github.com/organizations/ORG/settings/audit-log`
2. Goes to the **Settings** tab
3. Under "Disclose actor IP addresses in audit logs", selects **Enable source IP disclosure**
4. Clicks **Save**

Then answer the script:

| Answer | What happens |
|---|---|
| Enter | Checks again, and starts collecting once IPs are visible |
| `s` | Collects without IPs |
| `q` | Quits. Nothing is collected or changed |

Good to know:

- **Older events get IPs too.** GitHub shows them for existing events, not only new ones.
- **The script never changes this setting.** An owner does it, and the change is recorded in the audit log. GitHub says you are responsible for any legal duties about viewing and storing IPs, so get the client's approval.
- **Don't wait days for approval.** Clone, fetch and push events are deleted after 7 days. Choose `s` to save them now. Once IPs are on, run the same command with `--redo`.
- **The check is an estimate.** GitHub has no API for this setting, so the script looks at up to 300 real events. If the setting is already on and it still asks, choose `s`.
- **Some events never have an IP,** such as those by people outside the organization, by bots, or on public repositories.
- **Without a terminal** (a scheduled task, for example), nobody can answer, so it prints a warning and collects without IPs.
- **With `--enterprise`,** the enterprise is checked too. An enterprise owner can turn IPs on for all its organizations at once.

### Stop, resume and collect again

- **Stop:** press Ctrl-C.
- **Resume:** run the same command again. Finished items are skipped.
- **The period does not move.** A case folder always ends at the time of its first run, even if you resume days later.
- **Collect newer activity:** use a new case folder, or add `--redo`. The earlier collection is kept in `previous/`, and its audit events stay in the report.
- **If you stop a `--redo` run,** resume it without `--redo`.

## 4. Options for `collect`

Give `--org`, `--enterprise` or both. Everything else is optional.

| Option | Meaning | Default |
|---|---|---|
| `--org ORG` | Organization to collect | |
| `-o FOLDER` | Case folder. Name an existing one to resume | New folder with date |
| `--since DATE` | Start of the incident: `2026-12-01` or `30d` | Nothing marked by date |
| `--days N` | How far back to collect | 180 |
| `--audit-only` | Only the audit log | Off |
| `--repos a,b` | Only these repositories. The audit log and organization data are still collected in full | All |
| `--run-logs` | Also download Actions run logs, from `--since` on | Off |
| `--max-run-logs N` | Most run logs per repository | 2000 |
| `--ips`, `--actors`, `--tokens` | Known attacker values, separated by commas. Matching audit events are **also** listed in `focus_activity.csv`. Nothing is left out | None |
| `--clone-burst N` | Flag one account that clones N or more repositories in an hour | 10 |
| `--commits git\|api\|none` | `git`: full history. `api`: only the `--days` period, without file names | `git` |
| `--full-mirror` | Also keep the contents of all files. **This is the client's source code, so get approval first** | Off |
| `--enterprise SLUG` | Also collect the enterprise audit log. Needs enterprise admin | Off |
| `--api-url URL` | GitHub Enterprise Server: `https://HOST/api/v3` | github.com |
| `--brief` | Show only problems for each repository | Off |
| `--redo` | Collect again up to now and keep the earlier collection | Off |
| `--sleep N` | Seconds between API calls | 0.1 |
| `--max-items N` | Stops long lists early. For testing only | No limit |

## 5. What you get

### Data collected

| Area | What |
|---|---|
| Audit log | Web events for up to 180 days; clone, fetch and push events for 7 days |
| Commits | All branches, tags and pull requests, with changed file names. Also up to 500 commits per repository that were removed by a force push or branch deletion |
| Actions | Workflows, runs, artifact list (not the artifacts themselves) and, if you ask, run logs |
| Access | Owners, members, members without 2FA, outside collaborators, invitations, teams, roles |
| Persistence | Webhooks, deploy keys, GitHub Apps, SSO-authorized tokens and SSH keys, self-hosted runners |
| Settings | Rulesets, branch protection, Actions permissions, environments |
| Secrets | **Names and dates only.** GitHub never gives out the values |
| Other | Repositories, pushes and branch changes, pull requests, releases, forks, packages, secret scanning alerts |

### Case folder

```text
case-01/
  raw/                     original data from GitHub: this is your evidence
    audit/                 audit log, one file per day
    org/                   organization data
    repos/<name>/          data for each repository
    web_export/            files you imported by hand
  csv/                     tables made from raw/
  github_ir_report.xlsx    workbook with the main tables
  calls.jsonl              every item requested, its result and time
  case.json                case settings
  manifest_sha256.csv      SHA-256 of every file
  previous/                earlier collections (only after --redo)
```

Each line in a `.jsonl` file is one record.

### Main CSV files

| File | Use it for |
|---|---|
| `findings.csv` | Start here. Events and settings worth checking, by severity |
| `persistence.csv` | Everything that can keep access. `in_window` = changed after `--since` |
| `errors_and_gaps.csv` | What could not be collected |
| `audit_log.csv` | Every audit event |
| `focus_activity.csv` | Events of the IPs, accounts and tokens you named |
| `unique_ips.csv`, `actors.csv`, `tokens.csv` | Activity per IP, account and token |
| `workflows.csv`, `workflow_runs.csv`, `run_log_hits.csv` | Actions, and suspicious lines in run logs |
| `commits.csv`, `commits_in_window.csv`, `commit_files.csv` | Commits and the files they changed |
| `repo_activity.csv` | Pushes, force pushes and branch changes |

`audit_log.csv`, `commits.csv` and `commit_files.csv` are too large for the workbook, so they are CSV only.

Findings are leads, not proof. Confirm each one in the raw data.

### Rebuild the tables offline

This makes `csv/` and the workbook again from `raw/`, without contacting GitHub. Use it when you learn new attacker values:

```bash
python github_ir.py report case-01 --since 2026-12-01 --ips 203.0.113.7 --actors baduser1,baduser2
```

It replaces the files in `csv/` and the workbook, so save your own notes somewhere else.

## 6. Check for gaps

A missing item is not proof that nothing was there. `errors_and_gaps.csv` shows why it is missing:

| Status | Meaning |
|---|---|
| `DENIED` | No permission. Check your role, the login permissions and SSO |
| `NOT_FOUND_OR_DENIED` | GitHub gives the same answer (404) for "does not exist" and "not allowed" |
| `NOT_APPLICABLE` | The feature is off or does not apply |
| `GONE` | Expired or deleted, such as old run logs |
| `CAPPED` | Stopped at a limit, such as `--max-run-logs` |
| `FAILED` | Network, GitHub or script error. Run the same command again |
| `UNREADABLE` | A collected or imported file is damaged |
| `NO_IP_ADDRESSES` | No event has an IP. Turn IPs on ([section 3](#ip-addresses-the-script-checks-first)), then collect again with `--redo` |

Normal to see: fine-grained tokens (`fine_grained_pats`, `pat_requests`) are always `DENIED` with a user login, because only GitHub Apps can list them. Their approvals still appear in the audit log.

## 7. If the audit log API is not available

The web export fails when the file is over 100 MB or takes too long. Smaller date ranges get around that.

1. Print one link per week:

   ```bash
   python github_ir.py links --org ORG --days 180 --step 7
   ```

2. Open each link as an owner and choose **Export > JSON**. If one still fails, use a smaller `--step`.

3. Add the files to the case:

   ```bash
   python github_ir.py import case-01 export*.json
   ```

Duplicate events are removed. JSON, CSV, `.gz` and `.zip` files all work.

## 8. Limits

- **Malicious workflow on another branch:** the script saves workflow files from the **default branch only**. A workflow that ran from another branch still shows in runs, commits and run logs, but its code is not saved unless you use `--full-mirror`. With it, you can read the file from any commit:

  ```bash
  git --git-dir=case-01/raw/repos/REPO/mirror.git show COMMIT:.github/workflows/FILE.yml
  ```

- **Run logs** are kept 90 days by default, and an attacker can delete them. Collect them early.
- **Older clone events:** after 7 days they exist only if the enterprise streams its audit log to another system. Ask for that copy.
- **Browsing** repositories on the website is not logged.
- **Commit names, emails and dates** can be faked. `repo_activity.csv` has the account and time recorded by GitHub.
- **Your own activity is logged.** The collection appears in the audit log under your account, including clones of every repository. Note when you ran it.

## 9. Handle the evidence safely

- **Treat the case folder as confidential.** Actions **variables** are saved with their values, and run logs can contain leaked credentials.
- **Copy `manifest_sha256.csv` somewhere else after collection.** `report` and `import` write a new one, so the first copy is your proof that `raw/` did not change.
- **Work on a copy** and leave the original folder alone.

## 10. Common problems

| Problem | Fix |
|---|---|
| `No login found` | Run `gh auth login`, or set `GITHUB_TOKEN` |
| `Cannot read the organization` | Check the name (no `github.com/`) and that your account can see it |
| Audit log API `NOT AVAILABLE` | Follow the hint printed below it, or use section 7 |
| `IP addresses: NOT VISIBLE` | Ask an owner to turn them on, see section 3 |
| Message about SAML SSO | Authorize the token for the organization on GitHub |
| `rate limit reached: waiting` | Nothing to do. It continues by itself |
| `REPORT NOT BUILT` | Close the workbook and CSV files, then run `report`. The raw data is safe |
| Commits are `FAILED` | Often a proxy or certificate problem in git. Run again with `--commits api` |
| `belongs to another organization` | Use the same `--org` and `--enterprise` as the first run, or a new folder |
| Workbook missing | `pip install openpyxl`, then run `report` |
