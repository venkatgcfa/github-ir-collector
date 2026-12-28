#!/usr/bin/env python3
"""
github_ir.py -- read-only GitHub organization collector for incident response.

  check     is the audit log API available, and what can this token read?
  collect   audit log, commits, Actions runs/logs, persistence snapshot -> case folder
  links     web export links in small date ranges (for orgs without the audit log API)
  import    add audit log files exported from the web page to a case
  report    rebuild the CSVs and workbook from a case folder (offline)

Read-only by construction: the client can only send HTTP GET, and git is only used to
fetch. Secret values are never available from GitHub's API and are never requested.

Needs Python 3.8+. Optional: git (all commits on all branches), openpyxl (.xlsx).
Login: GITHUB_TOKEN or GH_TOKEN in the environment, else the existing `gh auth login`.
The token is never written to disk, printed, or put on a command line.

  python3 github_ir.py check   --org ORG
  python3 github_ir.py collect --org ORG --since 2026-12-01 -o case-42 --run-logs
  python3 github_ir.py links   --org ORG --step 7
  python3 github_ir.py import  case-42 export1.json export2.csv
  python3 github_ir.py report  case-42 --since 2026-12-01 --ips 203.0.113.7
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import glob
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter, defaultdict

VERSION = "1.2.0"
UTC = dt.timezone.utc
DONE = ("OK", "EMPTY")
csv.field_size_limit(1 << 30)


# ===================================================================== helpers
def utcnow():
    return dt.datetime.now(UTC)


def iso(t):
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if t else ""


def parse_ts(v):
    """Epoch seconds/milliseconds or an ISO string -> aware datetime, else None."""
    if v in (None, "") or isinstance(v, bool):
        return None
    s = str(v).strip()
    try:
        if re.match(r"^\d{9,}(\.\d+)?$", s):
            n = float(s)
            return dt.datetime.fromtimestamp(n / 1000 if n > 1e11 else n, UTC)
        s = re.sub(r" UTC$", "Z", s)
        s = re.sub(r"\.\d+", "", s).replace("Z", "+00:00")
        s = re.sub(r" ?([+-]\d{2}):?(\d{2})$", r"\1:\2", s)
        t = dt.datetime.fromisoformat(s)
        return t.astimezone(UTC) if t.tzinfo else t.replace(tzinfo=UTC)
    except (ValueError, OverflowError, OSError):
        return None


def arg_time(v):
    m = re.match(r"^(\d+)d$", v.strip().lower())
    t = utcnow() - dt.timedelta(days=int(m.group(1))) if m else parse_ts(v)
    if not t:
        raise argparse.ArgumentTypeError("use YYYY-MM-DD, an ISO timestamp, or Nd (e.g. 30d)")
    return t


def arg_list(v):
    return [x.strip() for x in v.split(",") if x.strip()]


def safe(name):
    s = re.sub(r"[^A-Za-z0-9._@-]", "_", str(name)).lstrip(".") or "_"
    # different names must never share a file; Windows cannot create names like "aux" or "x."
    if len(s) > 90 or s != str(name) or s.endswith(".") or re.match(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\.|$)", s):
        s = "_" + s if re.match(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\.|$)", s) else s
        s = s[:80] + "_" + hashlib.sha1(str(name).encode("utf-8", "replace")).hexdigest()[:8]
    return s


def text(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v, separators=(",", ":"), ensure_ascii=False)
    return str(v)


def login(v):
    return (v or {}).get("login", "") if isinstance(v, dict) else text(v)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def say(msg=""):
    print(msg, flush=True)


def tick(msg):
    if sys.stdout.isatty():
        print("\r\033[K  " + msg[:110], end="", flush=True)


def endtick():
    if sys.stdout.isatty():
        print("\r\033[K", end="", flush=True)


# ===================================================================== GitHub client (GET only)
class ApiError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class GitHub:
    def __init__(self, api, token, sleep=0.1):
        self.api = api.rstrip("/")
        self.token = token
        self.sleep = sleep
        self.host = urllib.parse.urlsplit(self.api).netloc
        self.opener = urllib.request.build_opener(NoRedirect)
        self.calls = 0

    def url(self, path, params=None):
        u = path if path.startswith("http") else self.api + path
        if params:
            u += ("&" if "?" in u else "?") + urllib.parse.urlencode(params)
        return u

    def open(self, url, accept="application/vnd.github+json", away=False):
        """One GET with waits and retries. Returns an open response.
        The token only ever goes to the API host; redirects elsewhere (log downloads) go without it."""
        hops, fails = 0, 0
        while True:
            parts = urllib.parse.urlsplit(url)
            home = parts.netloc == self.host and parts.scheme == urllib.parse.urlsplit(self.api).scheme
            if not home and not away:
                raise ApiError(0, "refused to follow a link to another host: " + parts.netloc)
            headers = {"User-Agent": "github-ir-collector"}
            if home:
                headers.update({"Authorization": "Bearer " + self.token, "Accept": accept,
                                "X-GitHub-Api-Version": "2022-11-28"})
            try:
                if home:
                    self.calls += 1
                    time.sleep(self.sleep)
                return self.opener.open(urllib.request.Request(url, headers=headers, method="GET"), timeout=120)
            except urllib.error.HTTPError as e:
                hdr, code = e.headers, e.code
                body = e.read(4000).decode("utf-8", "replace")
                if code in (301, 302, 303, 307, 308) and hdr.get("Location"):
                    hops += 1
                    if hops > 5:
                        raise ApiError(code, "too many redirects")
                    url = urllib.parse.urljoin(url, hdr["Location"])
                    continue
                try:
                    msg = json.loads(body).get("message", "")
                except (ValueError, AttributeError):
                    msg = ""
                msg = msg or "HTTP %d" % code
                if hdr.get("X-GitHub-SSO"):
                    msg += " [authorize this token for the org's SAML SSO]"
                if code in (403, 429) and (hdr.get("Retry-After") or hdr.get("X-RateLimit-Remaining") == "0"
                                           or "rate limit" in msg.lower()):
                    self.wait(hdr)
                    continue
                if code >= 500 and fails < 5:
                    fails += 1
                    time.sleep(min(60, 2 ** fails))
                    continue
                raise ApiError(code, msg)
            except (urllib.error.URLError, OSError) as e:
                fails += 1
                if fails > 5:
                    raise ApiError(0, "network: %s" % getattr(e, "reason", e))
                time.sleep(min(60, 2 ** fails))

    @staticmethod
    def wait(hdr):
        try:
            secs = int(hdr.get("Retry-After") or 0) or int(hdr.get("X-RateLimit-Reset") or 0) - int(time.time()) + 2
        except ValueError:
            secs = 60
        secs = max(5, min(3700, secs if secs > 0 else 60))
        endtick()
        say("  rate limit reached: waiting %d s (until %s)" % (secs, iso(utcnow() + dt.timedelta(seconds=secs))))
        time.sleep(secs)

    def get(self, path, params=None, accept="application/vnd.github+json"):
        """(parsed JSON, headers)"""
        url = self.url(path, params)
        for attempt in range(4):
            try:
                with self.open(url, accept) as r:
                    raw = r.read()
                    return (json.loads(raw) if raw.strip() else None), r.headers
            except (ValueError, OSError) as e:       # connection cut in the middle of a page
                if attempt == 3:
                    raise ApiError(0, "bad response: %s" % e)
                time.sleep(2 ** attempt)
            except Exception as e:                   # http.client.IncompleteRead is not an OSError
                if isinstance(e, ApiError) or attempt == 3:
                    raise e if isinstance(e, ApiError) else ApiError(0, "bad response: %s" % e)
                time.sleep(2 ** attempt)

    def pages(self, path, params=None):
        """Yield (records, total_count) page by page, following the Link header."""
        url = self.url(path, dict({"per_page": 100}, **(params or {})))
        while url:
            doc, hdr = self.get(url)
            total = doc.get("total_count") if isinstance(doc, dict) else None
            if isinstance(doc, dict) and total is not None:
                lists = [v for v in doc.values() if isinstance(v, list)]
                doc = lists[0] if lists else []
            yield (doc if isinstance(doc, list) else [doc] if doc else []), total
            m = re.search(r'<([^>]+)>;\s*rel="next"', hdr.get("Link") or "")
            url = m.group(1) if m else None


def find_token(host):
    for k in ("GITHUB_TOKEN", "GH_TOKEN"):
        if os.environ.get(k):
            return os.environ[k].strip(), k
    if shutil.which("gh"):
        r = subprocess.run(["gh", "auth", "token", "--hostname", host], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip(), "gh login"
    sys.exit("No login found. Run `gh auth login`, or set GITHUB_TOKEN in the environment.")


def web_host(api):
    h = urllib.parse.urlsplit(api).netloc
    return h[4:] if h.startswith("api.") else h


def connect(a):
    if not a.api_url.startswith("https://") and not re.match(r"^http://(127\.0\.0\.1|localhost)[:/]", a.api_url):
        sys.exit("--api-url must be https")
    token, src = find_token(web_host(a.api_url))
    say("Login: %s  API: %s" % (src, a.api_url))
    return GitHub(a.api_url, token, a.sleep)


# ===================================================================== case folder
class Case:
    def __init__(self, root):
        self.root = root
        self.raw = os.path.join(root, "raw")
        self.csv = os.path.join(root, "csv")
        self.log = os.path.join(root, "calls.jsonl")
        self.meta_path = os.path.join(root, "case.json")
        self.meta, self.status = {}, {}
        if os.path.exists(self.meta_path):
            with open(self.meta_path, encoding="utf-8") as fh:
                self.meta = json.load(fh)
        for r in read_jsonl(self.log):
            self.status[r["key"]] = r

    def save_meta(self):
        os.makedirs(self.raw, exist_ok=True)
        with open(self.meta_path, "w", encoding="utf-8") as fh:
            json.dump(self.meta, fh, indent=2)

    def path(self, key, ext=".jsonl"):
        return os.path.join(self.raw, *key.split("/")) + ext

    def finished(self, key, ext=".jsonl"):
        return self.status.get(key, {}).get("status") in DONE and os.path.exists(self.path(key, ext))

    def record(self, key, status, count=0, http="", message="", path="", secs=0.0):
        r = {"key": key, "status": status, "count": count, "http": http, "message": message,
             "request": path, "seconds": round(secs, 1), "collected_at": iso(utcnow())}
        self.status[key] = r
        with open(self.log, "a", encoding="utf-8", errors="replace") as fh:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")


def read_jsonl(path):
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                yield json.loads(line)
            except ValueError:
                pass            # a line cut off by Ctrl-C


def set_aside(case):
    """--redo: keep the earlier collection. Its audit events may have expired at GitHub, so they stay in use."""
    if not os.path.isdir(case.raw):
        return
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    old = os.path.join(case.root, "previous", stamp, "raw")
    os.makedirs(os.path.dirname(old))
    try:
        os.rename(case.raw, old)
    except OSError as e:
        sys.exit("Cannot move the earlier collection aside (close any open files in %s): %s" % (case.raw, e))
    for sub, new in (("audit", os.path.join("audit", "previous_" + stamp)), ("web_export", "web_export")):
        if os.path.isdir(os.path.join(old, sub)):
            os.makedirs(os.path.dirname(os.path.join(case.raw, new)), exist_ok=True)
            os.rename(os.path.join(old, sub), os.path.join(case.raw, new))
    say("Earlier collection kept in " + os.path.dirname(old))


def classify(e):
    return {403: "DENIED", 401: "DENIED", 404: "NOT_FOUND_OR_DENIED", 410: "GONE", 409: "NOT_APPLICABLE",
            422: "NOT_APPLICABLE"}.get(e.code, "FAILED")


class Collector:
    def __init__(self, gh, case, a):
        self.gh, self.case, self.a = gh, case, a
        self.end = parse_ts(case.meta["as_of"])
        self.start = parse_ts(case.meta["start"])

    # ---- one listing -> one .jsonl file
    def pull(self, key, path, label, params=None, stop=None, quiet=False):
        """Stream a listing to raw/<key>.jsonl. stop = date field of a newest-first list."""
        if self.case.finished(key) and not self.a.redo:
            if not quiet:
                say("  %-46s RESUMED" % label)
            return True
        t0, n, status, code, msg = time.time(), 0, "OK", 200, ""
        dst = self.case.path(key)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        tmp = dst + ".partial"
        try:
            with open(tmp, "w", encoding="utf-8", errors="replace") as fh:
                for recs, _ in self.gh.pages(path, params):
                    old = False
                    for r in recs:
                        t = parse_ts(r.get(stop)) if stop and isinstance(r, dict) else None
                        if t and t < self.start:
                            old = True
                            continue
                        fh.write(json.dumps(r, ensure_ascii=False) + "\n")
                        n += 1
                    tick("%s: %d" % (label, n))
                    if old:
                        break
                    if self.a.max_items and n >= self.a.max_items:
                        status, msg = "CAPPED", "stopped at --max-items %d" % self.a.max_items
                        break
            os.replace(tmp, dst)
            if status == "OK" and not n:
                status = "EMPTY"
        except ApiError as e:
            status, code, msg = classify(e), e.code, str(e)
            if not n:
                os.remove(tmp)      # otherwise the .partial stays as evidence and the report reads it
        endtick()
        self.case.record(key, status, n, code, msg, path, time.time() - t0)
        if not quiet or status not in DONE:
            say("  %-46s %-20s %s" % (label, status, n if n else msg[:70]))
        return status in DONE

    def items(self, key):
        return list(read_jsonl(self.case.path(key)))

    # ---- audit log
    def audit(self, base, name):
        """Day by day, so no request is ever large. Git events are kept only 7 days by GitHub."""
        say("\n== Audit log: %s" % name)
        worked = True
        for kind in ("git", "web"):              # git first: it expires first
            first = max(self.start, self.end - dt.timedelta(days=8)) if kind == "git" else self.start
            day = dt.datetime(first.year, first.month, first.day, tzinfo=UTC)
            total = 0
            while day <= self.end:
                nxt = day + dt.timedelta(days=1)
                n = self.audit_window(base, name, kind, day, nxt)
                if n is None:
                    break
                total += n
                day = nxt
            rest = "audit/%s/%s_not_collected" % (safe(name), kind)
            if day <= self.end:                  # refused: the other days would be refused too
                worked = worked and kind == "git"
                self.case.record(rest, "DENIED", 0, "", "no %s events from %s on: GitHub refused the request" % (
                    kind, day.strftime("%Y-%m-%d")), base + "/audit-log")
            elif rest in self.case.status:
                self.case.record(rest, "OK", 0, 200, "collected later")
            say("  %s events: %d%s" % (kind, total, " (INCOMPLETE)" if day <= self.end else ""))
        return worked

    def audit_window(self, base, name, kind, a, b):
        whole = b - a == dt.timedelta(days=1)
        key = "audit/%s/%s_%s" % (safe(name), kind, a.strftime("%Y-%m-%d" if whole else "%Y-%m-%dT%H%M%S")
                                  + ("" if whole else "_%ds" % (b - a).total_seconds()))
        label = "%s %s" % (kind, a.strftime("%Y-%m-%d" if whole else "%Y-%m-%d %H:%M"))
        # both ends included: events on the boundary come twice and are removed in the report
        ok = self.pull(key, base + "/audit-log", label,
                       {"phrase": "created:%s..%s" % (iso(a), iso(b)), "include": kind, "order": "asc"}, quiet=False)
        st = self.case.status[key]
        if ok:
            return st["count"]
        if st["http"] in (401, 403, 404):
            return None
        if st["status"] in ("FAILED", "CAPPED") and b - a > dt.timedelta(minutes=30):
            say("  splitting %s into smaller time ranges" % label)
            mid = a + (b - a) / 2
            mid = mid.replace(microsecond=0)
            parts = [self.audit_window(base, name, kind, a, mid), self.audit_window(base, name, kind, mid, b)]
            if None not in parts and all(self.window_ok(name, kind, x, y) for x, y in ((a, mid), (mid, b))):
                p = self.case.path(key)
                for f in (p, p + ".partial"):
                    if os.path.exists(f):
                        os.remove(f)
                open(p, "w").close()
                self.case.record(key, "OK", sum(parts), 200, "collected as smaller time ranges")
            return sum(x or 0 for x in parts)
        return st["count"]

    def window_ok(self, name, kind, a, b):
        key = "audit/%s/%s_%s_%ds" % (safe(name), kind, a.strftime("%Y-%m-%dT%H%M%S"), (b - a).total_seconds())
        return self.case.status.get(key, {}).get("status") in DONE

    def guard(self, key, fn, *args):
        """An unexpected error in one part must not lose the rest of the collection."""
        try:
            fn(*args)
        except Exception as e:
            endtick()
            say("  ERROR in %s: %s: %s (continuing)" % (key, type(e).__name__, e))
            self.case.record(key, "FAILED", 0, "", "%s: %s" % (type(e).__name__, e))
        else:
            if key in self.case.status:
                self.case.record(key, "OK", 0, 200, "collected later")

    # ---- organization snapshot
    def org(self, org):
        o, k = "/orgs/" + urllib.parse.quote(org), "org/"
        say("\n== Organization settings, access and persistence")
        for key, path, label, params in [
            ("org", "", "Organization", None),
            ("repos", "/repos", "Repositories", {"type": "all"}),
            ("owners", "/members", "Owners", {"role": "admin"}),
            ("members", "/members", "Members", None),
            ("members_no_2fa", "/members", "Members without 2FA", {"filter": "2fa_disabled"}),
            ("outside_collaborators", "/outside_collaborators", "Outside collaborators", None),
            ("invitations", "/invitations", "Pending invitations", None),
            ("failed_invitations", "/failed_invitations", "Failed invitations", None),
            ("teams", "/teams", "Teams", None),
            ("roles", "/organization-roles", "Organization roles", None),
            ("hooks", "/hooks", "Org webhooks", None),
            ("app_installations", "/installations", "Installed GitHub Apps", None),
            ("sso_credentials", "/credential-authorizations", "SSO-authorized tokens and SSH keys", None),
            ("fine_grained_pats", "/personal-access-tokens", "Fine-grained PATs (GitHub App login only)", None),
            ("pat_requests", "/personal-access-token-requests", "PAT requests (GitHub App login only)", None),
            ("rulesets", "/rulesets", "Org rulesets", None),
            ("actions_permissions", "/actions/permissions", "Actions policy", None),
            ("actions_workflow_permissions", "/actions/permissions/workflow", "Default GITHUB_TOKEN permissions", None),
            ("actions_selected", "/actions/permissions/selected-actions", "Allowed actions list", None),
            ("actions_oidc", "/actions/oidc/customization/sub", "OIDC subject template", None),
            ("runners", "/actions/runners", "Self-hosted runners", None),
            ("runner_groups", "/actions/runner-groups", "Runner groups", None),
            ("actions_secrets", "/actions/secrets", "Actions secrets (names only)", None),
            ("actions_variables", "/actions/variables", "Actions variables", {"per_page": 30}),
            ("dependabot_secrets", "/dependabot/secrets", "Dependabot secrets (names only)", None),
            ("codespaces_secrets", "/codespaces/secrets", "Codespaces secrets (names only)", None),
            ("secret_scanning_alerts", "/secret-scanning/alerts", "Secret scanning alerts (values hidden)", {"hide_secret": "true"}),
        ] + [("packages_" + t, "/packages", "Packages: " + t, {"package_type": t})
             for t in ("npm", "container", "maven", "nuget", "rubygems", "docker")]:
            self.pull(k + key, o + path, label, params)
        for t in self.items(k + "teams"):
            s = urllib.parse.quote(t["slug"], safe="")
            self.pull(k + "team_members/" + safe(t["slug"]), o + "/teams/%s/members" % s, "Team members: " + t["slug"], quiet=True)
            self.pull(k + "team_repos/" + safe(t["slug"]), o + "/teams/%s/repos" % s, "Team repos: " + t["slug"], quiet=True)
        for r in self.items(k + "roles"):
            for who in ("users", "teams"):
                self.pull(k + "role_%s/%s" % (who, r["id"]), o + "/organization-roles/%s/%s" % (r["id"], who),
                          "Role %s: %s" % (who, r.get("name")), quiet=True)
        for r in self.items(k + "rulesets"):
            self.pull(k + "ruleset_detail/%s" % r["id"], o + "/rulesets/%s" % r["id"], "Ruleset: %s" % r.get("name"), quiet=True)

    # ---- one repository
    def repo(self, r):
        full, k = r["full_name"], "repos/%s/" % safe(r["name"])
        p = "/repos/" + urllib.parse.quote(full)
        for key, path, label, params, stop in [
            ("hooks", "/hooks", "Webhooks", None, None),
            ("deploy_keys", "/keys", "Deploy keys", None, None),
            ("collaborators", "/collaborators", "Direct collaborators", {"affiliation": "direct"}, None),
            ("invitations", "/invitations", "Pending invitations", None, None),
            ("teams", "/teams", "Teams with access", None, None),
            ("activity", "/activity", "Pushes, force pushes, branch changes", None, "timestamp"),
            ("events", "/events", "Public timeline events", None, None),
            ("branches", "/branches", "Branches", None, None),
            ("tags", "/tags", "Tags", None, None),
            ("rulesets", "/rulesets", "Rulesets", None, None),
            ("releases", "/releases", "Releases", None, None),
            ("forks", "/forks", "Forks", {"sort": "newest"}, None),
            ("pulls", "/pulls", "Pull requests", {"state": "all", "sort": "updated", "direction": "desc"}, "updated_at"),
            ("workflows", "/actions/workflows", "Workflows", None, None),
            ("actions_permissions", "/actions/permissions", "Actions policy", None, None),
            ("actions_workflow_permissions", "/actions/permissions/workflow", "Default GITHUB_TOKEN permissions", None, None),
            ("runners", "/actions/runners", "Self-hosted runners", None, None),
            ("actions_secrets", "/actions/secrets", "Actions secrets (names only)", None, None),
            ("org_secrets", "/actions/organization-secrets", "Org secrets shared with it (names only)", None, None),
            ("actions_variables", "/actions/variables", "Actions variables", {"per_page": 30}, None),
            ("dependabot_secrets", "/dependabot/secrets", "Dependabot secrets (names only)", None, None),
            ("codespaces_secrets", "/codespaces/secrets", "Codespaces secrets (names only)", None, None),
            ("environments", "/environments", "Environments", None, None),
            ("artifacts", "/actions/artifacts", "Artifacts (list only)", None, None),
        ] + ([("pages", "/pages", "GitHub Pages", None, None)] if r.get("has_pages") else []):
            self.pull(k + key, p + path, label, params, stop, quiet=self.a.brief)
        for x in self.items(k + "rulesets"):
            self.pull(k + "ruleset_detail/%s" % x["id"], p + "/rulesets/%s" % x["id"], "Ruleset: %s" % x.get("name"), quiet=True)
        for b in self.items(k + "branches"):
            if b.get("protected"):
                self.pull(k + "branch_protection/" + safe(b["name"]), p + "/branches/%s/protection"
                          % urllib.parse.quote(b["name"], safe=""), "Protection: " + b["name"], quiet=True)
        for e in self.items(k + "environments"):
            q = urllib.parse.quote(e["name"], safe="")
            self.pull(k + "env_secrets/" + safe(e["name"]), p + "/environments/%s/secrets" % q, "Env secrets: " + e["name"], quiet=True)
        self.workflow_files(k, p)
        self.runs(k, p)
        self.lost_commits(k, p)
        self.commits(k, p, r)

    def fetch(self, key, path, ext, label, accept="application/vnd.github+json", away=False):
        """One file (workflow source, log zip) -> raw/<key><ext>"""
        if self.case.finished(key, ext) and not self.a.redo:
            return True
        dst, t0 = self.case.path(key, ext), time.time()
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        try:
            for attempt in range(3):
                try:
                    with self.gh.open(self.gh.url(path), accept, away) as r, open(dst + ".partial", "wb") as fh:
                        shutil.copyfileobj(r, fh, 1 << 20)
                        want = r.headers.get("Content-Length")
                    if want and int(want) != os.path.getsize(dst + ".partial"):
                        raise OSError("download cut off")
                    break
                except ApiError:
                    raise
                except Exception as e:
                    if attempt == 2:
                        raise ApiError(0, "download: %s" % e)
                    time.sleep(2 ** attempt)
            os.replace(dst + ".partial", dst)
            self.case.record(key, "OK", 1, 200, "", path, time.time() - t0)
            return True
        except ApiError as e:
            if os.path.exists(dst + ".partial"):
                os.remove(dst + ".partial")
            self.case.record(key, classify(e), 0, e.code, str(e), path, time.time() - t0)
            return False

    def workflow_files(self, k, p):
        for w in self.items(k + "workflows"):
            path = w.get("path", "")
            if path.startswith(".github/"):
                self.fetch(k + "workflow_files/" + safe(path.split("/")[-1]), p + "/contents/" + urllib.parse.quote(path),
                           ".txt", path, "application/vnd.github.raw+json")

    def runs(self, k, p):
        """A run search returns at most 1,000 results, so busy periods are split until each part fits."""
        key = k + "runs"
        if not self.case.finished(key) or self.a.redo:
            t0, seen, short = time.time(), set(), 0
            dst = self.case.path(key)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            try:
                with open(dst + ".partial", "w", encoding="utf-8", errors="replace") as fh:
                    todo = [(self.start.replace(microsecond=0), self.end.replace(microsecond=0))]
                    while todo:
                        a, b = todo.pop()
                        for recs, total in self.gh.pages(p + "/actions/runs", {"created": "%s..%s" % (iso(a), iso(b))}):
                            if (total or 0) >= 1000 and b - a > dt.timedelta(seconds=1):
                                mid = (a + (b - a) / 2).replace(microsecond=0)
                                todo += [(a, mid), (mid, b)] if a < mid else []
                                if a < mid:
                                    break
                            if (total or 0) > 1000 and b - a <= dt.timedelta(seconds=1):
                                short += 1
                            for r in recs:
                                if r["id"] not in seen:
                                    seen.add(r["id"])
                                    r.pop("repository", None)
                                    fh.write(json.dumps(r, ensure_ascii=False) + "\n")
                            tick("Workflow runs: %d" % len(seen))
                os.replace(dst + ".partial", dst)
                self.case.record(key, "CAPPED" if short else "OK" if seen else "EMPTY", len(seen), 200, "", p + "/actions/runs", time.time() - t0)
            except ApiError as e:
                if not seen:
                    os.remove(dst + ".partial")
                self.case.record(key, classify(e), len(seen), e.code, str(e), p + "/actions/runs", time.time() - t0)
        endtick()
        st = self.case.status[key]
        say("  %-46s %-20s %s" % ("Workflow runs", st["status"], st["count"] or st["message"][:70]))
        if not self.a.run_logs:
            return
        since, got, gone, left = parse_ts(self.case.meta.get("since")) or self.start, 0, 0, 0
        for r in read_jsonl(self.case.path(key)):
            t = parse_ts(r.get("run_started_at") or r.get("created_at"))
            if not t or t < since or r.get("status") != "completed":
                continue
            for n in range(1, int(r.get("run_attempt") or 1) + 1):
                if got + gone >= self.a.max_run_logs:
                    left += 1
                    continue
                if self.fetch(k + "run_logs/%s_%d" % (r["id"], n), p + "/actions/runs/%s/attempts/%d/logs" % (r["id"], n),
                              ".zip", "log", away=True):
                    got += 1
                else:
                    gone += 1
                tick("Run logs: %d downloaded, %d not available" % (got, gone))
        endtick()
        say("  %-46s %d downloaded, %d expired/denied%s" % ("Run logs", got, gone,
            ", %d SKIPPED by --max-run-logs" % left if left else ""))
        if left:
            self.case.record(k + "run_logs_cap", "CAPPED", got, "", "%d logs not downloaded: raise --max-run-logs" % left)
        elif k + "run_logs_cap" in self.case.status:
            self.case.record(k + "run_logs_cap", "OK", got, 200, "collected later")

    def lost_commits(self, k, p):
        """Commits removed from a branch by force push or branch deletion; a clone may no longer have them."""
        n = 0
        for x in read_jsonl(self.case.path(k + "activity")):
            sha = x.get("before") or ""
            if x.get("activity_type") in ("force_push", "branch_deletion") and re.match(r"^[0-9a-f]{40,64}$", sha) and sha.strip("0"):
                if n >= 500:
                    self.case.record(k + "lost_commits_cap", "CAPPED", n, "", "only the newest 500 overwritten commits fetched")
                    break
                n += 1
                self.pull(k + "lost_commits/" + sha, p + "/commits/" + sha, "Overwritten commit " + sha[:10], quiet=True)
        if n:
            say("  %-46s %d looked up" % ("Commits overwritten or on deleted branches", n))

    def commits(self, k, p, r):
        if self.a.commits == "none":
            return
        if self.a.commits == "git" and shutil.which("git"):
            return self.commits_git(k, r)
        n, seen = 0, set()
        key = k + "commits_api"
        if self.case.finished(key) and not self.a.redo:
            return
        dst, t0 = self.case.path(key), time.time()
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        status, code, msg = "OK", 200, ""
        with open(dst + ".partial", "w", encoding="utf-8", errors="replace") as fh:
            for b in self.items(k + "branches"):
                try:
                    for recs, _ in self.gh.pages(p + "/commits", {"sha": b["name"], "since": iso(self.start), "until": iso(self.end)}):
                        for c in recs:
                            if c["sha"] not in seen:
                                seen.add(c["sha"])
                                n += 1
                                fh.write(json.dumps(c, ensure_ascii=False) + "\n")
                        tick("Commits: %d" % n)
                except ApiError as e:
                    status, code, msg = classify(e), e.code, str(e)
        os.replace(dst + ".partial", dst)
        endtick()
        self.case.record(key, status, n, code, msg, p + "/commits", time.time() - t0)
        say("  %-46s %-20s %d" % ("Commits (API, --days window)", status, n))

    def commits_git(self, k, r):
        key, t0 = k + "commits_git", time.time()
        out = self.case.path(key, ".log")
        if self.case.finished(key, ".log") and not self.a.redo:
            return say("  %-46s RESUMED" % "Commits")
        url, web = r.get("clone_url") or "", urllib.parse.urlsplit(self.gh.api)
        u = urllib.parse.urlsplit(url)
        if u.netloc != web_host(self.gh.api) or u.scheme != web.scheme:
            return self.case.record(key, "FAILED", 0, 0, "unexpected clone address: " + url)
        mirror = os.path.join(self.case.raw, *(k + "mirror.git").split("/"))
        tmp = mirror + ".partial"
        shutil.rmtree(tmp, ignore_errors=True)
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1", GIT_CONFIG_NOSYSTEM="1",
                   GIT_CONFIG_GLOBAL=os.devnull)
        # the token goes through the environment, so it is not in the process list or in the mirror's config
        auth = base64.b64encode(("x-access-token:" + self.gh.token).encode()).decode()
        net = dict(env, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.%s://%s/.extraheader" % (u.scheme, u.netloc),
                   GIT_CONFIG_VALUE_0="Authorization: Basic " + auth)
        tick("Commits: fetching history of every branch, tag and pull request")
        cmd = ["git", "clone", "--mirror", "--quiet"] + ([] if self.a.full_mirror else ["--filter=blob:none"]) + ["--", url, tmp]
        c = subprocess.run(cmd, env=net, capture_output=True, text=True, errors="replace")
        n = 0
        if c.returncode == 0:
            if self.a.redo:
                shutil.rmtree(mirror, ignore_errors=True)
            if os.path.exists(mirror):
                shutil.rmtree(mirror)
            os.replace(tmp, mirror)
            fmt = "%x00%H%x00%P%x00%an%x00%ae%x00%aI%x00%cn%x00%ce%x00%cI%x00%s"
            with open(out + ".partial", "wb") as fh:
                c = subprocess.run(["git", "--git-dir=" + mirror, "-c", "core.quotepath=false", "log", "--all", "--no-renames",
                                    "--no-ext-diff", "--no-textconv", "--no-show-signature", "--no-color", "--diff-merges=first-parent", "--name-status",
                                    "--format=format:" + fmt], env=dict(env, GIT_ALLOW_PROTOCOL="none"),
                                   stdout=fh, stderr=subprocess.PIPE, text=True, errors="replace")
            if c.returncode == 0:
                os.replace(out + ".partial", out)
                with open(out, "rb") as fh:
                    n = sum(1 for line in fh if line[:1] == b"\0")
        endtick()
        err = (c.stderr or "").strip().replace(self.gh.token, "***").replace(auth, "***")
        st = "FAILED" if c.returncode else "OK" if n else "EMPTY"
        self.case.record(key, st, n, c.returncode, err[-300:] if c.returncode else "", "git clone --mirror " + url, time.time() - t0)
        say("  %-46s %-20s %s" % ("Commits (all branches, tags, PRs)", st, n or err[-70:]))


# ===================================================================== check / links
def probe(gh, path, params=None):
    try:
        doc, hdr = gh.get(path, params)
        return 200, doc, hdr, ""
    except ApiError as e:
        return e.code, None, {}, str(e)


def check(gh, a):
    """Returns True when the audit log API works."""
    code, me, hdr, msg = probe(gh, "/user")
    if code == 401:
        sys.exit("The token is not valid: " + msg)
    me = (me or {}).get("login", "")
    scopes = hdr.get("X-OAuth-Scopes") if hdr else None
    say("Signed in as: %s" % (me or "(app token)"))
    say("Token scopes: %s" % (scopes or "not listed (fine-grained or app token)"))
    ok = False
    if a.org:
        o = "/orgs/" + urllib.parse.quote(a.org)
        code, org, _, msg = probe(gh, o)
        if code != 200:
            sys.exit("Cannot read the organization %s: %s" % (a.org, msg))
        plan = (org.get("plan") or {}).get("name")
        code, m, _, _ = probe(gh, o + "/memberships/" + me) if me else (0, None, None, "")
        role = (m or {}).get("role") if code == 200 else None
        say("Plan:         %s" % (plan or "hidden (GitHub shows it to owners only)"))
        say("Your role:    %s" % ({"admin": "owner"}.get(role, role) or "unknown / not a member"))
        code, _, _, msg = probe(gh, o + "/audit-log", {"per_page": 1})
        ok = code == 200
        if ok:
            say("Audit log API: AVAILABLE. The full log can be downloaded with `collect`; the web export limit does not apply.")
            g, _, _, gm = probe(gh, o + "/audit-log", {"per_page": 1, "include": "git"})
            say("Git events (clone/fetch/push, last 7 days): " + ("available" if g == 200 else "not available: " + gm))
        else:
            say("Audit log API: NOT AVAILABLE (HTTP %s: %s)" % (code, msg))
            if "SSO" in msg:
                say("  -> authorize the token for SAML SSO, then check again")
            elif role != "admin":
                say("  -> your account must be an organization OWNER. This does not tell you the plan yet.")
            elif scopes is not None and not re.search(r"\b(read:audit_log|admin:enterprise)\b", scopes):
                say("  -> token lacks the scope. Run: gh auth refresh -h %s -s read:audit_log" % web_host(gh.api))
            elif plan and plan != "enterprise":
                say("  -> plan is '%s'; this API needs GitHub Enterprise Cloud. Use `links` + `import`." % plan)
            else:
                say("  -> owner and scope look fine, so most likely not Enterprise Cloud. Use `links` + `import`.")
        for name, path, scope in (("Webhooks", "/hooks", "admin:org_hook"), ("Runners and secret names", "/actions/runners", "admin:org"),
                                  ("Installed apps", "/installations", "admin:org or read:org, as owner")):
            c, _, _, _ = probe(gh, o + path, {"per_page": 1})
            say("%-26s %s" % (name + ":", "readable" if c == 200 else "NOT readable (HTTP %s; scope %s)" % (c, scope)))
    if a.enterprise:
        code, _, _, msg = probe(gh, "/enterprises/%s/audit-log" % urllib.parse.quote(a.enterprise), {"per_page": 1})
        say("Enterprise audit log API: %s" % ("AVAILABLE" if code == 200 else "NOT AVAILABLE (HTTP %s: %s)" % (code, msg)))
        ok = ok or code == 200
    return ok


def ip_state(gh, base):
    """Can this login see actor IPs? GitHub has no API for the setting, so look at real events.
    on / off / unknown (no events to judge by) / unreadable (no audit log access)"""
    seen = 0
    for extra in ({}, {"include": "git"}, {"order": "asc"}):
        code, doc, _, _ = probe(gh, base + "/audit-log", dict({"per_page": 100}, **extra))
        if code != 200:
            if not extra:
                return "unreadable", ""
            continue
        events = [e for e in doc or [] if isinstance(e, dict)]
        if any(e.get("actor_ip") for e in events):
            return "on", ""
        seen += len(events)
    if not seen:
        return "unknown", "there are no audit events to judge by"
    prefix = "org" if base.startswith("/orgs/") else "business"
    last = []
    for word in ("enable", "disable"):
        code, doc, _, _ = probe(gh, base + "/audit-log", {"per_page": 1, "phrase": "action:%s.%s_source_ip_disclosure" % (prefix, word)})
        for e in (doc or []) if code == 200 else []:
            t = parse_ts(e.get("@timestamp") or e.get("created_at"))
            if t:
                last.append((t, word, text(e.get("actor"))))
    note = "none of the %d events checked has an IP" % seen
    if last:
        note += "; the setting was last %sd on %s by %s" % (max(last)[1], iso(max(last)[0]), max(last)[2] or "?")
    return "off", note


def ip_targets(a):
    q = urllib.parse.quote
    web = "https://" + web_host(a.api_url)
    return ([("organization " + a.org, "/orgs/" + q(a.org), "%s/organizations/%s/settings/audit-log" % (web, q(a.org)), "an organization owner")] if a.org else []) + (
        [("enterprise " + a.enterprise, "/enterprises/" + q(a.enterprise), "%s/enterprises/%s/settings/audit-log" % (web, q(a.enterprise)), "an enterprise owner")]
        if a.enterprise else [])


def ip_check(gh, a, ask=False):
    """Says whether IPs are visible. ask: wait for an owner to turn them on. This script never changes the setting."""
    states = {}
    for name, base, url, who in ip_targets(a):
        state, note = ip_state(gh, base)
        while state == "off":
            say("\nIP addresses:  NOT VISIBLE in the audit log of %s\n  (%s)" % (name, note))
            say("  To turn them on, %s opens:\n    %s" % (who, url))
            say("  Settings tab > Disclose actor IP addresses in audit logs > Enable source IP disclosure > Save")
            say("  GitHub then shows the IPs of existing events too. The change itself is recorded in the audit log.")
            if not ask:
                break
            if not sys.stdin or not sys.stdin.isatty():
                say("  Nobody to ask (not run in a terminal): collecting WITHOUT IP addresses.")
                break
            say("  Do not wait days for this: clone, fetch and push events are deleted after 7 days.")
            try:
                answer = input("  Enter = I turned it on, check again   s = collect without IPs   q = quit: ").strip().lower()
            except EOFError:
                answer = "s"
            if answer in ("q", "quit"):
                sys.exit("Stopped. Nothing was collected in this run.")
            if answer in ("s", "skip"):
                say("  Collecting WITHOUT IP addresses.")
                break
            if answer:
                continue
            state, note = ip_state(gh, base)
            if state == "off":
                say("\n  Still not visible. If it was saved just now, wait a minute and check again.")
        if state == "on":
            say("IP addresses:  visible in the audit log of " + name)
        elif state == "unknown":
            say("IP addresses:  cannot tell for %s: %s" % (name, note))
        states[name] = state
    return states


def links(org, web, days, step):
    end, day = utcnow().date(), utcnow().date() - dt.timedelta(days=days)
    while day <= end:
        last = min(end, day + dt.timedelta(days=step - 1))
        yield "https://%s/organizations/%s/settings/audit-log?q=%s" % (
            web, urllib.parse.quote(org), urllib.parse.quote("created:%s..%s" % (day, last), safe=""))
        day = last + dt.timedelta(days=1)


# ===================================================================== reading audit events
def json_records(fh):
    """Records of a JSON array, JSON lines, or objects back to back, one at a time."""
    dec, buf, pos, eof = json.JSONDecoder(), "", 0, False
    while True:
        while pos < len(buf) and buf[pos] in " \t\r\n,[]\ufeff":
            pos += 1
        rec, end = None, -1
        if pos < len(buf):
            try:
                rec, end = dec.raw_decode(buf, pos)
            except ValueError:
                pass
        if end == -1 or (end == len(buf) and not eof):
            if eof:
                if buf[pos:].strip():
                    raise ValueError("file is cut off or not JSON")
                return
            more = fh.read(max(1 << 18, len(buf) - pos))
            eof, buf, pos = not more, buf[pos:] + more, 0
            continue
        pos = end
        if isinstance(rec, dict):
            yield rec


def export_records(path):
    """Audit events in a web export: .json, .csv, either gzipped, or a .zip of them."""
    def parse(name, raw):
        fh = io.TextIOWrapper(raw, encoding="utf-8-sig", errors="replace", newline="")
        if name.lower().endswith(".csv"):
            for row in csv.DictReader(fh):
                yield {k: v for k, v in row.items() if k and v not in ("", None)}
        else:
            yield from json_records(fh)
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for i in z.infolist():
                if not i.is_dir():
                    with z.open(i) as raw:
                        yield from parse(i.filename, raw)
        return
    with open(path, "rb") as fh:
        gz = fh.read(2) == b"\x1f\x8b"
    with (gzip.open(path, "rb") if gz else open(path, "rb")) as raw:
        yield from parse(re.sub(r"\.gz$", "", path, flags=re.I), raw)


def audit_events(case, warn):
    """Every audit event once, from the API files and imported web exports."""
    seen = set()
    files = []
    for sub in ("audit", "web_export"):
        for d, _, names in os.walk(os.path.join(case.raw, sub)):
            files += [(sub, os.path.join(d, n)) for n in sorted(names)]
    # newest collection first: after --redo its copy of an event wins (it may have an IP the earlier one lacks)
    for sub, path in sorted(files, key=lambda f: (f[0], os.path.relpath(f[1], case.raw).count("previous_2"), f[1])):
        src = os.path.relpath(path, case.raw).replace(os.sep, "/")
        try:
            for e in (read_jsonl(path) if sub == "audit" else export_records(path)):
                ident = e.get("_document_id") or json.dumps(e, sort_keys=True)
                h = hashlib.blake2b(str(ident).encode("utf-8", "replace"), digest_size=8).digest()
                if h in seen:
                    continue
                seen.add(h)
                if isinstance(e.get("data"), dict):
                    e = dict(e["data"], **{k: v for k, v in e.items() if k != "data"})
                yield src, e
        except (ValueError, OSError, EOFError, zipfile.BadZipFile, csv.Error) as x:
            warn(src, "%s: events after this point in the file are missing" % x)


# Audit actions worth a line in the findings, checked against GitHub's published event list.
ACTIONS = [
    ("HIGH", "Persistence", """personal_access_token.access_granted org_credential_authorization.grant hook.create hook.config_changed
        public_key.create public_key.update integration.create integration_installation.create oauth_application.create
        oauth_application.generate_client_secret oauth_application.reset_secret org.oauth_app_access_approved
        org.register_self_hosted_runner repo.register_self_hosted_runner org.configure_self_hosted_jit_runner
        repo.configure_self_hosted_jit_runner ssh_certificate_authority.create org.add_outside_collaborator"""),
    ("MEDIUM", "Persistence", """hook.active_changed hook.events_changed integration_installation.repositories_added org.add_member
        org.invite_member org.restore_member repo.add_member repository_invitation.create repository_invitation.accept
        team.add_member team.add_repository team.create org.runner_group_created org.runner_group_updated
        workflows.enable_workflow org.create_actions_secret org.update_actions_secret repo.create_actions_secret
        repo.update_actions_secret environment.create_actions_secret environment.update_actions_secret integration.update"""),
    ("HIGH", "Privilege change", """org.update_member organization_role.assign organization_role.create organization_role.update
        org.integration_manager_added org.update_default_repository_permission org.add_billing_manager"""),
    ("MEDIUM", "Privilege change", """repo.update_member role.create role.update team.promote_maintainer team.update_repository_permission
        org.set_default_workflow_permissions repo.set_default_workflow_permissions org.set_workflow_permission_can_approve_pr
        repo.set_workflow_permission_can_approve_pr"""),
    ("HIGH", "Defense evasion", """protected_branch.destroy repository_ruleset.destroy org.disable_two_factor_requirement org.disable_saml
        org.disable_oauth_app_restrictions org.disable_source_ip_disclosure ip_allow_list.disable ip_allow_list.disable_for_installed_apps
        ip_allow_list_entry.create secret_scanning.disable repository_secret_scanning.disable org.secret_scanning_push_protection_disable
        repository_secret_scanning_push_protection.disable secret_scanning_push_protection.bypass workflows.delete_workflow_run
        personal_access_token.access_restriction_disabled ssh_certificate_requirement.disable repo.code_scanning_analysis_deleted"""),
    ("MEDIUM", "Defense evasion", """protected_branch.policy_override protected_branch.update_admin_enforced
        protected_branch.update_allow_force_pushes_enforcement_level protected_branch.update_pull_request_reviews_enforcement_level
        repository_ruleset.update repo.advanced_security_disabled org.advanced_security_disabled_on_all_repos ip_allow_list_entry.update
        personal_access_token.auto_approve_grant_requests_enabled secret_scanning_alert.resolve org.set_actions_retention_limit
        repo.set_actions_retention_limit org.update_actions_settings repo.update_actions_settings org.update_saml_provider_settings
        hook.destroy public_key.delete"""),
    ("HIGH", "Credential access", """org.recovery_code_used org.recovery_codes_downloaded org.recovery_codes_viewed org.recovery_codes_printed
        org.recovery_codes_generated org.recovery_code_failed secret_scanning_alert.public_leak workflows.debugger_session_started"""),
    ("HIGH", "Exfiltration / exposure", """repo.access repo.transfer repo.transfer_outgoing repo.transfer_start private_repository_forking.enable
        org.transfer_outgoing repo.pages_public"""),
    ("MEDIUM", "Exfiltration / exposure", "repo.download_zip repo.create org.audit_log_export org.audit_log_git_event_export codespaces.create"),
    ("HIGH", "Impact", "repo.destroy org.delete packages.package_deleted packages.package_version_deleted org.remove_actions_secret"),
    ("MEDIUM", "Impact", "org.remove_member team.destroy repo.archived repo.remove_actions_secret repo.rename packages.package_version_published"),
]
ACTION_MAP = {x: (sev, cat) for sev, cat, names in ACTIONS for x in names.split()}

EVENT_COLS = ["time", "action", "actor", "actor_ip", "country", "user", "repo", "org", "operation_type", "programmatic_access_type",
              "hashed_token", "token_scopes", "user_agent", "transport_protocol_name", "visibility", "previous_visibility", "permission",
              "old_permission", "name", "document_id", "details", "source"]
USED = {"@timestamp", "created_at", "actor_location", "_document_id"} | set(EVENT_COLS)

BAD_WORKFLOW = [
    ("HIGH", "dumps all secrets", re.compile(r"toJSON\(\s*secrets\s*\)", re.I)),
    ("HIGH", "known worm name (Shai-Hulud)", re.compile(r"sha1-?hulud|shai-?hulud", re.I)),
    ("HIGH", "sends data to a drop site", re.compile(r"webhook\.site|requestbin|pipedream\.net|ngrok|burpcollaborator|oast\.(fun|pro|live|site|me)|interact\.sh|transfer\.sh|discord(app)?\.com/api/webhooks|api\.telegram\.org", re.I)),
    ("HIGH", "reads runner memory", re.compile(r"/proc/[^\s/]+/(mem|maps|environ)|Runner\.Worker", re.I)),
    ("MEDIUM", "downloads and runs a script", re.compile(r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|base64\s+(-d|--decode)[^\n|]*\|\s*(ba|z)?sh\b", re.I)),
    ("MEDIUM", "secret-hunting tool", re.compile(r"trufflehog|gitleaks", re.I)),
]
BAD_YAML = BAD_WORKFLOW + [
    ("MEDIUM", "pull_request_target trigger", re.compile(r"\bpull_request_target\b")),
    ("INFO", "runs on a self-hosted runner", re.compile(r"\bself-hosted\b")),
    ("INFO", "third-party action not pinned to a commit", re.compile(r"uses:\s*['\"]?(?!actions/|github/|\./|docker://)[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)\S+")),
]


# ===================================================================== report
def cell(v):
    """Text safe to open in Excel: a value from the target must never run as a formula."""
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff\ud800-\udfff]", " ", text(v))
    return "'" + s if s.startswith(("=", "+", "-", "@", "\t", "\r")) else s


class Table:
    def __init__(self, rep, name, cols, xlsx=True, limit=100000):
        self.name, self.cols, self.limit, self.n, self.rows = name, cols, limit, 0, [] if xlsx else None
        self.fh = open(os.path.join(rep.case.csv, name.lower() + ".csv"), "w", newline="", encoding="utf-8-sig")
        self.w = csv.writer(self.fh)
        self.w.writerow(cols)
        rep.made.append(self)     # so finish() can close and list every table

    def add(self, *vals):
        row = [cell(v) for v in vals]
        self.w.writerow(row)
        self.n += 1
        if self.rows is not None and len(self.rows) < self.limit:
            self.rows.append(row)


class Report:
    def __init__(self, case, a):
        self.case, self.a, self.made, self.log_seen = case, a, [], set()
        self.since = a.since or parse_ts(case.meta.get("since"))
        shutil.rmtree(case.csv, ignore_errors=True)
        os.makedirs(case.csv, exist_ok=True)
        T = lambda *x, **k: Table(self, *x, **k)
        self.findings = T("Findings", ["severity", "category", "time", "what", "actor", "ip", "repo", "detail", "source"])
        self.persist = T("Persistence", ["type", "where", "name", "created", "updated", "by", "access", "detail", "in_window"])
        self.t = {}
        self.T = T
        self.gaps = T("Errors_and_Gaps", ["item", "status", "http", "message", "request"])

    def new(self, *times):
        return bool(self.since and any(t and t >= self.since for t in map(parse_ts, times)))

    def find(self, sev, cat, when, what, actor="", ip="", repo="", detail="", src=""):
        t = parse_ts(when)
        self.findings.add(sev, cat, iso(t) if t else when, what, actor, ip, repo, detail, src)

    def recs(self, key):
        p = self.case.path(key)
        return read_jsonl(p if os.path.exists(p) else p + ".partial")

    def run(self):
        say("\n== Building report")
        self.audit()
        self.snapshot("org/", self.case.meta.get("org") or "")
        for r in self.recs("org/repos"):
            tick("repo " + r["name"])
            self.repo(r)
        endtick()
        for s in self.case.status.values():
            if s["status"] not in DONE:
                self.gaps.add(s["key"], s["status"], s["http"], s["message"], s["request"])
        self.finish()

    # ---- audit log
    def audit(self):
        full = self.T("Audit_Log", EVENT_COLS, xlsx=False)
        focus = self.T("Focus_Activity", EVENT_COLS)
        ips, actors, toks = (set(x.lower() for x in v or []) for v in (self.a.ips, self.a.actors, self.a.tokens))
        by_ip, by_actor, by_tok, by_action = {}, {}, {}, Counter()
        clones = defaultdict(lambda: defaultdict(set))
        oldest = newest = None

        def agg(d, key, t, e, extra):
            if not key:
                return
            x = d.setdefault(key, {"n": 0, "first": t, "last": t, "a": Counter(), "x": set(), "r": set()})
            x["n"] += 1
            if t:
                x["first"], x["last"] = min(x["first"] or t, t), max(x["last"] or t, t)
            x["a"][text(e.get("action"))] += 1
            for s, v in ((x["x"], extra), (x["r"], e.get("repo"))):
                if v and len(s) < 1000:
                    s.add(text(v))

        for src, e in audit_events(self.case, lambda f, m: self.gaps.add(f, "UNREADABLE", "", m, "")):
            t = parse_ts(e.get("@timestamp") or e.get("created_at"))
            loc = e.get("actor_location")
            country = (loc.get("country_code") or loc.get("country_name")) if isinstance(loc, dict) else e.get("actor_location.country_code") or loc
            rest = {k: v for k, v in e.items() if k not in USED and v not in (None, "", [], {})}
            row = [iso(t), e.get("action"), e.get("actor"), e.get("actor_ip"), country] + [e.get(c) for c in EVENT_COLS[5:19]] + [
                e.get("_document_id"), rest, src]
            full.add(*row)
            if full.n % 5000 == 0:
                tick("audit events: %d" % full.n)
            if t:
                oldest, newest = min(oldest or t, t), max(newest or t, t)
            act, actor, ip, tok = text(e.get("action")), text(e.get("actor")), text(e.get("actor_ip")), text(e.get("hashed_token"))
            if ip.lower() in ips or actor.lower() in actors or tok.lower() in toks:
                focus.add(*row)
            by_action[act] += 1
            agg(by_ip, ip, t, e, actor)
            agg(by_actor, actor, t, e, ip)
            agg(by_tok, tok, t, e, actor)
            if act in ("git.clone", "git.fetch", "repo.download_zip") and t:
                clones[(actor, ip)][t.strftime("%Y-%m-%d %H:00")].add(text(e.get("repo")))
            if act in ACTION_MAP and (not self.since or (t and t >= self.since)):
                sev, cat = ACTION_MAP[act]
                self.find(sev, cat, iso(t), act, actor, ip, e.get("repo"), {k: v for k, v in dict(rest, user=e.get("user"),
                          visibility=e.get("visibility"), permission=e.get("permission"), name=e.get("name")).items() if v}, src)
        for name, d, extra in (("Unique_IPs", by_ip, "actors"), ("Actors", by_actor, "ips"), ("Tokens", by_tok, "actors")):
            tb = self.T(name, [name.lower()[:-1], "events", "first_seen", "last_seen", extra, "repo_count", "top_actions", "first_seen_in_window"])
            for k, x in sorted(d.items(), key=lambda kv: -kv[1]["n"]):
                tb.add(k, x["n"], iso(x["first"]), iso(x["last"]), "; ".join(sorted(x["x"])[:50]), len(x["r"]),
                       "; ".join("%s=%d" % c for c in x["a"].most_common(8)), self.new(iso(x["first"])))
        tb = self.T("Action_Counts", ["action", "events", "severity", "category"])
        for k, n in by_action.most_common():
            tb.add(k, n, *ACTION_MAP.get(k, ("", "")))
        for (actor, ip), hours in clones.items():
            for hour, repos in hours.items():
                if len(repos) >= self.a.clone_burst:
                    self.find("HIGH", "Exfiltration / exposure", hour, "many repositories cloned or downloaded in one hour", actor, ip, "",
                              "%d repos: %s" % (len(repos), "; ".join(sorted(repos)[:40])), "audit log")
        endtick()
        self.audit_n, self.oldest, self.newest, self.ip_n = full.n, oldest, newest, len(by_ip)
        say("  audit events: %d (%s to %s), %d IPs, %d actors" % (full.n, iso(oldest) or "-", iso(newest) or "-", len(by_ip), len(by_actor)))
        if full.n and not by_ip:
            self.gaps.add("audit log", "NO_IP_ADDRESSES", "", "no event has an IP: source IP disclosure was probably off. Turn it on, then collect again with --redo", "")

    # ---- things that keep access
    def keep(self, typ, where, name, created="", updated="", by="", access="", detail="", risky=False, sev="HIGH"):
        new = self.new(created, updated)
        self.persist.add(typ, where, name, created, updated, by, access, detail, new)
        if new or risky:
            self.find(sev if new else "MEDIUM", "Persistence", updated if self.new(updated) else created, typ + (" added or changed in window" if new else ": review"),
                      by, "", where, "%s %s %s" % (name, access, text(detail)), "snapshot")

    def snapshot(self, k, where):
        """Items that exist at org and repo level with the same shape."""
        for h in self.recs(k + "hooks"):
            c = h.get("config") or {}
            self.keep("Webhook", where, c.get("url"), h.get("created_at"), h.get("updated_at"), "", "active" if h.get("active") else "inactive",
                      {"events": h.get("events"), "insecure_ssl": c.get("insecure_ssl")}, risky=str(c.get("insecure_ssl")) == "1")
        for r in self.recs(k + "runners"):
            self.keep("Self-hosted runner", where, r.get("name"), access=r.get("status"), detail={"os": r.get("os"),
                      "labels": [x.get("name") for x in r.get("labels") or []]}, risky=bool(BAD_WORKFLOW[1][2].search(text(r.get("name")))))
        for f, typ in (("actions_secrets", "Actions secret"), ("actions_variables", "Actions variable"), ("dependabot_secrets", "Dependabot secret"),
                       ("codespaces_secrets", "Codespaces secret")):
            for s in self.recs(k + f):
                self.keep(typ, where, s.get("name"), s.get("created_at"), s.get("updated_at"), access=s.get("visibility"), sev="MEDIUM")
        for i in self.recs(k + "invitations"):
            self.keep("Pending invitation", where, i.get("login") or i.get("email") or login(i.get("invitee")), i.get("created_at"),
                      by=login(i.get("inviter")), access=i.get("role") or i.get("permissions"))
        d = os.path.join(self.case.raw, *(k + "ruleset_detail").split("/"))
        for n in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            for r in read_jsonl(os.path.join(d, n)):
                self.keep("Ruleset", where, r.get("name"), r.get("created_at"), r.get("updated_at"), access=r.get("enforcement"),
                          detail={"bypass_actors": r.get("bypass_actors")}, sev="MEDIUM")
        for w in self.recs(k + "actions_workflow_permissions"):
            if w.get("default_workflow_permissions") == "write" or w.get("can_approve_pull_request_reviews"):
                self.keep("Default GITHUB_TOKEN permissions", where, w.get("default_workflow_permissions"), detail=w)
        if k != "org/":
            return
        for m in self.recs("org/owners"):
            self.keep("Organization owner", where, m.get("login"), access="owner")
        for m in self.recs("org/members_no_2fa"):
            self.keep("Member without 2FA", where, m.get("login"), risky=True)
        for m in self.recs("org/outside_collaborators"):
            self.keep("Outside collaborator", where, m.get("login"))
        for i in self.recs("org/app_installations"):
            perms = i.get("permissions") or {}
            self.keep("GitHub App", where, i.get("app_slug"), i.get("created_at"), i.get("updated_at"), access=i.get("repository_selection"),
                      detail={"write": sorted(p for p, v in perms.items() if v in ("write", "admin")), "suspended_at": i.get("suspended_at")})
        for c in self.recs("org/sso_credentials"):
            self.keep("SSO-authorized " + text(c.get("credential_type")), where, c.get("login"), c.get("credential_authorized_at"), by=c.get("login"),
                      access=c.get("scopes"), detail={"last_used": c.get("credential_accessed_at"), "token_last_eight": c.get("token_last_eight"),
                      "title": c.get("authorized_credential_title"), "fingerprint": c.get("fingerprint")})
        for c in self.recs("org/fine_grained_pats"):
            self.keep("Fine-grained PAT", where, c.get("token_name") or c.get("id"), c.get("access_granted_at"), by=login(c.get("owner")),
                      access=c.get("permissions"), detail={"last_used": c.get("token_last_used_at"), "repos": c.get("repository_selection")})
        for s in self.recs("org/secret_scanning_alerts"):
            if s.get("state") == "open" or self.new(s.get("created_at"), s.get("resolved_at")):
                self.find("HIGH" if self.new(s.get("created_at")) else "MEDIUM", "Exposed secret", s.get("created_at"),
                          "leaked " + text(s.get("secret_type_display_name") or s.get("secret_type")), login(s.get("resolved_by")), "",
                          (s.get("repository") or {}).get("full_name"), {"state": s.get("state"), "resolution": s.get("resolution"),
                          "url": s.get("html_url"), "push_protection_bypassed_by": login(s.get("push_protection_bypassed_by"))}, "secret scanning")

    # ---- one repo
    def table(self, name, cols, **kw):
        if name not in self.t:
            self.t[name] = self.T(name, cols, **kw)
        return self.t[name]

    def repo(self, r):
        full, k = r["full_name"], "repos/%s/" % safe(r["name"])
        self.table("Repositories", ["repo", "visibility", "created", "pushed", "archived", "fork", "default_branch", "size_kb", "description"]).add(
            full, r.get("visibility"), r.get("created_at"), r.get("pushed_at"), r.get("archived"), r.get("fork"), r.get("default_branch"), r.get("size"), r.get("description"))
        if BAD_WORKFLOW[1][2].search("%s %s" % (r["name"], r.get("description"))):
            self.find("HIGH", "Known malware", r.get("created_at"), "repository matches Shai-Hulud naming", "", "", full, r.get("description"), "snapshot")
        elif self.new(r.get("created_at")):
            self.find("MEDIUM", "Exfiltration / exposure", r.get("created_at"), "repository created in window", "", "", full, r.get("visibility"), "snapshot")
        self.snapshot(k, full)
        for x in self.recs(k + "deploy_keys"):
            self.keep("Deploy key", full, x.get("title"), x.get("created_at"), by=x.get("added_by"), access="read" if x.get("read_only") else "WRITE",
                      detail={"last_used": x.get("last_used"), "id": x.get("id")}, risky=not x.get("read_only"))
        for x in self.recs(k + "collaborators"):
            self.keep("Direct collaborator", full, x.get("login"), access=x.get("role_name"))
        for x in self.recs(k + "forks"):
            self.keep("Fork", full, x.get("full_name"), x.get("created_at"), by=login(x.get("owner")), access="private" if x.get("private") else "public", sev="MEDIUM")
        for x in self.recs(k + "releases"):
            if self.new(x.get("created_at"), x.get("published_at"), x.get("updated_at"), *[y.get("updated_at") for y in x.get("assets") or []]):
                self.find("MEDIUM", "Supply chain", x.get("published_at") or x.get("created_at"), "release published or changed in window", login(x.get("author")),
                          "", full, {"tag": x.get("tag_name"), "assets": [y.get("name") for y in x.get("assets") or []]}, "snapshot")
        act = self.table("Repo_Activity", ["time", "repo", "actor", "activity", "ref", "before", "after"])
        for x in self.recs(k + "activity"):
            act.add(x.get("timestamp"), full, login(x.get("actor")), x.get("activity_type"), x.get("ref"), x.get("before"), x.get("after"))
            if x.get("activity_type") == "force_push" and self.new(x.get("timestamp")):
                self.find("MEDIUM", "Defense evasion", x.get("timestamp"), "force push (history rewritten)", login(x.get("actor")), "", full,
                          "%s %s -> %s" % (x.get("ref"), x.get("before"), x.get("after")), "activity")
        prs = self.table("Pull_Requests", ["repo", "number", "state", "created", "merged", "author", "from", "into", "title"])
        for x in self.recs(k + "pulls"):
            prs.add(full, x.get("number"), x.get("state"), x.get("created_at"), x.get("merged_at"), login(x.get("user")),
                    (x.get("head") or {}).get("label"), (x.get("base") or {}).get("ref"), x.get("title"))
        self.actions(k, full)
        self.commits(k, full)

    def actions(self, k, full):
        wf = self.table("Workflows", ["repo", "name", "path", "state", "created", "updated", "flags"])
        for w in self.recs(k + "workflows"):
            flags = []
            f = self.case.path(k + "workflow_files/" + safe(w.get("path", "").split("/")[-1]), ".txt")
            if os.path.exists(f):
                with open(f, encoding="utf-8", errors="replace") as fh:
                    body = fh.read()
                for sev, what, rx in BAD_YAML:
                    m = rx.search(body)
                    if m:
                        flags.append(what)
                        if sev != "INFO":
                            self.find(sev, "Workflow", w.get("updated_at"), "workflow " + what, "", "", full, "%s: %s" % (w.get("path"), m.group(0)[:200]), "workflow file")
            wf.add(full, w.get("name"), w.get("path"), w.get("state"), w.get("created_at"), w.get("updated_at"), "; ".join(flags))
            if self.new(w.get("created_at"), w.get("updated_at")):
                self.find("MEDIUM", "Workflow", w.get("updated_at"), "workflow added or changed in window", "", "", full, w.get("path"), "snapshot")
        runs = self.table("Workflow_Runs", ["repo", "run_id", "created", "workflow", "path", "event", "branch", "actor", "triggered_by", "conclusion",
                                            "attempt", "commit", "commit_author", "title", "url"])
        info = {}
        for x in self.recs(k + "runs"):
            c = x.get("head_commit") or {}
            info[str(x["id"])] = (x.get("created_at"), login(x.get("triggering_actor")))
            runs.add(full, x["id"], x.get("created_at"), x.get("name"), x.get("path"), x.get("event"), x.get("head_branch"), login(x.get("actor")),
                     login(x.get("triggering_actor")), x.get("conclusion"), x.get("run_attempt"), x.get("head_sha"), (c.get("author") or {}).get("email"),
                     x.get("display_title"), x.get("html_url"))
        d = os.path.join(self.case.raw, *(k + "run_logs").split("/"))
        hits = self.table("Run_Log_Hits", ["severity", "repo", "run_id", "time", "actor", "what", "log_file", "line"])
        for n in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if n.endswith(".zip"):
                self.scan_log(os.path.join(d, n), n, full, info, hits)

    def scan_log(self, path, n, full, info, hits):
        rid = n.split("_")[0]
        when, who = info.get(rid, ("", ""))
        found = set()
        try:
            with zipfile.ZipFile(path) as z:            # read in place, never extracted
                for i in z.infolist():
                    if i.is_dir() or i.file_size > 500 << 20:
                        continue
                    with z.open(i) as fh:
                        while True:
                            line = fh.readline(1 << 16)
                            if not line:
                                break
                            s = line.decode("utf-8", "replace")
                            for sev, what, rx in BAD_WORKFLOW:
                                if what not in found and rx.search(s):
                                    found.add(what)
                                    hits.add(sev, full, rid, when, who, what, i.filename, s.strip()[:500])
                                    if (full, what, who) not in self.log_seen:   # one finding each; every run is in Run_Log_Hits
                                        self.log_seen.add((full, what, who))
                                        self.find(sev, "Run log", when, "run log: " + what + " (all runs: Run_Log_Hits)", who, "", full,
                                                  "run %s %s" % (rid, i.filename), "run_logs/" + n)
        except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, NotImplementedError, ValueError) as e:
            self.gaps.add(k_rel(self.case, path), "UNREADABLE", "", e, "")

    def commits(self, k, full):
        cols = ["repo", "sha", "author", "author_email", "author_date", "committer", "committer_email", "commit_date", "parents", "files", "workflow_files", "subject", "source"]
        tb, fl = self.table("Commits", cols, xlsx=False), self.table("Commit_Files", ["repo", "sha", "commit_date", "change", "path"], xlsx=False)
        win = self.table("Commits_In_Window", cols)
        first = {}

        def emit(c, files, src):
            sha, parents, an, ae, ad, cn, ce, cd, subj = c
            wfs = [p for _, p in files if p.startswith(".github/workflows/") or p.startswith(".github/actions/")]
            row = [full, sha, an, ae, ad, cn, ce, cd, parents, len(files), "; ".join(wfs), subj, src]
            tb.add(*row)
            for s, p in files:
                fl.add(full, sha, cd, s, p)
            t = parse_ts(cd)
            if t and (ae not in first or t < first[ae][0]):
                first[ae] = (t, sha, an)
            if self.new(cd) or (not self.since and t and t >= utcnow() - dt.timedelta(days=30)):
                win.add(*row)
            if self.new(cd) and wfs:
                self.find("MEDIUM", "Workflow", cd, "commit changes a workflow", "%s <%s>" % (an, ae), "", full, "%s %s" % (sha, "; ".join(wfs)[:1000]), src)

        p = self.case.path(k + "commits_git", ".log")
        if os.path.exists(p):
            cur, files = None, []
            with open(p, "rb") as fh:
                for raw in fh:
                    line = raw.decode("utf-8", "replace").rstrip("\n")
                    if line[:1] == "\0":
                        if cur:
                            emit(cur, files, "git")
                        f = (line[1:].split("\0", 8) + [""] * 9)[:9]
                        cur, files = f, []
                    elif "\t" in line:
                        files.append(tuple(line.split("\t", 1)))
            if cur:
                emit(cur, files, "git")
        api = list(self.recs(k + "commits_api")) if os.path.exists(self.case.path(k + "commits_api")) else []
        d = os.path.join(self.case.raw, *(k + "lost_commits").split("/"))
        lost = [x for n in sorted(os.listdir(d)) for x in read_jsonl(os.path.join(d, n))] if os.path.isdir(d) else []
        for src, recs in (("api", api), ("overwritten or deleted branch", lost)):
            for c in recs:
                g = c.get("commit") or {}
                au, co = g.get("author") or {}, g.get("committer") or {}
                emit((c["sha"], " ".join(x["sha"] for x in c.get("parents") or []), au.get("name", ""), au.get("email", ""), au.get("date", ""),
                      co.get("name", ""), co.get("email", ""), co.get("date", ""), (g.get("message") or "").split("\n")[0]),
                     [(f.get("status"), f.get("filename", "")) for f in c.get("files") or []], src)
        for ae, (t, sha, an) in first.items():
            if self.new(iso(t)):
                self.find("INFO", "New author", iso(t), "author email first seen in window", "%s <%s>" % (an, ae), "", full, sha, "commits")

    # ---- output
    def finish(self):
        f = self.findings
        order = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
        f.rows.sort(key=lambda r: r[2], reverse=True)
        f.rows.sort(key=lambda r: order.get(r[0], 3))
        tables = [f, self.persist] + [t for n, t in self.t.items() if n not in ("Commits", "Commit_Files")]
        extra = [t for t in self.made if t not in tables and t is not self.gaps]
        for t in self.made:
            t.fh.close()
        m = self.case.meta
        gaps = Counter(s["status"] for s in self.case.status.values())
        info = [("Tool", "github_ir.py " + VERSION), ("Organization", m.get("org")), ("Enterprise", m.get("enterprise")), ("API", m.get("api")),
                ("Collected as of", m.get("as_of")), ("Collected back to", m.get("start")), ("Incident window start", iso(self.since)),
                ("Audit events", self.audit_n), ("Audit events cover", "%s to %s" % (iso(self.oldest), iso(self.newest))),
                ("Unique IPs", self.ip_n),
                ("IP addresses visible when collected", ", ".join("%s: %s" % x for x in (m.get("ip_visible") or {}).items())), ("Calls by result", ", ".join("%s=%d" % x for x in gaps.most_common())),
                ("Run logs downloaded", m.get("run_logs", False))]
        info += [(t.name + " (rows)", t.n) for t in self.made]
        info += [("NOTE", t.name + " has more rows than this workbook shows: use the CSV") for t in self.made if t.rows is not None and t.n > len(t.rows)]
        info += [("NOTE", "Audit_Log, Commits and Commit_Files are CSV only (too large for Excel)"),
                 ("NOTE", "Commit names, emails and dates are set by the author and can be faked. Repo_Activity has GitHub's own time and account.")]
        out = os.path.join(self.case.root, "github_ir_report.xlsx")
        try:
            from openpyxl import Workbook
            from openpyxl.cell import WriteOnlyCell
            from openpyxl.styles import Font, PatternFill
        except ImportError:
            say("  openpyxl is not installed: CSVs written, no workbook (pip install openpyxl, then run `report`)")
        else:
            wb, bold, head = Workbook(write_only=True), Font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="1F3864")
            fills = {"HIGH": PatternFill("solid", fgColor="F8CBAD"), "MEDIUM": PatternFill("solid", fgColor="FFE699")}

            def sheet(name, cols, rows):
                ws = wb.create_sheet(name[:31])
                ws.freeze_panes = "A2"
                for i, c in enumerate(cols):
                    ws.column_dimensions[chr(65 + i)].width = 60 if c in ("detail", "details", "line", "value", "message") else 22
                ws.auto_filter.ref = "A1:%s%d" % (chr(64 + len(cols)), len(rows) + 1)
                for j, r in enumerate([cols] + rows):
                    line = []
                    for v in r:
                        c = WriteOnlyCell(ws, value=v[:32000])
                        c.data_type = "s"               # always text, never a formula
                        if not j:
                            c.font, c.fill = bold, head
                        elif v in fills:
                            c.fill = fills[v]
                        line.append(c)
                    ws.append(line)
            sheet("Summary", ["item", "value"], [[cell(x), cell(y)] for x, y in info])
            for t in tables + extra + [self.gaps]:
                if t.rows:
                    sheet(t.name, t.cols, t.rows)
            wb.save(out)
            say("  workbook: " + out)
        c = Counter(r[0] for r in f.rows)
        say("  findings: %d high, %d medium, %d info" % (c["HIGH"], c["MEDIUM"], c["INFO"]))
        if self.gaps.n:
            say("  %d items could not be collected or read: see csv/errors_and_gaps.csv" % self.gaps.n)


def k_rel(case, path):
    return os.path.relpath(path, case.raw).replace(os.sep, "/")


def manifest(case):
    n = 0
    with open(os.path.join(case.root, "manifest_sha256.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["sha256", "bytes", "file"])
        for d, dirs, names in os.walk(case.root):
            dirs.sort()
            for name in sorted(names):
                p = os.path.join(d, name)
                rel = os.path.relpath(p, case.root).replace(os.sep, "/")
                if rel != "manifest_sha256.csv" and not os.path.islink(p):
                    try:
                        w.writerow([sha256(p), os.path.getsize(p), rel])
                        n += 1
                    except OSError:             # open in Excel, or an Excel lock file
                        say("  not hashed (in use): " + rel)
    say("  manifest: %d files hashed" % n)


def build_report(case, a):
    try:
        Report(case, a).run()
    except PermissionError as e:
        say("\n  REPORT NOT BUILT: %s\n  Raw evidence is safe. Close the file in Excel, then run: github_ir.py report %s" % (e, case.root))
    manifest(case)


# ===================================================================== commands
def cmd_check(a):
    if not a.org and not a.enterprise:
        sys.exit("give --org (and/or --enterprise)")
    gh = connect(a)
    ok = check(gh, a)
    if ok:
        ip_check(gh, a)
    return 0 if ok else 1


def cmd_links(a):
    say("Open each link as an org owner and use Export > JSON. If one still fails, use a smaller --step.")
    say("Then: python3 github_ir.py import CASE_FOLDER file1.json file2.json ...\n")
    for u in links(a.org, web_host(a.api_url), a.days, a.step):
        say(u)


def cmd_collect(a):
    if not a.org and not a.enterprise:
        sys.exit("give --org (and/or --enterprise)")
    gh = connect(a)
    root = a.output or "github_ir_%s_%s" % (safe(a.org or a.enterprise), utcnow().strftime("%Y%m%dT%H%M%SZ"))
    case = Case(root)
    if case.meta and (case.meta.get("org"), case.meta.get("enterprise")) not in ((a.org, a.enterprise), (None, None)):
        sys.exit("%s belongs to another organization (%s)" % (root, case.meta.get("org")))
    # before anything is written, so quitting here leaves the case as it was
    api_ok, now_ip = check(gh, a), {}
    if api_ok:
        before = {} if a.redo else case.meta.get("ip_visible") or {}
        now_ip = ip_check(gh, a, ask=True)
        stale = [n for n, st in now_ip.items() if st == "on" and before.get(n) == "off"]
        if stale:       # finished days are skipped on resume, so they would stay without IPs
            say("\nWARNING: this case already has audit events collected WITHOUT IPs, and finished days are skipped."
                "\nTo get them with IPs, run this command again with --redo.")
            now_ip.update({n: "off" for n in stale})
    if a.redo:
        set_aside(case)
        a.redo = False          # raw is empty now, so this is a new collection
        case.meta.pop("as_of", None)
        case.meta.pop("start", None)
    now = utcnow().replace(microsecond=0)
    if not case.meta.get("as_of"):
        case.meta["as_of"] = iso(now)
    as_of = parse_ts(case.meta["as_of"])
    start = iso(as_of - dt.timedelta(days=a.days))
    if case.meta.get("start") and case.meta["start"] != start:
        say("Keeping this case's original period (from %s). Use --redo or a new folder to change it." % case.meta["start"])
        start = case.meta["start"]
    case.meta.update({"tool": VERSION, "org": a.org, "enterprise": a.enterprise, "api": a.api_url, "start": start,
                      "since": iso(a.since) or case.meta.get("since", ""), "run_logs": a.run_logs or case.meta.get("run_logs", False)})
    if now_ip:
        case.meta["ip_visible"] = now_ip
    case.save_meta()
    say("\nCase folder: %s\nPeriod: %s to %s\n" % (os.path.abspath(root), start, case.meta["as_of"]))
    c = Collector(gh, case, a)
    try:
        if a.enterprise:
            c.audit("/enterprises/" + urllib.parse.quote(a.enterprise), "enterprise-" + a.enterprise)
        if a.org:
            if not c.audit("/orgs/" + urllib.parse.quote(a.org), a.org):
                p = os.path.join(root, "web_export_links.txt")
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(links(a.org, web_host(a.api_url), a.days, 7)) + "\n")
                say("  The audit log API did not work. Export these ranges in the browser, then use `import`: " + p)
            if not a.audit_only:
                c.guard("org_collection", c.org, a.org)
                want = set(x.lower().split("/")[-1] for x in a.repos or [])
                repos = [r for r in c.items("org/repos") if not want or r["name"].lower() in want]
                missing = want - set(r["name"].lower() for r in repos)
                if missing:
                    say("  NOT FOUND or not visible: " + ", ".join(sorted(missing)))
                for i, r in enumerate(repos, 1):
                    say("\n== Repository %d/%d: %s" % (i, len(repos), r["full_name"]))
                    c.guard("repo_collection/" + r["full_name"], c.repo, r)
                if not a.run_logs:
                    say("\nRun logs were not downloaded. Add --run-logs (GitHub deletes them after 90 days by default).")
    except KeyboardInterrupt:
        endtick()
        say("\nStopped. To resume, run the same command with -o %s and without --redo." % root)
        return 130
    say("\n%d API calls%s" % (gh.calls, "" if api_ok else "; audit log API not available"))
    build_report(case, a)


def open_case(path):
    if not os.path.isdir(path):
        sys.exit("no such case folder: " + path)
    return Case(path)


def cmd_import(a):
    files = []
    for f in a.files:           # PowerShell and cmd do not expand *.json
        files += [f] if os.path.isfile(f) else sorted(x for x in glob.glob(f) if os.path.isfile(x)) or sys.exit("no such file: " + f)
    case = Case(a.case)
    case.save_meta()
    dst = os.path.join(case.raw, "web_export")
    os.makedirs(dst, exist_ok=True)
    have = set(n.split("_", 1)[0] for n in os.listdir(dst))
    for f in files:
        h = sha256(f)[:12]
        if h in have:
            say("  already imported: " + f)
            continue
        have.add(h)
        base = os.path.basename(f)
        shutil.copy2(f, os.path.join(dst, h + "_" + re.sub(r"[^A-Za-z0-9._-]", "_", base)))
        n, first, last, err = 0, None, None, ""
        try:
            for e in export_records(f):
                n += 1
                t = parse_ts(e.get("@timestamp") or e.get("created_at"))
                if t:
                    first, last = min(first or t, t), max(last or t, t)
        except (ValueError, OSError, EOFError, zipfile.BadZipFile, csv.Error) as x:
            err = "  WARNING: %s" % x
        say("  %s: %d events, %s to %s%s" % (base, n, iso(first) or "?", iso(last) or "?", err))
    build_report(case, a)


def cmd_report(a):
    case = open_case(a.case)
    build_report(case, a)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    net = argparse.ArgumentParser(add_help=False)
    net.add_argument("--org")
    net.add_argument("--enterprise", help="enterprise slug: also pull the enterprise audit log")
    net.add_argument("--api-url", default="https://api.github.com", help="GitHub Enterprise Server: https://HOST/api/v3")
    net.add_argument("--sleep", type=float, default=0.1, help="pause between calls, seconds")
    rep = argparse.ArgumentParser(add_help=False)
    rep.add_argument("--since", type=arg_time, help="incident window start: items after it are flagged (YYYY-MM-DD or 30d)")
    rep.add_argument("--ips", type=arg_list, help="attacker IPs, comma-separated -> Focus_Activity")
    rep.add_argument("--actors", type=arg_list, help="accounts, comma-separated -> Focus_Activity")
    rep.add_argument("--tokens", type=arg_list, help="hashed_token values, comma-separated -> Focus_Activity")
    rep.add_argument("--clone-burst", type=int, default=10, help="flag N different repos cloned by one actor in an hour (default 10)")
    p = sub.add_parser("check", parents=[net], help="is the audit log API available?")
    p.set_defaults(fn=cmd_check)
    p = sub.add_parser("collect", parents=[net, rep], help="collect everything into a case folder")
    p.add_argument("-o", "--output", help="case folder; give an existing one to resume")
    p.add_argument("--days", type=int, default=180, help="how far back (default 180, GitHub's audit log limit)")
    p.add_argument("--repos", type=arg_list, help="only these repositories, comma-separated")
    p.add_argument("--audit-only", action="store_true", help="only the audit log")
    p.add_argument("--run-logs", action="store_true", help="download Actions run logs from --since on (else the whole period)")
    p.add_argument("--max-run-logs", type=int, default=2000, help="per repository (default 2000)")
    p.add_argument("--commits", choices=("git", "api", "none"), default="git", help="git = full history of all refs, no file contents (default)")
    p.add_argument("--full-mirror", action="store_true", help="also keep file contents (the client's full source code)")
    p.add_argument("--max-items", type=int, default=0, help="cap per listing (default: none)")
    p.add_argument("--brief", action="store_true", help="per repository, print only problems")
    p.add_argument("--redo", action="store_true", help="collect everything again, up to now; the earlier collection is kept in previous/")
    p.set_defaults(fn=cmd_collect)
    p = sub.add_parser("links", help="web export links in small date ranges")
    p.add_argument("--org", required=True)
    p.add_argument("--api-url", default="https://api.github.com")
    p.add_argument("--days", type=int, default=180)
    p.add_argument("--step", type=int, default=7, help="days per export (default 7)")
    p.set_defaults(fn=cmd_links)
    p = sub.add_parser("import", parents=[rep], help="add web-exported audit log files")
    p.add_argument("case")
    p.add_argument("files", nargs="+")
    p.set_defaults(fn=cmd_import)
    p = sub.add_parser("report", parents=[rep], help="rebuild the report offline")
    p.add_argument("case")
    p.set_defaults(fn=cmd_report)
    for out in (sys.stdout, sys.stderr):
        if hasattr(out, "reconfigure"):
            out.reconfigure(errors="replace")       # Windows consoles cannot print every character
    a = ap.parse_args()
    if getattr(a, "step", 1) < 1 or getattr(a, "days", 1) < 1:
        ap.error("--days and --step must be at least 1")
    return a.fn(a) or 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
