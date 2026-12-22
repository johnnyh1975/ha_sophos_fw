"""Open an issue when a push to main changed first-group files without approval.

Run by .github/workflows/merge-watch.yml on every push to main. The ruleset
already requires a code-owner approval for the first group (#66), but an
admin can bypass it, and CODEOWNERS can't see the part of the first group
that lives inside a workflow (permissions:, triggers, secrets). This script
looks at what actually landed and opens an issue that names the other
maintainer, so a missing review is caught the same day.

First group, as CLAUDE.md defines it:
- every path that .github/CODEOWNERS gives owners (last matching line wins,
  so the texts and translations listed without owners stay out);
- a change under .github/workflows/ that touches permissions, triggers such
  as pull_request_target or workflow_run, or the use of secrets, and any new
  workflow file.

"Approved" means: the pull request that carries the commit has an APPROVED
review from a code owner who is not its author, on its last head commit
(the ruleset dismisses older approvals on every push anyway). A push to main
without a pull request is never approved.

Standard library only. Reads GITHUB_TOKEN, GITHUB_REPOSITORY and the push
event (GITHUB_EVENT_PATH). With --dry-run it prints the issue instead of
opening it, for a local check:

    GITHUB_TOKEN=$(gh auth token) GITHUB_REPOSITORY=owner/repo \
        python3 .github/scripts/merge_watch.py --dry-run --after <sha>
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from fnmatch import fnmatch
from typing import Any

API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
ZERO_SHA = "0" * 40

# Every event that can start a workflow (GitHub docs, "Events that trigger
# workflows"). A changed line that names one as a key is a trigger change,
# also under an existing on: block.
EVENTS = (
    "branch_protection_rule|check_run|check_suite|create|delete|deployment"
    "|deployment_status|discussion|discussion_comment|fork|gollum"
    "|issue_comment|issues|label|merge_group|milestone|page_build|public"
    "|pull_request|pull_request_review|pull_request_review_comment"
    "|pull_request_target|push|registry_package|release|repository_dispatch"
    "|schedule|status|watch|workflow_call|workflow_dispatch|workflow_run"
)

# Lines in a workflow diff that change permissions, triggers or secrets.
# Handing the job's token to a step counts as a use of secrets. A
# ${{ github.event.* }} expression can splice a PR title or comment into a
# run: line, the usual way workflows get exploited, so it is flagged too.
# github.head_ref is the branch name of a pull request, which its author picks
# and which can carry shell as well (Tim's review of #213).
# Deliberately broad: a false alarm costs one issue to close, a miss costs
# an unreviewed permission.
WORKFLOW_SENSITIVE = re.compile(
    r"permissions"
    r"|:\s*(read|write|none)\b"
    r"|\b(read|write)-all\b"
    r"|pull_request_target|workflow_run|workflow_call|repository_dispatch"
    r"|secrets\b|github\.token|GITHUB_TOKEN"
    r"|github\.event\.|github\.head_ref"
    r"|^\s*on\s*:"
    r"|^\s*['\"]?on['\"]?\s*:"
    rf"|^\s*-?\s*['\"]?({EVENTS})['\"]?\s*(:|$)"
)



def api(token: str, path: str, method: str = "GET", body: Any = None) -> Any:
    """Call the GitHub REST API and return the decoded JSON."""
    url = path if path.startswith("http") else f"{API}/{path.lstrip('/')}"
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("Authorization", f"Bearer {token}")
    request.add_header("X-GitHub-Api-Version", "2022-11-28")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read() or b"null")


def api_pages(token: str, path: str) -> list[Any]:
    """Read every page of a list endpoint."""
    items: list[Any] = []
    sep = "&" if "?" in path else "?"
    page = 1
    while True:
        batch = api(token, f"{path}{sep}per_page=100&page={page}")
        items.extend(batch)
        if len(batch) < 100:
            return items
        page += 1


def parse_codeowners(text: str) -> list[tuple[str, list[str]]]:
    """Return (pattern, owners) per rule, in file order."""
    rules = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        pattern, *owners = line.split()
        rules.append((pattern, owners))
    return rules


def _matches(pattern: str, path: str) -> bool:
    """Match the CODEOWNERS patterns this repository uses.

    Supported: an anchored file ("/hacs.json"), an anchored directory
    ("/custom_components/"), and a bare name matched anywhere
    ("requirements-test-min.txt"). Globs are not used in our CODEOWNERS;
    a pattern with one falls back to fnmatch.
    """
    if any(ch in pattern for ch in "*?["):
        return fnmatch("/" + path, pattern if pattern.startswith("/") else "*/" + pattern)
    if pattern.startswith("/"):
        target = pattern[1:]
        if target.endswith("/"):
            return path.startswith(target)
        return path == target or path.startswith(target + "/")
    if pattern.endswith("/"):
        return f"/{pattern}" in f"/{path}"
    return path == pattern or path.endswith("/" + pattern) or f"/{pattern}/" in f"/{path}"


def owners_for(rules: list[tuple[str, list[str]]], path: str) -> list[str]:
    """Owners of a path: the last matching rule wins."""
    owners: list[str] = []
    for pattern, rule_owners in rules:
        if _matches(pattern, path):
            owners = rule_owners
    return owners


def first_group_reason(rules: list[tuple[str, list[str]]], file: dict[str, Any]) -> str | None:
    """Why a changed file belongs to the first group, or None."""
    path = file["filename"]
    if owners_for(rules, path):
        return "code owners: " + " ".join(owners_for(rules, path))
    previous = file.get("previous_filename")
    if previous and owners_for(rules, previous):
        return f"renamed from {previous} (code owners: {' '.join(owners_for(rules, previous))})"
    in_workflows = path.startswith(".github/workflows/") or (
        previous or ""
    ).startswith(".github/workflows/")
    if not in_workflows:
        return None
    if file.get("status") == "added":
        return "new workflow"
    if file.get("status") == "removed":
        return "workflow removed"
    patch = file.get("patch")
    if patch is None:
        return "workflow change too large for a diff, check by hand"
    for line in patch.splitlines():
        if line[:1] in "+-" and not line.startswith(("+++", "---")):
            if WORKFLOW_SENSITIVE.search(line[1:]):
                return f"workflow line: `{line.strip()[:120]}`"
    return None


def approvers(token: str, repo: str, pr: dict[str, Any], owners: set[str]) -> list[str]:
    """Code owners other than the author whose last review approves the head."""
    author = pr["user"]["login"].lower()
    latest: dict[str, dict[str, Any]] = {}
    for review in api_pages(token, f"repos/{repo}/pulls/{pr['number']}/reviews"):
        user = (review.get("user") or {}).get("login", "").lower()
        if review["state"] in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
            latest[user] = review
    return sorted(
        user
        for user, review in latest.items()
        if review["state"] == "APPROVED"
        and review.get("commit_id") == pr["head"]["sha"]
        and user != author
        and user in owners
    )


def build_issue(
    repo: str,
    after: str,
    pr: dict[str, Any] | None,
    flagged: list[tuple[str, str]],
    mention: list[str],
    pusher: str,
) -> tuple[str, str]:
    """Title and body of the issue."""
    short = after[:7]
    if pr:
        # In backticks, so an @name in a pull request title notifies nobody.
        pr_title = pr["title"].replace("`", "'")
        title = f"Merged without approval: #{pr['number']} {pr_title}"
        merged_by = (pr.get("merged_by") or {}).get("login") or pusher
        what = (
            f"Pull request #{pr['number']} (`{pr_title}`) was merged into `main` by @{merged_by} "
            f"as {short} without an approval from another code owner on its last "
            "commit."
        )
    else:
        title = f"Pushed to main without a pull request: {short}"
        what = f"@{pusher} pushed {short} to `main` without a pull request."
    lines = [
        " ".join(f"@{name}" for name in mention),
        "",
        what,
        "These files belong to the first group (CLAUDE.md, \"Who reviews before "
        "the merge\"), which needs that approval before the merge:",
        "",
    ]
    lines += [f"- `{path}`: {reason}" for path, reason in flagged]
    lines += [
        "",
        "Please review the change now. Findings go into a follow-up pull request; "
        "close this issue when the review is done.",
        "",
        f"Commit: https://github.com/{repo}/commit/{after}",
        "",
        "<sub>Opened by .github/workflows/merge-watch.yml.</sub>",
    ]
    return title, "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--dry-run", action="store_true", help="print, do not open an issue")
    parser.add_argument("--before", help="override the push event's before SHA")
    parser.add_argument("--after", help="override the push event's after SHA")
    args = parser.parse_args()

    token = os.environ["GITHUB_TOKEN"]
    repo = os.environ["GITHUB_REPOSITORY"]
    event: dict[str, Any] = {}
    if os.environ.get("GITHUB_EVENT_PATH"):
        with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as handle:
            event = json.load(handle)
    after = args.after or event["after"]
    before = args.before or event.get("before") or ZERO_SHA
    pusher = (event.get("pusher") or {}).get("name") or (event.get("sender") or {}).get(
        "login", "unknown"
    )

    if before == ZERO_SHA:
        commit = api(token, f"repos/{repo}/commits/{after}")
        files = commit.get("files", [])
        if len(commit.get("parents", [])) == 1 and not args.before:
            before = commit["parents"][0]["sha"]
    if before != ZERO_SHA:
        compare = api(token, f"repos/{repo}/compare/{before}...{after}")
        files = compare.get("files", [])

    codeowners = api(token, f"repos/{repo}/contents/.github/CODEOWNERS?ref={after}")
    rules = parse_codeowners(base64.b64decode(codeowners["content"]).decode())
    owners = {o.lstrip("@").lower() for _, rule_owners in rules for o in rule_owners}

    flagged = [
        (f["filename"], reason) for f in files if (reason := first_group_reason(rules, f))
    ]
    if not flagged:
        print(f"{after[:7]}: no first-group files changed.")
        return 0

    pulls = api(token, f"repos/{repo}/commits/{after}/pulls")
    pr = next((p for p in pulls if p.get("merge_commit_sha") == after), None)
    if pr is None:
        pr = next((p for p in pulls if p.get("merged_at") and p["base"]["ref"] == "main"), None)
    if pr is not None:
        pr = api(token, f"repos/{repo}/pulls/{pr['number']}")
        ok = approvers(token, repo, pr, owners)
        if ok:
            print(f"{after[:7]}: #{pr['number']} approved by {', '.join(ok)}.")
            return 0

    merged_by = ((pr or {}).get("merged_by") or {}).get("login") or pusher
    mention = sorted(o for o in owners if o != merged_by.lower()) or sorted(owners)
    title, body = build_issue(repo, after, pr, flagged, mention, pusher)
    if args.dry_run:
        print(title, body, sep="\n\n")
        return 0
    # A re-run of the job must not open a second issue.
    for existing in api_pages(token, f"repos/{repo}/issues?state=open"):
        if existing["title"] == title and "pull_request" not in existing:
            print(f"Already open: {existing['html_url']}")
            return 0
    issue = api(token, f"repos/{repo}/issues", "POST", {"title": title, "body": body})
    print(f"Opened {issue['html_url']}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except urllib.error.HTTPError as err:
        print(f"GitHub API error {err.code}: {err.read().decode(errors='replace')}", file=sys.stderr)
        sys.exit(1)
