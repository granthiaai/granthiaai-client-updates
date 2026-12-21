"""Guard for automatic qa releases.

qa-auto signs and merges a sign/qa-* signing event with no person involved, so it first proves
the event can only touch the qa channel, that its qa.json lists exactly its files, and that every
push to it came from the two automation Apps. Anything else fails here and the pull request waits
for a person. Run from the root of the event checkout (data only; nothing in it is executed).

Usage:
  qa_guard.py check --repo OWNER/NAME --branch sign/qa-... --head-sha SHA --allowed-pushers a,b
      prints action=skip|sign|merge and pr=N, for $GITHUB_OUTPUT
  qa_guard.py merge --repo OWNER/NAME --pr N --head-sha SHA
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys

ALLOWED_PREFIX = "targets/qa/"
ALLOWED_FILE = "metadata/qa.json"
# Path components below targets/: the qa delegation's deepest pattern is qa/*/*/*/*. tuf-on-ci
# silently leaves deeper files (and dotfiles, which glob skips) out of qa.json, so both are refused
# rather than published unlisted.
MAX_DEPTH = 5
# Regular files, executables, and deletions. Symlinks (120000) and submodules (160000) are refused:
# tuf-on-ci and the publish job follow symlinks.
ALLOWED_MODES = {"100644", "100755", "000000"}
PERIOD_FIELDS = ("x-tuf-on-ci-expiry-period", "x-tuf-on-ci-signing-period")


def path_violations(paths: list[str]) -> list[str]:
    bad = []
    for path in paths:
        if path == ALLOWED_FILE:
            continue
        parts = path.split("/")
        if (
            path.startswith(ALLOWED_PREFIX)
            and len(parts) - 1 <= MAX_DEPTH
            and not any(p.startswith(".") for p in parts[2:])
        ):
            continue
        bad.append(path)
    return bad


def changed_entries(base: str, head: str, cwd: str) -> list[tuple[str, str]]:
    """(new mode, path) for every path the event changes. --no-renames, so a rename lists both
    the path it leaves and the path it creates."""
    out = subprocess.run(
        ["git", "diff", "--raw", "--no-renames", "--no-ext-diff", "-z", f"{base}...{head}"],
        cwd=cwd, check=True, capture_output=True, text=True,
    ).stdout
    fields = out.split("\0")
    entries = []
    for i in range(0, len(fields) - 1, 2):
        meta, path = fields[i], fields[i + 1]
        entries.append((meta.lstrip(":").split()[1], path))
    return entries


def mode_violations(entries: list[tuple[str, str]]) -> list[str]:
    return [path for mode, path in entries if mode not in ALLOWED_MODES]


def expected_qa_targets(targets_dir: str) -> dict:
    """qa.json's targets as tuf-on-ci builds them: regular files under qa/, at most four levels
    below it, no dotfiles, sha256 only."""
    expected = {}
    root = os.path.join(targets_dir, "qa")
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, targets_dir).replace(os.sep, "/")
            if name.startswith(".") or len(rel.split("/")) > MAX_DEPTH or not os.path.isfile(full):
                continue
            with open(full, "rb") as f:
                data = f.read()
            expected[rel] = {"length": len(data), "hashes": {"sha256": hashlib.sha256(data).hexdigest()}}
    return expected


def qa_metadata_violations(event_qa: dict, main_qa: dict, expected: dict) -> list[str]:
    signed = event_qa.get("signed", {})
    bad = []
    if signed.get("delegations") is not None:
        bad.append("qa.json declares delegations")
    for field in PERIOD_FIELDS:
        if signed.get(field) != main_qa.get("signed", {}).get(field):
            bad.append(f"qa.json changes {field}")
    if signed.get("targets") != expected:
        bad.append("qa.json does not list exactly the files under targets/qa/")
    return bad


def pusher_violations(activity: list[tuple[str, str]], allowed: set[str], head_sha: str) -> list[str]:
    if not activity:
        return ["no push activity found for the branch"]
    bad = [f"pushed by {login}" for login, _ in activity if login not in allowed]
    if not any(after == head_sha and login in allowed for login, after in activity):
        bad.append(f"no push of {head_sha} by an allowed App in the activity record")
    return bad


def choose_pr(prs: list[dict], head_sha: str) -> int | None:
    matches = [p["number"] for p in prs if not p["isCrossRepository"] and p["headRefOid"] == head_sha]
    if len(matches) > 1:
        raise ValueError(f"more than one pull request for {head_sha}: {matches}")
    return matches[0] if matches else None


def next_action(event_qa: dict) -> str:
    sigs = event_qa.get("signatures", [])
    return "merge" if sigs and all(s.get("sig") for s in sigs) else "sign"


def merge_args(repo: str, pr: int, head_sha: str) -> list[str]:
    return ["gh", "pr", "merge", str(pr), "--repo", repo, "--merge", "--match-head-commit", head_sha]


def _run(cmd: list[str]) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def _check(args: argparse.Namespace) -> tuple[str, int | None, list[str]]:
    live = subprocess.run(
        ["gh", "api", f"repos/{args.repo}/git/ref/heads/{args.branch}", "--jq", ".object.sha"],
        capture_output=True, text=True,
    ).stdout.strip()
    if live != args.head_sha:
        print(f"Branch moved on (now {live or 'deleted'}); the newer run handles it.", file=sys.stderr)
        return "skip", None, []
    prs = json.loads(_run([
        "gh", "pr", "list", "--repo", args.repo, "--head", args.branch, "--base", "main",
        "--state", "open", "--json", "number,headRefOid,isCrossRepository",
    ]))
    pr = choose_pr(prs, args.head_sha)
    if pr is None:
        print(f"No open pull request for {args.head_sha} yet.", file=sys.stderr)
        return "skip", None, []

    problems = []
    entries = changed_entries("origin/main", args.head_sha, ".")
    problems += [f"file outside qa: {p}" for p in path_violations([p for _, p in entries])]
    problems += [f"not a regular file: {p}" for p in mode_violations(entries)]

    lines = _run([
        "gh", "api", "--paginate", f"repos/{args.repo}/activity?ref=refs/heads/{args.branch}",
        "--jq", '.[] | "\\(.actor.login) \\(.after)"',
    ]).splitlines()
    activity = [tuple(line.split(" ", 1)) for line in lines if line.strip()]
    allowed = {a.strip() for a in args.allowed_pushers.split(",") if a.strip()}
    problems += pusher_violations(activity, allowed, args.head_sha)

    with open(ALLOWED_FILE, encoding="utf-8") as f:
        event_qa = json.load(f)
    shown = subprocess.run(["git", "show", f"origin/main:{ALLOWED_FILE}"], capture_output=True, text=True)
    if shown.returncode != 0:
        problems.append("main has no qa.json to compare against")
    else:
        problems += qa_metadata_violations(event_qa, json.loads(shown.stdout), expected_qa_targets("targets"))
    return next_action(event_qa), pr, problems


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check")
    check.add_argument("--repo", required=True)
    check.add_argument("--branch", required=True)
    check.add_argument("--head-sha", required=True)
    check.add_argument("--allowed-pushers", required=True)
    merge = sub.add_parser("merge")
    merge.add_argument("--repo", required=True)
    merge.add_argument("--pr", required=True, type=int)
    merge.add_argument("--head-sha", required=True)
    args = parser.parse_args()

    if args.command == "merge":
        subprocess.run(merge_args(args.repo, args.pr, args.head_sha), check=True)
        return 0

    action, pr, problems = _check(args)
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    print(f"action={action}")
    if pr is not None:
        print(f"pr={pr}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
