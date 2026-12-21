import hashlib
import json
import os
import subprocess
import tempfile
import unittest

from qa_guard import (
    changed_entries,
    choose_pr,
    expected_qa_targets,
    merge_args,
    mode_violations,
    next_action,
    path_violations,
    pusher_violations,
    qa_metadata_violations,
)

ALLOWED = {"granthiaai-client-qa-publisher[bot]", "granthiaai-client-updates-signing[bot]"}
HEAD = "a" * 40


def git(cwd, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, env=env).stdout


def write(root, path, data=b"x"):
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb") as f:
        f.write(data)


class PathViolations(unittest.TestCase):
    def test_accepts_qa_release(self):
        paths = [
            "targets/qa/client/2026.12.3-qa.41/granthiaai.js",
            "targets/qa/channel.json",
            "metadata/qa.json",
        ]
        self.assertEqual(path_violations(paths), [])

    def test_refuses_workflow_change(self):
        paths = ["metadata/qa.json", ".github/workflows/qa-auto.yml"]
        self.assertEqual(path_violations(paths), [".github/workflows/qa-auto.yml"])

    def test_refuses_other_metadata(self):
        paths = ["metadata/targets.json", "metadata/root.json"]
        self.assertEqual(path_violations(paths), paths)

    def test_refuses_sibling_prefix(self):
        paths = ["targets/qa2/x", "targets/client/x"]
        self.assertEqual(path_violations(paths), paths)

    def test_refuses_too_deep(self):
        self.assertEqual(path_violations(["targets/qa/a/b/c/d/e"]), ["targets/qa/a/b/c/d/e"])
        self.assertEqual(path_violations(["targets/qa/a/b/c/d"]), [])

    def test_refuses_dotfiles(self):
        paths = ["targets/qa/client/v/.x", "targets/qa/.hidden/f"]
        self.assertEqual(path_violations(paths), paths)


class ChangedEntries(unittest.TestCase):
    """Runs the real git command: a rename must show both sides."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        git(self.repo, "init", "-q", "-b", "main")
        write(self.repo, ".github/workflows/online-sign.yml", b"name: x\n" * 20)
        write(self.repo, "targets/qa/channel.json", b"{}")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "base")
        git(self.repo, "checkout", "-q", "-b", "event")

    def tearDown(self):
        self.tmp.cleanup()

    def head(self):
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "event")
        return git(self.repo, "rev-parse", "HEAD").strip()

    def test_rename_out_of_a_protected_path_is_seen(self):
        os.makedirs(os.path.join(self.repo, "targets/qa/x"), exist_ok=True)
        git(self.repo, "mv", ".github/workflows/online-sign.yml", "targets/qa/x/online-sign.yml")
        entries = changed_entries("main", self.head(), self.repo)
        paths = [p for _, p in entries]
        self.assertIn(".github/workflows/online-sign.yml", paths)
        self.assertIn(".github/workflows/online-sign.yml", path_violations(paths))

    def test_symlink_is_refused(self):
        os.symlink("/etc/passwd", os.path.join(self.repo, "targets/qa/link"))
        entries = changed_entries("main", self.head(), self.repo)
        self.assertEqual(mode_violations(entries), ["targets/qa/link"])

    def test_deletion_and_regular_files_pass(self):
        os.remove(os.path.join(self.repo, "targets/qa/channel.json"))
        write(self.repo, "targets/qa/client/v/f", b"1")
        entries = changed_entries("main", self.head(), self.repo)
        self.assertEqual(mode_violations(entries), [])


class Metadata(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.targets = self.tmp.name
        write(self.targets, "qa/channel.json", b"{}")
        write(self.targets, "qa/client/v/granthiaai.js", b"js")
        write(self.targets, "client/stable.js", b"not qa")
        self.main = {"signed": {"x-tuf-on-ci-expiry-period": 365, "x-tuf-on-ci-signing-period": 60}}

    def tearDown(self):
        self.tmp.cleanup()

    def event(self, targets, **extra):
        signed = {"targets": targets, "x-tuf-on-ci-expiry-period": 365, "x-tuf-on-ci-signing-period": 60}
        signed.update(extra)
        return {"signed": signed}

    def test_expected_targets_match_tuf_on_ci(self):
        expected = expected_qa_targets(self.targets)
        self.assertEqual(set(expected), {"qa/channel.json", "qa/client/v/granthiaai.js"})
        self.assertEqual(expected["qa/client/v/granthiaai.js"], {"length": 2, "hashes": {"sha256": hashlib.sha256(b"js").hexdigest()}})

    def test_accepts_matching_metadata(self):
        md = self.event(expected_qa_targets(self.targets))
        self.assertEqual(qa_metadata_violations(md, self.main, expected_qa_targets(self.targets)), [])

    def test_refuses_extra_target(self):
        targets = dict(expected_qa_targets(self.targets))
        targets["../../etc/x"] = {"length": 1, "hashes": {"sha256": "0" * 64}}
        self.assertTrue(qa_metadata_violations(self.event(targets), self.main, expected_qa_targets(self.targets)))

    def test_refuses_stale_metadata(self):
        self.assertTrue(qa_metadata_violations(self.event({}), self.main, expected_qa_targets(self.targets)))

    def test_refuses_delegations(self):
        md = self.event(expected_qa_targets(self.targets), delegations={"keys": {}, "roles": []})
        self.assertTrue(qa_metadata_violations(md, self.main, expected_qa_targets(self.targets)))

    def test_refuses_changed_expiry_period(self):
        md = self.event(expected_qa_targets(self.targets))
        md["signed"]["x-tuf-on-ci-expiry-period"] = 36500
        self.assertTrue(qa_metadata_violations(md, self.main, expected_qa_targets(self.targets)))


class PusherViolations(unittest.TestCase):
    def test_refuses_unknown_pusher(self):
        activity = [("granthiaai-client-qa-publisher[bot]", HEAD), ("ravi-sp", "b" * 40)]
        self.assertEqual(pusher_violations(activity, ALLOWED, HEAD), ["pushed by ravi-sp"])

    def test_refuses_no_pushers(self):
        self.assertEqual(len(pusher_violations([], ALLOWED, HEAD)), 1)

    def test_refuses_head_not_yet_in_activity(self):
        activity = [("granthiaai-client-qa-publisher[bot]", "b" * 40)]
        self.assertEqual(len(pusher_violations(activity, ALLOWED, HEAD)), 1)


class Selection(unittest.TestCase):
    def test_choose_pr_ignores_forks_and_other_heads(self):
        prs = [
            {"number": 1, "headRefOid": HEAD, "isCrossRepository": True},
            {"number": 2, "headRefOid": "b" * 40, "isCrossRepository": False},
            {"number": 3, "headRefOid": HEAD, "isCrossRepository": False},
        ]
        self.assertEqual(choose_pr(prs, HEAD), 3)

    def test_choose_pr_none_or_ambiguous(self):
        self.assertIsNone(choose_pr([], HEAD))
        two = [{"number": n, "headRefOid": HEAD, "isCrossRepository": False} for n in (1, 2)]
        with self.assertRaises(ValueError):
            choose_pr(two, HEAD)

    def test_next_action(self):
        unsigned = {"signatures": [{"keyid": "k", "sig": ""}]}
        signed = {"signatures": [{"keyid": "k", "sig": "ab"}]}
        self.assertEqual(next_action(unsigned), "sign")
        self.assertEqual(next_action(signed), "merge")


class MergeArgs(unittest.TestCase):
    def test_merge_args_pin_sha(self):
        args = merge_args("o/r", 7, "abc")
        self.assertIn("--match-head-commit", args)
        self.assertEqual(args[args.index("--match-head-commit") + 1], "abc")
        self.assertIn("--merge", args)
        self.assertIn("7", args)
        self.assertEqual(args[args.index("--repo") + 1], "o/r")


if __name__ == "__main__":
    unittest.main()
