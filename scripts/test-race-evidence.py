#!/usr/bin/env python3
import importlib.util
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
import zipfile
from contextlib import contextmanager
from unittest import mock

SCRIPT = pathlib.Path(__file__).with_name("race-evidence.py")
spec = importlib.util.spec_from_file_location("race_evidence", SCRIPT)
race = importlib.util.module_from_spec(spec)
spec.loader.exec_module(race)


class RaceEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.test")
        self.git("config", "user.name", "Test")
        self.write(".gitignore", "__pycache__/\n")
        self.write("go.mod", "module example.test/race\ngo 1.23\n")
        self.write("main.go", "package race\n")
        self.write("README.md", "one\n")
        self.write("scripts/test-container-startup.sh", "#!/bin/sh\n")
        self.commit("initial")

    def tearDown(self): self.temp.cleanup()
    def git(self, *args): return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()
    def write(self, name, body):
        path = self.root / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text(body)
    def commit(self, message): self.git("add", "."); self.git("commit", "-qm", message)
    def call(self, *args):
        return subprocess.run(["python3", str(SCRIPT), *args], cwd=self.root, text=True, capture_output=True, env=self.env())
    def env(self):
        env = os.environ.copy(); env.update({"GITHUB_REPOSITORY":"o/r", "GITHUB_RUN_ID":"9", "GITHUB_RUN_ATTEMPT":"1", "RACE_HEAD_SHA":self.git("rev-parse", "HEAD"), "ImageOS":"ubuntu", "ImageVersion":"1"}); return env

    def test_allowlist_and_go_input_fingerprints(self):
        before = self.fingerprint(); self.write("scripts/test-container-startup.sh", "#!/bin/sh\necho smoke\n"); self.commit("smoke")
        self.assertEqual(before, self.fingerprint())
        self.write("README.md", "two\n"); self.commit("docs")
        self.assertNotEqual(before, self.fingerprint())
        self.write("go.mod", "module example.test/race\ngo 1.24\n"); self.commit("module")
        self.assertNotEqual(before, self.fingerprint())

    def fingerprint(self):
        return subprocess.check_output(["python3", "-c", "import importlib.util; s=importlib.util.spec_from_file_location('r',r'%s');m=importlib.util.module_from_spec(s);s.loader.exec_module(m);print(m.fingerprint('HEAD'))" % SCRIPT], cwd=self.root, text=True).strip()

    @contextmanager
    def in_fixture(self):
        previous = pathlib.Path.cwd()
        os.chdir(self.root)
        try: yield
        finally: os.chdir(previous)

    def test_fingerprint_covers_the_full_tree_from_a_subdirectory(self):
        expected = self.fingerprint()
        previous = pathlib.Path.cwd()
        try:
            os.chdir(self.root / "scripts")
            self.assertEqual(race.fingerprint("HEAD"), expected)
        finally:
            os.chdir(previous)

    def test_record_writes_only_full_proof(self):
        output = self.root / "proof.json"; result = self.call("record", str(output))
        self.assertEqual(result.returncode, 0, result.stderr)
        proof = json.loads(output.read_text())
        self.assertEqual((proof["schema"], proof["mode"], proof["tested_sha"]), (1, "full", self.git("rev-parse", "HEAD")))

    def test_plan_fails_closed_when_fake_gh_is_invalid(self):
        output = self.root / "out"; env = self.env(); env.update({"GITHUB_OUTPUT":str(output), "GH_TOKEN":"x"})
        fake = self.root / "gh"; fake.write_text("#!/bin/sh\nprintf '{bad'\n"); fake.chmod(0o755); env["PATH"] = str(self.root) + os.pathsep + env["PATH"]
        result = subprocess.run(["python3", str(SCRIPT), "plan"], cwd=self.root, text=True, capture_output=True, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mode=full", output.read_text())

    def test_metadata_rejects_missing_required_values(self):
        original = os.environ.copy()
        try:
            os.environ.clear()
            with self.assertRaises(RuntimeError): race.metadata()
        finally:
            os.environ.clear(); os.environ.update(original)

    def test_reuse_requires_full_proof_and_matching_source(self):
        head = self.git("rev-parse", "HEAD")
        current = {"repo":"o/r", "run_id":9, "head_sha":head, "tested_sha":head,
                   "fingerprint":self.fingerprint(), "runtime_key":{"goos":"linux"}}
        run = {"id":8, "run_attempt":1, "head_sha":head}
        proof = dict(current, schema=1, mode="full", run_id=8, attempt=1)
        with self.in_fixture():
            run["event"] = "push"
            self.assertTrue(race.matches(proof, run, current))
            proof["mode"] = "reuse"
            self.assertFalse(race.matches(proof, run, current))

    def test_allowed_change_reuses_an_ancestor_with_a_different_commit(self):
        old = self.git("rev-parse", "HEAD")
        proof = {"schema":1, "mode":"full", "repo":"o/r", "run_id":8, "attempt":1,
                 "head_sha":old, "tested_sha":old, "fingerprint":self.fingerprint(),
                 "runtime_key":{"goos":"linux"}}
        self.write("scripts/test-container-startup.sh", "#!/bin/sh\necho changed\n")
        self.commit("allowed CI change")
        current = {"repo":"o/r", "run_id":9, "head_sha":self.git("rev-parse", "HEAD"),
                   "fingerprint":self.fingerprint(), "runtime_key":{"goos":"linux"}}
        run = {"id":8, "run_attempt":1, "head_sha":old, "event":"push"}
        with self.in_fixture():
            self.assertTrue(race.matches(proof, run, current))
            self.write("main.go", "package race\nvar changed = 1\n")
            self.commit("Go source change")
            current["head_sha"] = self.git("rev-parse", "HEAD")
            current["fingerprint"] = self.fingerprint()
            self.assertFalse(race.matches(proof, run, current))

    def test_evidence_cannot_supply_git_options_instead_of_a_sha(self):
        with mock.patch.object(race, "run") as command:
            for invalid in (None, "", "--upload-pack=bad", "HEAD", "a" * 39):
                with self.assertRaises(RuntimeError): race.fetched_commit(invalid)
            command.assert_not_called()

    def test_reuse_accepts_only_the_exact_ci_workflow_path(self):
        head = self.git("rev-parse", "HEAD")
        current = {"repo":"o/r", "run_id":9, "head_sha":head, "tested_sha":head,
                   "fingerprint":self.fingerprint(), "runtime_key":{"goos":"linux"}}
        run = {"id":8, "run_attempt":1, "head_sha":head, "event":"push", "status":"completed",
               "conclusion":"success", "head_repository":{"full_name":"o/r"}, "path":race.WORKFLOW}
        proof = dict(current, schema=1, mode="full", run_id=8, attempt=1)
        archive = __import__("io").BytesIO()
        with zipfile.ZipFile(archive, "w") as zipped: zipped.writestr(race.PROOF_NAME, json.dumps(proof))
        def api(endpoint):
            return {"workflow_runs":[run]} if endpoint.endswith("runs?per_page=100") else {"artifacts":[{"id":7, "name":"race-evidence-8-1", "expired":False}]}
        with self.in_fixture(), mock.patch.object(race, "gh_json", side_effect=api), mock.patch.object(race, "gh", return_value=archive.getvalue()):
            self.assertEqual(race.try_reuse(current), proof)
            run["path"] = race.WORKFLOW + "@refs/heads/main"
            self.assertIsNone(race.try_reuse(current))

    def test_newer_ancestor_failure_blocks_older_successful_evidence(self):
        head = self.git("rev-parse", "HEAD")
        failed = {"id":8, "run_attempt":1, "head_sha":head, "event":"push", "status":"completed",
                  "conclusion":"failure", "head_repository":{"full_name":"o/r"}, "path":race.WORKFLOW}
        older = dict(failed, id=7, conclusion="success")
        current = {"repo":"o/r", "run_id":9, "head_sha":head}
        with self.in_fixture(), mock.patch.object(race, "gh_json", return_value={"workflow_runs":[failed, older]}) as api:
            self.assertIsNone(race.try_reuse(current))
            self.assertEqual(api.call_count, 1)

    def test_missing_old_proof_sha_fetches_only_that_sha(self):
        sha = "a" * 40
        with mock.patch.object(race, "commit", side_effect=[RuntimeError("missing"), sha]), mock.patch.object(race, "run") as command:
            self.assertEqual(race.fetched_commit(sha), sha)
            command.assert_called_once_with("git", "fetch", "--quiet", "origin", sha)

    def test_zip_requires_one_small_exact_proof(self):
        body = io = __import__("io").BytesIO()
        with zipfile.ZipFile(body, "w") as archive: archive.writestr("other.json", "{}")
        with self.assertRaises(RuntimeError): race.proof_from_zip(body.getvalue())


if __name__ == "__main__": unittest.main()
