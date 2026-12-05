#!/usr/bin/env python3
"""Plan or record conservative evidence for a complete Go race run."""
import hashlib
import io
import json
import os
import subprocess
import sys
import zipfile

MAX_BYTES = 64 * 1024
PROOF_NAME = "race-evidence.json"
WORKFLOW = ".github/workflows/ci.yml"
# Keep Markdown in the hash. A future go:embed must not make a documentation
# allowlist into an untested runtime input.
EXCLUDED = {
    "scripts/test-container-startup.sh",
    "scripts/test-container-startup-test.sh",
    ".github/workflows/publish.yml",
}


def die(message):
    raise RuntimeError(message)


def run(*args, text=True):
    try:
        return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=text, timeout=30).stdout
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        die("command failed: " + " ".join(args))


def git(*args):
    return run("git", *args).strip()


def is_excluded(path):
    return path in EXCLUDED


def fingerprint(revision):
    raw = run("git", "ls-tree", "--full-tree", "-r", "-z", revision, text=False)
    digest = hashlib.sha256()
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        try:
            meta, path = entry.split(b"\t", 1)
            mode, kind, object_id = meta.split(b" ", 2)
        except ValueError:
            die("invalid git tree entry")
        if kind not in (b"blob", b"commit"):
            die("unsupported git tree entry")
        if is_excluded(path.decode("utf-8", "surrogateescape")):
            continue
        digest.update(mode + b"\0" + object_id + b"\0" + path + b"\0")
    return digest.hexdigest()


def commit(revision):
    value = git("rev-parse", "--verify", revision + "^{commit}")
    if len(value) != 40 or any(c not in "0123456789abcdef" for c in value):
        die("invalid commit")
    return value


def valid_sha(value):
    return isinstance(value, str) and len(value) == 40 and all(c in "0123456789abcdef" for c in value)


def fetched_commit(revision):
    if not valid_sha(revision):
        die("invalid evidence commit SHA")
    try:
        return commit(revision)
    except RuntimeError:
        run("git", "fetch", "--quiet", "origin", revision)
        return commit(revision)


def ancestor(older, newer):
    result = subprocess.run(["git", "merge-base", "--is-ancestor", older, newer])
    return result.returncode == 0


def runtime_key():
    return {
        "goos": run("go", "env", "GOOS").strip(),
        "goarch": run("go", "env", "GOARCH").strip(),
        "goversion": run("go", "env", "GOVERSION").strip(),
        "image_os": os.environ.get("ImageOS", ""),
        "image_version": os.environ.get("ImageVersion", ""),
    }


def metadata(require_output=False):
    keys = ("GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RACE_HEAD_SHA")
    values = {key: os.environ.get(key, "") for key in keys}
    if require_output:
        values["GITHUB_OUTPUT"] = os.environ.get("GITHUB_OUTPUT", "")
    if not all(values.values()) or not values["GITHUB_REPOSITORY"].count("/") == 1:
        die("invalid GitHub metadata")
    try:
        values["run_id"] = int(values.pop("GITHUB_RUN_ID"))
        values["attempt"] = int(values.pop("GITHUB_RUN_ATTEMPT"))
    except ValueError:
        die("invalid GitHub run metadata")
    if values["run_id"] < 1 or values["attempt"] < 1:
        die("invalid GitHub run metadata")
    values["repo"] = values.pop("GITHUB_REPOSITORY")
    values["head_sha"] = commit(values.pop("RACE_HEAD_SHA"))
    return values


def gh_json(endpoint):
    data = gh(endpoint)
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        die("invalid GitHub API JSON")


def gh(endpoint):
    if not os.environ.get("GH_TOKEN"):
        die("missing GitHub token")
    try:
        return subprocess.run(["gh", "api", endpoint], check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=20).stdout
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        die("GitHub API request failed")


def proof_from_zip(data):
    if len(data) > MAX_BYTES:
        die("race evidence archive exceeds limit")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if len(members) != 1 or members[0].filename != PROOF_NAME or members[0].file_size > MAX_BYTES:
                die("invalid race evidence archive")
            body = archive.read(members[0])
        if len(body) > MAX_BYTES:
            die("race evidence JSON exceeds limit")
        proof = json.loads(body.decode("utf-8"))
    except (zipfile.BadZipFile, UnicodeDecodeError, json.JSONDecodeError):
        die("invalid race evidence archive")
    if not isinstance(proof, dict):
        die("invalid race evidence proof")
    return proof


def write_outputs(values):
    with open(values.pop("GITHUB_OUTPUT"), "a", encoding="utf-8") as output:
        for key in ("mode", "source_run_id", "source_sha", "fingerprint"):
            output.write(key + "=" + str(values[key]) + "\n")


def producer_tested_source(proof, run_info):
    tested = fetched_commit(proof["tested_sha"])
    head = run_info["head_sha"]
    if run_info["event"] == "push":
        return tested == head
    if tested == head:
        return True
    try:
        return git("rev-parse", "--verify", tested + "^2") == head
    except RuntimeError:
        return False


def matches(proof, run_info, current):
    required = {
        "schema": 1, "mode": "full", "repo": current["repo"],
        "run_id": run_info["id"], "attempt": run_info["run_attempt"],
        "head_sha": run_info["head_sha"], "runtime_key": current["runtime_key"],
    }
    if any(proof.get(key) != value for key, value in required.items()):
        return False
    try:
        tested = fetched_commit(proof["tested_sha"])
    except (KeyError, RuntimeError):
        return False
    return (isinstance(proof.get("fingerprint"), str) and
            ancestor(proof["head_sha"], current["head_sha"]) and
            producer_tested_source(proof, run_info) and
            fingerprint(tested) == proof["fingerprint"] == current["fingerprint"])


def try_reuse(current):
    runs = gh_json("repos/%s/actions/workflows/ci.yml/runs?per_page=100" % current["repo"])
    for run_info in runs.get("workflow_runs", [])[:20]:
        if (not isinstance(run_info, dict) or run_info.get("id") == current["run_id"] or run_info.get("status") != "completed" or
                run_info.get("event") not in ("pull_request", "push") or
                (run_info.get("head_repository") or {}).get("full_name") != current["repo"] or
                run_info.get("path") != WORKFLOW):
            continue
        if not valid_sha(run_info.get("head_sha")) or not ancestor(run_info["head_sha"], current["head_sha"]):
            continue
        # Do not hide a newer known failure behind an older successful proof.
        if run_info.get("conclusion") in ("failure", "timed_out", "action_required"):
            return None
        if run_info.get("conclusion") != "success":
            continue
        artifacts = gh_json("repos/%s/actions/runs/%s/artifacts?per_page=100" % (current["repo"], run_info["id"]))
        wanted = [item for item in artifacts.get("artifacts", [])
                  if item.get("name") == "race-evidence-%s-%s" % (run_info["id"], run_info.get("run_attempt"))]
        if len(wanted) != 1 or wanted[0].get("expired"):
            continue
        proof = proof_from_zip(gh("repos/%s/actions/artifacts/%s/zip" % (current["repo"], wanted[0].get("id"))))
        if matches(proof, run_info, current):
            return proof
    return None


def plan():
    current = metadata(require_output=True)
    current["tested_sha"] = commit("HEAD")
    current["fingerprint"] = fingerprint(current["tested_sha"])
    current["runtime_key"] = runtime_key()
    proof = None
    if os.environ.get("RACE_FORCE_FULL") != "true":
        try:
            proof = try_reuse(current)
        except Exception:
            proof = None
    if proof:
        print("Reusing verified full race evidence from run %s." % proof["run_id"])
        write_outputs(dict(current, mode="reuse", source_run_id=proof["run_id"],
                           source_sha=proof["tested_sha"]))
    else:
        print("Running full race tests; no reusable verified evidence exists.")
        write_outputs(dict(current, mode="full", source_run_id="", source_sha=""))


def record(path):
    current = metadata()
    tested = commit("HEAD")
    proof = {"schema": 1, "mode": "full", "repo": current["repo"], "run_id": current["run_id"],
             "attempt": current["attempt"], "head_sha": current["head_sha"], "tested_sha": tested,
             "fingerprint": fingerprint(tested), "runtime_key": runtime_key()}
    with open(path, "x", encoding="utf-8") as output:
        json.dump(proof, output, sort_keys=True, separators=(",", ":"))
        output.write("\n")


def main(argv):
    if len(argv) == 2 and argv[1] == "plan":
        plan()
    elif len(argv) == 3 and argv[1] == "record":
        record(argv[2])
    else:
        die("usage: race-evidence.py plan | record OUTPUT")


if __name__ == "__main__":
    try:
        main(sys.argv)
    except RuntimeError as error:
        print("race evidence error: " + str(error), file=sys.stderr)
        sys.exit(2)
