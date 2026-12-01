#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The rules every workflow of .github/workflows keeps, checked on the files of TOP (this tree by default):

- the token of a run can only read the repository (the workflow's permissions are "contents: read" and nothing
  else); a job that needs more says so itself, and only contents, id-token and attestations are ever written;
- no trigger that runs with the secrets of the repository on the code of a pull request (pull_request_target,
  workflow_run);
- every action is pinned by a full commit id (owner/name@ and 40 hexadecimal digits), a called workflow is a file
  of this repository;
- every checkout leaves no credentials in the work tree (persist-credentials: false);
- no expression in a script: a value reaches a run step through the environment, never as text of the script
  (the title of a pull request or the name of a branch would be run as shell text);
- a secret is read only by a job of the environment "release", and a workflow has at most one such job (one
  approval of the environment's reviewers covers a whole release);
- every job with steps has a time limit, and runs on github.com only (a copy of the repository on another forge
  that reads the same files does not run them).

Each fault is printed as FILE: JOB: the rule; exit 1 with any fault, 2 without workflows or without PyYAML.
usage: tests/workflows_check.py [TOP]
"""
import glob, os, re, sys

try:
    import yaml
except ImportError:
    print("workflows_check: PyYAML is needed (python3-yaml)")
    sys.exit(2)

PINNED = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}")
WRITABLE = {"contents", "id-token", "attestations"}


def check(path):
    bad = []
    name = os.path.basename(path)

    def fault(job, text):
        bad.append(f"{name}: {job}: {text}")
    with open(path, encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        return [f"{name}: -: no workflow with jobs"]
    if doc.get("permissions") != {"contents": "read"}:
        fault("-", "the permissions of the workflow are not \"contents: read\" alone")
    on = doc.get("on", doc.get(True))       # (YAML 1.1 reads the key on as a truth value)
    events = [on] if isinstance(on, str) else list(on or [])
    for e in ("pull_request_target", "workflow_run"):
        if e in events:
            fault("-", f"the trigger {e}")
    gated = [jid for jid, job in doc["jobs"].items() if job.get("environment") == "release"]
    if len(gated) > 1:
        fault(",".join(gated), "more than one job of the environment \"release\" (one approval each)")
    for jid, job in doc["jobs"].items():
        perms = job.get("permissions", {})
        if not isinstance(perms, dict):
            fault(jid, f"the permissions {perms}")
        else:
            for k, v in perms.items():
                if v == "write" and k not in WRITABLE:
                    fault(jid, f"the permission {k}: write")
        text = yaml.safe_dump(job)
        if "secrets." in text and job.get("environment") != "release":
            fault(jid, "a secret is read outside the environment \"release\"")
        if "uses" in job:
            if not str(job["uses"]).startswith("./.github/workflows/"):
                fault(jid, f"the called workflow {job['uses']} is not a file of this repository")
            if "secrets" in job:
                fault(jid, "secrets are passed to a called workflow")
            continue
        if "timeout-minutes" not in job:
            fault(jid, "no timeout-minutes")
        if "github.server_url == 'https://github.com'" not in str(job.get("if", "")):
            fault(jid, "no condition on github.server_url")
        for i, step in enumerate(job.get("steps") or [], 1):
            uses = step.get("uses")
            if uses is not None:
                if not PINNED.fullmatch(uses):
                    fault(jid, f"step {i}: the action {uses} is not pinned by a commit id")
                if uses.startswith("actions/checkout@") and (step.get("with") or {}).get("persist-credentials") is not False:
                    fault(jid, f"step {i}: checkout without persist-credentials: false")
            if "${{" in str(step.get("run", "")):
                fault(jid, f"step {i}: an expression inside the script")
    return bad


def main(argv):
    top = argv[1] if len(argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    files = sorted(glob.glob(os.path.join(top, ".github", "workflows", "*.yml")))
    if not files:
        print(f"workflows_check: no workflow under {top}/.github/workflows")
        return 2
    bad = [b for f in files for b in check(f)]
    for b in bad:
        print(b)
    print(f"workflows_check: {len(files)} workflows, {len(bad)} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
