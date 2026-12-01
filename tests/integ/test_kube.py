#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Handbook chapter 19 in a real Kubernetes cluster: a local cluster made with kind (Kubernetes in Docker), the
chapter's `yaml kube` blocks applied as written, its `sh kube` blocks run with kubectl and each compared with the
plain block printed after it (as tests/integ/test_handbook.py does for the lab blocks).

Opt-in: TITER_KUBE=1 (`make integ-kube`, which builds the image first). Needs Docker, kind and kubectl (on PATH
or in ~/.cache/titer/kube/bin), the image of `make container` (TITER_KUBE_IMAGE, default titer:VERSION) and
nginx:1.31.9-alpine (pulled when missing). The cluster (kind's node image TITER_KUBE_NODE) gets a name of its own,
a kubeconfig of its own and is deleted at the end (TITER_KUBE_KEEP=1 keeps it). Only this is changed in the
blocks: the image tag titer:1.0.0 becomes the image tested.

A `sh kube` block whose output differs is retried for up to 30 s (pods come up in their own time); its output
must equal the documented one exactly.

usage: tests/integ/test_kube.py      (exit 77 = skipped)
proves: F-HANDBOOK
"""
import atexit, os, re, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHAPTER = os.path.join(ROOT, "docs", "handbook", "19-containers-fleets.md")
BIN = os.path.expanduser("~/.cache/titer/kube/bin")
NODE = os.environ.get("TITER_KUBE_NODE") or \
    "kindest/node:v1.33.1@sha256:050072256b9a903bd914c0b2866828150cb229cea0efe5892e2b644d5dd3b34f"
NGINX = "nginx:1.31.9-alpine"
passed = failed = 0


def skip(why):
    print(f"SKIP: {why}")
    sys.exit(77)


if os.environ.get("TITER_KUBE") != "1":
    skip("opt-in: TITER_KUBE=1 (make integ-kube)")
env = dict(os.environ, PATH=BIN + ":" + os.environ.get("PATH", ""))
for tool in ("docker", "kind", "kubectl"):
    if not shutil.which(tool, path=env["PATH"]):
        skip(f"{tool} is not installed (kind and kubectl: ~/.cache/titer/kube/bin)")
version = re.search(r"^VERSION\s*[:?]?=\s*(\S+)", open(os.path.join(ROOT, "Makefile")).read(), re.M)
IMAGE = os.environ.get("TITER_KUBE_IMAGE") or f"titer:{version.group(1) if version else '1.0.0'}"
if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
    skip(f"no image {IMAGE} (make container)")


def check(name, ok, detail=""):
    global passed, failed
    passed += ok
    failed += not ok
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else "\n" + detail))


def run(*cmd, timeout=600, **kw):
    return subprocess.run(list(cmd), capture_output=True, text=True, env=env, timeout=timeout, **kw)


work = tempfile.mkdtemp(prefix="titer-kube-")
env["KUBECONFIG"] = os.path.join(work, "kubeconfig")
CLUSTER = f"titer-kube-{os.getpid()}"


def cleanup():
    if os.environ.get("TITER_KUBE_KEEP") != "1":
        run("kind", "delete", "cluster", "--name", CLUSTER, timeout=300)
    shutil.rmtree(work, ignore_errors=True)


atexit.register(cleanup)
r = run("kind", "create", "cluster", "--name", CLUSTER, "--image", NODE, "--wait", "180s", timeout=900)
if r.returncode:
    check("kind creates the cluster", False, r.stdout + r.stderr)
    sys.exit(1)
if subprocess.run(["docker", "image", "inspect", NGINX], capture_output=True).returncode:
    run("docker", "pull", NGINX)
r = run("kind", "load", "docker-image", IMAGE, NGINX, "--name", CLUSTER)
check(f"the images {IMAGE} and {NGINX} are loaded into the cluster", r.returncode == 0, r.stdout + r.stderr)

doc = open(CHAPTER).read()
blocks = list(re.finditer(r"^```([^\n]*)\n(.*?)^```\s*$", doc, re.M | re.S))
for i, m in enumerate(blocks):
    info, body = m.group(1).strip(), m.group(2)
    line = doc.count("\n", 0, m.start()) + 1
    if info == "yaml kube":
        r = run("kubectl", "apply", "-f", "-", input=body.replace("image: titer:1.0.0", f"image: {IMAGE}"))
        check(f"19-containers-fleets.md:{line}: kubectl apply", r.returncode == 0, r.stdout + r.stderr)
        continue
    if info != "sh kube":
        continue
    nxt = blocks[i + 1] if i + 1 < len(blocks) else None
    want = nxt.group(2) if nxt and nxt.group(1).strip() == "" and doc[m.end():nxt.start()].strip() == "" else None
    deadline = time.monotonic() + 30
    while True:
        r = run("bash", "-e", "-c", body, timeout=300)
        ok = r.returncode == 0 and (want is None or r.stdout == want)
        if ok or time.monotonic() > deadline:
            break
        time.sleep(1)
    check(f"19-containers-fleets.md:{line} (kube)", ok,
          f"exit {r.returncode}\n--- expected\n{want}--- stdout\n{r.stdout}--- stderr\n{r.stderr}")

print(f"tests/integ/test_kube.py: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
