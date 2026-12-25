#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""tests/handbook_check.py, the handbook rules of tests/doccheck.py, on a copy of the handbook.

The copy has two chapters not written yet (the fixtures of tests/handbook-fixtures in place of chapters 15 and
21) and is checked for made-up items: it reports exactly the gaps of those chapters and items. Structure: a
chapter left out of the index, a title other than the index's (an entry inside an HTML comment counts for none), another part, a missing or extra part heading,
parts out of order, an unknown kind each fail. Links: a link to a missing file, to a heading that does not exist,
an image without alt text or without its file each fail; the expected output of a lab block opens with a bare fence (an info
string such as ```2 fails); a link to an existing heading passes. Coverage: a name in
a block or a `code` span covers it, the same name in prose does not; a metric only as /metrics output, PromQL or
the first cell of a metric table (not in a shell command, titer.conf or a span of prose); a limit counts on a line
with its value only; reference-only items need no task chapter; a written part and a lab block close their gaps;
every gap is a problem (there is no list of gaps to be written any more).
usage: tests/test_handbook_check.py
proves: F-HANDBOOK
"""
import glob, importlib.util, os, shutil, sys, tempfile

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails = 0


def check(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


def load(tree):
    spec = importlib.util.spec_from_file_location("hbc", os.path.join(root, "tests", "handbook_check.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.ROOT = tree
    return m


tmp = tempfile.mkdtemp(prefix="titer-hbcheck-")
try:
    tree = os.path.join(tmp, "t")
    os.makedirs(os.path.join(tree, "docs"))
    shutil.copytree(os.path.join(root, "docs", "handbook"), os.path.join(tree, "docs", "handbook"))
    shutil.copytree(os.path.join(root, "docs", "img"), os.path.join(tree, "docs", "img"))
    for f in ["README.md"] + [os.path.relpath(p, root) for p in glob.glob(os.path.join(root, "docs", "*.md"))]:
        shutil.copy(os.path.join(root, f), os.path.join(tree, f))     # the chapters link into docs/*.md
    FIX = os.path.join(root, "tests", "handbook-fixtures")
    for f in ("15-service.md", "21-directives.md"):         # two chapters not written yet
        shutil.copy(os.path.join(FIX, f), os.path.join(tree, "docs", "handbook", f))
    cov = os.path.join(tree, "docs", "handbook", "coverage-user.txt")  # its lines of chapter 15 went with the chapter
    if os.path.exists(cov):
        keep = [l for l in open(cov) if not l.startswith("15-service.md"[:2] + " | ")]   # its number, from its name
        open(cov, "w").write("".join(keep))
    pristine = os.path.join(tmp, "pristine")
    shutil.copytree(tree, pristine)
    m = load(tree)
    # made-up items, which no chapter covers
    ITEMS = {"directive": {("t_directive", True)}, "rule-word": {("t_word", True)},
             "metric": {("titer_tprobe_total", True)},
             "titerctl": {("tcmd", True)}, "limit": {("t_limit", "16704"), ("t request", "8")}}
    H = os.path.join(tree, "docs", "handbook")

    def path(name):
        return os.path.join(H, name)

    def edit(name, old, new):
        t = open(path(name)).read()
        assert old in t, (name, old)
        open(path(name), "w").write(t.replace(old, new, 1))

    def fresh():
        shutil.rmtree(tree)
        shutil.copytree(pristine, tree)

    def problems():
        return m.check(ITEMS)[0]

    def gaps():
        return {x[len("handbook gap: "):] for x in problems() if x.startswith("handbook gap: ")}

    def others():
        return [x for x in problems() if not x.startswith("handbook gap: ")]

    BASE = {f"{k} {p} {n}" for k, ns in ITEMS.items() for n, _ in ns for p in ("reference", "task")} | \
        {f"section docs/handbook/15-service.md#{a}" for a in (
            "what-it-does-and-when-to-use-it", "diagram", "what-is-needed", "files", "client-side", "checks",
            "logs-and-grafana", "troubleshooting", "undo")} | \
        {f"section docs/handbook/21-directives.md#{a}" for a in ("what-it-lists", "how-it-is-made", "entries")}

    def closed():
        """the gaps of BASE that the edit closed (and nothing else changed)"""
        g = gaps()
        return sorted(BASE - g) if g <= BASE else ["new gaps: " + ", ".join(sorted(g - BASE))]

    g, o = gaps(), others()
    check(g == BASE and o == [], f"the copy reports exactly the gaps of its unwritten chapters and made-up items "
                                 f"({sorted(g ^ BASE)[:4]}, {o[:2]})")
    # a real directive: the task chapters show it, the copy's reference chapter 21 is a fixture: one gap, the reference
    real = [x for x in m.check({"directive": {("listen", True)}})[0] if "listen" in x]
    check(real == ["handbook gap: directive reference listen"],
          f"a real directive missing from an unwritten reference chapter is a gap of the reference only ({real})")

    # ---- structure ----------------------------------------------------------------------------------
    edit("../HANDBOOK.md", "- [9. DNS listener](handbook/09-dns.md): blocking without firewall rules\n", "")
    p = others()
    check(any("lists the chapters" in x for x in p), f"a chapter left out of the index fails ({p[:2]})")
    fresh()
    edit("../HANDBOOK.md", "- [9. DNS listener](handbook/09-dns.md): blocking without firewall rules\n",
         "- [9. DNS listener](handbook/09-dns.md): blocking without firewall rules\n<!-- a variant\n"
         "- [9. The DNS listener](handbook/09-dns.md): another text\noss -->\n")
    p = others()
    check(p == [], f"an entry inside an HTML comment of the index is no entry ({p[:2]})")
    fresh()
    edit("09-dns.md", "# 9. DNS listener", "# 9. The DNS listener")
    p = others()
    check(p == ["docs/handbook/09-dns.md: the first line is not '# 9. DNS listener', the title docs/HANDBOOK.md gives it"],
          f"a title other than the index's fails ({p})")
    fresh()
    edit("09-dns.md", "part II, kind task", "part III, kind task")
    p = others()
    check(p == ["docs/handbook/09-dns.md: says part III, docs/HANDBOOK.md lists it under part II"], f"another part fails ({p})")
    fresh()
    for old, new, what in (("## Undo\n", "## Undoing\n", "a renamed part"), ("## Checks\n", "## Checks\n\n## Notes\n", "an extra part"),
                           ("## Diagram\n", "", "a missing part"),
                           ("kind task", "kind recipe", "an unknown kind")):
        edit("09-dns.md", old, new)
        p = [x for x in others() if "09-dns.md" in x]
        check(len(p) == 1 and ("the parts of a task chapter" in p[0] or "kind recipe is none of" in p[0]),
              f"{what} fails ({p})")
        fresh()
    t = open(path("09-dns.md")).read()
    a, b = t.index("## Diagram"), t.index("## What is needed")
    open(path("09-dns.md"), "w").write(t[:a] + t[b:t.index("## Files")] + t[a:b] + t[t.index("## Files"):])
    p = [x for x in problems() if "the parts of a task chapter" in x]
    check(len(p) == 1, f"parts out of order fail ({p})")
    fresh()

    # ---- links and images -----------------------------------------------------------------------------
    LINKS = "14-routing.md"
    edit(LINKS, "## Checks\n\n", "## Checks\n\nSee [the DNS chapter](09-dns.md#checks) and "
         "[the index](../HANDBOOK.md#part-iv-operating).\n\n")
    p = others()
    check(p == [], f"links to existing headings pass ({p[:2]})")
    edit(LINKS, "09-dns.md#checks", "09-dns.md#check")
    p = others()
    check(len(p) == 1 and p[0].startswith("docs/handbook/" + LINKS + ":") and p[0].endswith(
          ": link to 09-dns.md#check: docs/handbook/09-dns.md has no heading with the anchor #check"),
          f"a link to a missing heading fails ({p})")
    fresh()
    edit(LINKS, "## Checks\n\n", "## Checks\n\n[a chapter](99-none.md)\n\n")
    p = others()
    check(len(p) == 1 and "99-none.md does not exist" in p[0], f"a link to a missing file fails ({p})")
    fresh()
    edit(LINKS, "## Diagram\n\n", "## Diagram\n\n![](../img/mode-proxy.svg)\n\n")
    p = others()
    check(len(p) == 1 and "an image without alt text" in p[0], f"an image without alt text fails ({p})")
    fresh()
    edit(LINKS, "## Diagram\n\n", "## Diagram\n\n![The CA chain](../img/no-such-diagram.svg)\n\n")
    p = others()
    check(len(p) == 1 and "image to ../img/no-such-diagram.svg" in p[0], f"an image without its file fails ({p})")
    fresh()
    edit(LINKS, "## Diagram\n\n", "## Diagram\n\n```sh\n[not a link](99-none.md)\n```\n\n")
    check(others() == [], "a link inside a code block is not followed")
    fresh()

    # the expected output of a lab block opens with a bare fence: "```2" is a block of its own, nothing is compared
    edit(LINKS, "## Diagram\n\n", "## Diagram\n\n```sh lab router\ntrue\n```\n```\n```\n\n")
    check(others() == [], "a lab block followed by a bare fence passes")
    fresh()
    edit(LINKS, "## Diagram\n\n", "## Diagram\n\n```sh lab router\ntrue\n```\n```2\n```\n\n")
    p = others()
    check(len(p) == 1 and "opens with ```2, not a bare fence" in p[0], f"an expected output opened with an info string fails ({p})")
    fresh()
    edit(LINKS, "## Diagram\n\n", "## Diagram\n\n```sh lab router\ntrue\n```\n\ntext\n\n```sh\nls\n```\n\n")
    check(others() == [], "a typed block after text, not directly after a lab block, passes")
    fresh()

    # ---- coverage ---------------------------------------------------------------------------------------
    edit("21-directives.md", "## Entries\n\n*Not written yet (a fixture).*", "## Entries\n\n`t_directive`")
    p = closed()
    check(p == ["directive reference t_directive", "section docs/handbook/21-directives.md#entries"],
          f"a reference entry closes its gap and a written part its own ({p})")
    fresh()
    edit("15-service.md", "## Files\n\n*Not written yet (a fixture).*", "## Files\n\nThe t_directive directive and t_word.")
    p = closed()
    check(p == ["section docs/handbook/15-service.md#files"], f"names in prose cover nothing, a written part closes its gap ({p})")
    fresh()
    edit("15-service.md", "## Checks\n\n", "## Checks\n\n`* -> t_word allow`, `tcmd`, titer_tprobe_total\n\n")
    p = closed()
    check(p == ["rule-word task t_word", "titerctl task tcmd"], f"a code span closes its gap, a metric in prose does not ({p})")
    fresh()
    t = open(path("04-http-proxy.md")).read()
    open(path("04-http-proxy.md"), "w").write(t.replace("```sh lab ", "```sh "))
    g = gaps() - BASE
    check(g == {"lab docs/handbook/04-http-proxy.md"}, f"a task chapter of Part II without a lab block fails ({g})")
    fresh()
    edit("15-service.md", "## Checks\n\n", "## Checks\n\n```sh\ncurl -o /t_word/x http://a/tcmd\nsystemctl tcmd titer\n"
         "t_directive_x 1\n# t_directive 2\n```\n```\nt_directive 3\n```\n\n`t_tool read`, `titer_tprobe_total_x`, `t_word`\n\n")
    p = closed()
    check(p == [], f"a path, another program's word, a longer name, a comment, a plain output block, a word inside a span and "
                   f"a rule word alone in a span cover nothing ({p})")
    fresh()
    edit("15-service.md", "## Checks\n\n", "## Checks\n\n```sh\ncurl -s http://127.0.0.1:9180/metrics | grep '^titer_tprobe_total{'\n```\n"
         "```titer-conf\n# titer_tprobe_total counts the probes\naccess_log /var/log/titer/access.log\n```\n\n"
         "The counter `titer_tprobe_total` grows.\n\n")
    p = closed()
    check(p == [], f"a metric in a grep pattern of a shell block, a titer.conf comment and a span of prose covers nothing ({p})")
    fresh()
    for shown, what in (("```\ntiter_other_total 1\ntiter_tprobe_total{probe=\"a\"} 3\n```", "a /metrics output line"),
                        ("```\n# TYPE titer_tprobe_total counter\n```", "a TYPE line"),
                        ("`sum by (probe) (rate(titer_tprobe_total[5m]))`", "a PromQL span"),
                        ("```\nincrease(titer_tprobe_total{probe=\"a\"}[10m]) > 0\n```", "a PromQL expression in a plain block"),
                        ("| Metric | Meaning |\n|---|---|\n| `titer_tprobe_total{probe}` | probes |", "a metric table row")):
        edit("04-http-proxy.md", "## Checks\n\n", "## Checks\n\n" + shown + "\n\n")
        p = closed()
        check(p == ["metric task titer_tprobe_total"], f"{what} covers a metric ({p})")
        fresh()
    edit("04-http-proxy.md", "## Checks\n\n", "## Checks\n\n```sh\n  t_directive 0.0.0.0:3910 proxy\ntiterctl -s /run/t.sock tcmd\n```\n\n")
    p = closed()
    check(p == ["directive task t_directive", "titerctl task tcmd"],
          f"a directive line, titerctl with options, a span of its own cover ({p})")
    fresh()
    edit("17-monitoring.md", "## Checks\n\n", "## Checks\n\n`t_directive` and t_limit: 16704 bytes.\n\nt request: one at a time.\n\n")
    p = closed()
    check(p == ["directive task t_directive", "limit task t_limit"],
          f"a directive as a span of its own (a name with _) covers it; a limit counts on a line with its value only ({p})")
    fresh()
    open(os.path.join(H, "reference-only.txt"), "w").write("metric titer_tprobe_total -- counted by Prometheus\n")
    p = closed()
    check(p == ["metric task titer_tprobe_total"], f"a reference-only item needs no task chapter ({p})")
    open(os.path.join(H, "reference-only.txt"), "w").write("metric titer_gone_total -- gone\n")
    p = others()
    check(p == ["docs/handbook/reference-only.txt: 'metric titer_gone_total' is no metric titer has (a stale line)"],
          f"a reference-only line of an item titer does not have fails ({p})")
    # proof: no "review" mark; a line only the user's machine can prove is listed; a stale entry fails
    fresh()
    edit("03-first-proxy.md", "## Troubleshooting\n", "## Troubleshooting\n\nThe dialog was checked by review.\n")
    p = others()
    check(len(p) == 1 and "'review': a statement not proven by a run" in p[0], f"a review mark fails ({p})")
    fresh()
    edit("03-first-proxy.md", "## Troubleshooting\n", "## Troubleshooting\n\nOn macOS the same dialog holds it.\n")
    p = others()
    check(len(p) == 1 and "names 'macOS'" in p[0], f"a line naming macOS that coverage-user.txt does not list fails ({p})")
    with open(os.path.join(H, "coverage-user.txt"), "a") as f:
        f.write("03 | On macOS the same dialog | a macOS machine\n")
    check(others() == [], "... and passes once it is listed")
    fresh()
    with open(os.path.join(H, "coverage-user.txt"), "a") as f:
        f.write("05 | words no chapter has any more | a macOS machine\n")
    p = others()
    check(len(p) == 1 and "(a stale entry)" in p[0], f"an entry whose words left its chapter fails ({p})")
    fresh()
    p = problems()
    check(len(p) == len(BASE) and all(x.startswith("handbook gap: ") for x in p),
          f"every gap is a problem: no list of gaps to be written takes one away ({len(p)})")
finally:
    shutil.rmtree(tmp)

print(f"test_handbook_check: {'all passed' if not fails else f'{fails} failed'}")
sys.exit(1 if fails else 0)
