#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Documentation/test consistency check (run by `make gate`).

- every feature ID in docs/FEATURES.md is named by at least one test (`proves: F-...`);
- every ID named by a test is listed in docs/FEATURES.md;
- no feature ID has more than one row in docs/FEATURES.md (the public tree's variants of rows, in its
  commented-out regions, not counted);
- every test file named in docs/FEATURES.md exists;
- every feature ID is in docs/CATALOG.md, and every ID there is listed in docs/FEATURES.md;
- every metric family of docs/MONITORING.md is shown by a panel of the Grafana dashboard
  (packaging/monitoring/grafana/dashboards/titer.json);
- no plain code block of the Markdown documentation is titer.conf or rules text (each is tagged, so that
  tests/doctest.py checks it);
- the licence files (tools/licences.py): src/licences.c (titer --licences) and debian/copyright are what LICENSE and
  THIRD-PARTY-NOTICES give; every source file of titer's own carries the header
  "SPDX-License-Identifier: AGPL-3.0-only" with "Copyright (c) 2026 Arthur Tumanyan", and no file
  carries another licence identifier;
- numbered lists and stated counts (tests/lists_check.py): no gap in a numbered list of README.md, docs/ and the
  handbook, and a count in words before a table or a list ("Three commands ...:") is the count of its rows or items;
- one paragraph per line (tests/para_check.py): no paragraph, list item or quote of a Markdown file of the tree is
  broken over lines;
- table rows (tests/table_check.py): every row of a Markdown table of the tree has the cell count of its header (a
  pipe inside a cell escaped as \\|), and no row stands without a header;
- the handbook (tests/handbook_check.py): its index and chapter structure, links, anchors and alt text, and its
  coverage of every directive, rule word, metric, titerctl command and limit (every gap a problem).
"""
import glob, os, re, subprocess, sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(root)
doc = open("docs/FEATURES.md").read()
listed = set(re.findall(r"^\| (F-[A-Z0-9-]+) \|", doc, re.M))
own_rows = doc
rows = re.findall(r"^\| (F-[A-Z0-9-]+) \|", own_rows, re.M)
proved = {}
for f in glob.glob("tests/**/*.c", recursive=True) + glob.glob("tests/**/*.py", recursive=True) + \
         glob.glob("tests/**/*.sh", recursive=True) + glob.glob("packaging/*.sh"):
    if f.endswith("doccheck.py"):
        continue
    for m in re.finditer(r"proves: ([F0-9A-Z \-]+)", open(f, errors="replace").read()):
        for i in m.group(1).split():
            proved.setdefault(i, set()).add(f)
errors = []
for i in sorted({i for i in rows if rows.count(i) > 1}):
    errors.append(f"{i}: more than one row in docs/FEATURES.md")
for i in sorted(listed - proved.keys()):
    errors.append(f"{i}: documented in docs/FEATURES.md but no test proves it")
for i in sorted(proved.keys() - listed):
    errors.append(f"{i}: named by {sorted(proved[i])} but missing from docs/FEATURES.md")
for name in set(re.findall(r"\b((?:test|fuzz)_[a-z0-9_]+)\b", doc)):
    if not glob.glob(f"tests/*/{name}.c") and not glob.glob(f"tests/*/{name}.sh") and not glob.glob(f"tests/{name}.py") and not glob.glob(f"tests/*/{name}.py"):
        errors.append(f"docs/FEATURES.md names {name} but no test file of that name exists")
catalog = set(re.findall(r"\bF-[A-Z0-9]+(?:-[A-Z0-9]+)*", open("docs/CATALOG.md").read()))
for i in sorted(listed - catalog):
    errors.append(f"{i}: listed in docs/FEATURES.md but missing from docs/CATALOG.md")
for i in sorted(catalog - listed):
    errors.append(f"{i}: named in docs/CATALOG.md but not listed in docs/FEATURES.md")
sys.path.insert(0, os.path.join(root, "tools"))
import licences  # noqa: E402
errors += licences.check()
sys.path.insert(0, os.path.join(root, "tests"))
import lists_check  # noqa: E402
errors += lists_check.check()
import para_check  # noqa: E402
errors += para_check.check()
import table_check  # noqa: E402
errors += table_check.check()
_dash = open("packaging/monitoring/grafana/dashboards/titer.json").read()
for _fam in sorted(set(re.findall(r"^\| `(titer_[a-z0-9_]+)", open("docs/MONITORING.md").read(), re.M))):
    if not re.search(r"\b" + _fam + r"\b", _dash):
        errors.append(f"{_fam}: a metric of docs/MONITORING.md that no panel of the Grafana dashboard shows")
# --- every keyword the code accepts must be documented in the man pages --------------
def words_in(path, rx):
    return set(re.findall(rx, open(path).read()))

def man_text(path):
    # drop troff escapes so "\-" and font switches do not hide words
    t = open(path).read()
    return re.sub(r"\\f[BIRP]|\\", "", t)

conf_man = man_text("man/titer.conf.5")
cli_man = man_text("man/titer.8")
keywords = set()
keywords |= words_in("src/config.c", r'strcmp\((?:k|a\[1\]|val|a\[2\]), "([a-z_0-9]+)"\)')
keywords |= {w.rstrip("=") for w in words_in("src/config.c", r'strncmp\(a\[i\], "([a-z_]+=)"')}
keywords |= words_in("src/rules.c", r'strcmp\((?:k|v|items\[j\]|tok\[i \+ 1\]|sc), "([a-z_0-9.]+)"\)')
for kw in sorted(keywords):
    if not re.search(r"(?<![a-z_])" + re.escape(kw) + r"(?![a-z_])", conf_man):
        errors.append(f"keyword '{kw}' is accepted by the code but not documented in man/titer.conf.5")
for opt in words_in("src/main.c", r'\{ "([a-z]+)", +(?:required|no)_argument'):
    if "--" + opt not in cli_man.replace("\\-", "-"):
        errors.append(f"option --{opt} is accepted by titer but not documented in man/titer.8")
print(f"doccheck: {len(keywords)} configuration/rule keywords checked against man/titer.conf.5")

# titerctl: every command of the help text in titerctl(8); every metric in MONITORING.md
ctl_man = man_text("man/titerctl.8")
help_text = re.search(r'static const char HELP\[\] =(.*?)";\n', open("src/admin.c").read(), re.S).group(1) + '"'
cmds = {" ".join(w for w in l.split("  ")[0].split() if re.fullmatch(r"[a-z]+", w))
        for l in re.findall(r'"([a-z][^"]*)', help_text)}
item_lines = [l for l in ctl_man.splitlines() if l.startswith(".B")]
for c in sorted(cmds):
    if not any(re.search(r"^\.B[IR]? +\"?" + re.escape(c) + r"\b", l) for l in item_lines):
        errors.append(f"titerctl command '{c}' is not documented in man/titerctl.8")
# the metric table of docs/MONITORING.md "/metrics": a row (first column) for every metric, and none for others
mon = re.search(r"^## /metrics\n(.*?)^## ", open("docs/MONITORING.md").read(), re.M | re.S)
table = set(re.findall(r"`(titer_[a-z_]+)", " ".join(l.split("|")[1] for l in (mon.group(1) if mon else "").splitlines()
                                                    if l.startswith("| `titer_"))))
metrics = set()
for src in ("src/metrics.c", "src/connstats.c", "src/fwlog.c"):   # also connections, forward drops
    metrics |= words_in(src, r'"(titer_[a-z_]+)') | words_in(src, r'(titer_[a-z_]+)[{ ]')
for mname in sorted(metrics - table):
    errors.append(f"metric {mname} has no row in the /metrics table of docs/MONITORING.md")
for mname in sorted(table - metrics):
    errors.append(f"docs/MONITORING.md documents a metric {mname} that src/metrics.c and src/connstats.c do not have")
for opt in words_in("src/ctl.c", r'\{ "([a-z]+)", +(?:required|no)_argument'):
    if "--" + opt not in ctl_man.replace("\\-", "-"):
        errors.append(f"option --{opt} is accepted by titerctl but not documented in man/titerctl.8")
print(f"doccheck: {len(cmds)} titerctl commands and {len(metrics)} metrics checked")

# a plain code block that is titer.conf or rules text must say so (titer-conf, titer-conf-part, titer-rules),
# so that tests/doctest.py checks it: every line a directive the code accepts or a rule ("... -> ACTION")
_block_re = re.compile(r"^```([^\n]*)\n(.*?)^```\s*$", re.M | re.S)
_conf_words = words_in("src/config.c", r'strcmp\(k, "([a-z_0-9]+)"\)') - {"default"}   # the directives
def _config_like(body):
    lines = [l.strip() for l in body.splitlines() if l.strip() and not l.strip().startswith("#")]
    return bool(lines) and all(re.search(r"\s->\s*[a-z]", l) and not re.match(r"[$>]|titer\[|\d{4}-|rule \d+ \(", l)
                               or l.split()[0] in _conf_words for l in lines)
for _f in ["README.md"] + sorted(glob.glob("docs/*.md")) + sorted(glob.glob("docs/handbook/*.md")) + \
          sorted(glob.glob("examples/*.md")):
    _t = open(_f).read()
    for _m in _block_re.finditer(_t):
        if _m.group(1).strip() == "" and _config_like(_m.group(2)):
            errors.append(f"{_f}:{_t.count(chr(10), 0, _m.start()) + 1}: an untagged block of titer.conf or rules "
                          "text (```titer-conf, ```titer-conf-part or ```titer-rules, so that tests/doctest.py checks it)")

# a plain code block that is PromQL must say so (```promql), so that a test can ask Prometheus
_promql_re = re.compile(r"(sum|avg|max|min|count|topk|bottomk|rate|irate|increase|changes|resets|histogram_quantile|"
                        r"delta|deriv|[a-z]+_over_time|absent)\b")
for _f in ["README.md"] + sorted(glob.glob("docs/*.md")) + sorted(glob.glob("docs/handbook/*.md")):
    _t = open(_f).read()
    for _m in _block_re.finditer(_t):
        if _m.group(1).strip() == "" and any(_promql_re.match(l.strip()) and "titer_" in l
                                             for l in _m.group(2).splitlines()):
            errors.append(f"{_f}:{_t.count(chr(10), 0, _m.start()) + 1}: an untagged block of PromQL (```promql, so "
                          "that a test can run it against Prometheus)")

# the handbook: structure, links and anchors, alt text, and what its chapters cover (tests/handbook_check.py)
sys.path.insert(0, os.path.join(root, "tests"))
import handbook_check  # noqa: E402
_rule_words = words_in("src/rules.c", r'strcmp\((?:k|v|items\[j\]|tok\[i \+ 1\]|sc), "([a-z_0-9.]+)"\)')
_hb_items = {"directive": {(w, True) for w in _conf_words}, "rule-word": {(w, True) for w in _rule_words},
             "metric": {(w, True) for w in metrics},
             "titerctl": {(c, True) for c in cmds}, "limit": set(handbook_check.limits())}
if len(_hb_items["limit"]) < 20:
    errors.append(f"tests/doccheck.py found {len(_hb_items['limit'])} limits in docs/ARCHITECTURE.md: the pattern is stale")
_hb_probs, _hb_summary = handbook_check.check(_hb_items)
errors += _hb_probs
print(_hb_summary)

for e in errors:
    print("doccheck:", e)
print(f"doccheck: {len(listed)} features, {len(errors)} problems")
sys.exit(1 if errors else 0)
