#!/usr/bin/env python3
"""CRY evaluation pack.

A black-box test suite for the CRY command line scanner (aligned with CRY v0.5.2).
It creates small projects in temporary folders, runs the real `cry` commands on them,
and checks the results against labeled expectations.

Use it to take a baseline BEFORE an update and compare AFTER:

    python files/cry_eval_pack.py --out before                  # run, write before/report.json + .md
    # ...apply the update...
    python files/cry_eval_pack.py --out after
    python files/cry_eval_pack.py --compare before/report.json after/report.json

Standard library only. Needs `cry` installed (pip install -e .) so that
`python -m cry` works, or pass --cmd "path/to/cry".

Statuses
    PASS   expected to work, works
    FAIL   expected to work, does NOT (a regression or a new bug)
    KNOWN  a documented problem or gap, still failing (expected, not a regression)
    FIXED  a documented problem that now works (good news)

This is a small, hand-written suite for understanding and regression checks.
It is NOT independent evidence of real-world accuracy. For that, use
`cry eval --real-apps` (OWASP NodeGoat with independent ground truth).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = 1

# --------------------------------------------------------------------------- #
# Running CRY
# --------------------------------------------------------------------------- #


@dataclass
class Scan:
    code: int
    data: dict[str, Any] | None
    out: str
    timed_out: bool = False

    @property
    def crashed(self) -> bool:
        return self.timed_out or "Traceback (most recent call last)" in self.out


class Harness:
    def __init__(self, cmd: list[str], timeout: int, keep: bool) -> None:
        self.cmd = cmd
        self.timeout = timeout
        self.keep = keep
        self.root = Path(tempfile.mkdtemp(prefix="cry_eval_"))
        self.results = self.root / "_results"
        self.results.mkdir()
        self.env = dict(os.environ)
        self.env.update(
            {
                "NO_COLOR": "1",
                "PYTHONUTF8": "1",
                "PYTHONIOENCODING": "utf-8",
                "CRY_LLM_API_KEY": "",
                "CRY_SECONDARY_API_KEY": "",
                "CRY_FAILOVER": "off",
                "GROQ_API_KEY": "",
            }
        )

    def workspace(self, case_id: str) -> Path:
        ws = self.root / case_id
        ws.mkdir()
        return ws

    def run(self, args: list[str], cwd: Path, stdin: str | None = None) -> tuple[int, str, bool]:
        try:
            p = subprocess.run(
                self.cmd + args,
                cwd=str(cwd),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout,
                env=self.env,
                input=stdin,
            )
            return p.returncode, (p.stdout or "") + (p.stderr or ""), False
        except subprocess.TimeoutExpired:
            return -9, "TIMEOUT", True

    def scan(self, ws: Path, *extra: str, target: str = ".") -> Scan:
        jpath = self.results / f"{uuid.uuid4().hex}.json"
        code, out, to = self.run(["scan", target, "--no-ai", "-o", str(jpath), *extra], ws)
        data: dict[str, Any] | None = None
        if jpath.exists():
            try:
                loaded = json.loads(jpath.read_text(encoding="utf-8", errors="replace"))
                if isinstance(loaded, dict):
                    data = loaded
            except json.JSONDecodeError:
                data = None
        return Scan(code, data, out, to)

    def cleanup(self) -> None:
        if not self.keep:
            shutil.rmtree(self.root, ignore_errors=True)


# --------------------------------------------------------------------------- #
# Helpers to read a CRY JSON report
# --------------------------------------------------------------------------- #


def findings(
    d: dict[str, Any] | None,
    include: tuple[str, ...] = ("blockers", "warnings"),
) -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []
    for key in include:
        for t in (d or {}).get(key, []) or []:
            f = t.get("finding", t) if isinstance(t, dict) else {}
            if isinstance(f, dict):
                out.append((key, f))
    return out


def has(
    d: dict[str, Any] | None,
    file: str | None = None,
    text: tuple[str, ...] | str | None = None,
    include: tuple[str, ...] = ("blockers", "warnings"),
) -> bool:
    texts = (text,) if isinstance(text, str) else text
    for _, f in findings(d, include):
        fp = str(f.get("file_path", "")).replace("\\", "/")
        if file and fp != file and not fp.endswith("/" + file):
            continue
        blob = " ".join(
            [
                str(f.get("title", "")),
                str(f.get("description", "")),
                str(f.get("rule_id", "")),
                str(f.get("cwe_id", "")),
            ]
        ).lower()
        if texts and not any(t.lower() in blob for t in texts):
            continue
        return True
    return False


def count(
    d: dict[str, Any] | None,
    include: tuple[str, ...] = ("blockers", "warnings"),
) -> int:
    return len(findings(d, include))


def write(ws: Path, name: str, content: str | bytes) -> Path:
    p = ws / name
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        p.write_bytes(content)
    else:
        p.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")
    return p


# --------------------------------------------------------------------------- #
# Case registry
# --------------------------------------------------------------------------- #

Result = tuple[bool, str]
CaseFn = Callable[[Harness, Path], Result]


@dataclass
class Case:
    id: str
    group: str
    title: str
    why: str
    known: str | None
    fn: CaseFn


CASES: list[Case] = []

GROUPS = {
    "B": "Behavior and exit codes",
    "D": "Detection (should be found)",
    "S": "Safe code (should NOT be flagged)",
    "R": "Robustness (must not crash)",
    "A": "Adoption features",
    "F": "cry fix",
    "L": "Legacy and coverage",
}


def case(cid: str, title: str, why: str, known: str | None = None) -> Callable[[CaseFn], CaseFn]:
    def deco(fn: CaseFn) -> CaseFn:
        CASES.append(Case(cid, cid[0], title, why, known, fn))
        return fn

    return deco


def expect_found(
    h: Harness,
    ws: Path,
    file: str | None,
    text: tuple[str, ...] | str,
    label: str,
    *scan_args: str,
) -> Result:
    s = h.scan(ws, *scan_args)
    if s.crashed or s.data is None:
        return False, f"scan failed (exit {s.code})"
    ok = has(s.data, file, text)
    return (
        ok,
        f"{label}: {'found' if ok else 'NOT found'} (exit {s.code}, verdict {s.data.get('verdict')})",
    )


def expect_clean(
    h: Harness,
    ws: Path,
    label: str,
    include: tuple[str, ...] = ("blockers", "warnings"),
    *scan_args: str,
) -> Result:
    s = h.scan(ws, *scan_args)
    if s.crashed or s.data is None:
        return False, f"scan failed (exit {s.code})"
    n = count(s.data, include)
    titles = [str(f.get("title", ""))[:40] for _, f in findings(s.data, include)]
    return n == 0, f"{label}: {n} finding(s) {titles if n else ''}".strip()


# ---- B: behavior and exit codes -------------------------------------------- #


@case("B01", "Clean project returns SHIP, exit 0", "The basic happy path for CI.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "ok.py", "x = 1\n")
    s = h.scan(ws)
    ok = s.code == 0 and s.data is not None and s.data.get("verdict") == "SHIP"
    return ok, f"exit {s.code}, verdict {s.data.get('verdict') if s.data else None}"


@case("B02", "Project with a blocker returns DONT_SHIP, exit 2", "CI must be able to fail a build.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "bad.py",
        'import os\nfrom flask import request\nos.system("ls " + request.args.get("n"))\n',
    )
    s = h.scan(ws)
    ok = s.code == 2 and s.data is not None and s.data.get("verdict") == "DONT_SHIP"
    return ok, f"exit {s.code}, verdict {s.data.get('verdict') if s.data else None}"


@case(
    "B03",
    "Warnings only: FIX_FIRST but exit 0 by default",
    "Default gate is 'blocker', so warnings do not fail CI.",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "w.py", 'import hashlib\nh = hashlib.md5(b"x").hexdigest()\n')
    s = h.scan(ws)
    v = s.data.get("verdict") if s.data else None
    return s.code == 0 and v == "FIX_FIRST", f"exit {s.code}, verdict {v}"


@case("B04", "--fail-on warning makes warnings exit 1", "Teams can choose a stricter gate.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "w.py", 'import hashlib\nh = hashlib.md5(b"x").hexdigest()\n')
    s = h.scan(ws, "--fail-on", "warning")
    return s.code == 1, f"exit {s.code}"


@case("B05", "--fail-on never keeps exit 0 even with a blocker", "Report-only mode.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "bad.py",
        'import os\nfrom flask import request\nos.system("ls " + request.args.get("n"))\n',
    )
    s = h.scan(ws, "--fail-on", "never")
    return s.code == 0, f"exit {s.code}"


@case("B06", "Missing path returns exit 3 (error)", "Errors must be distinguishable from verdicts.")
def _(h: Harness, ws: Path) -> Result:
    s = h.scan(ws, target="does_not_exist_dir")
    return s.code == 3, f"exit {s.code}"


@case(
    "B07",
    "--baseline followed by another flag returns exit 3",
    "Option-swallowing guard added in 0.5.1 (use --use-baseline for default path).",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "ok.py", "x = 1\n")
    s = h.scan(ws, "--baseline", "--ci")
    ok = s.code == 3 and "requires an explicit file path" in s.out
    return ok, f"exit {s.code}"


# ---- D: detection ------------------------------------------------------------ #


@case(
    "D01",
    "Python: SQL built by concatenation into a variable",
    "Taint through a variable into execute().",
)
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.py",
        """
        from flask import request
        def f(cur):
            uid = request.args.get("id")
            q = "SELECT * FROM u WHERE id=" + uid
            cur.execute(q)
        """,
    )
    return expect_found(h, ws, "a.py", "sql injection", "SQL injection")


@case(
    "D02",
    "Python: tainted value stored in a dict, then used in open()",
    "Taint through a container.",
)
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.py",
        """
        from flask import request
        def f():
            p = request.args.get("p")
            d = {"k": p}
            return open(d["k"])
        """,
    )
    return expect_found(h, ws, "a.py", "path traversal", "path traversal")


@case("D03", "Python: command injection (os.system with input)", "Classic injection, one line.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.py",
        'import os\nfrom flask import request\nos.system("ls " + request.args.get("n"))\n',
    )
    return expect_found(h, ws, "a.py", "command injection", "command injection")


@case(
    "D04",
    "Python: subprocess(..., shell=True) split over several lines",
    "shell=True sits on a continuation line; needs Python logical-line handling (added in 0.5.2).",
)
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.py",
        """
        import subprocess
        from flask import request
        def f():
            n = request.args.get("n")
            subprocess.run(
                "ls " + n,
                shell=True,
            )
        """,
    )
    return expect_found(h, ws, "a.py", "command injection", "multi-line command injection")


@case("D05", "yaml.load(f), one argument", "Unsafe deserialization.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", "import yaml\ndef f(s):\n    return yaml.load(s)\n")
    return expect_found(h, ws, "a.py", "deserialization", "yaml.load")


@case("D06", "yaml.load(f, Loader=yaml.Loader)", "Keyword unsafe loader.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", "import yaml\ndef f(s):\n    return yaml.load(s, Loader=yaml.Loader)\n")
    return expect_found(h, ws, "a.py", "deserialization", "yaml.load Loader=")


@case("D07", "yaml.load(f, yaml.FullLoader), loader passed positionally", "Added in 0.5.2.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", "import yaml\ndef f(s):\n    return yaml.load(s, yaml.FullLoader)\n")
    return expect_found(h, ws, "a.py", "deserialization", "positional FullLoader")


@case("D08", "yaml.load split over several lines", "Added in 0.5.2.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", "import yaml\ndef f(s):\n    return yaml.load(\n        s\n    )\n")
    return expect_found(h, ws, "a.py", "deserialization", "multi-line yaml.load")


@case("D09", "from yaml import load; load(f)", "Imported name form (added in 0.5.2).")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", "from yaml import load\ndef f(s):\n    return load(s)\n")
    return expect_found(h, ws, "a.py", "deserialization", "from-import load")


@case(
    "D10",
    "Python 2 file still reports the injection",
    "Regex path must work when ast cannot parse.",
)
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "py2.py",
        'import os\nfrom flask import request\nprint "x"\nn = request.args.get("n")\nos.system("ls " + n)\n',
    )
    return expect_found(h, ws, "py2.py", "command injection", "Python 2 injection")


@case("D11", "JavaScript: SQL via template literal with req.query", "Taint in JS.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.js",
        """
        app.get('/a', (req, res) => {
          const id = req.query.id;
          const q = `SELECT * FROM u WHERE id = ${id}`;
          db.query(q);
        });
        """,
    )
    return expect_found(h, ws, "a.js", "sql injection", "JS SQL injection")


@case("D12", "JavaScript: SSRF with axios.get(req.query.url)", "Outbound request from user input.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.js",
        "const axios = require('axios');\napp.get('/p', async (req, res) => {\n  const r = await axios.get(req.query.url);\n  res.send(r.data);\n});\n",
    )
    return expect_found(h, ws, "a.js", ("ssrf", "server-side request forgery"), "JS SSRF")


@case("D13", "JavaScript: NoSQL injection via $where template literal", "NodeGoat-style bug.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.js",
        "function f(req, db) {\n  return db.find({ $where: `this.userId == ${req.params.id}` });\n}\n",
    )
    return expect_found(h, ws, "a.js", "nosql", "NoSQL $where")


@case("D14", "JavaScript: NoSQL operator injection from req.body", "Warning-level heuristic.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "login.js",
        "app.post('/login', (req, res) => {\n  db.users.findOne({ name: req.body.name, pass: req.body.pass }, (e, u) => {\n    res.json(u);\n  });\n});\n",
    )
    return expect_found(h, ws, "login.js", "nosql", "NoSQL operator injection")


@case("D15", "JavaScript: eval on request input", "Code injection.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.js",
        "app.post('/c', (req, res) => {\n  const v = eval(req.body.expr);\n  res.send(String(v));\n});\n",
    )
    return expect_found(h, ws, "a.js", "eval", "JS eval")


@case("D16", "Python: TLS verification disabled (verify=False)", "Insecure transport.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", "import requests\ndef f(u):\n    return requests.get(u, verify=False)\n")
    return expect_found(h, ws, "a.py", ("ssl", "tls", "certificate"), "verify=False")


@case("D17", "Python: Flask debug mode enabled", "Debugger exposure.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n")
    return expect_found(h, ws, "a.py", "debug", "debug=True")


@case("D18", "Hardcoded AWS access key", "Secrets scanner.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    return expect_found(h, ws, "a.py", "aws", "AWS key")


@case("D19", "Committed private key file", "Secrets scanner, key header.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "server.key",
        "-----BEGIN RSA PRIVATE KEY-----\n" + "QUJD" * 16 + "\n-----END RSA PRIVATE KEY-----\n",
    )
    return expect_found(h, ws, "server.key", "private key", "private key")


@case("D20", "Flask template injection (render_template_string with input)", "Catalog rule.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.py",
        "from flask import request, render_template_string\ndef f():\n    return render_template_string('Hello ' + request.args.get('name'))\n",
    )
    return expect_found(h, ws, "a.py", ("template", "ssti"), "SSTI")


# ---- S: safe code ----------------------------------------------------------- #


@case("S01", "Parameterized SQL query", "Must not be flagged.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.py",
        'from flask import request\ndef f(cur):\n    uid = request.args.get("id")\n    cur.execute("SELECT * FROM u WHERE id=?", (uid,))\n',
    )
    return expect_clean(h, ws, "parameterized SQL")


@case("S02", "int() cast before building the query", "A sanitizer.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.py",
        'from flask import request\ndef f(cur):\n    uid = int(request.args.get("id"))\n    q = "SELECT * FROM u WHERE id=" + str(uid)\n    cur.execute(q)\n',
    )
    return expect_clean(h, ws, "int() cast")


@case("S03", "Constant query, no input", "Literal constant.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", 'def f(cur):\n    q = "SELECT * FROM u WHERE id=1"\n    cur.execute(q)\n')
    return expect_clean(h, ws, "constant query")


@case("S04", "os.path.basename before open()", "A sanitizer for paths.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.py",
        'import os\nfrom flask import request\ndef f():\n    p = request.args.get("p")\n    d = {"k": os.path.basename(p)}\n    return open(d["k"])\n',
    )
    return expect_clean(h, ws, "basename")


@case("S05", "subprocess with a list of arguments", "No shell involved.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", 'import subprocess\ndef f():\n    subprocess.run(["ls", "-l"])\n')
    return expect_clean(h, ws, "list subprocess")


@case("S06", "yaml.safe_load", "The safe API.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", "import yaml\ndef f(s):\n    return yaml.safe_load(s)\n")
    return expect_clean(h, ws, "safe_load")


@case("S07", "yaml.load with Loader=yaml.SafeLoader", "Safe loader by keyword.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", "import yaml\ndef f(s):\n    return yaml.load(s, Loader=yaml.SafeLoader)\n")
    return expect_clean(h, ws, "SafeLoader keyword")


@case("S08", "yaml.load with positional SafeLoader", "Safe loader by position.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", "import yaml\ndef f(s):\n    return yaml.load(s, yaml.SafeLoader)\n")
    return expect_clean(h, ws, "SafeLoader positional")


@case("S09", "JavaScript: parseInt on its own line, then query", "Sanitizer across statements.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.js",
        "app.get('/p', (req, res) => {\n  const raw = req.query.id;\n  const id = parseInt(raw, 10);\n  db.query(`SELECT * FROM u WHERE id = ${id}`);\n});\n",
    )
    return expect_clean(h, ws, "parseInt separate")


@case("S10", "JavaScript: parseInt and query on the same line", "Was a false alarm in 0.4.1.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.js",
        "app.get('/p', (req, res) => { const id = parseInt(req.query.id); db.query(`SELECT * FROM u WHERE id = ${id}`); });\n",
    )
    return expect_clean(h, ws, "parseInt same line")


@case("S11", "NoSQL query with String() casts", "Type-validated input.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "login.js",
        "app.post('/login', (req, res) => {\n  db.users.findOne({ name: String(req.body.name), pass: String(req.body.pass) }, (e, u) => {\n    res.json(u);\n  });\n});\n",
    )
    return expect_clean(h, ws, "String() cast")


@case(
    "S12",
    "Placeholder keys (your_api_key_here, <YOUR_API_KEY>, xxxx) are not flagged",
    "Example values in config templates should not warn. CRY ignores 'changeme' and 'your_key' but not these.",
    known="false alarm, not scheduled",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", 'API_KEY = "your_api_key_here"\n')
    write(ws, "b.py", 'API_KEY = "<YOUR_API_KEY>"\n')
    write(ws, "c.py", 'SECRET = "xxxxxxxxxxxx"\n')
    return expect_clean(h, ws, "placeholders")


@case("S13", "eval inside node_modules (vendor code)", "Vendor folders are excluded.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "node_modules/lib/index.js", "module.exports = function (x) { return eval(x); };\n")
    write(ws, "ok.js", "const a = 1;\n")
    return expect_clean(h, ws, "vendor eval")


@case("S14", "Fake password in a test file is not a blocker", "Tests are downgraded.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "tests/test_auth.py",
        'PASSWORD = "hunter2hunter2"\n\ndef test_x():\n    assert PASSWORD\n',
    )
    return expect_clean(h, ws, "test-file password", include=("blockers",))


@case(
    "S15",
    "Multi-line yaml.load with SafeLoader/CSafeLoader is not flagged",
    "Logical-line pass must respect SafeLoader and CSafeLoader across continuations (added in 0.5.2).",
)
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.py",
        """
        import yaml
        def f(s):
            a = yaml.load(
                s,
                yaml.SafeLoader,
            )
            b = yaml.load(
                s,
                Loader=yaml.CSafeLoader,
            )
            return a, b
        """,
    )
    return expect_clean(h, ws, "multi-line SafeLoader")


@case(
    "S16",
    "Non-YAML load() calls (json.load / custom load) are not flagged",
    "Bare load() rule must only trigger when imported from yaml (added in 0.5.2).",
)
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.py",
        """
        import json
        from json import load

        def read_cfg(fp):
            return json.load(fp), load(fp)
        """,
    )
    return expect_clean(h, ws, "non-yaml load()")


# ---- R: robustness ---------------------------------------------------------- #


def robust(
    h: Harness,
    ws: Path,
    name: str,
    content: str | bytes,
    expect_text: tuple[str, ...] | str | None = None,
) -> Result:
    write(ws, name, content)
    s = h.scan(ws)
    if s.crashed:
        last = [ln for ln in s.out.splitlines() if ln.strip()][-1:] or [""]
        return False, f"CRASH exit {s.code}: {last[0].strip()[:70]}"
    if s.data is None:
        return False, f"no report written (exit {s.code})"
    if expect_text and not has(s.data, name, expect_text):
        return False, f"no crash, but expected finding missing (exit {s.code})"
    return True, f"completed (exit {s.code}, verdict {s.data.get('verdict')})"


@case(
    "R01",
    "Mixed tabs and spaces (TabError) must not abort the scan",
    "tokenize.generate_tokens raises TabError on mixed indentation in 0.5.2.",
    known="fix in 0.5.2.1",
)
def _(h: Harness, ws: Path) -> Result:
    return robust(
        h,
        ws,
        "tabs.py",
        'if True:\n\tx = 1\n        y = 2\nos.system("ls " + input())\n',
        "command injection",
    )


@case("R02", "Unbalanced brackets in a Python file", "Tokenizer errors must be contained.")
def _(h: Harness, ws: Path) -> Result:
    return robust(
        h,
        ws,
        "broken.py",
        'import os\nfoo = (1,\n  2\nos.system("ls " + input())\nbar = [\n',
        "command injection",
    )


@case("R03", "Python 2 syntax: backticks and 0777", "Legacy syntax must not crash.")
def _(h: Harness, ws: Path) -> Result:
    return robust(
        h,
        ws,
        "py2.py",
        'import os\nx = `1`\nm = 0777\nprint "a"\nos.system("ls " + input())\n',
        "command injection",
    )


@case("R04", "NUL byte inside a Python file", "Corrupt files.")
def _(h: Harness, ws: Path) -> Result:
    return robust(h, ws, "nul.py", b'x = 1\x00\nos.system("ls " + input())\n', "command injection")


@case("R05", "Latin-1 encoded file still finds a secret", "Legacy encodings.")
def _(h: Harness, ws: Path) -> Result:
    return robust(h, ws, "l.py", b'name = "caf\xe9"\nAPI_KEY = "AKIAIOSFODNN7EXAMPLE"\n', "aws")


@case("R06", "Empty Python file", "Edge case.")
def _(h: Harness, ws: Path) -> Result:
    return robust(h, ws, "empty.py", "")


@case("R07", "One very long line (about 1 MB)", "Performance and file-size guard.")
def _(h: Harness, ws: Path) -> Result:
    t0 = time.time()
    r = robust(h, ws, "big.py", "x = '" + "a" * 1_000_000 + "'\n")
    return r[0], r[1] + f" in {time.time() - t0:.1f}s"


@case("R08", "Binary data saved as .py", "Garbage input.")
def _(h: Harness, ws: Path) -> Result:
    return robust(h, ws, "garbage.py", bytes(range(256)) * 20)


@case("R09", "UTF-8 BOM and Windows (CRLF) line endings", "Windows-authored files.")
def _(h: Harness, ws: Path) -> Result:
    return robust(
        h,
        ws,
        "win.py",
        b'\xef\xbb\xbfimport os\r\nfrom flask import request\r\nos.system("ls " + request.args.get("n"))\r\n',
        "command injection",
    )


# ---- A: adoption features --------------------------------------------------- #


INJ = 'import os\nfrom flask import request\ndef f():\n    n = request.args.get("n")\n    os.system("ls " + n)\n'


@case(
    "A01",
    "Fingerprints survive adding lines above a finding",
    "Stable IDs are needed for baselines.",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", INJ)
    s1 = h.scan(ws)
    write(ws, "a.py", "# one\n# two\n# three\n" + INJ)
    s2 = h.scan(ws)
    f1 = {f.get("fingerprint") for _, f in findings(s1.data)}
    f2 = {f.get("fingerprint") for _, f in findings(s2.data)}
    ok = bool(f1) and None not in f1 and f1 == f2
    return ok, f"before {len(f1)} id(s), after {len(f2)} id(s), same={f1 == f2}"


@case("A02", "Baseline hides known findings (exit 0)", "Adopt CRY on an existing codebase.")
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", INJ)
    h.run(["baseline", "create", "."], ws)
    s = h.scan(ws, "--use-baseline")
    ok = s.code == 0 and s.data is not None and s.data.get("verdict") == "SHIP"
    return ok, f"exit {s.code}, verdict {s.data.get('verdict') if s.data else None}"


@case(
    "A03",
    "A NEW finding after baselining still fails (exit 2)",
    "Baselines must not hide new problems.",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", INJ)
    h.run(["baseline", "create", "."], ws)
    write(
        ws,
        "new.py",
        'import subprocess\nfrom flask import request\ndef z():\n    c = request.args.get("c")\n    subprocess.call(c, shell=True)\n',
    )
    s = h.scan(ws, "--use-baseline")
    return s.code == 2, f"exit {s.code}"


@case(
    "A04",
    "cry-ignore WITHOUT a reason does not suppress",
    "Suppressions must be justified.",
)
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.py",
        INJ.replace('os.system("ls " + n)', 'os.system("ls " + n)  # cry-ignore: CRY-CMDI-001'),
    )
    s = h.scan(ws)
    ok = s.data is not None and has(s.data, "a.py", "command injection")
    return ok, f"finding still reported = {ok}"


@case("A05", "cry-ignore WITH a reason suppresses the finding", "Justified suppressions work.")
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "a.py",
        INJ.replace(
            'os.system("ls " + n)',
            'os.system("ls " + n)  # cry-ignore: CRY-CMDI-001 reason: validated by upstream gateway',
        ),
    )
    s = h.scan(ws)
    ok = s.data is not None and not has(
        s.data, "a.py", "command injection", include=("blockers", "warnings")
    )
    return ok, f"blockers/warnings hidden = {ok}, exit {s.code}"


@case(
    "A06",
    "SARIF 2.1.0 output is well-formed and omits unverified primaryLocationLineHash",
    "Aligned with GitHub code scanning docs in 0.5.1.",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", INJ)
    sarif = h.results / f"{uuid.uuid4().hex}.sarif"
    h.run(["scan", ".", "--no-ai", "--format", "sarif", "--sarif", str(sarif)], ws)
    if not sarif.exists():
        return False, "no SARIF file written"
    try:
        s = json.loads(sarif.read_text(encoding="utf-8"))
        run = s["runs"][0]
        res = run["results"]
        r0 = res[0]
        fps = r0.get("partialFingerprints", {})
        ok = (
            s.get("version") == "2.1.0"
            and len(res) >= 1
            and "cry/v1" in fps
            and "primaryLocationLineHash" not in fps
        )
        return ok, f"version {s.get('version')}, {len(res)} result(s), fingerprints {list(fps)}"
    except Exception as e:  # noqa: BLE001
        return False, f"invalid SARIF: {type(e).__name__}"


@case(
    "A07",
    "cry baseline prune removes stale entries without absorbing new issues",
    "Ratchet workflow added in 0.5.1.",
)
def _(h: Harness, ws: Path) -> Result:
    p1 = write(ws, "a.py", INJ)
    write(
        ws,
        "b.py",
        "import requests\ndef fetch(u):\n    return requests.get(u, verify=False)\n",
    )
    c1, _, _ = h.run(["baseline", "create", "."], ws)
    if c1 != 0:
        return False, f"baseline create failed (exit {c1})"
    # Resolve a.py and introduce an unbaselined issue in c.py
    p1.write_text("def f():\n    return 'clean'\n", encoding="utf-8")
    write(
        ws,
        "c.py",
        'import subprocess\nfrom flask import request\ndef run():\n    subprocess.call(request.args.get("c"), shell=True)\n',
    )
    cp, _, _ = h.run(["baseline", "prune", "."], ws)
    bpath = ws / ".cry-baseline.json"
    if cp != 0 or not bpath.is_file():
        return False, f"baseline prune failed (exit {cp})"
    bdata = json.loads(bpath.read_text(encoding="utf-8"))
    files = {entry.get("file_path") for entry in bdata.get("findings", [])}
    s = h.scan(ws, "--use-baseline")
    ok = (
        files == {"b.py"}
        and bdata.get("total_findings") == 1
        and s.code == 2
        and has(s.data, "c.py", "command injection")
    )
    return ok, f"pruned files={sorted(str(x) for x in files)}, post-scan exit={s.code}"


@case(
    "A08",
    "cry baseline update re-snapshots current findings",
    "Baseline update workflow added in 0.5.1.",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "a.py", INJ)
    h.run(["baseline", "create", "."], ws)
    write(
        ws,
        "b.py",
        "import requests\ndef fetch(u):\n    return requests.get(u, verify=False)\n",
    )
    cu, _, _ = h.run(["baseline", "update", "."], ws)
    s = h.scan(ws, "--use-baseline")
    ok = cu == 0 and s.code == 0 and s.data is not None and s.data.get("verdict") == "SHIP"
    return ok, f"update exit={cu}, post-scan exit={s.code}"


# ---- F: cry fix ------------------------------------------------------------- #


@case("F01", "cry fix never writes an example-only fix", "Broken auto-fixes were the 0.5.0 bug.")
def _(h: Harness, ws: Path) -> Result:
    p = write(ws, "a.py", INJ)
    before = p.read_bytes()
    h.run(["fix", ".", "--yes"], ws)
    return p.read_bytes() == before, (
        "file unchanged" if p.read_bytes() == before else "FILE WAS MODIFIED"
    )


@case(
    "F02",
    "cry fix applies a verified fix: yaml.load -> yaml.safe_load",
    "Deterministic fixes work and still parse.",
)
def _(h: Harness, ws: Path) -> Result:
    p = write(ws, "a.py", "import yaml\ndef f(s):\n    return yaml.load(s, Loader=yaml.Loader)\n")
    h.run(["fix", ".", "--yes"], ws)
    src = p.read_text(encoding="utf-8")
    try:
        compile(src, "a.py", "exec")
        parses = True
    except SyntaxError:
        parses = False
    ok = "safe_load" in src and parses
    return ok, f"safe_load present={'safe_load' in src}, parses={parses}"


@case("F03", "cry fix --dry-run changes nothing", "Preview mode.")
def _(h: Harness, ws: Path) -> Result:
    p = write(ws, "a.py", "import yaml\ndef f(s):\n    return yaml.load(s)\n")
    before = p.read_bytes()
    h.run(["fix", ".", "--dry-run"], ws)
    return p.read_bytes() == before, (
        "file unchanged" if p.read_bytes() == before else "FILE WAS MODIFIED"
    )


@case("F04", "cry fix: verify=False -> verify=True keeps valid syntax", "Boolean flips.")
def _(h: Harness, ws: Path) -> Result:
    p = write(ws, "a.py", "import requests\ndef f(u):\n    return requests.get(u, verify=False)\n")
    h.run(["fix", ".", "--yes"], ws)
    src = p.read_text(encoding="utf-8")
    try:
        compile(src, "a.py", "exec")
        parses = True
    except SyntaxError:
        parses = False
    return (
        "verify=True" in src and parses,
        f"verify=True present={'verify=True' in src}, parses={parses}",
    )


@case("F05", "cry fix --list-supported lists the verified fixes", "Visibility added in 0.5.2.")
def _(h: Harness, ws: Path) -> Result:
    code, out, _ = h.run(["fix", "--list-supported"], ws)
    ok = (
        code == 0
        and "CRY-DESER-001" in out
        and "yaml" in out.lower()
        and "never written to disk" in out.lower()
    )
    return ok, f"exit {code}, mentions CRY-DESER-001={'CRY-DESER-001' in out}"


@case(
    "F06",
    "cry fix handles positional and multi-line yaml.load and re-scans clean",
    "Multi-line and positional FullLoader support added in 0.5.2.",
)
def _(h: Harness, ws: Path) -> Result:
    p = write(
        ws,
        "a.py",
        """
        import yaml

        def one(s):
            return yaml.load(s, yaml.FullLoader)

        def two(s):
            data = yaml.load(
                s,
                yaml.FullLoader,
            )
            return data
        """,
    )
    code, _, _ = h.run(["fix", ".", "--yes"], ws)
    src = p.read_text(encoding="utf-8")
    s = h.scan(ws)
    ok = (
        code == 0
        and "yaml.load" not in src
        and "yaml.safe_load(s)" in src
        and s.data is not None
        and count(s.data) == 0
    )
    return ok, f"fix exit={code}, clean rescan findings={count(s.data) if s.data else None}"


@case(
    "F07",
    "cry fix refuses nested calls, extra args, and bare load() even with --yes",
    "Unsafe call-shape refusal added in 0.5.2.",
)
def _(h: Harness, ws: Path) -> Result:
    p = write(
        ws,
        "a.py",
        """
        import yaml
        from yaml import load, FullLoader

        def parse_all(f, custom_loader, process):
            a = yaml.load(f, custom_loader)
            b = yaml.load(f, yaml.FullLoader, extra=True)
            c = yaml.load(open("cfg.yml"), yaml.FullLoader)
            d = process(yaml.load(f, yaml.FullLoader))
            e = load(f, FullLoader)
            return a, b, c, d, e
        """,
    )
    before = p.read_bytes()
    code, out, _ = h.run(["fix", ".", "--yes"], ws)
    unchanged = p.read_bytes() == before
    ok = code == 0 and unchanged and "Example (not applicable as-is)" in out
    return ok, f"exit={code}, file unchanged={unchanged}"


# ---- L: legacy and coverage ------------------------------------------------- #


def partial_coverage(s: Scan) -> bool:
    d = s.data or {}
    cov = d.get("coverage")
    low = s.out.lower()
    return bool(
        (isinstance(cov, dict) and cov.get("partial"))
        or "partial coverage" in low
        or "not scanned" in low
    )


PHP = '<?php\n$id = $_GET["id"];\n$r = mysql_query("SELECT * FROM users WHERE id = " . $id);\ninclude($_GET["page"]);\neval($_POST["code"]);\n'


@case(
    "L01",
    "PHP-only project must NOT be a plain SHIP",
    "Silent SHIP on unsupported code is false assurance.",
    known="fix in 0.5.3",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "index.php", PHP)
    s = h.scan(ws)
    ok = (s.data is not None) and (partial_coverage(s) or s.data.get("verdict") != "SHIP")
    return (
        ok,
        f"exit {s.code}, verdict {s.data.get('verdict') if s.data else None}, coverage warning={partial_coverage(s)}",
    )


@case(
    "L02",
    "Java-only project must NOT be a plain SHIP",
    "Same issue for Java.",
    known="fix in 0.5.3",
)
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "Vuln.java",
        'public class Vuln { void q(java.sql.Statement st, String id) throws Exception { st.executeQuery("SELECT * FROM u WHERE id=" + id); } }\n',
    )
    s = h.scan(ws)
    ok = (s.data is not None) and (partial_coverage(s) or s.data.get("verdict") != "SHIP")
    return (
        ok,
        f"exit {s.code}, verdict {s.data.get('verdict') if s.data else None}, coverage warning={partial_coverage(s)}",
    )


@case(
    "L03",
    "Full scan flags requirements.txt with requests==2.5.0",
    "In CRY, SCA manifest scanning runs under `cry scan --full` (`cry full`), not bare `cry scan`.",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "requirements.txt", "requests==2.5.0\ndjango==1.8\n")
    s = h.scan(ws, "--full")
    ok = s.data is not None and has(s.data, None, "requests")
    return (
        ok,
        f"exit {s.code}, flagged={ok}, skipped={s.data.get('skipped_files_summary') if s.data else None}",
    )


@case(
    "L04",
    "Full scan: package.json with lodash 4.17.15 is flagged",
    "Requires --full for SCA; current pattern covers lodash 4.0-4.16 only.",
    known="fix in 0.5.3",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "package.json", '{"name":"x","dependencies":{"lodash":"4.17.15"}}')
    s = h.scan(ws, "--full")
    return s.data is not None and has(s.data, None, "lodash"), f"exit {s.code}"


@case(
    "L05",
    "Full scan: package.json with lodash 4.17.0 is flagged",
    "Requires --full for SCA; current pattern covers lodash 4.0-4.16 only.",
    known="fix in 0.5.3",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "package.json", '{"name":"x","dependencies":{"lodash":"4.17.0"}}')
    s = h.scan(ws, "--full")
    return s.data is not None and has(s.data, None, "lodash"), f"exit {s.code}"


@case(
    "L06",
    "Full scan: package.json with lodash 4.17.21 (fixed) is NOT flagged",
    "Runs SCA (--full) to verify no false alarm on patched lodash 4.17.21.",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "package.json", '{"name":"x","dependencies":{"lodash":"4.17.21"}}')
    s = h.scan(ws, "--full")
    ok = s.data is not None and not has(s.data, None, "lodash")
    return ok, f"exit {s.code}, flagged={not ok}"


@case(
    "L07",
    "Full scan: pom.xml with log4j-core 2.14.1 is flagged",
    "Maven dependencies are not read yet in DependencyScanner.",
    known="planned for 0.6.0",
)
def _(h: Harness, ws: Path) -> Result:
    write(
        ws,
        "pom.xml",
        "<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>\n",
    )
    s = h.scan(ws, "--full")
    return s.data is not None and has(s.data, None, ("log4j",)), f"exit {s.code}"


@case(
    "L08",
    "Full scan: composer.json with an old package is flagged",
    "Composer is not read yet in DependencyScanner.",
    known="planned for 0.6.0",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "composer.json", '{"require": {"phpmailer/phpmailer": "5.2.16"}}\n')
    s = h.scan(ws, "--full")
    return s.data is not None and has(s.data, None, ("phpmailer",)), f"exit {s.code}"


@case(
    "L09",
    "Full scan: Dockerfile using python:2.7 reports end-of-life",
    "EOL base-image detection not implemented yet in ConfigAuditScanner.",
    known="planned for 0.7.0",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "Dockerfile", 'FROM python:2.7\nCMD ["python", "app.py"]\n')
    s = h.scan(ws, "--full")
    return (
        s.data is not None and has(s.data, None, ("end of life", "end-of-life", "eol")),
        f"exit {s.code}",
    )


@case(
    "L10",
    "Python 2 code is labeled as Python 2 in the report",
    "Legacy runtime awareness.",
    known="planned for 0.7.0",
)
def _(h: Harness, ws: Path) -> Result:
    write(ws, "py2.py", 'print "hello"\n')
    s = h.scan(ws)
    return (
        "python 2" in s.out.lower() or "python 2" in json.dumps(s.data or {}).lower(),
        f"exit {s.code}",
    )


# --------------------------------------------------------------------------- #
# Optional: independent real-app benchmark
# --------------------------------------------------------------------------- #


def real_apps(h: Harness) -> dict[str, Any]:
    ws = h.workspace("X01")
    code, out, to = h.run(["eval", "--real-apps"], ws)
    snapshot = "regression snapshot intact" in out.lower()
    m = re.search(r"Recall[^\n]*?(\d+(?:\.\d+)?)\s*%", out)
    recall = float(m.group(1)) if m else None
    ok = (not to) and code == 0 and snapshot and (recall is None or recall >= 31.25)
    return {
        "id": "X01",
        "group": "X",
        "title": "Independent NodeGoat benchmark (cry eval --real-apps)",
        "why": "Needs git/network on first clone. Recall must not drop below 31.25%.",
        "known": None,
        "status": "PASS" if ok else "FAIL",
        "detail": f"exit {code}, snapshot intact={snapshot}, recall={recall}",
        "seconds": 0.0,
    }


# --------------------------------------------------------------------------- #
# Runner, metrics, reports
# --------------------------------------------------------------------------- #


def run_all(h: Harness, only: set[str] | None, with_real: bool) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for c in CASES:
        if only and c.group not in only and c.id not in only:
            continue
        ws = h.workspace(c.id)
        t0 = time.time()
        try:
            ok, detail = c.fn(h, ws)
        except Exception as e:  # noqa: BLE001
            ok, detail = False, f"harness error: {type(e).__name__}: {e}"
        status = ("FIXED" if ok else "KNOWN") if c.known else ("PASS" if ok else "FAIL")
        rows.append(
            {
                "id": c.id,
                "group": c.group,
                "title": c.title,
                "why": c.why,
                "known": c.known,
                "status": status,
                "detail": detail,
                "seconds": round(time.time() - t0, 2),
            }
        )
        print(f"  {c.id:4s} {status:5s} {c.title}")
    if with_real:
        r = real_apps(h)
        rows.append(r)
        print(f"  {r['id']:4s} {r['status']:5s} {r['title']}")
    return rows


def metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    def grp(g: str) -> list[dict[str, Any]]:
        return [r for r in rows if r["group"] == g]

    def passed(rs: list[dict[str, Any]]) -> int:
        return sum(1 for r in rs if r["status"] in ("PASS", "FIXED"))

    out: dict[str, Any] = {}
    d, s_, r_ = grp("D"), grp("S"), grp("R")
    if d:
        out["detection_rate"] = f"{passed(d)}/{len(d)}"
    if s_:
        out["false_alarms"] = f"{len(s_) - passed(s_)}/{len(s_)}"
    if r_:
        out["robustness"] = f"{passed(r_)}/{len(r_)}"
    out["pass"] = sum(1 for r in rows if r["status"] == "PASS")
    out["fail"] = sum(1 for r in rows if r["status"] == "FAIL")
    out["known"] = sum(1 for r in rows if r["status"] == "KNOWN")
    out["fixed"] = sum(1 for r in rows if r["status"] == "FIXED")
    out["total"] = len(rows)
    return out


def cry_version(h: Harness) -> str:
    ws = h.workspace("_version")
    code, out, _ = h.run(["version"], ws)
    return " ".join(out.split())[:80] if code == 0 else f"unknown (exit {code})"


def write_reports(
    out_dir: Path,
    rows: list[dict[str, Any]],
    m: dict[str, Any],
    version: str,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    meta = {
        "schema": SCHEMA,
        "cry_version": version,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    (out_dir / "report.json").write_text(
        json.dumps({"meta": meta, "metrics": m, "cases": rows}, indent=2),
        encoding="utf-8",
    )
    lines = [
        "# CRY evaluation report",
        "",
        f"- Version under test: {version}",
        f"- Python: {meta['python']} on {meta['platform']}",
        f"- Run: {meta['created']}",
        "",
        "## Summary",
        "",
        f"PASS {m['pass']} | FAIL {m['fail']} | KNOWN {m['known']} | FIXED {m['fixed']} | total {m['total']}",
        "",
    ]
    for k, label in (
        ("detection_rate", "Detection (cases found)"),
        ("false_alarms", "False alarms on safe code"),
        ("robustness", "Robustness (no crash)"),
    ):
        if k in m:
            lines.append(f"- {label}: {m[k]}")
    lines += ["", "## Cases", "", "| ID | Status | Case | Detail |", "|---|---|---|---|"]
    for r in rows:
        known = f" (known: {r['known']})" if r.get("known") else ""
        safe_title = str(r["title"]).replace("|", "\\|")
        safe_detail = str(r["detail"]).replace("|", "\\|")
        lines.append(f"| {r['id']} | {r['status']} | {safe_title}{known} | {safe_detail} |")
    (out_dir / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def compare(a_path: str, b_path: str) -> int:
    a = json.loads(Path(a_path).read_text(encoding="utf-8"))
    b = json.loads(Path(b_path).read_text(encoding="utf-8"))
    am = {r["id"]: r for r in a["cases"]}
    bm = {r["id"]: r for r in b["cases"]}
    print(f"BEFORE: {a['meta']['cry_version']} ({a['meta']['created']})")
    print(f"AFTER : {b['meta']['cry_version']} ({b['meta']['created']})")
    print()
    for k in ("detection_rate", "false_alarms", "robustness", "pass", "fail", "known", "fixed"):
        print(
            f"  {k:15s} {str(a['metrics'].get(k, '-')):>8s} -> {str(b['metrics'].get(k, '-')):>8s}"
        )
    print()
    regress: list[str] = []
    improved: list[str] = []
    neutral: list[str] = []
    for cid, rb in bm.items():
        ra = am.get(cid)
        if not ra or ra["status"] == rb["status"]:
            continue
        a_status = str(ra["status"])
        b_status = str(rb["status"])
        a_good = a_status in ("PASS", "FIXED")
        b_good = b_status in ("PASS", "FIXED")
        line = f"  {cid:4s} {a_status:5s} -> {b_status:5s} {rb['title']}"
        if not a_good and b_good:
            improved.append(line)
        elif (a_good and not b_good) or (a_status == "KNOWN" and b_status == "FAIL"):
            regress.append(line)
        else:
            neutral.append(line)
    print("Improved:" if improved else "Improved: none")
    if improved:
        print("\n".join(improved))
    if neutral:
        print()
        print("Tag/Classification Changed (non-regression):")
        print("\n".join(neutral))
    print()
    print("REGRESSIONS:" if regress else "Regressions: none")
    if regress:
        print("\n".join(regress))
    return 1 if regress else 0


def main() -> int:
    ap = argparse.ArgumentParser(description="CRY evaluation pack")
    ap.add_argument("--cmd", default=None, help='how to run CRY, default: "<this python> -m cry"')
    ap.add_argument("--out", default="cry_eval_out", help="folder for report.json and report.md")
    ap.add_argument("--only", default=None, help="comma list of groups (B,D,S,R,A,F,L) or case ids")
    ap.add_argument(
        "--real-apps", action="store_true", help="also run cry eval --real-apps (needs network)"
    )
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--keep", action="store_true", help="keep temp folders for debugging")
    ap.add_argument("--list", action="store_true", help="list the cases and exit")
    ap.add_argument(
        "--compare", nargs=2, metavar=("BEFORE", "AFTER"), help="compare two report.json files"
    )
    args = ap.parse_args()

    if args.compare:
        return compare(*args.compare)
    if args.list:
        for c in CASES:
            tag = f"  [known: {c.known}]" if c.known else ""
            print(f"{c.id:4s} {GROUPS[c.group][:28]:28s} {c.title}{tag}")
        return 0

    cmd = (
        shlex.split(args.cmd, posix=(os.name != "nt"))
        if args.cmd
        else [sys.executable, "-m", "cry"]
    )
    h = Harness(cmd, args.timeout, args.keep)
    only = {x.strip() for x in args.only.split(",")} if args.only else None
    try:
        version = cry_version(h)
        print(f"CRY under test: {version}")
        print(f"Running {len(CASES)} cases...\n")
        rows = run_all(h, only, args.real_apps)
        m = metrics(rows)
        write_reports(Path(args.out), rows, m, version)
    finally:
        h.cleanup()

    print("\nSummary")
    print(
        f"  PASS {m['pass']} | FAIL {m['fail']} | KNOWN {m['known']} | FIXED {m['fixed']} | total {m['total']}"
    )
    for k, label in (
        ("detection_rate", "Detection"),
        ("false_alarms", "False alarms on safe code"),
        ("robustness", "Robustness"),
    ):
        if k in m:
            print(f"  {label}: {m[k]}")
    print(f"\nReports written to {Path(args.out).resolve()}")
    if m["fail"]:
        print("\nFAIL means something that should work does not. Details:")
        for r in rows:
            if r["status"] == "FAIL":
                print(f"  {r['id']}: {r['title']} -> {r['detail']}")
    return 1 if m["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
