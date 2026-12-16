# CRY Evaluation Guide

This guide goes with `cry_eval_pack.py`, a black-box evaluation suite of **77 labeled cases** (plus optional `X01` for `cry eval --real-apps`) aligned with CRY **v0.5.2**. Use it to **record your own baseline before each hotfix or release, and compare afterwards what improved and what broke**.

---

## 1. What it is (and is not)

**It is** a black-box check. It builds tiny projects in temporary folders, runs the real `cry` commands on them (`scan`, `scan --full`, `baseline`, `fix`), and compares the JSON reports and exit codes with what each case says should happen.

**It is not** proof of real-world accuracy. For independent accuracy, use the OWASP NodeGoat benchmark (`cry eval --real-apps`), which evaluates against 16 confirmed bugs in NodeGoat (v0.5.2 benchmark: 5 of 16 found, recall 31.25%, snapshot 7 blockers / 4 warnings).

Think of the two as different tools:

| | This pack (`cry_eval_pack.py`) | NodeGoat benchmark (`cry eval --real-apps`) |
|---|---|---|
| Question it answers | "Did anything break? Does each behavior work?" | "How many real bugs does CRY find?" |
| Size | 77 small cases (+ optional `X01`) | 16 confirmed bugs in one real app |
| Speed | about 1 minute | slower (clones NodeGoat if not cached) |
| Good for | before/after checks, hotfix verification | ground-truth recall & regression invariance |

---

## 2. Setup and running

You need Python 3.11+ and CRY available in `.venv` (or installed via `pip install -e .`). From `D:\CRY`:

```powershell
# 1. Inspect the case list without executing scans:
.\.venv\Scripts\python.exe files\cry_eval_pack.py --list

# 2. Record your BEFORE baseline on v0.5.2 (before applying any hotfix):
.\.venv\Scripts\python.exe files\cry_eval_pack.py --out eval_runs\before_v052

# 3. After applying your hotfix/update, record your AFTER run and compare:
.\.venv\Scripts\python.exe files\cry_eval_pack.py --out eval_runs\after_hotfix
.\.venv\Scripts\python.exe files\cry_eval_pack.py --compare eval_runs\before_v052\report.json eval_runs\after_hotfix\report.json
```

Useful options:

| Command | What it does |
|---|---|
| `python files/cry_eval_pack.py --list` | Lists all cases without running them |
| `python files/cry_eval_pack.py --only D,S` | Runs only selected groups (`B,D,S,R,A,F,L`) or case ids such as `R01` |
| `python files/cry_eval_pack.py --real-apps` | Also runs `X01` (`cry eval --real-apps`, needs git/network if uncached) |
| `python files/cry_eval_pack.py --keep` | Keeps the temporary test folders for debugging |
| `python files/cry_eval_pack.py --cmd "C:\tools\cry.exe"` | Tests a standalone built binary instead of `python -m cry` |
| `python files/cry_eval_pack.py --compare before\report.json after\report.json` | Shows metric deltas, improvements, and regressions |

Reports are written to `<--out>/report.json` and `<--out>/report.md`. The script exits `1` if any non-`KNOWN` case fails (`FAIL`), and `1` on `--compare` if any regression occurs. Offline mode (`--no-ai`) is enforced in every scan.

---

## 3. Reading the results

| Status | Meaning |
|---|---|
| **PASS** | Expected to work, and works. |
| **FAIL** | Expected to work, but does not. Read the detail line in `report.md`. |
| **KNOWN** | A documented gap or pre-hotfix bug tagged with `known="..."`. Not counted as `FAIL`. |
| **FIXED** | A `known="..."` item that now passes! Remove its `known=` tag in `cry_eval_pack.py` once verified so future regressions count as `FAIL`. |

Three headline metrics:

- **Detection `x/20`:** how many of the 20 vulnerable `D` cases CRY caught.
- **False alarms `x/16`:** how many of the 16 safe `S` cases CRY wrongly flagged.
- **Robustness `x/9`:** how many edge/corrupt `R` files CRY handled without crashing.

---

## 4. Baseline status & tracked `known=` items (`v0.5.2`)

> **No pre-recorded baseline scores exist yet.** Run `cry_eval_pack.py --out ...` yourself on `v0.5.2` to generate your baseline `report.json` and `report.md` before making hotfix edits.

Items currently marked `known="..."` in `cry_eval_pack.py`:

| Case | Tracked gap / bug | Planned target |
|---|---|---|
| `R01` | Mixed tabs and spaces cause `tokenize.generate_tokens` to raise uncaught `TabError` | `fix in 0.5.2.1` |
| `L01`, `L02` | PHP-only / Java-only project returns plain `SHIP` without a partial-coverage disclosure | `fix in 0.5.3` |
| `L04`, `L05` | `package.json` `lodash` `4.17.15` and `4.17.0` are missed by the current regex under `--full` | `fix in 0.5.3` |
| `L07`, `L08` | `pom.xml` (Maven) and `composer.json` (Composer) manifests are not scanned by `DependencyScanner` | `planned for 0.6.0` |
| `L09`, `L10` | `Dockerfile` EOL runtime detection (`python:2.7`) and Python 2 syntax reporting | `planned for 0.7.0` |
| `S12` | Placeholder strings (`your_api_key_here`, `<YOUR_API_KEY>`, `xxxxxxxxxxxx`) trigger `Hardcoded Password Assignment` warnings | `false alarm, not scheduled` |

*Note on Supply-Chain & Config scanning (`L03`–`L09`):* In CRY, bare `cry scan` runs Secrets + SAST only, while `cry scan --full` (`cry full`) enables Supply-Chain (`DependencyScanner`) and Config (`ConfigAuditScanner`). Cases `L03`–`L09` pass `--full` so those scanners are actually exercised.

---

## 5. The 77 cases

### B: Behavior and exit codes (7)
| ID | Checks | Why it matters |
|---|---|---|
| `B01` | Clean project returns `SHIP`, exit `0` | Happy path for CI |
| `B02` | Blocker returns `DONT_SHIP`, exit `2` | CI blocker failure gate |
| `B03` | Warnings only: `FIX_FIRST`, exit `0` by default | Default gate is `blocker` |
| `B04` | `--fail-on warning` makes warnings exit `1` | Strict warning gate |
| `B05` | `--fail-on never` keeps exit `0` even with a blocker | Report-only mode |
| `B06` | Missing target path returns exit `3` | Tool error exit code |
| `B07` | `--baseline --ci` returns exit `3` (`v0.5.1` guard) | Prevents flag-swallowing |

### D: Detection, should be found (20)
| ID | Checks |
|---|---|
| `D01` | Python SQL built by concatenation into a variable (`execute(q)`) |
| `D02` | Tainted value stored in a dict, then passed to `open()` |
| `D03` | `os.system` command injection (single line) |
| `D04` | `subprocess.run(..., shell=True)` split across continuation lines (`0.5.2` logical lines) |
| `D05`–`D09` | `yaml.load`: missing loader, `Loader=yaml.Loader`, positional `yaml.FullLoader`, multi-line `yaml.load`, and `from yaml import load` |
| `D10` | Python 2 file still reports command injection via regex fallback |
| `D11` | JavaScript SQL via template literal with `req.query` |
| `D12` | JavaScript SSRF with `axios.get(req.query.url)` |
| `D13` | NoSQL `$where` with a template literal |
| `D14` | NoSQL operator injection from `req.body` (warning level) |
| `D15` | JavaScript `eval` on `req.body` |
| `D16` | `verify=False` (TLS verification disabled) |
| `D17` | Flask `app.run(debug=True)` |
| `D18` | Hardcoded AWS access key fixture |
| `D19` | Committed private key file (`server.key`) |
| `D20` | Flask `render_template_string` SSTI |

### S: Safe code, must NOT be flagged (16)
| ID | Checks |
|---|---|
| `S01`–`S03` | Parameterized SQL, `int()` cast sanitizer, constant query literal |
| `S04` | `os.path.basename` sanitizer before `open()` |
| `S05` | `subprocess.run` with list of args (`shell=False`) |
| `S06`–`S08` | `yaml.safe_load`, `Loader=yaml.SafeLoader`, positional `yaml.SafeLoader` |
| `S09`, `S10` | JavaScript `parseInt` on separate line and same line |
| `S11` | NoSQL query with `String()` casts |
| `S12` | Placeholder keys (`your_api_key_here`, `<YOUR_API_KEY>`, `xxxx` — known false positive) |
| `S13` | `eval` inside `node_modules` (excluded vendor code) |
| `S14` | Fake password inside `tests/test_auth.py` is not a blocker |
| `S15` | Multi-line `yaml.load` with `yaml.SafeLoader` and `Loader=yaml.CSafeLoader` |
| `S16` | Non-YAML `load()` calls (`json.load` / `from json import load`) |

### R: Robustness, must not crash (9)
| ID | Checks |
|---|---|
| `R01` | Mixed tabs and spaces (`TabError` in `v0.5.2` — known hotfix target) |
| `R02` | Unbalanced brackets (`tokenize.TokenError`) |
| `R03` | Python 2 syntax (`backticks`, `0777`, `print "..."`) |
| `R04` | NUL byte (`\x00`) inside a Python file |
| `R05` | Latin-1 encoded file containing an AWS key fixture |
| `R06` | Empty `.py` file |
| `R07` | ~1 MB single line |
| `R08` | Binary bytes saved with `.py` extension |
| `R09` | UTF-8 BOM and CRLF line endings |

### A: Adoption features (8)
| ID | Checks |
|---|---|
| `A01` | Fingerprints survive adding lines above a finding |
| `A02` | `cry baseline create .` + `--use-baseline` returns `SHIP`, exit `0` |
| `A03` | New blocker after baselining still fails with exit `2` |
| `A04` | `cry-ignore` without a `reason:` does not suppress |
| `A05` | `cry-ignore` with a `reason:` suppresses the finding |
| `A06` | SARIF 2.1.0 output contains `cry/v1` and omits `primaryLocationLineHash` |
| `A07` | `cry baseline prune` removes stale entries without absorbing new issues |
| `A08` | `cry baseline update` re-snapshots active findings |

### F: `cry fix` (7)
| ID | Checks |
|---|---|
| `F01` | Example-only fixes (`os.system`) are never written even with `--yes` |
| `F02` | `yaml.load(s, Loader=yaml.Loader)` rewrites to `yaml.safe_load(s)` and parses cleanly |
| `F03` | `cry fix --dry-run` changes nothing on disk |
| `F04` | `verify=False` flips to `verify=True` and parses cleanly |
| `F05` | `cry fix --list-supported` outputs `VERIFIED_FIX_SPECS` coverage |
| `F06` | Positional `yaml.FullLoader` & multi-line `yaml.load` rewrite cleanly and re-scan clean |
| `F07` | Nested calls, extra args, unknown loader variables, and bare `load()` are refused even with `--yes` |

### L: Legacy and coverage (10)
| ID | Checks |
|---|---|
| `L01`, `L02` | PHP-only and Java-only projects must not return plain `SHIP` (`known`) |
| `L03` | `cry scan --full` flags `requirements.txt` with `requests==2.5.0` |
| `L04`–`L06` | `cry scan --full` on `package.json`: `lodash 4.17.15` & `4.17.0` (`known`); patched `4.17.21` not flagged |
| `L07`, `L08` | `cry scan --full` on `pom.xml` and `composer.json` (`known`) |
| `L09` | `cry scan --full` on `Dockerfile` `python:2.7` EOL detection (`known`) |
| `L10` | Python 2 code labeled as Python 2 (`known`) |

### X: Real-app benchmark (optional, with `--real-apps`)
| ID | Checks |
|---|---|
| `X01` | `cry eval --real-apps` snapshot intact (`7` blockers / `4` warnings) and recall `>= 31.25%` |

---

## 6. Workflow & caveats

1. **Do not loosen cases to make them pass.** Only update a case if CRY's intended contract genuinely differs, and note why in `why=`.
2. **`--compare` semantics:** `KNOWN -> FIXED` or `FAIL -> PASS` is reported under `Improved:`. `FIXED -> PASS` (after removing a `known=` tag) is treated as a neutral tag change, not a regression. `PASS -> FAIL`, `FIXED -> FAIL`, or `KNOWN -> FAIL` fails `--compare` with exit code `1`.
3. **Live GitHub integration is outside this pack.** Action runs, Code Scanning SARIF upload, sticky PR comments, and fork-PR fallbacks must be verified manually with [docs/GITHUB_SETUP.md](../docs/GITHUB_SETUP.md).
