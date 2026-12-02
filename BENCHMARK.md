# CRY Security Engine Evaluation & Benchmark Report

> Independent ground-truth evaluation and regression testing across pinned real-world application targets and curated synthetic regression test cases.

---

## Real-Application Benchmark: OWASP NodeGoat

Independent ground-truth benchmark and regression snapshot evaluated against the codebase of **OWASP NodeGoat** (pinned commit `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`), tracked in `evals/real_apps/manifest.json` and verifiable via `cry eval --real-apps`.

### Execution Details
- **CRY Version**: `0.5.2.1`
- **Execution Date**: `2026-12-02`
- **Target Repository**: `https://github.com/OWASP/NodeGoat.git`
- **Target Commit**: `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`
- **Scan Command**: `cry eval --real-apps` (or `cry scan targets/nodegoat --no-ai`)
- **Triage Engine**: Deterministic Offline Heuristic Engine

### 0. Version Comparison: v0.4.2 vs v0.5.0

| Benchmark Metric | v0.4.2 | v0.5.0 | Delta / Analysis |
| :--- | :---: | :---: | :--- |
| **Confirmed Ground Truth** | 16 | 16 | Unchanged (pinned commit target) |
| **Known Bugs Found (TP)** | 5 | 5 | **0 regression** (detection parity maintained) |
| **Known Bugs Missed (FN)** | 11 | 11 | Unchanged (detection scope preserved) |
| **Recall (Confirmed Ground Truth)** | **31.25%** | **31.25%** | **0.00% drop** (exact recall maintained) |
| **Regression Snapshot Blockers** | 7 | 7 | **MATCH** (`cry eval --real-apps`) |
| **Regression Snapshot Warnings** | 4 | 4 | **MATCH** (`cry eval --real-apps`) |
| **New False Positives Introduced** | 0 | 0 | **0 new false alarms** |
| **Downgraded Findings in Fixtures/Docs** | 3 | 3 | Identical exclusion behavior |
| **Excluded Files Skipped** | 42 | 42 | 15 vendor, 1 lockfile, 4 docs, 21 test, 1 build config |
| **Finding Fingerprint Stability** | Line-based | Deterministic SHA-256 | Line-shift resilient across Git edits |
| **Baseline Snapshot Support** | None | Supported (`cry baseline`) | Historical debt isolated from active CI gating |
| **Inline Suppression Directives** | None | Supported (`cry-ignore`) | Reason-enforced inline developer suppression |
| **Standard SARIF 2.1.0 Export** | None | Supported (`--format sarif`) | Direct upload to GitHub Code Scanning |
| **Automated Remediation Engine** | None | Supported (`cry fix`) | Context-derived verified fixes only (`Example` snippets skipped); AST/import/`node --check` & scanner re-run rollback |

### 1. Independent Ground-Truth Evaluation
Evaluated against 16 confirmed intentional vulnerabilities documented in NodeGoat's source code and tutorial guides:

| Metric | Value | Details |
| :--- | :---: | :--- |
| **Confirmed Ground Truth** | **16** | Intentional vulnerabilities confirmed in NodeGoat code & tutorials |
| **Known Bugs Found** | **5** | Successfully detected by CRY |
| **Known Bugs Missed** | **11** | Known vulnerabilities outside CRY's current detection scope (listed below) |
| **Recall (Confirmed)** | **31.25%** | $\frac{5}{16} = 31.25\%$ over confirmed items |
| **Other Findings Needing Review** | **0** | Detected findings needing manual review (not counted as false alarms) |
| **Downgraded Findings in Fixtures/Docs** | **3** | Non-blocking findings in `Gruntfile.js`, `commands.js`, `a1.html` |
| **Files Skipped** | **42** | 15 vendor, 1 lockfile, 4 docs, 21 test/fixture, 1 build config |
| **Unconfirmed Items** | **1** | Weak password regex (`CWE-521`, excluded from recall scoring) |

#### Known Bugs Found (5 vulnerabilities)
1. **`artifacts/cert/server.key`** (Lines 1–28): Hardcoded Server SSL Private Key (`CWE-321`)
2. **`app/data/allocations-dao.js`** (Lines 72–80): NoSQL Injection via `$where` Clause (`CWE-943`)
3. **`app/routes/contributions.js`** (Lines 30–35): Server-Side Code Execution via `eval()` on Contributions (`CWE-95`)
4. **`app/routes/research.js`** (Lines 13–18): Server-Side Request Forgery (SSRF) via Dynamic HTTP Client (`CWE-918`)
5. **`app/routes/index.js`** (Lines 70–74): Potential Open Redirect via `/learn` Route (`CWE-601`, reported as Warning)

#### Known Bugs Missed (11 vulnerabilities — Rule & Scope Gaps)
1. **`server.js`** (Lines 7, 112–120): Disabled CSRF Protection (commented-out `csurf` middleware, `CWE-352`)
2. **`server.js`** (Lines 10, 40–75): Disabled Security Headers (commented-out `helmet` and `nosniff`, `CWE-693`)
3. **`server.js`** (Lines 86–110): Insecure Session Cookie Configuration (missing `httpOnly` and `secure` flags, `CWE-1004`)
4. **`server.js`** (Lines 136–144): Template Engine Autoescape Disabled Globally (`swig.setDefaults({ autoescape: false })`, `CWE-79`)
5. **`app/routes/allocations.js`** (Lines 16–22): Insecure Direct Object Reference (IDOR) on Allocations (`CWE-639`)
6. **`app/routes/index.js`** (Lines 56–62): Missing Function Level Access Control on `/benefits` (`CWE-862`)
7. **`app/routes/profile.js`** (Lines 20–30): Context-Mismatched XSS Encoding in Profile Website link (`CWE-79`)
8. **`app/views/memos.html`** (Lines 28–35): Stored XSS via Unescaped Markdown in Memos (`CWE-79`)
9. **`app/data/user-dao.js`** (Lines 20–30): Plaintext Password Storage in Database (`CWE-256`)
10. **`app/routes/profile.js`** (Lines 48–55): Regular Expression Denial of Service (ReDoS) in Profile Routing Number (`CWE-1333`)
11. **`app/routes/session.js`** (Lines 56–62): Log Injection / CRLF Forging via Unescaped User Input (`CWE-117`)

#### Unconfirmed Items (Excluded from Scoring)
1. **`app/routes/session.js`** (Lines 135–145): Weak Account Password Policy (`CWE-521`, borderline length restriction)

---

### 2. Regression Snapshot (Output Invariance Check)
Snapshot verification ensuring CRY's detection footprint does not regress unexpectedly between releases. This is a snapshot test, not ground truth, and makes no recall claim:

| Category | Expected Snapshot | Actual Detected | Status |
| :--- | :---: | :---: | :---: |
| **Confirmed Blockers** | 7 | 7 | **MATCH** |
| **Non-Blocking Warnings** | 4 | 4 | **MATCH** |
| **Regression Diffs** | 0 | 0 | **MATCH** |

### Runner Verification Log
```text
Target: OWASP NodeGoat (pinned commit: c5cb68a7)
Triage Engine: Deterministic Offline Heuristic Engine
Summary: 🚨 DEPLOYMENT BLOCKED: Discovered 7 critical production security blocker(s) and 4 warning(s). [Excluded: 42 files skipped (vendor: 15, lockfile: 1, docs: 4, test_or_fixture: 21, build_config: 1).]
Regression Snapshot: MATCH (0 diffs)
Ground Truth Recall: 31.25% (5 found, 11 missed over 16 confirmed items)
```

---

## Synthetic Regression Suite (13 Curated Samples)

Regression testing across 13 synthetic test cases (`evals/datasets/manifest.json`: 7 vulnerable patterns, 6 safe traps), runnable via `cry eval --no-ai`:

| Suite Version | Total Cases | Found (TP) | Missed (FN) | False Alarms (FP) | True Negatives (TN) | Precision | Recall | F1 Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **v0.4 Synthetic Regression Suite** (`evals/results/v0.4.json`) | 13 | 7 | 0 | 0 | 6 | 100.00% | 100.00% | 100.00% |

### Detection Capabilities
- **Secrets Signatures**: Pattern detection with Shannon-entropy validation across major API credentials (documented in provider docs linked in `.toml` rule files).
- **Web & Framework SAST**: Intra-file Python AST taint propagation (`ast.NodeVisitor`) and JS/TS statement-level pattern matching across string concatenation, template literals, and subscript dictionaries; rules for SQL injection, command injection, dynamic `eval()`, path traversal, SSRF, and NoSQL injection.
- **AI-Application Rules**: Pattern detection of untrusted prompt concatenation (`CWE-1427`), excessive agency in agent tools (`CWE-1426`), unvalidated LLM output to execution sinks (`eval`/`exec`/`subprocess`), RAG file injection, and frontend AI token exposures.
- **Passive Network Footprint**: Zero-packet network footprint discovery (`cry net --footprint .`) normalizing integer dwords, octal, hex, and IPv6-mapped IP formats.
- **Authorized Active Network Probing**: Pre-flight authorization gate (DNS TXT / HTTP well-known token), `--allow-local` isolation, DNS rebinding mitigation, public database/cache exposure alerts, TLS reviews, and append-only local audit logs.
