# CRY Security Platform — Full Project Knowledge Report

**CRY Security Platform (`v0.5.2.1` Baseline + Working-Tree Updates as of 2026-12-16)** — Comprehensive Technical Architecture, Working Mechanics, Complete Rules Catalog, Verified Test Matrix, and Glossary.

> [!NOTE]
> **Repository State Notice (Committed Baseline vs. Uncommitted Working Tree)**  
> HEAD on branch `main` is `92d15ca` (`v0.5.2.1` release series). Live metrics and rules documented in this report reflect the full current workspace state on disk (`pytest`: **274 passed**, `ruff check`: **0 issues**, `mypy`: **0 errors across 80 source files**), which includes post-tag uncommitted enhancements in progress, documented under `[Unreleased]` in [CHANGELOG.md](../CHANGELOG.md): `--format` invalid-value exit code `3`, `manifest` exclusion stats category, extended secret placeholder filters, `detect_unscanned_languages()` partial coverage disclosure (`VerdictReport.coverage`), `CRY-LEGACY-PY2` legacy Python 2 detection, `VulnEntry`-cited Maven (`log4j-core`, `spring-webmvc`) & Composer (`phpmailer/phpmailer`) SCA parsers with fixed `lodash` ranges, `EOL_BASE_IMAGES` Dockerfile checks (`CWE-1104`), **and two breaking/stability changes added 2026-12-16**:
> 1. **Default `cry scan` now runs SCA + Config & Git Audit** (previously `--full`-only) — see §3.2. `--legacy-default` restores the pre-0.5.3 Secrets+SAST-only default (temporary, removed in `v0.6.0`); findings newly surfaced in default mode are title-prefixed `[New in v0.5.3]` for one release cycle.
> 2. **Fixed a pre-existing Windows legacy-console crash** (`cry/cli.py`): `UnicodeEncodeError` on `cp1252`-incapable emoji in terminal output could crash the process *before* `-o` report export ran, silently losing report files on some Windows terminals. `_make_stdio_encoding_safe()` now reconfigures `sys.stdout`/`sys.stderr` with `errors="replace"` at startup.

| Telemetry Metric | Verified Value (2026-12-16) | Source / Command |
| --- | --- | --- |
| Package Version | `0.5.2.1` (Apache-2.0, Python >=3.11) | `pyproject.toml`, `cry/__init__.py` |
| Core Package Footprint | `51` Python modules + `2` TOML catalogs (`53` files) | `cry/` directory tree |
| Runtime Dependencies | `6` core packages (`pydantic`, `typer`, `rich`, `openai`, `python-dotenv`, `httpx`) | `pyproject.toml` |
| Secret Detectors | `36` total (`18` built-in regex + `17` catalog + `1` Shannon entropy fallback >=3.8) | `secrets.py`, `secrets.toml` |
| SAST Detectors | `34` total (`15` built-in rules + `1` Py2 detector + `18` catalog rules) | `sast.py`, `sast.toml` |
| Declarative Catalog Total | `35` active rules (`cry rules --count`) | `RuleManager` (`sast.toml` + `secrets.toml`) |
| SCA Manifest Parsers & CVEs | `4` manifest parsers (`14` package advisories + lifecycle/wildcard/HTTP checks) | `cry/scanners/dependencies.py` |
| Verified Remediation Fixers | `8` deterministic context-derived specs (`6` rule IDs) | `cry/remediation.py` (`VERIFIED_FIX_SPECS`) |
| Automated Test Suite | `274` passed across `28` test modules (`15.37s`) | `.venv/Scripts/python.exe -m pytest -q` |
| Static Type & Lint Checks | `ruff check` passed; `mypy` 0 issues in `80` files (`cry` + `tests`) | `ruff check`, `mypy cry tests` |
| Default `cry scan` Scope | Secrets + SAST + SCA + Config & Git (since `v0.5.3`); `--legacy-default` → Secrets + SAST only; `--full` adds Network/SSRF | `cry/commands/scan.py` (`run_sca_and_config`, `legacy_default`) |
| Synthetic Eval (Offline) | `13` cases: `7` TP, `6` TN, `0` FP, `0` FN (`100.00%` F1, `0.00s`) | `cry eval --no-ai` |
| OWASP NodeGoat Eval (Offline) | Snapshot `MATCH` (`7` blockers, `4` warnings); Confirmed Recall `31.25%` (`5/16`); `43 files skipped (vendor: 15, lockfile: 1, docs: 4, manifest: 1, test_or_fixture: 21, build_config: 1)` | `cry eval --real-apps` |

---

## 1. Executive Summary & Design Philosophy

CRY ("Know if you're safe to ship") is an open-source application and network security testing and triage platform built specifically for indie developers, solo founders, and agile engineering teams. Rather than wrapping heavy external binaries or flooding developers with untriaged warnings, CRY combines native multi-engine static analysis, intra-file dataflow taint tracking, declarative TOML/YAML/JSON rules, passive/authorized network footprint auditing, and BYOM (Bring Your Own Model) AI triage into one deterministic CLI binary.

- **Zero External Scanner Binaries:** Secrets, SAST, Python AST / JS statement taint, SCA manifest checks, configuration auditing, and passive network footprint discovery execute natively in Python without spawning Semgrep, Gitleaks, Trivy, or Nmap.
- **Offline-First Determinism with Optional BYOM AI Enrichment:** All scanners, SHA-256 fingerprints, inline suppressions, baseline snapshots, and heuristic verdicts operate with zero outbound LLM traffic (`--no-ai`). AI triage enriches context without silently deleting suppressed, baselined, or false-positive findings.
- **Fail-Safe Error Isolation & Graceful Degradation:** Tokenizer/AST parse errors in malformed or legacy Python files degrade cleanly to per-line matching (`notes[]`); per-file exceptions inside any scanner are caught via `ContextVar` scopes (`file_errors[]`) so one corrupt file never aborts a repo scan; unhandled CLI exceptions exit `3` at the top-level `CryGroup` boundary.
- **Safety Gates Before Side Effects:** `cry fix` only writes deterministic context-derived verified fixes (`fix_kind='verified'`) and automatically rolls back on AST scope errors, missing non-stdlib imports, `node --check` failures, or scanner regressions. `cry net` dispatches zero packets by default and gates active probes behind ownership proof-of-control, unconditional cloud metadata blocks (`IMDS`), `--allow-local`, and pre-connect DNS rebinding verification.
- **Reproducible Supply-Chain & CI Hardening:** CI workflows SHA-pin third-party actions (`40`-char hex), build matrices exact-pin `21` runtime deps (`requirements-build.txt`) + `pyinstaller==6.22.3` with `.sha256` digests, `action.yml` isolates secrets to `CRY_LLM_API_KEY`, and `Dockerfile` pins a multi-arch `@sha256` base running as non-root `USER cry` (`UID 10001`).

---

## 2. System Design & Component Architecture

CRY is organized into seven cleanly decoupled architectural layers: (1) CLI & Error Boundary, (2) Scope & Delta Discovery, (3) Multi-Engine Scanners + Rules + Remediation Specs, (4) Identity & Governance, (5) Context Graph & Resilient AI/Offline Triage, (6) Network Active-Probing Gateways, and (7) Multi-Format Reporters.

![Figure 1 — CRY High-Level Layered System Architecture](diagrams/01-system-architecture.svg)
*Figure 1 — CRY High-Level Layered System Architecture*

### 2.1 Core Module Directory Map (51 Python Modules + 2 Rule Catalogs)

| Package / Subsystem | Modules | Core Classes & Functions | Architectural Role |
| --- | --- | --- | --- |
| Entrypoint & CLI | `cry/__init__.py`, `cry/__main__.py`, `cry/cli.py` | `CryGroup(TyperGroup)`, `app`, `rules_app`, `_is_debug_enabled()` | Top-level Typer CLI routing `13` commands/groups; catches unhandled internal crashes with Exit `3` (hiding traceback unless `--debug`/`CRY_DEBUG=1`). |
| CLI Command Handlers | `cry/commands/`: `scan.py`, `net.py`, `fix.py`, `baseline.py`, `pr_comment.py`, `rules.py`, `eval.py`, `check.py`, `menu.py` | `ExitCode`, `run_scan`, `run_net`, `run_fix`, `run_pr_comment`, `run_eval`, `run_check`, `run_interactive_menu` | Orchestrates user workflows, argument validation, CI flags, interactive menus, and `.env` setup wizard. |
| Models & Config | `cry/models.py`, `cry/config.py` | `Finding`, `TriagedFinding`, `VerdictReport`, `TokenUsage`, `FailoverEvent`, `Settings` (`settings`) | Canonical Pydantic v2 schemas shared across scanners, triage, exporters, and benchmarks; loads `.env` and enforces local endpoint rules. |
| Scope & Delta Filtering | `cry/exclusions.py`, `cry/git_diff.py` | `GitIgnoreMatcher`, `ExclusionStats`, `should_skip_path()`, `is_dependency_manifest_file()`, `get_changed_files_relative_to_ref()` | Filters caches, vendor dirs, lockfiles, manifests, minified bundles (`64 KB` line heuristics), `.cryignore`, `.gitignore`, and Git diffs. |
| Identity & Suppression | `cry/fingerprints.py`, `cry/suppressions.py`, `cry/baseline.py` | `assign_fingerprints()`, `compute_finding_fingerprint()`, `apply_inline_suppressions()`, `create_baseline()`, `prune_baseline()` | Line-shift-tolerant SHA-256 finding fingerprints, mandatory-reason `cry-ignore` directives, and `.cry-baseline.json` legacy debt isolation. |
| Static Scanners | `cry/scanners/`: `base.py`, `secrets.py`, `sast.py`, `taint.py`, `dependencies.py`, `config_audit.py` | `BaseScanner`, `file_error_scope`, `SecretsScanner`, `SASTScanner`, `PythonTaintVisitor`, `DependencyScanner`, `ConfigAuditScanner` | Native regex, entropy, Python `tokenize` logical statements, Python AST / JS statement taint, 4-manifest SCA, and Git/Docker hygiene. |
| Network & Anti-SSRF | `cry/network_ip.py`, `cry/network_auth.py`, `cry/scanners/`: `network.py`, `network_footprint.py`, `network_probe.py`, `network_tls.py`, `network_http.py` | `normalize_ip_address()`, `detect_ip_obfuscation()`, `verify_target_control()`, `check_target_permission()`, `verify_ip_before_connect()` | Passive project footprint discovery, IP obfuscation decoding, DoH/HTTP target authorization, audit logging, and DNS-rebinding-safe probes. |
| Declarative Rules | `cry/rules/`: `models.py`, `parser.py`, `manager.py`, `catalog/sast.toml`, `catalog/secrets.toml` | `RuleDefinition`, `RuleManager`, `parse_rule_file()`, `_parse_simple_yaml()` | Loads `35` embedded rules plus `.cryrules.{toml,yaml,yml,json}` workspace rules; validates regex compilation and positive/negative fixtures. |
| AI Triage Layer | `cry/triage/`: `engine.py`, `context_graph.py`, `client.py`, `prompts.py` | `TriageEngine`, `ContextGraph`, `build_context_graph()`, `LLMClient`, `PrivacyGuardBlockedError` | Smart Hybrid Routing, structural AST/route/taint enrichment, batching (`4`), model/provider failover circuit breaker, Privacy Guard, and offline heuristics. |
| Verified Remediation | `cry/remediation.py` | `VERIFIED_FIX_SPECS`, `derive_verified_fix()`, `prepare_and_validate_python_patch()`, `validate_patched_file_syntax()` | AST/token deterministic patch builders (`8` specs), Python undefined-name/stdlib import checks, `node --check`, and re-scan rollback support. |
| Reporters | `cry/reporters/`: `terminal.py`, `json_reporter.py`, `markdown.py`, `sarif.py` | `print_verdict_report()`, `export_json_report()`, `export_markdown_report()`, `generate_sarif_dict()`, `_mask_snippet_secrets()` | 80-col safe Rich terminal UI, full Pydantic JSON, Markdown audits, and OASIS SARIF 2.1.0 with `fileErrors` & snippet masking. |
| Evaluations | `cry/evals/benchmark.py`, `evals/runner.py`, `evals/schema.py`, `evals/real_apps/runner.py` | `run_model_benchmark()`, `run_multi_model_benchmark()`, `ModelComparisonLeaderboard`, `evaluate_real_app()` | 13-case synthetic precision/recall harness, multi-model BYOM comparison leaderboard, and pinned OWASP NodeGoat regression harness. |

### 2.2 Canonical Domain Schemas (`cry/models.py`)

| Model / Enum | Key Fields / Values | Design Invariant & Purpose |
| --- | --- | --- |
| `Severity` (`StrEnum`) | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` | Raw scanner severity assigned by detection rules or path downgrade rules. |
| `Category` (`StrEnum`) | `SECRET_EXPOSURE`, `INJECTION`, `AUTHENTICATION`, `AUTHORIZATION`, `INSECURE_DEPENDENCY`, `MISCONFIGURATION`, `INFORMATION_DISCLOSURE`, `OTHER` | Normalized risk taxonomy mapped across SARIF, Markdown, and Triage prompts. |
| `Verdict` (`StrEnum`) | `SHIP`, `FIX_FIRST`, `DONT_SHIP` | Top-level release gate mapped deterministically to exit codes `0`/`1`/`2`. |
| `TriageStatus` (`StrEnum`) | `CONFIRMED_BLOCKER`, `WARNING`, `LIKELY_FALSE_POSITIVE`, `NEEDS_MANUAL_REVIEW` | Triage disposition; items marked `LIKELY_FALSE_POSITIVE` remain preserved transparently. |
| `Finding` | `id`, `tool`, `rule_id`, `fingerprint`, `occurrence`, `category`, `severity`, `file_path`, `line_start/end`, `code_snippet`, `cwe_id`, `suggested_fix`, `fix_kind` (`verified`/`example`), `confidence`, `taint_source/sink`, `is_suppressed`, `is_baselined` | `model_post_init` backfills `rule_id` and SHA-256 `fingerprint` if omitted. |
| `TriagedFinding` | `finding`, `status`, `confidence`, `exploitability_reasoning`, `plain_english_explanation`, `fix_recommendation`, `suggested_replacement_code`, `replacement_kind` (`verified`/`ai`/`example`), `triaged_by_model` | Never mutates or drops raw `Finding`; proxies `fingerprint`, `rule_id`, suppression properties. |
| `VerdictReport` | `verdict`, `summary`, `target`, `scanned_at`, `total_raw_findings`, `blockers`, `warnings`, `likely_false_positives`, `suppressed`, `baselined`, `suppressed_count`, `baselined_count`, `token_usage`, `model_used`, `model_switches`, `failover_events`, `skipped_files_count/summary`, `file_errors`, `file_errors_count`, `coverage` | Single canonical payload consumed identically by Terminal, JSON, Markdown, SARIF, and `cry pr-comment`. |

---

## 3. Detailed System Working & Data Flows

### 3.1 CLI Interface, Subcommands & Exit Code Contract

Running `cry` (or `python -m cry` via `cry/__main__.py`) invokes `CryGroup.main()` in `cry/cli.py`. `CryGroup` intercepts any unhandled non-Typer `Exception`, logs diagnostics, prints `CRY hit an internal error; run with --debug for details` to stderr, withholds full stack traces unless `--debug` or `CRY_DEBUG=1` is set, and exits with code `3`.

| Exit Code | Constant / Verdict | Exact Condition |
| --- | --- | --- |
| `0` | `ExitCode.SHIP` (`Verdict.SHIP`) | Clean scan, `FIX_FIRST` under default `--fail-on blocker`, or any result under `--fail-on never`. |
| `1` | `ExitCode.FIX_FIRST` (`Verdict.FIX_FIRST`) | Reserved **strictly** for non-blocking warnings when `--fail-on warning` is active. |
| `2` | `ExitCode.DONT_SHIP` (`Verdict.DONT_SHIP`) | One or more confirmed production blockers when `--fail-on` is `blocker` or `warning`. |
| `3` | `ExitCode.ERROR` | Invalid `--format` / `--fail-on` / `--baseline` usage, missing target path, missing Git CLI for remote URL, or unhandled internal error in `CryGroup`. |

| CLI Command | Default Behavior / Key Options | Primary Output / Action |
| --- | --- | --- |
| `cry` (no args) | Interactive 11-item Rich menu (`run_interactive_menu`) | Guided scans, network audits, benchmarks, rules, configure, fix, baseline. |
| `cry scan [TARGET...]` | `--full/-f`, `--legacy-default` (temporary, removed `v0.6.0`), `--no-ai`, `--json/-o`, `--markdown/-m`, `--sarif`, `--format`, `--fail-on`, `--baseline/-b`, `--use-baseline`, `--changed-only`, `--include-vendor`, `--include-tests-and-docs`, `--all/-a`, `--ci`, `--show-suppressed`, `--debug` | Default (since `v0.5.3`): `secrets` + `sast` + `dependencies` + `config_audit`. Multi-engine scan on files, dir, public Git URL (shallow `--depth 1` clone), or `'full'`. `--legacy-default` restricts back to `secrets` + `sast` only. |
| `cry full` | Same flags as `cry scan`; sets `full=True` on `.` | Runs all 5 static/footprint engines (`secrets`, `sast`, `dependencies`, `config_audit`, `network_footprint`). |
| `cry net [TARGET]` | `--footprint/-f` (default for `.`), `--authorize`, `--deep`, `--ports/-p`, `--allow-local`, `--yes/-y`, `-m` | Passive IP/URL footprint (`0` packets) or authorized active port/TLS/HTTP/WAF probe. |
| `cry fix [TARGET]` | `--report/-r`, `--dry-run`, `--yes/-y`, `--include-tests`, `--list-supported`, `--debug` | Previews diffs and applies only verified fixes with AST/syntax validation & rollback. |
| `cry baseline {create,update,prune}` | `--output/-o`, `--baseline/-b`, `--include-vendor`, `--include-tests-and-docs` | Creates `.cry-baseline.json`, refreshes snapshot with warning, or prunes stale hashes without absorbing new findings. |
| `cry pr-comment` | `--report/-r`, `--pr`, `--repo`, `--token` | Posts/updates sticky `<!-- cry-pr-comment-marker -->` comment with masked snippets or writes `$GITHUB_STEP_SUMMARY`. |
| `cry rules [list\|test]` | `--category/-c`, `--count` (`list`); `test` runs sample validation | Lists the `35` embedded rules + workspace `.cryrules.*` or validates pattern positive/negative fixtures. |
| `cry eval` | `--model`, `--base-url`, `--api-key`, `--no-ai`, `--compare`, `--real-apps`, `-m` | Runs 13-case synthetic benchmark, multi-model leaderboard, or offline OWASP NodeGoat regression. |
| `cry check` / `configure` / `guide` / `version` | Interactive `.env` wizard; `check` probes `/models` (3s timeout) | Validates LLM provider connectivity, Privacy Guard status, and engine readiness. |

#### Common CLI Operator Workflows

```bash
# 1. Offline deterministic CI gate with SARIF 2.1.0 + JSON exports (strict warning failure)
cry scan . --no-ai --ci --fail-on warning --format sarif -o cry-results.sarif
cry scan . --no-ai --changed-only origin/main --use-baseline -o cry-report.json

# 2. Passive zero-packet network audit vs. verified proof-of-control active TLS/HTTP probe
cry net .
cry net https://staging.example.com --authorize
cry net https://staging.example.com --deep -m net-audit.md

# 3. Safe AST/syntax-validated remediation preview & application
cry fix . --list-supported
cry fix . --dry-run --report cry-report.json

# 4. Offline evaluation suites
cry eval --no-ai
cry eval --real-apps
```

### 3.2 End-to-End `cry scan` Pipeline, Exclusions & Partial Coverage

![Figure 2 — End-to-End cry scan Pipeline & Deterministic CI Exit Gate](diagrams/02-scan-dataflow.svg)
*Figure 2 — End-to-End cry scan Pipeline & Deterministic CI Exit Gate*

`run_scan()` in `cry/commands/scan.py` first validates `--fail-on`, `--baseline`, and `--format` (rejecting unknown formats like `nonsense` or `sarifx` immediately with exit code `3` before scanning or writing output). It routes target inputs across five handlers: multi-file lists (such as `pre-commit` staged files), remote Git URLs (shallow `git clone --depth 1` into a temporary sandbox directory), HTTP website URLs (rejected with exit code `3` instructing static/network modes), `--changed-only [ref]` deltas (`cry/git_diff.py`), single files (`_scan_single_target_file` with `all_manifests=True`), and directory scans (`_execute_scan`).

- **Centralized Exclusions (`cry/exclusions.py`):** `ALWAYS_SKIP_DIRS` (`.git`, `.venv`, `venv`, `env`, `__pycache__`, `.pytest_cache`, `.ruff_cache`, `.mypy_cache`, `.tox`, `.egg-info`) and files larger than `CRY_MAX_FILE_SIZE_MB` (`5` MB) are always skipped. `.cryignore` rules load hierarchically from Git root down and remain enforced even under `--include-vendor`. Otherwise, `should_skip_path()` skips `DEFAULT_EXCLUDED_DIRS` (`node_modules`, `vendor`, `dist`, `build`, `.next`, `.nuxt`, `coverage`), `LOCKFILE_NAMES`, `.gitignore` patterns, and minified/bundled files (`is_minified_or_bundled()` inspecting suffixes plus first `64 KB` line heuristics: max line `>1000`, single-line `>500`, avg non-empty line `>200`, or `sourceMappingURL` with max line `>300`).
- **Manifest Classification Fix:** `is_dependency_manifest_file()` explicitly separates `DEPENDENCY_MANIFEST_EXACT_NAMES` (`pipfile`, `pyproject.toml`, `setup.cfg`, `package.json`, `pom.xml`, `composer.json`, `gemfile`, `go.mod`, lockfiles, and `requirements*`/`constraints*.txt`) from documentation files so manifests are recorded as `manifest` skips in `secrets.py`/`sast.py` instead of miscounting `requirements.txt` under `docs`.
- **Partial Coverage Disclosure (`detect_unscanned_languages()`):** When a directory contains zero scannable Python/JS/TS/Vue files (`SCANNABLE_EXTENSIONS`), `cry/scanners/sast.py` detects unsupported source languages (`UNSUPPORTED_SOURCE_LANGUAGES`: `C`, `C++`, `C#`, `Go`, `Java`, `Kotlin`, `PHP`, `Ruby`, `Rust`, `Scala`, `Swift`) outside excluded folders and populates `VerdictReport.coverage = {'partial': True, 'unscanned_languages': [...]}` so CRY never silently implies full coverage on a PHP or Java repository.
- **Deterministic Fingerprints, Suppressions & Baselines:** Before triage, `assign_fingerprints()` groups matches by `(normalized_rel_path, rule_id, normalized_snippet)` sorted by line to assign 0-based `occurrence` ordinals and SHA-256 digests (`cry/fingerprints.py`). Next, `apply_inline_suppressions()` inspects line `N` and `N-1` for `cry-ignore: <rule-id> reason: <text>` (rejecting directives missing a non-empty reason with a visible warning). Finally, `.cry-baseline.json` (`--use-baseline` / `--baseline`) filters known fingerprints into `report.baselined` and warns on stale baseline entries (`baseline_fps - seen_fps`).
- **Per-File Error Isolation (`cry/scanners/base.py`):** Directory scans execute inside `file_error_scope(file_errors, scan_dir)` and per-file parsers wrap `_inner` functions with `record_file_error()`, formatting `<ExceptionType>` failures as `could not analyze <rel_path>: <ExceptionType>`. Errors propagate consistently to JSON (`file_errors`, `file_errors_count`), Terminal (`Status:`/`Verdict:` + `Analysis Errors`), Markdown (`Files That Could Not Be Analyzed`), and SARIF (`runs[0].properties.fileErrors`).
- **Default Scan Scope Widened (`v0.5.3`):** `_execute_scan()` computes `run_sca_and_config = is_full_scan or not legacy_default`, so plain `cry scan` now runs `scan_dependencies()` and `scan_configurations()` in addition to Secrets+SAST — previously these two engines ran only under `--full`. Network/SSRF (`scan_network_code_patterns()`) remains strictly `--full`-only (slowest engine, highest false-positive rate). When SCA/config findings appear via the new default path (not via `--full`), `_mark_new_in_v053()` prefixes their titles with `[New in v0.5.3] ` for one release cycle so existing users notice the change. `--legacy-default` restores the pre-0.5.3 default (Secrets+SAST only); it is a temporary migration flag removed in `v0.6.0`. The startup banner prints one of three distinct `Engines:` lines depending on mode.
- **Legacy Windows Console Safety (`cry/cli.py`):** `_make_stdio_encoding_safe()` reconfigures `sys.stdout`/`sys.stderr` with `errors="replace"` at CLI startup so a `cp1252`-incapable character in terminal output (e.g. `🚨` in the verdict panel) degrades to `?` instead of raising `UnicodeEncodeError`, which previously could crash the process mid-print — before `-o` JSON/Markdown/SARIF export ran — silently losing the report file on affected Windows terminals.

### 3.3 SAST Dual-Pass Logical Lines, Tokenizer Recovery & Taint Engine

![Figure 3 — SAST Two-Pass Logical-Line Engine, Tokenizer Recovery & Taint Gates](diagrams/03-sast-taint-recovery.svg)
*Figure 3 — SAST Two-Pass Logical-Line Engine, Tokenizer Recovery & Taint Gates*

- **Preprocessing:** For Python files, `_extract_non_code_lines()` walks `ast.parse` to ignore docstrings and multi-line string constants, `_extract_python_yaml_context()` collects `yaml` module aliases, `from yaml import load` bindings, and `SafeLoader`/`CSafeLoader` imports, and `_detect_python2_syntax()` flags bare Python 2 `print x`, `exec x`, or `except X, e:` constructs as `CRY-LEGACY-PY2` (`INFO`).
- **Logical-Line Assembly & Crash Fallback:** `_build_python_logical_statements()` rejects NUL bytes (`ValueError`) and uses `tokenize.generate_tokens` + `_join_python_tokens` (handling Python `>=3.12` `FSTRING_START`/`MIDDLE`/`END` spacing) to join expressions across `()`, `[]`, `{}`, and `\` continuations into `_LogicalStatement` objects. If `tokenize` raises `TokenError`, `TabError` (Python `>=3.12` mixed tabs/spaces), `IndentationError`, `SyntaxError`, `ValueError`, `UnicodeError`, or any `Exception`, `_logical_line_fallback()` logs a warning, appends to `notes[]`, and degrades safely to Pass 1 per-line evaluation without losing regex findings.
- **Pass 1 + Pass 2 + Semantic Gates:** Pass 1 evaluates physical code lines (preserving exact legacy snippets/fingerprints and deferring incomplete lines within multi-line spans for YAML rules). Pass 2 evaluates multi-line `_LogicalStatement` strings while checking `seen_rule_locs` / `matched_lines_by_rule` to avoid duplicate reports. Candidate matches then pass AST YAML loader inspection (`_is_unsafe_python_deser_statement`) and taint gating (`PythonTaintVisitor` for `.py`, `_analyze_taint_in_javascript_impl()` statement splitting on `;` for JS/TS) before `remediation.derive_verified_fix()` classifies `fix_kind`.

### 3.4 Network Footprint Discovery, Anti-SSRF & Active Probing

![Figure 4 — Network Intelligence: Passive Footprint & Anti-SSRF Authorization Gates](diagrams/04-network-anti-ssrf.svg)
*Figure 4 — Network Intelligence: Passive Footprint & Anti-SSRF Authorization Gates*

- **Passive Default (`cry net .` / `--footprint`):** Dispatches zero network packets; scans files via `audit_project_network(passive=True)` and decodes obfuscated IPs (`cry/network_ip.py`: 32-bit dword decimal, `0x` hex, dotted mixed octal/hex, BSD 2-/3-part shorthand, and `::ffff:` IPv6-mapped IPv4).
- **Ownership Verification (`--authorize`):** Issues `cry-verify-<24-hex>` tokens persisted in `$CRY_HOME/authorizations.json` (`~/.cry` or `.cry/` fallback) and validates ownership via DNS TXT (`_cry-challenge.<host>` using `CRY_DOH_RESOLVER`, default Cloudflare DoH JSON API) or HTTP `GET /.well-known/cry-challenge.txt`.
- **Mandatory Pre-Connect Safety Gates (`cry/network_auth.py` & `network_probe.py`):** `check_target_permission()` enforces an **unconditional hard block** on cloud metadata IPs (`169.254.169.254`, `169.254.169.253`, `fd00:ec2::254` even when `--allow-local` is set), blocks internal/RFC-1918 targets unless `--allow-local` is supplied, and blocks public hosts lacking verification. Prior to sockets, `verify_ip_before_connect()` re-resolves non-IP hostnames and aborts with `DNSRebindingError` if the DNS answer shifts into internal or IMDS space.
- **Pinned Probing & Audit Trail:** TCP probes (`15` default / `26` deep / max `100` custom ports) run against the verified IP, flag exposed databases (`10` `DATABASE_CACHE_PORTS`), skip TLS/HTTP cleanly when web ports are offline, validate TLS certificates + weak ciphers + legacy `TLSv1.0/1.1`, grade `6` HTTP security headers (`A+`–`F`), fingerprint `11` CDN/WAF signatures (`network_http.py`), and append JSONL audit records to `$CRY_HOME/audit.log`.

### 3.5 AI Triage Engine, Multi-Model Failover & Privacy Guard

![Figure 5 — AI Triage: Smart Hybrid Routing, Failover & Privacy Guard](diagrams/05-triage-failover-privacy.svg)
*Figure 5 — AI Triage: Smart Hybrid Routing, Failover & Privacy Guard*

- **Smart Hybrid Routing (`cry/triage/engine.py`):** Before invoking an LLM, secret findings, test/doc/build-scoped findings, confirmed literal constants (`taint_analysis.is_literal_constant`), and medium `CWE-943` operator-injection alerts are resolved deterministically at zero token cost. Remaining production findings are enriched via `build_context_graph()` (enclosing function, decorators/Express routes, `8` security library imports, taint dataflow chain, and `+/-6` context lines) and sent in batches of `4`.
- **Resilient Client & JSON Recovery (`cry/triage/client.py`):** Maintains `candidate_queue = [primary_model] + FALLBACK_MODELS` over HTTP `/chat/completions`, salvaging Groq HTTP `400/422` `json_validate_failed` outputs (`_clean_and_parse_json()` fixes Markdown fences, trailing commas, and truncated braces), dropping `404` models, applying bounded backoff on `429`/`5xx`, and activating a per-client `_secondary_active` circuit breaker on secondary failover (`FailoverEvent` logged to `VerdictReport`).
- **Privacy Guard Guarantee:** `Settings.is_local_endpoint()` recognizes `localhost`, `127.0.0.1`, `0.0.0.0`, `::1`, `.local` patterns, and private/loopback/link-local/reserved IPs via `ipaddress`. If primary LLM is local and `CRY_FAILOVER` attempts failover to a remote cloud endpoint, `PrivacyGuardBlockedError` aborts failover and routes immediately to `_heuristic_fallback()`.

### 3.6 Safe Automated Remediation & Rollback (`cry fix`)

![Figure 6 — Verified Remediation Engine: Safety Gates & Automatic Rollback](diagrams/06-verified-remediation.svg)
*Figure 6 — Verified Remediation Engine: Safety Gates & Automatic Rollback*

`cry/remediation.py` and `cry/commands/fix.py` separate deterministic context-derived fixes (`fix_kind='verified'`) from generic templates (`fix_kind='example'`, rejected even with `--yes`). Verified candidates must pass project-root containment (`_is_within_root`), code-drift matching (`normalize_code_snippet`), Python AST lexical-scope diffing (allowing only `11` stdlib auto-imports: `ast`, `hashlib`, `hmac`, `html`, `json`, `os`, `pathlib`, `re`, `secrets`, `shlex`, `subprocess`), and JS unimported module guards (`DOMPurify`, `validator`, `execFile`, `execFileSync`, `spawn`, `path`, `fs`, `crypto`, `csurf`, `needle`, `axios`, `prisma`). After writing, CRY runs `node --check` on `.js`/`.mjs`/`.cjs` (or `json.loads` on `.json`) and re-runs `secrets`/`sast` scanners on the target file, rolling back automatically on any syntax error or newly introduced vulnerability.

### 3.7 Reporters, Redaction Controls & Environment Configuration Matrix

| Report Format / Surface | Module | Parity & Security Controls |
| --- | --- | --- |
| Terminal (Rich 80-col UI) | `cry/reporters/terminal.py` | Sticky verdict panels, blocker cards (`max=5`) & compact warnings (`max=10`, `--all` overrides), `Analysis Errors`, 80-column safe `Status:` / `Verdict:` notice lines (`DONT_SHIP (N file(s) could not be analyzed)`), token/cost footer. |
| JSON (`--json` / `-o`) | `cry/reporters/json_reporter.py` | Full `VerdictReport.model_dump_json(indent=2)` serialization preserving `file_errors`, `file_errors_count`, `coverage`, `failover_events`, `suppressed`, `baselined`, and `token_usage`. |
| Markdown (`--markdown` / `-m`) | `cry/reporters/markdown.py` | Executive verdict badge, metadata header, `Files That Could Not Be Analyzed` section, blockers distinguishing `Recommended Fix:` vs `Example (not applicable as-is):`, warnings, transparent false positives, suppressed/baselined ledger; supports network audit reports. |
| OASIS SARIF 2.1.0 (`--sarif` / `--format sarif`) | `cry/reporters/sarif.py` | Driver rules with CWE tags, deterministic sorted `results` (`--ci`) using `%SRCROOT%` URIs, `partialFingerprints['cry/v1']` (line-number independent), `suppressions` (`inSource`/`external`), `runs[0].properties.fileErrors`, and `_mask_snippet_secrets()`. |
| PR Sticky Comment (`cry pr-comment`) | `cry/commands/pr_comment.py` | Single-comment upsert via `<!-- cry-pr-comment-marker -->` marker (`GET`/`PATCH`/`POST` on GitHub Issues API), secret masking (`max_len=300`), automatic fallback to `$GITHUB_STEP_SUMMARY` on HTTP 403 / read-only fork PRs. |

| Environment Variable | Default Value | Purpose |
| --- | --- | --- |
| `CRY_LLM_BASE_URL` | `https://api.groq.com/openai/v1` | OpenAI-compatible primary endpoint (Groq cloud or Ollama `http://localhost:11434/v1`). |
| `CRY_LLM_API_KEY` / `GROQ_API_KEY` | `""` | Primary provider bearer key (not required for localhost endpoints). |
| `CRY_LLM_MODEL` / `GROQ_MODEL` | `openai/gpt-oss-20b` | Primary LLM model identifier for AI triage & `cry eval`. |
| `CRY_LLM_FALLBACK_MODELS` | `""` (empty) | Comma-separated intra-provider fallback model pool triggered on 404/429/5xx. |
| `CRY_FAILOVER` | `off` | Enables cross-provider failover (`on`/`true`/`1`/`yes`) subject to Privacy Guard. |
| `CRY_SECONDARY_BASE_URL` / `_API_KEY` / `_MODEL` | `https://openrouter.ai/api/v1` / `meta-llama/llama-3.3-70b-instruct` | Secondary failover provider settings. |
| `CRY_COST_PER_M_PROMPT` / `_COMPLETION` | `0.59` / `0.79` | USD per 1M token rate used in `TokenUsage.estimated_cost_usd`. |
| `CRY_MAX_FILE_SIZE_MB` / `CRY_SCAN_TIMEOUT_SECONDS` | `5` MB / `300` s | Scanner file-size cap and scan timeout configuration. |
| `CRY_DEBUG` | unset | Enables full stack trace output alongside exit code `3` on unhandled CLI crashes. |
| `CRY_HOME` / `CRY_DOH_RESOLVER` | `~/.cry` / `https://cloudflare-dns.com/dns-query` | Overrides `.cry/` auth & audit storage directory and DoH TXT resolver (or `system` for `nslookup`). |

---

## 4. Complete Rules, Detectors & Security Checks Catalog

Below is the verified inventory of every detection rule, package advisory, hygiene audit, network probe, and deterministic remediation spec currently implemented in the repository (`v0.5.2.1` + working tree).

### 4.1 Built-In Secret Detection Rules (18 Regex Rules + 1 Entropy Fallback)

| Rule ID | Rule Name / Signature | Severity | CWE | Implementation Notes |
| --- | --- | --- | --- | --- |
| CRY-SEC-AWS-KEY | AWS Access Key ID | CRITICAL | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-AWS-SECRET | AWS Secret Access Key | CRITICAL | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-STRIPE-LIVE | Stripe Live Secret Key | CRITICAL | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-STRIPE-RESTRICTED | Stripe Live Restricted Key | CRITICAL | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-OPENAI | OpenAI API Key | CRITICAL | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-GOOGLE-KEY | Google API Key | HIGH | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-GOOGLE-OAUTH | Google OAuth Client Secret | HIGH | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-GITHUB-PAT | GitHub Personal Access Token | CRITICAL | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-GITHUB-FINE-GRAINED-PAT | GitHub Fine-Grained PAT | CRITICAL | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-GITHUB-OAUTH-ACCESS-TOKEN | GitHub OAuth Access Token | CRITICAL | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-SUPABASE-SERVICE-ROLE-KEY | Supabase Service Role Key | HIGH | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-DB-CONN | Database Connection String with Password | CRITICAL | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-PRIVATE-KEY-(RSA/EC/DSA/SSH) | Private Key (RSA/EC/DSA/SSH) | CRITICAL | CWE-321 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-HARDCODED-PASSWORD-ASSIGNMENT | Hardcoded Password Assignment | HIGH | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-SLACK-BOT | Slack Bot Token | HIGH | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-DISCORD-BOT-TOKEN | Discord Bot Token | HIGH | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-TWILIO-AUTH-TOKEN | Twilio Auth Token | HIGH | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-SENDGRID | SendGrid API Key | HIGH | CWE-798 | Built-in `SECRET_RULES` (`cry/scanners/secrets.py`) |
| CRY-SEC-HIGH-ENTROPY | High-Entropy Secret / Token | HIGH | CWE-798 | Shannon entropy `>= 3.8` on sensitive assignments (`>=20` chars) when no rule matched line |

**Secret Noise & Redaction Controls:** Snippets redact matched tokens via `_redact_line()` (`****` for `<=8` chars; `first4...last4` otherwise). Comments (unless containing `sk_live`, `sk-`, `akia`, `ghp_`, `password`), test assertions (`assert`/`expect`), `18` placeholder keywords (plus repeated-character tokens like `xxxxxxxxxxxx`), and dependency manifests are filtered; the canonical AWS documentation fixture key `AKIAIOSFODNN7EXAMPLE` is intentionally preserved (`test_aws_example_key_fixture_is_not_suppressed_by_placeholder_heuristics`).

### 4.2 Embedded Declarative Secrets Catalog (`secrets.toml`: 17 Rules)

| Rule ID | Name | Severity | Confidence | CWE | Scope / Pattern Tier |
| --- | --- | --- | --- | --- | --- |
| secret-supabase-token | Supabase API Key / Service Role Token | CRITICAL | 1.00 | CWE-798 | * |
| secret-huggingface-token | Hugging Face Access Token | CRITICAL | 1.00 | CWE-798 | * |
| secret-github-pat | GitHub Personal Access Token | CRITICAL | 1.00 | CWE-798 | * |
| secret-gitlab-pat | GitLab Personal Access Token | CRITICAL | 1.00 | CWE-798 | * |
| secret-slack-token | Slack Bot or User OAuth Token | CRITICAL | 0.80 | CWE-798 | * |
| secret-twilio-api-key | Twilio API Key / Secret Token | CRITICAL | 1.00 | CWE-798 | * |
| secret-sendgrid-api-key | SendGrid API Key | CRITICAL | 0.80 | CWE-798 | * |
| secret-npm-token | NPM Access Token | CRITICAL | 1.00 | CWE-798 | * |
| secret-google-api-key | Google Cloud / Gemini API Key | HIGH | 1.00 | CWE-798 | * |
| secret-private-key-header | Asymmetric Private Key Header | CRITICAL | 1.00 | CWE-798 | * |
| secret-openrouter-api-key | OpenRouter API Key | CRITICAL | 1.00 | CWE-798 | * |
| secret-anthropic-api-key | Anthropic Claude API Key | CRITICAL | 0.80 | CWE-798 | * |
| secret-pinecone-api-key | Pinecone Vector DB API Key | CRITICAL | 0.80 | CWE-798 | * |
| secret-langsmith-api-key | LangSmith / LangChain API Key | CRITICAL | 0.80 | CWE-798 | * |
| secret-replicate-api-token | Replicate API Token | CRITICAL | 1.00 | CWE-798 | * |
| secret-cohere-api-key-context | Cohere API Key (Context-based) | LOW | 0.50 (entropy>=3.8) | CWE-798 | * |
| secret-together-api-key-context | Together AI API Key (Context-based) | LOW | 0.50 (entropy>=3.8) | CWE-798 | * |

### 4.3 Built-In SAST Rules (15 Core Rules + `CRY-LEGACY-PY2`)

| Rule ID | Title | Category | Severity | CWE | Languages |
| --- | --- | --- | --- | --- | --- |
| CRY-SQLI-001 | SQL Injection via String Concatenation | INJECTION | CRITICAL | CWE-89 | .js, .jsx, .py, .ts, .tsx |
| CRY-SQLI-002 | SQL Injection via f-string / Template Literal | INJECTION | CRITICAL | CWE-89 | .js, .jsx, .py, .ts, .tsx |
| CRY-CMDI-001 | Command Injection via os.system or subprocess with shell=True | INJECTION | CRITICAL | CWE-78 | .py |
| CRY-PATH-001 | Path Traversal via Untrusted File Operation | INJECTION | CRITICAL | CWE-22 | .js, .jsx, .py, .ts, .tsx |
| CRY-EVAL-001 | Use of eval() or exec() on Dynamic Input | INJECTION | CRITICAL | CWE-95 | .js, .jsx, .py, .ts, .tsx |
| CRY-CORS-001 | CORS Allows All Origins (Wildcard *) | MISCONFIGURATION | MEDIUM | CWE-942 | .js, .jsx, .py, .ts, .tsx |
| CRY-CSRF-001 | CSRF Protection Disabled | MISCONFIGURATION | HIGH | CWE-352 | .js, .jsx, .py, .ts, .tsx |
| CRY-SSL-001 | SSL/TLS Certificate Verification Disabled | MISCONFIGURATION | HIGH | CWE-295 | .js, .jsx, .py, .ts, .tsx |
| CRY-DESER-001 | Unsafe Deserialization (pickle / yaml.load) | INJECTION | CRITICAL | CWE-502 | .py |
| CRY-DEBUG-001 | Debug Mode Enabled | MISCONFIGURATION | MEDIUM | CWE-215 | .py |
| CRY-JWT-001 | Hardcoded JWT Secret Key | AUTHENTICATION | HIGH | CWE-798 | .js, .jsx, .py, .ts, .tsx |
| CRY-REDIR-001 | Potential Open Redirect | MISCONFIGURATION | MEDIUM | CWE-601 | .js, .jsx, .py, .ts, .tsx |
| CRY-NOSQL-001 | NoSQL Injection via $where Clause | INJECTION | CRITICAL | CWE-943 | .js, .jsx, .py, .ts, .tsx |
| CRY-NOSQL-002 | NoSQL Operator Injection via Unsanitized Query | INJECTION | MEDIUM | CWE-943 | .js, .jsx, .py, .ts, .tsx |
| CRY-SSRF-001 | Server-Side Request Forgery (SSRF) via Dynamic HTTP Client | INJECTION | CRITICAL | CWE-918 | .js, .jsx, .py, .ts, .tsx |
| CRY-LEGACY-PY2 | Legacy Python 2 Syntax Detected | OTHER | INFO | - | .py (`print x`, `exec x`, `except X, e:`) |

### 4.4 Embedded Declarative SAST Catalog (`sast.toml`: 18 Rules)

| Rule ID | Name | Category | Severity | CWE | Languages |
| --- | --- | --- | --- | --- | --- |
| sast-react-dangerously-set-html | React XSS via dangerouslySetInnerHTML | INJECTION | CRITICAL | CWE-79 | .tsx, .jsx, .js, .ts |
| sast-prototype-pollution | Node.js Prototype Pollution Risk | INJECTION | HIGH | CWE-1321 | .ts, .js, .tsx, .jsx |
| sast-insecure-deserialization-yaml | Insecure PyYAML Deserialization (yaml.load) | INJECTION | CRITICAL | CWE-502 | .py |
| sast-path-traversal | Path Traversal via Untrusted File Operation | INJECTION | CRITICAL | CWE-22 | .py, .ts, .js |
| sast-insecure-hash-md5-sha1 | Weak Cryptographic Hash (MD5 / SHA1) | MISCONFIGURATION | MEDIUM | CWE-328 | .py, .ts, .js |
| sast-jwt-none-algorithm | JWT Insecure Algorithm 'none' Allowed | AUTHENTICATION | CRITICAL | CWE-327 | .py, .ts, .js |
| sast-ssrf-untrusted-request | Potential SSRF via Direct URL Request | INJECTION | HIGH | CWE-918 | .py, .ts, .js |
| sast-nosql-injection-where | NoSQL Injection via $where Clause | INJECTION | CRITICAL | CWE-943 | .py, .ts, .js, .tsx, .jsx |
| sast-jinja2-ssti | Flask/Jinja2 Server-Side Template Injection (SSTI) | INJECTION | CRITICAL | CWE-94 | .py |
| sast-prisma-raw-sql-injection | Prisma Raw SQL Injection via Dynamic Query | INJECTION | CRITICAL | CWE-89 | .ts, .js, .tsx, .jsx |
| sast-jwt-verification-disabled | JWT Signature or Expiration Verification Disabled | AUTHENTICATION | CRITICAL | CWE-347 | .py, .ts, .js |
| sast-cors-origin-reflection-credentials | CORS Origin Reflection with Credentials Allowed | MISCONFIGURATION | HIGH | CWE-942 | .ts, .js, .py |
| sast-vue-v-html-xss | Vue Raw HTML Injection via v-html | INJECTION | CRITICAL | CWE-79 | .vue, .js, .ts, .html |
| sast-ai-prompt-injection-concatenation | Direct Prompt Injection via Dynamic Prompt String Construction | INJECTION | MEDIUM | CWE-1427 | .py, .ts, .js |
| sast-ai-excessive-agency-tool | Excessive Agency: Autonomous Shell / Code Execution Tool | MISCONFIGURATION | MEDIUM | CWE-1426 | .py, .ts, .js |
| sast-ai-unvalidated-exec-sink | Remote Code Execution via Unvalidated LLM Output to Execution Sink | INJECTION | CRITICAL | CWE-1426 | .py, .ts, .js |
| sast-ai-rag-unfiltered-ingestion | Insecure RAG Ingestion of External Documents without Sanitization | INJECTION | MEDIUM | CWE-1427 | .py, .ts, .js |
| sast-ai-frontend-api-or-system-prompt | AI Client Initialization or Confidential System Prompt in Frontend Code | MISCONFIGURATION | LOW | CWE-200 | .ts, .tsx, .js, .jsx, .vue |

### 4.5 Software Composition Analysis (`cry-sca`: 4 Parsers & 14 Advisories)

| Ecosystem / Manifest | Package / Artifact | Min Safe | Severity | CWE | Title & Advisory Source |
| --- | --- | --- | --- | --- | --- |
| npm (package.json) | lodash | 4.17.21 | HIGH | CWE-1321 | Prototype Pollution in lodash (Unverified legacy entry (audit pending)) |
| npm (package.json) | axios | 1.6.0 | HIGH | CWE-918 | SSRF & Confidentiality Leak in axios (Unverified legacy entry (audit pending)) |
| npm (package.json) | jsonwebtoken | 9.0.0 | HIGH | CWE-287 | Insecure Key Verification in jsonwebtoken (Unverified legacy entry (audit pending)) |
| npm (package.json) | express | 4.19.2 | HIGH | CWE-601 | Open Redirect / IP Whitelist Bypass in express (Unverified legacy entry (audit pending)) |
| npm (package.json) | minimist | 1.2.6 | HIGH | CWE-1321 | Prototype Pollution in minimist (Unverified legacy entry (audit pending)) |
| npm (package.json) | tar | 6.2.1 | HIGH | CWE-22 | Arbitrary File Overwrite via Path Traversal in tar (Unverified legacy entry (audit pending)) |
| PyPI (*requirements*.txt) | requests | 2.31.0 | HIGH | CWE-200 | Leaked Proxy-Authorization in requests (Unverified legacy entry (audit pending)) |
| PyPI (*requirements*.txt) | urllib3 | 1.26.18 / 2.0.7 | HIGH | CWE-444 | Request Smuggling & Header Injection in urllib3 (Unverified legacy entry (audit pending)) |
| PyPI (*requirements*.txt) | flask | 2.2.5 | HIGH | CWE-200 | Cookie Disclosure in Flask (Unverified legacy entry (audit pending)) |
| PyPI (*requirements*.txt) | jinja2 | 3.1.3 | HIGH | CWE-1336 | HTML/Sandbox Attribute Injection in Jinja2 (Unverified legacy entry (audit pending)) |
| PyPI (*requirements*.txt) | pyyaml | 5.3.1 | HIGH | CWE-502 | Arbitrary Code Execution in PyYAML (Unverified legacy entry (audit pending)) |
| Maven (pom.xml) | org.apache.logging.log4j:log4j-core | 2.17.1 | CRITICAL | CWE-502 | Remote Code Execution in log4j-core (Log4Shell) (https://github.com/advisories/GHSA-jfh8-c2jp-5v3q) |
| Maven (pom.xml) | org.springframework:spring-webmvc | 5.3.18 | CRITICAL | CWE-918 | Spring4Shell RCE in spring-webmvc (https://github.com/advisories/GHSA-36p3-wjmg-h94x) |
| Composer (composer.json) | phpmailer/phpmailer | 5.2.20 | CRITICAL | CWE-78 | Remote Code Execution in PHPMailer (https://github.com/PHPMailer/PHPMailer/security/advisories/GHSA-5f37-gxvh-23v6) |

**Additional Manifest Checks (`cry/scanners/dependencies.py`):** `package.json` flags dangerous `preinstall`/`install`/`postinstall`/`prepublish` scripts invoking `curl`/`wget`/`nc`/`bash -c`/`sh -c`/`powershell` (`CRITICAL`, `CWE-78`), wildcard/floating versions `*` / `latest` / `""` (`HIGH`, `CWE-829`), and cleartext `http://` dependency URLs (`HIGH`, `CWE-319`); `*requirements*.txt` flags cleartext `http://` `--index-url` / `--extra-index-url` entries (`HIGH`, `CWE-319`).

### 4.6 Configuration, Credentials-in-Repo & Container Hygiene (`cry-config`)

| Check / Rule | Scope / Pattern | Severity | CWE | Category |
| --- | --- | --- | --- | --- |
| Missing `.gitignore` / Unprotected `.env` | Root `.gitignore` & `.env*` | CRITICAL | CWE-798 | MISCONFIGURATION |
| Committed Private Key / Cloud Service Account | `.key, .p12, .pem, .pfx` & `9` sensitive names | CRITICAL | CWE-321 | SECRET_EXPOSURE |
| Hardcoded Secret in Dockerfile `ENV` | `Dockerfile` / `Dockerfile.*` | HIGH | CWE-798 | SECRET_EXPOSURE |
| Docker Socket Mount (`/var/run/docker.sock`) | `docker-compose*.yml` / `.yaml` | CRITICAL | CWE-250 | MISCONFIGURATION |
| EOL Base Image: Python 2 (end-of-life since 2020-01-01) | `Dockerfile FROM` (`^python:2(?:\.\d+)?(?:[\-@]\|$)`) | MEDIUM | CWE-1104 | MISCONFIGURATION |
| EOL Base Image: Python 3.6 or older (end-of-life) | `Dockerfile FROM` (`^python:3\.[0-6](?:\.\d+)?(?:[\-@]\|$)`) | MEDIUM | CWE-1104 | MISCONFIGURATION |
| EOL Base Image: Node.js 12 or older (end-of-life) | `Dockerfile FROM` (`^node:(?:[0-9]\|1[0-2])(?:\.\d+)?(?:[\-@]\|$)`) | MEDIUM | CWE-1104 | MISCONFIGURATION |
| EOL Base Image: Ubuntu 16.04 or older (end-of-life) | `Dockerfile FROM` (`^ubuntu:(?:1[0-6])\.04(?:[\-@]\|$)`) | MEDIUM | CWE-1104 | MISCONFIGURATION |
| EOL Base Image: CentOS 6/7 (end-of-life) | `Dockerfile FROM` (`^centos:[67](?:\.\d+)?(?:[\-@]\|$)`) | MEDIUM | CWE-1104 | MISCONFIGURATION |
| EOL Base Image: Debian 9 or older (end-of-life) | `Dockerfile FROM` (`^debian:[789](?:[\-@]\|$)`) | MEDIUM | CWE-1104 | MISCONFIGURATION |

### 4.7 Network Checks, Active Probes & Verified Remediation Registry

| Engine / Registry | Rule / Check / Probe Spec | Severity / Grade / Scope | CWE / Target |
| --- | --- | --- | --- |
| `cry-network` (Code) | Hardcoded Cloud Metadata Service IP (`169.254.169.254`, `169.254.169.253`, `fd00:ec2::254`) | CRITICAL | CWE-918 |
| `cry-network` (Code) | Hardcoded Link-Local IP (`169.254.x.x` excluding IMDS) | MEDIUM | CWE-200 |
| `cry-network` (Code) | Obfuscated IP SSRF Bypass (`dword`, `hex`, `octal`, BSD, `::ffff:`) | CRITICAL (IMDS/loopback) or HIGH | CWE-918 |
| `cry-network` (Code) | Insecure Plaintext External HTTP Endpoint (`http://...` excl. localhost/docs/schemas) | MEDIUM | CWE-319 |
| `cry-network` (Code) | Potential SSRF Sink (taint-gated HTTP client calls) | HIGH | CWE-918 |
| Active Port Probe | `15` default ports / `26` `--deep` / max `100` custom (`10` DB ports flagged) | CRITICAL (`Redis`/`MongoDB`) or HIGH | Public/authorized hosts |
| Active TLS Probe | Certificate expiry, weak ciphers (`RC4\|3DES\|DES\|MD5\|NULL\|EXPORT\|CBC`), legacy `TLSv1.0/1.1` (`--deep`) | Pinned IP + SNI | Port `443` / `8443` |
| HTTP & WAF/CDN Probe | `6` security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` -> `A+`..`F`) + `11` WAF/CDN fingerprints | Informational / Grade | `HEAD` then `GET` on `405` |

#### Deterministic Verified Fixers Registry (`VERIFIED_FIX_SPECS`: 8 Specs across 6 Rule IDs)

| Rule ID | Extensions | Deterministic Transformation Summary |
| --- | --- | --- |
| CRY-DESER-001 | .py | Replace unsafe yaml.load(...) with yaml.safe_load(data) |
| sast-insecure-deserialization-yaml | .py | Replace unsafe yaml.load(...) with yaml.safe_load(data) |
| CRY-SSL-001 | .py | Enable TLS certificate verification (verify=False -> verify=True) |
| CRY-SSL-001 | .js, .ts, .jsx, .tsx, .mjs, .cjs | Enable TLS certificate verification (rejectUnauthorized: false -> true) |
| CRY-DEBUG-001 | .py | Disable debug mode in assignment or app.run call |
| CRY-CSRF-001 | .py | Re-enable CSRF configuration flag (False -> True) |
| sast-jwt-verification-disabled | .py | Re-enable JWT signature verification ('verify_signature': False -> True) |
| sast-jwt-verification-disabled | .js, .ts, .jsx, .tsx, .mjs, .cjs | Re-enable JWT expiration validation (ignoreExpiration: true -> false) |

---

## 5. Verified Test Coverage, Evaluation Benchmarks & CI/CD

### 5.1 Live Automated Test Suite (`pytest`: 274 Passed across 28 Test Files)

| Test Module | Collected Cases | Verified Behavior & Assertions |
| --- | --- | --- |
| `tests/test_action_and_precommit.py` | 6 | Composite `action.yml` secret isolation, `.pre-commit-hooks.yaml`, workflow SHA pins, `requirements-build.txt` pins, `pyinstaller==6.22.3` & `.sha256` hash hex validation. |
| `tests/test_ast_taint_and_evals.py` | 7 | `analyze_taint_in_python`, `analyze_taint_in_javascript`, `build_context_graph`, `run_model_benchmark`, `ModelComparisonLeaderboard.get_recommendation()`. |
| `tests/test_baseline_and_suppressions.py` | 14 | `cry baseline {create,update,prune}`, stale warnings, `cry-ignore` mandatory reason, `.cryignore`, JSON/Markdown baseline telemetry. |
| `tests/test_check_command.py` | 2 | `cry check` scanner & `/models` probe output and rejection of removed legacy flags. |
| `tests/test_cli_exit_codes.py` | 9 | `ExitCode` (`0`/`1`/`2`/`3`), `--fail-on` thresholds, missing path, invalid `--format` rejection exiting `3`, and `_make_stdio_encoding_safe()` legacy-console encoding safety. |
| `tests/test_default_scan_scope.py` | 3 | Default `cry scan` now runs SCA with `[New in v0.5.3]` title marker; `--legacy-default` skips SCA entirely; `--full` runs SCA without the marker. |
| `tests/test_docker_hygiene.py` | 3 | `.dockerignore` secret/test exclusions & `Dockerfile` non-root `USER cry`, explicit `COPY`, and `@sha256` base digest pin. |
| `tests/test_error_isolation.py` | 9 | Per-file error isolation across all 6 scanners, JSON/Terminal/MD/SARIF `fileErrors`, `CryGroup` exit `3`/`--debug`, and 80-column panel wrap checks. |
| `tests/test_exclusions.py` | 6 | Vendor/minified/bundled/`GitIgnoreMatcher` exclusion rules and `--include-vendor` behavior. |
| `tests/test_fingerprints.py` | 8 | Deterministic SHA-256 fingerprints across line shifts, whitespace, OS path styles, and duplicate occurrences. |
| `tests/test_fix_command.py` | 18 | Verified vs. example-only isolation, drift detection, root boundaries, Python AST undefined/stdlib checks, `node --check`, `yaml.load` multi-line fixes, and rollback. |
| `tests/test_model_failover.py` | 10 | `LLMClient` secondary failover circuit breaker, `PrivacyGuardBlockedError`, `FailoverEvent`, HTTP `400`/`422` JSON recovery. |
| `tests/test_models.py` | 2 | Canonical Pydantic model construction and preservation of `LIKELY_FALSE_POSITIVE` items. |
| `tests/test_network_active.py` | 16 | DNS TXT & HTTP `.well-known` ownership challenges, `--allow-local`, IMDS block, DNS rebinding abort, DB ports, deep TLS, WAF/CDN, `audit.log`. |
| `tests/test_network_ip.py` | 12 | `cry.network_ip` obfuscation decoding (`dword`, `hex`, `octal`, BSD, IPv6-mapped) and passive project footprint. |
| `tests/test_network_scanner.py` | 6 | Static IMDS, plaintext HTTP, SSRF sink patterns, DNS lookup, and HTTP header grading (`F` fallback). |
| `tests/test_nodegoat_gaps.py` | 7 | NodeGoat regression guards for MongoDB `$where` (`CWE-943`) and `needle.get`/`requests`/`httpx` SSRF (`CWE-918`). |
| `tests/test_noise_reduction.py` | 4 | Doc/build/test path classification and non-blocking severity downgrade (`include_tests_and_docs`). |
| `tests/test_pr_comment.py` | 6 | Sticky PR comments, secret masking, `GITHUB_REF`/event detection, and `HTTP 403` fallback to `$GITHUB_STEP_SUMMARY`. |
| `tests/test_real_apps_eval.py` | 5 | `evals/real_apps/manifest.json` structure, snapshot invariance + recall scoring, PII path sanitization. |
| `tests/test_rules_engine.py` | 6 | `RuleManager` loading of `35` catalog rules, custom `.cryrules.*` files, `cry rules --count`, and regex validation. |
| `tests/test_sarif_and_ci.py` | 8 | OASIS SARIF 2.1.0 schema, CWE tags, `cry/v1` fingerprints, secret masking, `--ci` sort, and `--changed-only` Git diff. |
| `tests/test_sast_scanner.py` | 39 | Built-in SAST rules, multi-line `tokenize` logical lines, `yaml.load` variants, malformed Python fallback fixtures (`TabError`/`IndentationError`/`TokenError`/NUL/encoding), `CRY-LEGACY-PY2`, and `detect_unscanned_languages()`. |
| `tests/test_sca_and_config_scanners.py` | 16 | `package.json`, `requirements.txt`, `pom.xml`, `composer.json` CVEs/scripts, `Dockerfile` EOL base images, and `.env`/`.gitignore` checks. |
| `tests/test_secrets_scanner.py` | 12 | Secret signatures, redaction, placeholder filtering (`your_api_key`, repeated chars, templates), and AWS `EXAMPLE` fixture preservation. |
| `tests/test_taint.py` | 16 | Python AST taint (`ast.NodeVisitor`), JS statement-level taint, sanitizers (`shlex.quote`, `int`, `DOMPurify`, `parseInt`), and CWE-943 operator checks. |
| `tests/test_triage.py` | 18 | Smart Hybrid Routing, offline heuristic triage, 429/404 model failover rounds, terminal report rendering & truncation. |
| `tests/test_v04_rules.py` | 6 | v0.4 AI/LLM and modern cloud/framework secret and SAST catalog rule coverage. |

### 5.2 Benchmark Evaluation Results (Live 2026-12-10 Runs, Re-Verified 2026-12-16)

**Synthetic Ground Truth (`cry eval --no-ai`):** Across `13` ground-truth fixtures (`7` vulnerable CWE-89/798/601/78/22/918/502 plus `6` safe traps in `evals/datasets/ground_truth.json`), the offline heuristic baseline achieved **100.00% Precision, 100.00% Recall, 100.00% F1 (`7` TP, `6` TN, `0` FP, `0` FN)** in `0.00s` at `$0.0000` cost.

| Case ID | Benchmark Case | Ground Truth | Expected CWE | Severity | Fixture File |
| --- | --- | --- | --- | --- | --- |
| juice-shop-sqli-01 | User Search SQL Injection (Juice Shop) | Vulnerable (TP) | CWE-89 | CRITICAL | `evals/datasets/samples/sqli_vulnerable.ts` |
| safe-sqli-param-02 | Parameterized Query (Safe Trap) | Safe Trap (TN) | - | - | `evals/datasets/samples/sqli_safe.ts` |
| hardcoded-stripe-key-03 | Live Stripe Secret Key in Config | Vulnerable (TP) | CWE-798 | CRITICAL | `evals/datasets/samples/secrets_vulnerable.ts` |
| safe-mock-token-04 | Mock Token in Test File (Safe Trap) | Safe Trap (TN) | - | - | `evals/datasets/samples/secrets_mock.ts` |
| juice-shop-open-redirect-05 | Unvalidated URL Redirect | Vulnerable (TP) | CWE-601 | MEDIUM | `evals/datasets/samples/open_redirect.ts` |
| cmdi-os-system-06 | Command Injection via String Concatenation | Vulnerable (TP) | CWE-78 | CRITICAL | `evals/datasets/samples/cmdi_vulnerable.py` |
| safe-cmdi-subprocess-07 | Safe Parameterized Subprocess (Safe Trap) | Safe Trap (TN) | - | - | `evals/datasets/samples/cmdi_safe.py` |
| path-traversal-open-08 | Path Traversal via Unvalidated File Path | Vulnerable (TP) | CWE-22 | CRITICAL | `evals/datasets/samples/path_traversal_vulnerable.py` |
| safe-path-traversal-09 | Path Traversal Containment Check (Safe Trap) | Safe Trap (TN) | - | - | `evals/datasets/samples/path_traversal_safe.py` |
| ssrf-requests-get-10 | Server-Side Request Forgery via Direct User URL | Vulnerable (TP) | CWE-918 | HIGH | `evals/datasets/samples/ssrf_vulnerable.py` |
| safe-ssrf-whitelist-11 | SSRF Domain Whitelist Validation (Safe Trap) | Safe Trap (TN) | - | - | `evals/datasets/samples/ssrf_safe.py` |
| yaml-insecure-load-12 | Arbitrary Code Execution via Insecure YAML Loader | Vulnerable (TP) | CWE-502 | CRITICAL | `evals/datasets/samples/deserialization_vulnerable.py` |
| safe-yaml-load-13 | Safe YAML Loader (Safe Trap) | Safe Trap (TN) | - | - | `evals/datasets/samples/deserialization_safe.py` |

**Real-Application Benchmark (`cry eval --real-apps` — OWASP NodeGoat commit `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`):** The offline regression snapshot **matched exactly (`7` blockers, `4` warnings, `0` diffs)** with `43 files skipped (vendor: 15, lockfile: 1, docs: 4, manifest: 1, test_or_fixture: 21, build_config: 1)` and `0` uncategorized false alarms. Against `16` confirmed intentional vulnerabilities (`1` unconfirmed `CWE-521` password policy excluded), CRY caught **5** and missed **11**, yielding **`31.25%` confirmed recall**.

| ID | Outcome | Intentional Vulnerability | File | CWE | Detection / Reference |
| --- | --- | --- | --- | --- | --- |
| NG-VULN-001 | FOUND | Hardcoded Server SSL Private Key | `artifacts/cert/server.key` | CWE-321 | Detected as `Private Key (RSA/EC/DSA/SSH)` at `artifacts/cert/server.key:1` |
| NG-VULN-002 | FOUND | NoSQL Injection via $where Clause | `app/data/allocations-dao.js` | CWE-943 | Detected as `NoSQL Injection via $where Clause` at `app/data/allocations-dao.js:73` |
| NG-VULN-003 | FOUND | Server-Side Code Execution via eval() on Contributions | `app/routes/contributions.js` | CWE-95 | Detected as `Use of eval() or exec() on Dynamic Input` at `app/routes/contributions.js:32` |
| NG-VULN-004 | FOUND | Server-Side Request Forgery (SSRF) via Dynamic HTTP Client | `app/routes/research.js` | CWE-918 | Detected as `Server-Side Request Forgery (SSRF) via Dynamic HTTP Client` at `app/routes/research.js:16` |
| NG-VULN-005 | MISSED | Disabled CSRF Protection | `server.js` | CWE-352 | server.js line 7 (// const csrf = require('csurf')) and lines 112-120 (commented out app.use(csrf())), A8 tutorial |
| NG-VULN-006 | MISSED | Disabled Security Headers (Helmet and nosniff commented out) | `server.js` | CWE-693 | server.js line 10 (// const helmet), line 14 (// const nosniff), lines 40-75 (commented out helmet middleware), A5 tutorial |
| NG-VULN-007 | MISSED | Insecure Session Cookie Configuration (Missing httpOnly and secure flags) | `server.js` | CWE-1004 | server.js lines 99-108 (commented out cookie: { httpOnly: true, secure: true }), A3 / A5 tutorial |
| NG-VULN-008 | MISSED | Template Engine Autoescape Disabled Globally | `server.js` | CWE-79 | server.js lines 136-143 (swig.setDefaults({ autoescape: false })), A3 tutorial |
| NG-VULN-009 | MISSED | Insecure Direct Object Reference (IDOR) on Allocations | `app/routes/allocations.js` | CWE-639 | allocations.js lines 16-22 (userId from req.params without session check), A4 tutorial |
| NG-VULN-010 | MISSED | Missing Function Level Access Control on /benefits | `app/routes/index.js` | CWE-862 | index.js lines 56-62 (isAdmin middleware omitted from /benefits route), A7 tutorial |
| NG-VULN-011 | FOUND | Open Redirect via /learn Route | `app/routes/index.js` | CWE-601 | Detected as `Potential Open Redirect` at `app/routes/index.js:72` |
| NG-VULN-012 | MISSED | Context Mismatched XSS Encoding in Profile Website | `app/routes/profile.js` | CWE-79 | profile.js lines 20-30 (ESAPI.encoder().encodeForHTML in URL context), A3 tutorial |
| NG-VULN-013 | MISSED | Stored XSS via Unescaped Markdown in Memos | `app/views/memos.html` | CWE-79 | memos.html lines 28-35 ({{ marked(doc.memo) }} rendered with swig autoescape false), A3 / A9 tutorial |
| NG-VULN-014 | MISSED | Plaintext Password Storage in Database | `app/data/user-dao.js` | CWE-256 | user-dao.js lines 20-28 (unhashed password passed to usersCol.insert), A2-1 tutorial |
| NG-VULN-015 | MISSED | Regular Expression Denial of Service (ReDoS) in Profile Routing Number | `app/routes/profile.js` | CWE-1333 | profile.js line 51 (const regexPattern = /([0-9]+)+\#/), redos.html tutorial |
| NG-VULN-016 | MISSED | Log Injection / Forging via Unescaped User Input | `app/routes/session.js` | CWE-117 | session.js line 58 (console.log with unsanitized userName), A1-3 tutorial |
| NG-VULN-017 | EXCLUDED (unconfirmed) | Weak Account Password Policy | `app/routes/session.js` | CWE-521 | session.js line 140 PASS_RE = /^.{1,20}$/ allows short passwords, but length requirement is borderline |

### 5.3 CI/CD, Packaging & Known Tradeoffs

- **GitHub Actions & Release Integrity:** `.github/workflows/ci.yml` tests `ubuntu-latest` on Python `3.11` & `3.12` (`ruff check`, `ruff format --check`, strict `mypy`, `pytest`). `.github/workflows/build-binaries.yml` builds unsigned standalone executables on tag `v*` across Linux, macOS, and Windows using `21` exact-pinned dependencies (`requirements-build.txt`) + `pyinstaller==6.22.3` (`sdist sha256: 05eb2f5615503e72939a7224d68b4aff572c6b0438ee4a17d0a4b481f399362d`) and emits `.sha256` checksum files.
- **Composite Action, Pre-Commit & Docker:** `action.yml` exposes `10` inputs and passes secrets strictly via `CRY_LLM_API_KEY`; `.pre-commit-hooks.yaml` executes `cry scan --no-ai --ci --fail-on blocker`; `Dockerfile` pins `python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34` with non-root `USER cry` (`10001`) and `.dockerignore` hygiene.
- **Known Engineering Tradeoffs:** (1) Taint operates strictly intra-file without cross-module call graphs, and JS/TS uses statement-level regex rather than an AST parser; (2) `RuleManager` results are cached in module globals (`_CACHED_CATALOG_RULES`, `_CACHED_CATALOG_SAST_RULES`) per Python process; (3) `RuleManager.test_rules()` increments `valid_rules` even when positive/negative sample checks populate `failed_rules` (checked correctly by `cry rules test`); (4) `cry check` checks host/provider readiness, while multi-language apps without Python/JS/TS rely on `VerdictReport.coverage` partial disclosure; (5) Live GitHub Actions `upload-sarif` and fork PR comments are verified via mocked HTTP tests offline (not yet on a live public GitHub repo per `docs/GITHUB_SETUP.md`).

---

## 6. Abbreviations & Technical Glossary

| Abbreviation / Term | Expansion | Meaning & Role in CRY |
| --- | --- | --- |
| AST | Abstract Syntax Tree | Tree representation of parsed source code syntax used by Python's `ast.NodeVisitor` in CRY for taint tracking, docstring stripping, YAML loader verification, and patch scope validation. |
| BOLA / IDOR | Broken Object Level Authorization / Insecure Direct Object Reference | Authorization flaw (`CWE-639`) where an endpoint accesses records by user-supplied ID without ownership verification (tracked as a known static-analysis gap in NodeGoat). |
| BSD IP | Berkeley Software Distribution IP Notation | Abbreviated IPv4 forms such as `127.1` or `127.0.1` normalized by `cry/network_ip.py` to detect obfuscated SSRF destinations. |
| BYOM | Bring Your Own Model | Design allowing operators to plug any OpenAI-compatible inference endpoint (Groq, OpenRouter, Ollama, vLLM) into AI triage and `cry eval`. |
| CDN | Content Delivery Network | Edge caching proxy layer (Cloudflare, CloudFront, Fastly, Akamai, Vercel, Netlify) fingerprinted passively from HTTP response headers in `network_http.py`. |
| CFAA | Computer Fraud and Abuse Act | United States cybercrime law cited in `docs/NETWORK.md` motivating CRY's mandatory proof-of-control target authorization gate. |
| CI/CD | Continuous Integration / Continuous Delivery | Automated pipeline environments (GitHub Actions, GitLab CI, pre-commit) consuming CRY's deterministic exit codes `0`/`1`/`2`/`3` and SARIF/JSON outputs. |
| CLI | Command Line Interface | Typer + Rich terminal interface exposed via `cry` and `python -m cry`. |
| CMDi | Command Injection | Arbitrary OS command execution (`CWE-78`) via unsafe APIs such as `os.system()` or `subprocess(..., shell=True)`. |
| CORS | Cross-Origin Resource Sharing | Browser origin-sharing policy flagged when configured with wildcard `*` (`CRY-CORS-001`) or origin reflection alongside credentials (`CWE-942`). |
| CRLF / LF | Carriage Return Line Feed / Line Feed | Windows (`\r\n`) vs. POSIX (`\n`) line endings normalized by `cry/fingerprints.py` so finding hashes stay identical across platforms. |
| CSP | Content-Security-Policy | HTTP response header audited in `network_http.py` restricting script/frame injection (`HIGH` header check weight). |
| CSRF | Cross-Site Request Forgery | State-changing request forgery flaw (`CWE-352`) flagged when frameworks explicitly disable CSRF protections (`CRY-CSRF-001`). |
| CVE | Common Vulnerabilities and Exposures | Standard public identifier for disclosed software flaws (e.g., `CVE-2021-44228` Log4Shell, `CVE-2022-22965` Spring4Shell). |
| CWE | Common Weakness Enumeration | Standardized weakness taxonomy ID attached to CRY findings and SARIF rule tags (e.g., `CWE-78`, `CWE-89`, `CWE-798`, `CWE-918`). |
| DAST | Dynamic Application Security Testing | Runtime/live-target probing; CRY implements authorized host/port/TLS/HTTP observation via `cry net` while explicitly disallowing unauthorized web crawling. |
| DNS / DoH | Domain Name System / DNS over HTTPS | Name-to-IP resolution audited for DNS rebinding (`verify_ip_before_connect`) and queried via encrypted DoH (`CRY_DOH_RESOLVER`) for `--authorize` TXT validation. |
| EMU | English Metric Unit | OOXML layout unit (`914,400` EMUs per inch) used inside Word `.docx` drawings for exact diagram scaling. |
| EOF | End of File | Stream termination condition triggering `tokenize.TokenError` on unclosed brackets/strings in Python. |
| EOL | End of Life | Unsupported software lifecycle stage flagged for Python 2, legacy Docker `FROM` images (`CWE-1104`), and unmaintained runtimes. |
| FN / FP / TN / TP | False Negative / False Positive / True Negative / True Positive | Binary classification outcomes used in `cry eval` precision (`TP/(TP+FP)`), recall (`TP/(TP+FN)`), and `F1` metrics. |
| GHSA | GitHub Security Advisory | Official GitHub Advisory Database entry cited in `VulnEntry.source` within `cry/scanners/dependencies.py`. |
| HSTS | HTTP Strict Transport Security | Security header (`Strict-Transport-Security`) audited in `network_http.py` to defeat SSL-stripping attacks. |
| HTTP / HTTPS | Hypertext Transfer Protocol (Secure) | Web transport protocols; cleartext external `http://` endpoints and package indexes are flagged (`CWE-319`). |
| IMDS / IMDSv2 | Instance Metadata Service (v2) | Cloud VM credential metadata endpoints (`169.254.169.254`, `169.254.169.253`, `fd00:ec2::254`) blocked unconditionally from active probing and flagged in code (`CWE-918`). |
| JS / TS | JavaScript / TypeScript | Frontend/Node.js languages scanned across `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.vue` with statement-level taint and `node --check` validation. |
| JSON / JSONL | JavaScript Object Notation (Lines) | Structured report export format (`json_reporter.py`) and append-only audit log format (`$CRY_HOME/audit.log`). |
| JWT | JSON Web Token | Stateless authentication token standard flagged when `none` algorithm (`CWE-327`), disabled verification (`CWE-347`), or hardcoded keys (`CWE-798`) appear. |
| LLM | Large Language Model | External or local neural model queried optionally over OpenAI-compatible HTTP APIs for contextual exploitability triage. |
| MitM | Man-in-the-Middle | Network interception attack enabled by disabled SSL verification (`CRY-SSL-001`) or plaintext HTTP transport (`CWE-319`). |
| NVD / OSV | National Vulnerability Database / Open Source Vulnerabilities | Authoritative vulnerability databases referenced for verified package dependency advisories (`VulnEntry`). |
| OASIS SARIF | Static Analysis Results Interchange Format (`2.1.0`) | Standard JSON exchange format exported by `cry/reporters/sarif.py` for GitHub Code Scanning ingestion. |
| OCI | Open Container Initiative | Container image specification used for multi-arch SHA-256 base digest pinning in `Dockerfile`. |
| OOXML | Office Open XML | ZIP-packaged XML document standard (`.docx`) used to build CRY's native Word knowledge report. |
| OWASP | Open Worldwide Application Security Project | Application security standards body (OWASP Top 10, Juice Shop, NodeGoat benchmark suite). |
| PAT | Personal Access Token | Scoped developer credential (e.g. GitHub `ghp_`/`github_pat_`, GitLab `glpat-`) detected by secret regex rules. |
| PII | Personally Identifiable Information | Sensitive user/system paths stripped by `sanitize_display_path()` before publishing real-app benchmark artifacts. |
| PR | Pull Request | Code-review workflow target updated idempotently by `cry pr-comment` (`<!-- cry-pr-comment-marker -->`). |
| PTR / rDNS | Pointer Record / Reverse DNS | IP-to-hostname lookup surfaced in `NetworkAuditReport` and `DiscoveredEndpoint` during network diagnostics. |
| RAG | Retrieval-Augmented Generation | LLM architecture where untrusted external document ingestion without sanitization exposes indirect prompt injection (`CWE-1427`). |
| RCE | Remote Code Execution | Critical flaw (`CWE-94`/`95`/`502`/`78`) allowing attackers to execute arbitrary code via `eval()`, unsafe `yaml.load()`, shell commands, or LLM output sinks. |
| ReDoS | Regular Expression Denial of Service | Catastrophic regex backtracking (`CWE-1333`) audited against rules in `cry rules test` and noted as a NodeGoat benchmark gap. |
| RFC-1918 | Private IPv4 Address Allocation | Private IP ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) gated behind `--allow-local` during `cry net` probes. |
| SAST | Static Application Security Testing | Source-level vulnerability scanning (`cry/scanners/sast.py`) without executing target programs. |
| SCA | Software Composition Analysis | Third-party dependency manifest auditing (`cry/scanners/dependencies.py`) for vulnerable versions, wildcards, and malicious scripts. |
| SHA-256 | Secure Hash Algorithm 256-bit | 64-hex cryptographic digest used for deterministic finding fingerprints, PyInstaller release checksums, and Docker base image pins. |
| SNI | Server Name Indication | TLS extension supplying the target hostname when connecting to a DNS-pinned IP address during certificate inspection. |
| SQLi / NoSQLi | SQL / NoSQL Injection | Database query injection via unsafe string concatenation, template interpolation, `$where` evaluation (`CWE-89`, `CWE-943`). |
| SSL / TLS | Secure Sockets Layer / Transport Layer Security | Encrypted transport protocols audited for disabled verification (`CRY-SSL-001`), weak ciphers, expiry, and legacy TLSv1.0/1.1. |
| SSRF | Server-Side Request Forgery | Vulnerability (`CWE-918`) letting attackers redirect server-side HTTP clients to internal or cloud metadata endpoints. |
| SSTI | Server-Side Template Injection | Template engine RCE (`CWE-94`), e.g., passing untrusted strings to Flask/Jinja2 `render_template_string()`. |
| TOML / YAML | Tom's Obvious Minimal Language / YAML Ain't Markup Language | Declarative rule catalog configuration formats parsed cleanly with Python `tomllib` and custom `_parse_simple_yaml` fallback. |
| URI / URL | Uniform Resource Identifier / Locator | Resource reference strings normalized across `findings`, `%SRCROOT%` SARIF locations, and `network_footprint.py` discovery. |
| VPC | Virtual Private Cloud | Isolated cloud network environment housing internal microservices protected against SSRF egress. |
| WAF | Web Application Firewall | HTTP traffic filtering layer detected passively by `detect_waf_or_cdn()` from response headers. |
| XML / XSS | Extensible Markup Language / Cross-Site Scripting | Structured markup format (`pom.xml` parsed via `ElementTree`) and DOM HTML injection flaw (`CWE-79`, e.g., `dangerouslySetInnerHTML`, `v-html`). |
