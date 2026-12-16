# CRY Security Platform — System Design & Architecture (`v0.5.2.1`)

> **Project:** [CRY](https://github.com/aditya-27bytes/CRY) (`cry-0.5.2.1`, Apache-2.0, Python `>=3.11`)  
> **Runtime Dependencies:** `pydantic>=2.7.0`, `typer>=0.12.3`, `rich>=13.7.1`, `openai>=1.30.0`, `python-dotenv>=1.0.1`, `httpx>=0.27.0`  
> **Core Package:** 51 Python modules + 2 embedded TOML rule catalogs across CLI, scanners, rules, taint, triage, remediation, reporters, network security, and evaluation harnesses.

---

## 1. Architectural Overview & Design Principles

CRY is an application and network security CLI platform built around five deliberate architectural constraints:

1. **Zero External Scanner Binaries:** Secrets detection, SAST, intra-file taint dataflow, SCA manifest auditing, configuration hygiene, and network footprint discovery run natively in Python (`stdlib` `ast`, `tokenize`, `re`, `ipaddress`, `ssl`, `tomllib`, `xml.etree.ElementTree`, plus `httpx` and `pydantic`). No local Semgrep, Gitleaks, Trivy, or Nmap processes are spawned.
2. **Offline-First Determinism with Optional BYOM AI Triage:** Static scanning, fingerprinting, suppressions, baselining, and heuristic scoring execute with zero network egress under `--no-ai` or when no LLM credentials are configured. LLM triage (`cry.triage`) is strictly an enrichment and noise-reduction layer that never silently drops suppressed, baselined, or low-confidence findings.
3. **Graceful Degradation & Fail-Safe Error Isolation:** Tokenizer/AST parse errors inside a Python file degrade cleanly to per-line matching (`notes`), per-file exceptions in any of the six scanners are caught and recorded via ContextVar scopes (`file_errors`) without aborting sibling files, and unexpected CLI exceptions terminate at a top-level boundary with exit code `3`.
4. **Safety Gates on Side Effects:** Both automated remediation (`cry fix`) and active network scanning (`cry net` without `--footprint`) enforce pre-flight verification gates—deterministic AST/syntax checks + re-scan rollback for patches, and proof-of-control + cloud-metadata hard blocks + DNS rebinding checks for network probes.
5. **Reproducible CI & Artifact Integrity:** Output ordering (`--ci`), finding fingerprints (`cry/fingerprints.py`), workflow action pins (`40`-char commit SHAs), pinned PyInstaller builds (`requirements-build.txt`, `.sha256` digests), and multi-arch pinned container bases (`Dockerfile`) are enforced by automated tests.

---

## 2. High-Level Component Architecture

![CRY v0.5.2.1 High-Level System Architecture](diagrams/01-system-architecture.svg)

<details>
<summary>Mermaid source — High-Level Component Architecture</summary>

```mermaid
flowchart TD
    CLI["CLI Entrypoint and CryGroup (cry/cli.py)"] --> CmdScan["scan / full (cry/commands/scan.py)"]
    CLI --> CmdNet["net (cry/commands/net.py)"]
    CLI --> CmdFix["fix (cry/commands/fix.py)"]
    CLI --> CmdBase["baseline (cry/commands/baseline.py)"]
    CLI --> CmdRules["rules (cry/commands/rules.py)"]
    CLI --> CmdEval["eval (cry/commands/eval.py)"]
    CLI --> CmdCheck["check / version (cry/commands/check.py)"]
    CLI --> CmdPR["pr-comment (cry/commands/pr_comment.py)"]
    CLI --> CmdMenu["menu / configure / guide (cry/commands/menu.py)"]

    subgraph Discovery["Discovery, Scope & Filtering"]
        Excl["Exclusions and GitIgnore (cry/exclusions.py)"]
        Diff["Git Diff Filter (cry/git_diff.py)"]
    end

    subgraph Engines["Static & Network Analysis Engines"]
        Base["Per-File Error Scope (cry/scanners/base.py)"]
        Sec["Secrets Scanner (cry/scanners/secrets.py)"]
        SAST["SAST Scanner (cry/scanners/sast.py)"]
        Taint["Taint Engine (cry/scanners/taint.py)"]
        SCA["SCA Manifests (cry/scanners/dependencies.py)"]
        Cfg["Config and Docker Audit (cry/scanners/config_audit.py)"]
        NetCode["Network Footprint and Code (cry/scanners/network_footprint.py)"]
        Rules["Declarative Rules (cry/rules/manager.py)"]
        Rem["Remediation Specs (cry/remediation.py)"]
    end

    subgraph Governance["Identity, Suppressions & Baseline"]
        FP["SHA-256 Fingerprints (cry/fingerprints.py)"]
        Supp["Inline cry-ignore (cry/suppressions.py)"]
        BL["Baseline Snapshots (cry/baseline.py)"]
    end

    subgraph Triage["Context Graph & AI/Offline Triage"]
        Engine["Triage Engine (cry/triage/engine.py)"]
        CGraph["ContextGraph Builder (cry/triage/context_graph.py)"]
        Prompts["Prompt Templates (cry/triage/prompts.py)"]
        LLM["LLM Client and Failover (cry/triage/client.py)"]
    end

    subgraph Outputs["Reporters & CI Feedback"]
        Term["Rich Terminal (cry/reporters/terminal.py)"]
        JSON["JSON Reporter (cry/reporters/json_reporter.py)"]
        MD["Markdown Reporter (cry/reporters/markdown.py)"]
        SARIF["SARIF 2.1.0 Reporter (cry/reporters/sarif.py)"]
    end

    CmdScan --> Discovery
    CmdScan --> Base
    Base --> Sec
    Base --> SAST
    Base --> SCA
    Base --> Cfg
    Base --> NetCode
    SAST --> Taint
    SAST --> Rem
    Sec --> Rules
    SAST --> Rules

    Sec --> FP
    SAST --> FP
    SCA --> FP
    Cfg --> FP
    NetCode --> FP
    FP --> Supp --> BL --> Engine

    Engine --> CGraph
    CGraph --> Taint
    Engine --> Prompts --> LLM
    Engine --> Outputs
    JSON --> CmdPR
```

</details>

### Package Directory Responsibilities

| Package / Module | Primary Responsibility | Key Files |
| :--- | :--- | :--- |
| **CLI & Commands** | Argument parsing, interactive UX, exit-code contract, subcommand workflows | [cli.py](../cry/cli.py), [commands/scan.py](../cry/commands/scan.py), [commands/fix.py](../cry/commands/fix.py), [commands/net.py](../cry/commands/net.py), [commands/baseline.py](../cry/commands/baseline.py), [commands/pr_comment.py](../cry/commands/pr_comment.py), [commands/menu.py](../cry/commands/menu.py), [commands/check.py](../cry/commands/check.py), [commands/rules.py](../cry/commands/rules.py), [commands/eval.py](../cry/commands/eval.py) |
| **Core Models & Config** | Canonical Pydantic domain models and `.env` / environment provider config | [models.py](../cry/models.py), [config.py](../cry/config.py), [__init__.py](../cry/__init__.py), [__main__.py](../cry/__main__.py) |
| **Scope, Identity & State** | File filtering, `.gitignore`/`.cryignore`, Git diffs, SHA-256 fingerprints, suppressions, baselines | [exclusions.py](../cry/exclusions.py), [git_diff.py](../cry/git_diff.py), [fingerprints.py](../cry/fingerprints.py), [suppressions.py](../cry/suppressions.py), [baseline.py](../cry/baseline.py) |
| **Scanners & Taint** | Multi-engine static scanning, ContextVar error isolation, AST/statement taint | [scanners/base.py](../cry/scanners/base.py), [scanners/secrets.py](../cry/scanners/secrets.py), [scanners/sast.py](../cry/scanners/sast.py), [scanners/taint.py](../cry/scanners/taint.py), [scanners/dependencies.py](../cry/scanners/dependencies.py), [scanners/config_audit.py](../cry/scanners/config_audit.py) |
| **Network Security** | Passive footprint, IP normalization, authorization proof-of-control, SSRF/rebinding guard, active TCP/TLS/HTTP probes | [network_ip.py](../cry/network_ip.py), [network_auth.py](../cry/network_auth.py), [scanners/network.py](../cry/scanners/network.py), [scanners/network_footprint.py](../cry/scanners/network_footprint.py), [scanners/network_probe.py](../cry/scanners/network_probe.py), [scanners/network_tls.py](../cry/scanners/network_tls.py), [scanners/network_http.py](../cry/scanners/network_http.py) |
| **Declarative Rules** | Embedded TOML/JSON catalogs + workspace `.cryrules.*` loading & validation | [rules/models.py](../cry/rules/models.py), [rules/parser.py](../cry/rules/parser.py), [rules/manager.py](../cry/rules/manager.py), [rules/catalog/sast.toml](../cry/rules/catalog/sast.toml), [rules/catalog/secrets.toml](../cry/rules/catalog/secrets.toml) |
| **AI Triage** | Hybrid finding router, structural context graphs, resilient OpenAI-compatible client | [triage/engine.py](../cry/triage/engine.py), [triage/context_graph.py](../cry/triage/context_graph.py), [triage/client.py](../cry/triage/client.py), [triage/prompts.py](../cry/triage/prompts.py) |
| **Remediation** | Deterministic context-derived fix registry, AST/syntax checks, rollback | [remediation.py](../cry/remediation.py) |
| **Reporters** | Rich console cards/tables, JSON, Markdown, OASIS SARIF 2.1.0 | [reporters/terminal.py](../cry/reporters/terminal.py), [reporters/json_reporter.py](../cry/reporters/json_reporter.py), [reporters/markdown.py](../cry/reporters/markdown.py), [reporters/sarif.py](../cry/reporters/sarif.py) |
| **Evaluation** | Synthetic suite, BYOM model comparison leaderboard, OWASP NodeGoat regression | [cry/evals/benchmark.py](../cry/evals/benchmark.py), [evals/runner.py](../evals/runner.py), [evals/schema.py](../evals/schema.py), [evals/real_apps/runner.py](../evals/real_apps/runner.py) |

---

## 3. Canonical Domain Model

All subsystems communicate through typed Pydantic v2 models in [cry/models.py](../cry/models.py), rule schemas in [cry/rules/models.py](../cry/rules/models.py), and triage/taint dataclasses.

```mermaid
classDiagram
    class Verdict {
        <<enumeration>>
        SHIP
        FIX_FIRST
        DONT_SHIP
    }

    class TriageStatus {
        <<enumeration>>
        CONFIRMED_BLOCKER
        WARNING
        LIKELY_FALSE_POSITIVE
        NEEDS_MANUAL_REVIEW
    }

    class Finding {
        +str id
        +str tool
        +str title
        +str description
        +Category category
        +Severity severity
        +str? file_path
        +int? line_start
        +int? line_end
        +str? code_snippet
        +str? cwe_id
        +str? suggested_fix
        +Literal~verified,example~ fix_kind
        +float confidence
        +str? taint_source
        +str? taint_sink
        +str rule_id
        +str fingerprint
        +int occurrence
        +bool is_suppressed
        +bool is_baselined
    }

    class TriagedFinding {
        +Finding finding
        +TriageStatus status
        +float confidence
        +str exploitability_reasoning
        +str plain_english_explanation
        +str fix_recommendation
        +str? suggested_replacement_code
        +Literal~verified,ai,example~? replacement_kind
        +str? triaged_by_model
    }

    class VerdictReport {
        +Verdict verdict
        +str summary
        +str target
        +datetime scanned_at
        +int total_raw_findings
        +list~TriagedFinding~ blockers
        +list~TriagedFinding~ warnings
        +list~TriagedFinding~ likely_false_positives
        +list~TriagedFinding~ suppressed
        +list~TriagedFinding~ baselined
        +int suppressed_count
        +int baselined_count
        +float scan_duration_seconds
        +TokenUsage token_usage
        +str? model_used
        +list~str~ model_switches
        +list~FailoverEvent~ failover_events
        +int skipped_files_count
        +list~str~ file_errors
        +int file_errors_count
        +dict? coverage
    }

    class FailoverEvent {
        +str provider
        +str model
        +str reason
        +int findings_handled
    }

    class TokenUsage {
        +int prompt_tokens
        +int completion_tokens
        +int total_tokens
        +float estimated_cost_usd
    }

    class BaselineData {
        +str cry_version
        +str created_at
        +str target
        +int total_findings
        +list~str~ fingerprints
        +list~BaselineEntry~ findings
    }

    class RuleDefinition {
        +str rule_id
        +str name
        +Category category
        +Severity severity
        +str? cwe_id
        +list~str~ languages
        +list~str~ patterns
        +float? entropy_min
        +float confidence
    }

    VerdictReport "1" *-- "*" TriagedFinding : categorizes
    TriagedFinding "1" *-- "1" Finding : wraps
    VerdictReport "1" *-- "1" TokenUsage : tracks
    VerdictReport "1" *-- "*" FailoverEvent : logs
    VerdictReport --> Verdict : final_decision
    TriagedFinding --> TriageStatus : status
```

**Design Invariants on Models:**
- `Finding.model_post_init` guarantees non-empty `rule_id` (falling back to `cwe_id or title or tool or "UNKNOWN"`) and computes an initial SHA-256 `fingerprint` via `compute_finding_fingerprint` ([cry/fingerprints.py](../cry/fingerprints.py)).
- **No Silent Deletion:** Suppressed (`is_suppressed=True`), baselined (`is_baselined=True`), and `LIKELY_FALSE_POSITIVE` findings are removed from blocking verdict gates, yet remain preserved in `VerdictReport.suppressed`, `VerdictReport.baselined`, and `VerdictReport.likely_false_positives` for audit transparency.

---

## 4. End-to-End Execution Flows

### 4.1 Primary CLI Entrypoint & Exit Code Contract

[cry/cli.py](../cry/cli.py) registers `CryGroup(TyperGroup)` as the `cls` of the Typer root app (`cry`).

| Subcommand / Group | Module Function | Purpose |
| :--- | :--- | :--- |
| `(no args)` | `run_interactive_menu` | Launches interactive 11-option Rich terminal menu |
| `cry configure` | `run_configure_wizard` | Generates `.env` for Groq, OpenRouter, Ollama, or custom OpenAI-compatible APIs |
| `cry guide` | `run_guide` | Displays quickstart cheat sheet and CLI flag reference |
| `cry version` | `run_version` | Prints `cry.__version__` (`0.5.2.1`) |
| `cry check` | `run_check` | Probes `/models` on primary/secondary LLM endpoints, checks Privacy Guard state & scanner readiness |
| `cry scan [targets...]` | `run_scan` | Static & triage scan on file(s), directory, remote Git URL, `'full'`, or `--changed-only` delta |
| `cry full` | `scan(..., full=True)` | Convenience alias running all 5 static/network audit engines across `.` |
| `cry net [target]` | `run_net` | Passive codebase network footprint (default) or authorized active host/TLS/HTTP audit |
| `cry baseline {create,update,prune}` | `cry/commands/baseline.py` | Offline fingerprint snapshot creation, guarded re-snapshot, and stale-entry pruning |
| `cry fix [target]` | `run_fix` | Unified diff preview + strictly verified automated remediation with rollback |
| `cry pr-comment` | `run_pr_comment` | Sticky PR verdict commenter (with `$GITHUB_STEP_SUMMARY` fallback) |
| `cry rules [list\|test]` | `run_list_rules` / `run_test_rules` | Lists the 35 embedded + workspace declarative rules or compiles/validates test cases |
| `cry eval` | `run_eval` | Benchmarks single models (`--no-ai` or LLM), multi-model leaderboards (`--compare`), or NodeGoat (`--real-apps`) |

`ExitCode` ([cry/commands/scan.py](../cry/commands/scan.py)) defines the strict process exit-code contract across `scan`, `full`, `fix`, `baseline`, `pr-comment`, and `CryGroup`:
- **`0` (`ExitCode.SHIP`)**: `Verdict.SHIP`, or `FIX_FIRST` under default `--fail-on blocker`, or any verdict under `--fail-on never`.
- **`1` (`ExitCode.FIX_FIRST`)**: Reserved strictly for `Verdict.FIX_FIRST` when `--fail-on warning` is active.
- **`2` (`ExitCode.DONT_SHIP`)**: `Verdict.DONT_SHIP` when `--fail-on` is `blocker` or `warning`.
- **`3` (`ExitCode.ERROR`)**: Missing target path, invalid `--fail-on` / `--baseline`, missing report, or any unhandled internal exception caught by `CryGroup.main` (prints `"CRY hit an internal error; run with --debug for details"` and withholds traceback unless `--debug` or `CRY_DEBUG=1` is active).

### 4.2 `cry scan` Orchestration Sequence

![End-to-End cry scan Pipeline and CI Exit Code Contract](diagrams/02-scan-dataflow.svg)

<details>
<summary>Mermaid source — cry scan Orchestration Sequence</summary>

```mermaid
sequenceDiagram
    actor User
    participant CLI as CryGroup / scan (cli.py)
    participant Scan as run_scan (commands/scan.py)
    participant Excl as GitIgnoreMatcher / Exclusions
    participant Scanners as Scanners (base.py scope)
    participant Gov as Fingerprints / Suppressions / Baseline
    participant Triage as TriageEngine & LLMClient
    participant Rep as Terminal / JSON / MD / SARIF

    User->>CLI: cry scan target [flags]
    CLI->>Scan: resolve options & settings.override()

    alt Git repo URL
        Scan->>Scan: git clone --depth 1 to TempDir
    else HTTP non-Git URL
        Scan-->>CLI: ExitCode.ERROR (3)
    else Multiple files or --changed-only
        Scan->>Scanners: _scan_single_target_file() per file
    else Directory scan
        Scan->>Excl: build GitIgnoreMatcher + ExclusionStats
        Scan->>Scanners: scan_secrets + scan_sast
        opt not --legacy-default (default since v0.5.3)
            Scan->>Scanners: scan_dependencies + scan_configurations
            Scan->>Scan: _mark_new_in_v053() if not --full
        end
        opt --full or target=="full"
            Scan->>Scanners: scan_network_code_patterns
        end
        Scan->>Scanners: detect_unscanned_languages()
    end

    Scanners-->>Scan: raw findings + file_errors[]
    Scan->>Gov: assign_fingerprints() (sorted occurrence index)
    Gov->>Gov: apply_inline_suppressions() (cry-ignore + required reason)
    opt --baseline or --use-baseline
        Gov->>Gov: filter_baseline_findings() (mark baselined, warn stale)
    end

    Gov->>Triage: active_findings only
    alt --no-ai
        Triage->>Triage: _heuristic_fallback()
    else AI enabled
        Triage->>Triage: Smart Hybrid Routing + ContextGraph + batch size 4
        Triage->>LLM: chat_completion_json() (backoff / failover / Privacy Guard)
    end
    Triage-->>Scan: VerdictReport

    Scan->>Scan: attach file_errors, coverage, skipped_files_summary, deterministic CI sort
    Scan->>Rep: print_verdict_report() + export JSON / Markdown / SARIF
    Scan-->>CLI: compute_exit_code(verdict, fail_on)
    CLI-->>User: Exit 0, 1, 2, or 3
```

</details>

### 4.3 Exclusion, Noise Reduction & Git Diff Pipeline

File traversal is centralized in [cry/exclusions.py](../cry/exclusions.py) to prevent vendor bloat and false alarms:

1. **Exclusion Hierarchy (`should_skip_path`)**:
   - `ALWAYS_SKIP_DIRS`: `.git`, `.venv`, `venv`, `env`, `__pycache__`, `.pytest_cache`, `.ruff_cache`, `.mypy_cache`, `.tox`, `.egg-info` (always skipped even with `--include-vendor`).
   - Size limit: files exceeding `CRY_MAX_FILE_SIZE_MB` (default `5` MB) are skipped as `"oversized"`.
   - `.cryignore`: loaded hierarchically from parent directories down to `root_dir` via `GitIgnoreMatcher`, **honored even when `--include-vendor` is active**.
   - Bypassable exclusions (skipped unless `--include-vendor`): `DEFAULT_EXCLUDED_DIRS` (`node_modules`, `vendor`, `vendors`, `dist`, `build`, `.next`, `.nuxt`, `coverage`), `LOCKFILE_NAMES` (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, etc.), minified/bundled files (`is_minified_or_bundled` checking suffixes like `.min.js`/`.bundle.js`/`.map` plus first-64 KB heuristics: max line length `>1000`, single line `>500`, multi-line avg `>200`, or `sourceMappingURL` with max line `>300`), and `.gitignore` rules.
2. **Scope Intelligence (Tests, Build Configs, Docs):** Unless `--include-tests-and-docs` (`--include-tests`) is passed, `secrets.py` skips docs/tests/build configs during directory scans; `sast.py` skips docs in directory scans and downgrades findings in test/build paths to `Severity.LOW` (`TriageEngine` routes them to `WARNING`).
3. **Git Diff Filtering (`cry/git_diff.py`)**: `--changed-only [ref]` auto-resolves refs (`origin/main`, `main`, `origin/master`, `master`, `HEAD~1`, `HEAD`), combines committed changes (`git diff --name-only --diff-filter=d <ref>`) with working-tree/untracked files (`git status --porcelain`, excluding deleted files), and falls back safely to a full directory scan if Git is unavailable or not a repo.

### 4.4 Finding Identity, Inline Suppressions & Baselines

1. **Deterministic Fingerprints ([cry/fingerprints.py](../cry/fingerprints.py)):**
   - Groups findings by `(normalize_relative_path(file_path), rule_id, normalize_code_snippet(code_snippet))`.
   - Collapses whitespace (`\s+ -> " "`) and normalizes path separators (`\` -> `/`, strips drive letters and `./`) so fingerprints survive line shifts, CRLF/LF differences, and Windows vs Linux runners.
   - Sorts duplicate matches in the same file by `(line_start, line_end, id)` to assign a `0`-based `occurrence` ordinal, then hashes canonical JSON `[norm_rule, norm_path, norm_code, occurrence]` with SHA-256 (`64`-char hex).
2. **Inline Suppressions ([cry/suppressions.py](../cry/suppressions.py)):**
   - Inspects the finding's line and the preceding line for `cry-ignore: <rule-id> reason: <text>` (matching exact `rule_id` case-insensitively or wildcard `*`).
   - Enforces a **mandatory non-empty reason** (`_clean_suppression_reason` strips trailing `*/` / `-->`); directives lacking a reason emit a visible console warning and do not suppress the finding.
3. **Baseline Snapshots ([cry/baseline.py](../cry/baseline.py)):**
   - `.cry-baseline.json` (`BaselineData`) stores a sorted `fingerprints` index alongside `findings` metadata (`BaselineEntry`).
   - During scans (`--use-baseline` or `--baseline <path>`), matching fingerprints are marked `is_baselined=True`, removed from active triage gating, and stale baseline entries (`baseline_fps - seen_fps`) trigger a warning. `cry baseline prune` removes stale hashes without absorbing newly introduced issues.

---

## 5. Deep Dive: Analysis & Rule Subsystems

### 5.1 Static Scanners & Error Isolation Matrix

Every scanner implements `BaseScanner` ([cry/scanners/base.py](../cry/scanners/base.py)) and participates in shared ContextVar error isolation (`file_error_scope`, `active_file_scope`, `record_file_error`). Directory runs (`cry scan`, `cry full`) execute the applicable engines:

| Scanner Engine | Tool ID | Included in `scan` (Default, since `v0.5.3`) | Included in `scan --legacy-default` | Included in `full` / `--full` | Analysis Technique | File Error Isolation |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| **Secrets** ([secrets.py](../cry/scanners/secrets.py)) | `cry-secrets` | Yes | Yes | Yes | `18` built-in regex rules + catalog rules + Shannon entropy (`>= 3.8`) + `_redact_line` masking | `scan_file` wraps `_scan_file_inner` |
| **SAST** ([sast.py](../cry/scanners/sast.py)) | `cry-sast` | Yes | Yes | Yes | `15` built-in rules + catalog rules across 2 passes (per-line + Python `tokenize` logical statements) + AST/taint gates | `scan_file` wraps `_scan_file_inner`; logical-line fallback on any parse/token error |
| **Taint** ([taint.py](../cry/scanners/taint.py)) | `cry-taint` | Via SAST/Network | Via SAST only | Via SAST/Network | Python full-file `ast.NodeVisitor` (`PythonTaintVisitor`); JS/TS statement splitter (`;`) & regex taint map | Resolves `active_file_scope` ContextVars & records `"could not analyze ..."` |
| **Dependencies (SCA)** ([dependencies.py](../cry/scanners/dependencies.py)) | `cry-sca` | **Yes** (new in `v0.5.3`) | No | Yes | JSON (`package.json`, `composer.json`), line specs (`*requirements*.txt`), XML (`pom.xml`) | Each parser wraps `_inner`; `scan_dependencies` catches unexpected errors |
| **Config & Git Audit** ([config_audit.py](../cry/scanners/config_audit.py)) | `cry-config` | **Yes** (new in `v0.5.3`) | No | Yes | `.env` vs `.gitignore` coverage, private-key file headers, `Dockerfile` EOL base/ENV secrets, Compose `docker.sock` | `ConfigAuditScanner.scan_file`, `_scan_sensitive_file`, `_scan_container_config_file` wrapped |
| **Network Code Patterns** ([network_footprint.py](../cry/scanners/network_footprint.py)) | `cry-network` | No | No | Yes | IMDS IPs, link-local IPs, obfuscated IP URLs, cleartext `http://`, taint-gated SSRF sinks | `scan_file_network` wraps `_scan_file_network_inner` |

> **Breaking change in `v0.5.3` (`cry/commands/scan.py`):** plain `cry scan` now also runs Dependencies (SCA) and Config & Git Audit, which previously ran only under `--full`. Only Network Code Patterns (the slowest engine, highest false-positive rate) remains `--full`-only. Findings the new default surfaces that `--legacy-default`/pre-0.5.3 `scan` would not have are title-prefixed `[New in v0.5.3]` for one release cycle (`_mark_new_in_v053` in `cry/commands/scan.py`). `--legacy-default` is a temporary migration flag restoring the pre-0.5.3 default (Secrets + SAST only); it is removed in `v0.6.0`.
>
> **Coverage Transparency:** When `scan` / `full` finds zero scannable `.py`/`.js`/`.ts`/`.jsx`/`.tsx`/`.mjs`/`.cjs`/`.vue` files, `detect_unscanned_languages` checks `UNSUPPORTED_SOURCE_LANGUAGES` (13 extensions including `.php`, `.java`, `.rb`, `.go`, `.cs`, `.cpp`, `.c`, `.kt`, `.swift`, `.rs`, `.scala`) and populates `VerdictReport.coverage` (`{"partial": True, "unscanned_languages": [...]}`).
>
> **Legacy Windows console safety (`cry/cli.py`):** `_make_stdio_encoding_safe()` reconfigures `sys.stdout`/`sys.stderr` with `errors="replace"` at CLI startup, so an emoji/unicode character that a legacy Windows console's `cp1252` codepage can't render (e.g. `🚨` in a verdict panel) degrades to `?` instead of raising `UnicodeEncodeError` and crashing the process before `-o` JSON/Markdown/SARIF export runs.

### 5.2 SAST Two-Pass Logical-Line Engine & Tokenizer Recovery

To catch multi-line vulnerabilities (such as parenthesized `eval(...)`, `os.system(...)`, or `yaml.load(..., Loader=yaml.Loader)`) without breaking legacy single-line fingerprints, `cry/scanners/sast.py` executes two complementary passes on Python files:

![SAST Two-Pass Logical-Line Engine, Tokenizer Recovery and Taint Gates](diagrams/03-sast-taint-recovery.svg)

<details>
<summary>Mermaid source — SAST Logical-Line Recovery Flow</summary>

```mermaid
flowchart TD
    Read["Read Python source lines"] --> NonCode["ast.parse: find docstrings and multiline literals (non_code_lines)"]
    Read --> YamlCtx["ast.parse: collect yaml module/load/SafeLoader aliases"]
    Read --> Tokenize["_build_python_logical_statements via tokenize.generate_tokens"]

    Tokenize -->|Success| Stmts["Build _LogicalStatement across (), [], {}, backslash continuations"]
    Tokenize -->|TokenError, TabError, IndentationError, SyntaxError, ValueError, UnicodeError, Exception| Fallback["_logical_line_fallback: log warning, append note, return empty stmts"]

    Stmts --> Pass1["Pass 1: evaluate physical non-docstring lines"]
    Fallback --> Pass1
    Pass1 --> Pass2["Pass 2: evaluate multi-line _LogicalStatement joined_text (skipping rules already matched in Pass 1 span)"]

    Pass2 --> Verify["Semantic Gates: AST yaml.load check, Python/JS taint gate, remediation.derive_verified_fix()"]
```

</details>

- **Token Normalization (`_join_python_tokens`):** Reconstructs logical statements on a single line while preserving dot/call spacing and Python 3.12+ f-string token boundaries (`FSTRING_START`, `FSTRING_MIDDLE`, `FSTRING_END`).
- **Semantic Deserialization Check (`_is_unsafe_python_deser_statement`):** For `CRY-DESER-001` and `sast-insecure-deserialization-yaml`, parses individual statements via `_parse_single_python_stmt` (and strips incomplete lines that lie inside `multiline_span_lines` during Pass 1 so multi-line `yaml.load(\n  data,\n  Loader=yaml.SafeLoader\n)` is evaluated once cleanly in Pass 2).
- **Resilience Guarantee:** Any `NUL` byte (`\x00`), mixed tabs/spaces (`TabError` in Python `>=3.12`), bad dedent, unterminated string/bracket, or invalid byte sequence triggers `_logical_line_fallback`, which records an explanatory note while preserving all Pass 1 per-line SAST matches.

### 5.3 Intra-File Dataflow Taint Analysis (`cry/scanners/taint.py`)

`taint.py` provides two distinct analyzers gated by file extension:

- **Python (`PythonTaintVisitor(ast.NodeVisitor)`):**
  - Parses the full module AST and traverses functions, assignments (`Assign`, `AnnAssign`), container mutations (`append`, `extend`, `insert`, `update`, `add`), allowlist/validator guards (`if x not in ALLOWED: raise ...`, `assert ...`), and same-file helper function return values (`self.function_defs`).
  - Evaluates expressions recursively across binary concatenations (`+`, `%`), f-strings (`JoinedStr`), `.format()`, `" ".join(...)`, subscripts, and dict/list constructors.
  - Produces `TaintResult` distinguishing literal constants (`is_literal_constant=True`, `confidence=0.15`), sanitized flows (`confidence=0.20`), and confirmed source-to-sink paths (`confidence=0.98–0.99`, full `dataflow_chain`).
- **JavaScript / TypeScript (`_analyze_taint_in_javascript_impl`):**
  - Scans a 50-line lookback window plus intra-line statements preceding the sink using `_split_js_statements` (splits on `;` outside quotes and template literals) and `_process_js_statement` (tracks variable assignments, object/request destructuring `const { x } = req.body`, property mutations `obj.k = ...`, and sanitizers like `DOMPurify.sanitize`, `parseInt`, `validator.escape`, `path.basename`).
  - **Architectural Limitation:** Neither analyzer tracks taint across separate files/modules; JS/TS taint uses regex/statement matching rather than a full TypeScript/JS AST parser.

### 5.4 Declarative Rules Engine (`cry/rules/`)

- **Schema (`RuleDefinition`):** Pydantic model with `rule_id`, `name`, `category`, `severity`, `cwe_id`, `languages`, `patterns`, optional `entropy_min`, `confidence`, `description`, `fix_hint`, `suggested_fix`, `test_positive`, and `test_negative`.
- **Loading Precedence (`RuleManager.reload`):**
  1. Embedded catalogs (`cry/rules/catalog/*.toml`, `*.json`): **35 rules total** (**18** in `sast.toml`, **17** in `secrets.toml`).
  2. Workspace custom rules: `.cryrules.toml`, `.cryrules.json`, `.cryrules.yaml`, `.cryrules.yml` in `workspace_dir` (zero-dependency `_parse_simple_yaml` fallback handles simple YAML rule lists even without PyYAML).
  3. Optional `extra_dirs`.
- **Execution Note:** `secrets.py` (`_CACHED_CATALOG_RULES`) and `sast.py` (`_CACHED_CATALOG_SAST_RULES`) cache loaded catalog rules in module-level globals after the first file scan in a process.

---

## 6. Deep Dive: Network Security & Anti-SSRF Architecture

CRY splits network intelligence into **passive codebase discovery** (default, zero packets) and **authorized active probing** ([cry/network_ip.py](../cry/network_ip.py), [cry/network_auth.py](../cry/network_auth.py), and `cry/scanners/network*.py`).

![Network Intelligence — Passive Footprint and Anti-SSRF Authorization Gates](diagrams/04-network-anti-ssrf.svg)

<details>
<summary>Mermaid source — Network Footprint and Authorization Flow</summary>

```mermaid
flowchart LR
    Target["cry net target"] --> Mode{"--authorize or --footprint or host?"}

    Mode -->|"--authorize"| Verify["DNS TXT or HTTP well-known Challenge"]
    Verify -->|Token Matched| SaveAuth["Persist in .cry/authorizations.json"]

    Mode -->|"--footprint or directory"| Passive["audit_project_network passive=True (0 packets)"]
    Passive --> Normalize["network_ip: normalize dword, hex, octal, IPv6-mapped"]

    Mode -->|"Live host or URL"| DNS["resolve_ip_and_dns"]
    DNS --> Perm{"check_target_permission"}
    Perm -->|Cloud Metadata IP| BlockIMDS["UNCONDITIONAL BLOCK (169.254.169.254 et al.)"]
    Perm -->|Internal IP without allow-local| BlockLocal["BLOCK (require --allow-local)"]
    Perm -->|Public host without authorization| BlockAuth["BLOCK + emit verification token"]
    Perm -->|Authorized or allow-local| Rebind{"verify_ip_before_connect"}
    Rebind -->|Rebound to IMDS or internal IP| AbortRebind["Raise DNSRebindingError and ABORT"]
    Rebind -->|Verified IP pinned| Probe["TCP Ports (cap 100) + Pinned-IP TLS + HTTP Headers/WAF"]
    Probe --> AuditLog["Append JSONL entry to .cry/audit.log"]
```

</details>

### Core Safety Mechanisms

1. **IP Obfuscation Normalization (`cry/network_ip.py`):**
   - `normalize_ip_address` / `detect_ip_obfuscation` unwraps IPv6-mapped IPv4 (`::ffff:127.0.0.1`), 32-bit dword decimals (`2130706433`), hex (`0x7f000001`), mixed-base dotted octal/hex (`0177.0.0.1`, `0x7f.0.0.1`), and BSD 2-/3-part shorthand (`127.1`, `127.0.1`) before classification (`is_cloud_metadata`, `is_loopback`, `is_private_rfc1918`, `is_link_local`, `is_internal`).
2. **Authorization Gate & Audit Trail (`cry/network_auth.py`):**
   - Stores challenges (`cry-verify-<24-hex>`) in `$CRY_HOME/authorizations.json` (`~/.cry` or `.cry/` fallback) and verifies target ownership via DNS TXT (`_cry-challenge.<host>` via Cloudflare DoH or `CRY_DOH_RESOLVER`) or HTTP `GET /.well-known/cry-challenge.txt`.
   - **Hard Metadata Prohibition:** `CLOUD_METADATA_IPS` (`169.254.169.254`, `169.254.169.253`, `fd00:ec2::254`) are blocked unconditionally—even with `--allow-local`.
   - Logs all active scan attempts (`target`, `resolved_ip`, `checks_run`, `is_deep`, `authorization_status`) to `$CRY_HOME/audit.log`.
3. **DNS Rebinding & IP Pinning (`cry/scanners/network_probe.py`, `network_tls.py`, `network_http.py`):**
   - `verify_ip_before_connect` re-resolves non-IP hostnames immediately prior to opening sockets; any shift to internal or metadata ranges raises `DNSRebindingError` and aborts execution.
   - TCP port scans (`15` default ports, `26` with `--deep`, hard cap `100` custom ports) probe the pinned IP and flag exposed `DATABASE_CACHE_PORTS` (Redis `6379`, MongoDB `27017` `CRITICAL`, others `HIGH`).
   - `inspect_ssl_certificate` connects to the pinned `connect_ip` while passing `server_hostname=hostname`, checks weak ciphers (`RC4|3DES|DES|MD5|NULL|EXPORT|CBC`), and with `--deep` probes legacy `TLSv1.0`/`TLSv1.1`.
   - `audit_http_security_headers_and_waf` scores 6 security headers (`A+` through `F`, returning `N/A` if web ports are closed/`service_offline`) and fingerprints 11 CDNs/WAFs/proxies (Cloudflare, CloudFront, Fastly, Akamai, Vercel, Netlify, Imperva, Sucuri, Envoy, Nginx, Caddy).

---

## 7. Deep Dive: AI Triage Engine, Failover & Privacy Guard

`TriageEngine` ([cry/triage/engine.py](../cry/triage/engine.py)) + `LLMClient` ([cry/triage/client.py](../cry/triage/client.py)) decouple finding prioritization from vendor lock-in while minimizing LLM cost and latency.

![AI Triage — Smart Hybrid Routing, Model Failover and Privacy Guard](diagrams/05-triage-failover-privacy.svg)

<details>
<summary>Mermaid source — AI Triage Routing, Failover and Privacy Guard</summary>

```mermaid
flowchart TD
    Active["Active Findings (post suppression & baseline)"] --> CheckNoAI{"--no-ai or unconfigured?"}
    CheckNoAI -->|Yes| Heuristic["_heuristic_fallback (Offline Heuristic Engine)"]
    CheckNoAI -->|No| Route["Smart Hybrid Router"]

    Route -->|Secret Exposure| DetSec["Deterministic BLOCKER or WARNING (test)"]
    Route -->|"Test, Doc, or Build Path"| DetTest["Deterministic WARNING"]
    Route -->|Taint is_literal_constant| DetFP["Deterministic LIKELY_FALSE_POSITIVE"]
    Route -->|Medium CWE-943 Operator Injection| DetOp["Deterministic WARNING"]
    Route -->|"Prod SAST, Network, SCA, or Config"| Context["Build ContextGraph + +/-6 code lines"]

    Context --> Batch["Batch chunks of 4 -> LLMClient.chat_completion_json"]
    Batch -->|HTTP 200 JSON| Parse["_clean_and_parse_json + extract_llm_triage_results"]
    Batch -->|HTTP 400 json_validate_failed| Salvage["Extract failed_generation or retry force_json_format=False"]
    Batch -->|"HTTP 404, 429, or 5xx"| Pool{"FALLBACK_MODELS remaining?"}
    Pool -->|Yes| NextModel["Switch model in candidate_queue"]
    NextModel --> Batch
    Pool -->|No| FailoverCheck{"CRY_FAILOVER enabled?"}
    FailoverCheck -->|No| Backoff["Bounded backoff retry else Heuristic Fallback"]
    FailoverCheck -->|Yes| PGuard{"is_local primary AND remote secondary?"}
    PGuard -->|Yes BLOCKED| PGBlock["Raise PrivacyGuardBlockedError -> Offline Fallback"]
    PGuard -->|No Cloud-to-Cloud or Local-to-Local| Circuit["Activate _secondary_active circuit breaker + FailoverEvent"]
    Circuit --> Secondary["POST secondary_base_url /chat/completions"]
```

</details>

### Key Triage Mechanics

- **Smart Hybrid Routing (`cry/triage/engine.py`):** Deterministic rules resolve secrets, test/doc/build findings, AST/statement literal constants, and low-confidence CWE-943 operator injections locally without spending tokens, reserving LLM calls solely for contextual production findings (`batch_size = 4`).
- **Context Graph Injection ([cry/triage/context_graph.py](../cry/triage/context_graph.py)):** Enriches every LLM prompt item with enclosing function signature, decorators/Express route handlers, detected security libraries (`dompurify`, `helmet`, `csurf`, `bcrypt`, `argon2`, `shlex`, `secrets`, `validator`), and full `TaintResult` dataflow chain.
- **Privacy Guard (`cry/config.py`, `cry/triage/client.py`):** `Settings.is_local_endpoint` checks loopback/local hostnames (`localhost`, `127.0.0.1`, `0.0.0.0`, `::1`, `local`) and private/loopback/link-local/reserved IPs via `ipaddress`. If primary LLM is local and failover targets a remote cloud API, `PrivacyGuardBlockedError` aborts failover and drops back to local offline heuristics—guaranteeing zero accidental source-code exfiltration.
- **Circuit Breaker & JSON Recovery (`cry/triage/client.py`):** Once secondary failover triggers (`_secondary_active = True`), subsequent batches route directly to the secondary endpoint without re-hitting a rate-limited primary. `_clean_and_parse_json` strips Markdown fences, removes trailing commas, and repairs truncated JSON brackets/braces.

---

## 8. Deep Dive: Safe Remediation Engine (`cry fix`)

Automated patching splits strictly between **deterministic context-derived replacements** (`fix_kind="verified"`) and **illustrative guidance** (`fix_kind="example"`), governed by [cry/remediation.py](../cry/remediation.py) and [cry/commands/fix.py](../cry/commands/fix.py).

![Verified Remediation Engine — Safety Gates and Automatic Rollback](diagrams/06-verified-remediation.svg)

- **Verified Spec Registry (`VERIFIED_FIX_SPECS`):** Shared single source of truth for both `derive_verified_fix` and `cry fix --list-supported`, covering **6 rule IDs (8 language-specific fixers)**:
  - `CRY-DESER-001` & `sast-insecure-deserialization-yaml` (`.py`): AST-validated rewrite of `yaml.load(data)` / `Loader=UnsafeLoader` -> `yaml.safe_load(data)` (refuses `*args`, `**kwargs`, nested calls, unknown loaders, or calls inside `arg0`).
  - `CRY-SSL-001` (`.py` `verify=False -> True`; JS/TS `rejectUnauthorized: false -> true`).
  - `CRY-DEBUG-001` (`.py` `DEBUG = True -> False` or `debug=True -> False`).
  - `CRY-CSRF-001` (`.py` `WTF_CSRF_ENABLED` / `csrf_enabled` / `enable_csrf = False -> True`).
  - `sast-jwt-verification-disabled` (`.py` `'verify_signature': False -> True`; JS/TS `ignoreExpiration: true -> false`).
- **Pre-Write & Post-Write Verification Pipeline:**
  1. Rejects empty replacements and any finding with `kind == "example"` (even under `--yes`).
  2. Verifies target path stays inside `project_root` and source snippet matches `normalize_code_snippet` (refuses stale reports after file edits).
  3. **Python (`prepare_and_validate_python_patch`):** Parses patched file with `ast.parse`, diffs lexical scope bindings vs original file to reject newly introduced undefined variables, and deterministically injects missing imports only from `AUTO_ADDABLE_STDLIB_MODULES` (`11` stdlib modules, never third-party packages).
  4. **JS/TS (`check_js_required_imports`, `validate_patched_file_syntax`):** Blocks unimported third-party references (`DOMPurify`, `validator`, `execFile`, `csurf`, `needle`, `axios`, `prisma`, etc.) and validates `.js`/`.mjs`/`.cjs` syntax via `node --check`.
  5. **Scan Re-Verification & Rollback:** Snapshots `before_fps` with `secrets`/`sast` scanners, writes patched content, validates syntax/imports, and re-scans the modified file. Any syntax failure or newly introduced finding triggers immediate automatic rollback to `original_content`. Line shifts in multi-patch files are adjusted dynamically via `file_line_deltas`.

---

## 9. Multi-Format Reporting & CI Feedback

All four report backends consume `VerdictReport` ([cry/models.py](../cry/models.py)) with feature parity for findings, exclusions, coverage gaps, and per-file errors:

| Format | Module | Key Elements & Security Controls |
| :--- | :--- | :--- |
| **Terminal** | [terminal.py](../cry/reporters/terminal.py) | Rich `Panel` banners (`CRY Security Verdict` + sticky `Verdict Summary`), truncated blocker cards (`max_detailed_blockers=5`) & warning table (`max_compact_warnings=10`, `--all` overrides), `⚠️ Analysis Errors`, 80-column safe `Status:` / `Verdict:` notice lines (`DONT_SHIP (N file(s) could not be analyzed)`), token/cost footer |
| **JSON** | [json_reporter.py](../cry/reporters/json_reporter.py) | Full Pydantic `model_dump_json(indent=2)` serialization (`file_errors`, `file_errors_count`, `coverage`, `failover_events`, `suppressed`, `baselined`, `token_usage`) |
| **Markdown** | [markdown.py](../cry/reporters/markdown.py) | Executive verdict badge, metadata header, `Files That Could Not Be Analyzed` section, blockers (`Recommended Fix:` vs `Example (not applicable as-is):`), warnings, transparent false positives, suppressed/baselined table; also renders `ProjectNetworkReport` / `NetworkAuditReport` |
| **SARIF 2.1.0** | [sarif.py](../cry/reporters/sarif.py) | OASIS SARIF 2.1.0 (`runs[0].tool.driver.rules` with CWE tags, sorted `results` with `%SRCROOT%` URIs, `partialFingerprints["cry/v1"]` omitting `primaryLocationLineHash`, `suppressions` `inSource`/`external`, `runs[0].properties.fileErrors`, `_mask_snippet_secrets` on `sk-`/`ghp_`/`AKIA`/`sk_live_` prefixes) |
| **PR Comments** | [pr_comment.py](../cry/commands/pr_comment.py) | Sticky `<!-- cry-pr-comment-marker -->` upsert (`GET`/`PATCH`/`POST` on GitHub Issues Comments API), secret masking on snippets (`max_len=300`), automatic fallback to `$GITHUB_STEP_SUMMARY` on HTTP 403 / network error / missing `GITHUB_TOKEN` |

---

## 10. Evaluation Harnesses, CI/CD & Distribution

### 10.1 Three-Tier Evaluation Architecture

1. **Synthetic Ground-Truth Suite ([evals/runner.py](../evals/runner.py), [evals/schema.py](../evals/schema.py)):**
   - Evaluates **13 cases** defined in [evals/datasets/ground_truth.json](../evals/datasets/ground_truth.json) (`7` vulnerable CWE-89/798/601/78/22/918/502, `6` safe traps; stored outputs `evals/results/v0.3.json` and `evals/results/v0.4.json` both record Precision `1.0`, Recall `1.0`, F1 `1.0`).
2. **BYOM Model Comparison Benchmark ([cry/evals/benchmark.py](../cry/evals/benchmark.py), `cry eval`):**
   - Runs `scan_secrets + scan_sast + scan_network_code_patterns` + single/multi-model `LLMClient` (`fallback_models=[]` for isolated model scoring) or `--no-ai`, scoring `ModelBenchmarkScorecard` (`precision`, `recall`, `f1_score`, `latency_seconds`, `actionable_patch_rate`, `token_usage`) and computing `ModelComparisonLeaderboard.get_recommendation()` (ranked by lowest `false_negatives`, highest `f1_score`, lowest latency, lowest cost).
3. **Real-Apps Regression Benchmark ([evals/real_apps/runner.py](../evals/real_apps/runner.py), `cry eval --real-apps`):**
   - Runs strictly offline (`include_tests_and_docs=False`, `TriageEngine._heuristic_fallback`) against pinned **OWASP NodeGoat** (`c5cb68a7084e4ae7dcc60e6a98768720a81841e8`) declared in [evals/real_apps/manifest.json](../evals/real_apps/manifest.json).
   - Verifies regression snapshot invariance (**7 blockers, 4 warnings**; file & CWE `finding_checks`) alongside `16` confirmed ground-truth cases (**5 found, 11 missed, `31.25%` recall** stored in [evals/results/real_apps_nodegoat.json](../evals/results/real_apps_nodegoat.json)), sanitizing local/runner paths before export.

### 10.2 CI/CD, Packaging & Test Verification

| Artifact | Purpose & Hardening Controls | File |
| :--- | :--- | :--- |
| **CI Matrix** | `ubuntu-latest`, Python `3.11` & `3.12`, SHA-pinned actions, `permissions: contents: read`, runs `ruff check`, `ruff format --check`, `mypy` (`strict = true`), `pytest` | [.github/workflows/ci.yml](../.github/workflows/ci.yml) |
| **Release Binaries** | Tag `v*` matrix (`ubuntu-latest`, `macos-latest`, `windows-latest`), Python `3.11`, `21` exact runtime pins, `pyinstaller==6.22.3`, `.sha256` checksum emission (`--add-data` rule catalog) | [.github/workflows/build-binaries.yml](../.github/workflows/build-binaries.yml), [requirements-build.txt](../requirements-build.txt) |
| **Composite GitHub Action** | `10` inputs (`path`, `fail-on`, `baseline`, `ai`, `model`, `base-url`, `api-key`, `sarif`, `changed-only`, `include-vendor`); isolates `api-key` exclusively in `CRY_LLM_API_KEY` env var | [action.yml](../action.yml) |
| **Pre-Commit Hook** | Offline staged-file hook invoking `cry scan --no-ai --ci --fail-on blocker` with `pass_filenames: true` | [.pre-commit-hooks.yaml](../.pre-commit-hooks.yaml) |
| **Hardened Container** | `FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34`, non-root `USER cry` (`10001`), `WORKDIR /workspace`, strict `.dockerignore` blocking `.env`/`tests/`/`evals/`/`.git` | [Dockerfile](../Dockerfile), [.dockerignore](../.dockerignore) |
| **Local Wrappers** | Cross-platform `.venv` auto-discovery runners invoking `python -m cry.cli` | [cry.cmd](../cry.cmd), [scripts/cry.sh](../scripts/cry.sh) |
| **Automated Test Suite** | `27` test files (`247` collected test cases covering scanners, AST/JS taint, rules, failover, Privacy Guard, network auth/SSRF/DNS rebinding, SARIF/CI/PR comments, Docker/workflow hygiene, error isolation, and `cry fix` rollback) | `tests/test_*.py` |

---

## 11. Architectural Tradeoffs & Known Boundaries

Observed directly from the current implementation (`v0.5.2.1`):

1. **Intra-File Scope in SAST & Taint:** `PythonTaintVisitor` tracks assignments and same-file helper calls, and `_analyze_taint_in_javascript_impl` tracks statement-level flows within a 50-line window; neither tracks cross-module call chains across separate files, nor does JS/TS use a full AST parser.
2. **Module-Level Catalog Caching:** `secrets._CACHED_CATALOG_RULES` and `sast._CACHED_CATALOG_SAST_RULES` cache loaded rules after the first scan within a Python process. This makes multi-file scans fast, though long-lived Python callers modifying `.cryrules.*` mid-process must clear module caches or instantiate `RuleManager` directly.
3. **SCA Manifest Dispatch Coverage:** `_scan_dependency_manifest` parses 4 manifest formats (`package.json`, `*requirements*.txt`, `pom.xml`, `composer.json`) against built-in vulnerability/lifecycle rules without parsing lockfiles (`package-lock.json`, `poetry.lock`) or `pyproject.toml`/`Pipfile` yet (even though `_scan_single_target_file` accepts `pipfile` filenames).
4. **In-Process Validation vs. Host Runtime Checks:** Static SAST/Secret detection assumes `.py` and `.js/.ts/.jsx/.tsx/.mjs/.cjs/.vue` files; projects written solely in unsupported languages (Go, Java, Rust, PHP, etc.) report `coverage.partial = True` rather than failing or silently returning `SHIP` without notice.
5. **Rule Test Counter Nuance:** In `RuleManager.test_rules()`, failing `test_positive` or `test_negative` assertions appends to `results["failed_rules"]` (which `cry rules test` checks to report failure), though `results["valid_rules"]` is still incremented after breaking from the sample loop.
