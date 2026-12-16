# Changelog

All notable changes to the CRY project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.5.3] - 2026-12-16

### Added
- **Local pre-push CI guard (`githooks/pre-push`)**: Runs the exact same checks `.github/workflows/ci.yml` runs (`ruff check`, `ruff format --check`, `mypy`, `pytest`) before a push leaves the machine. Enable per clone with `git config core.hooksPath githooks`; bypass for one push with `git push --no-verify`. Auto-detects the repo's `.venv` interpreter.

### Changed
- **BREAKING: Default `cry scan` scope widened (`cry/commands/scan.py`, `cry/cli.py`)**: Default `cry scan` (without `--full`) now also runs the Dependency/Supply-Chain (SCA) scanner and the Config & Git audit scanner, which previously ran only under `--full`. This closes a false-assurance gap where a plain `cry scan` could return `SHIP` on a project with known-vulnerable dependencies or exposed config/git secrets. The Network/SSRF code-pattern scanner remains `--full`-only (it is the slowest scanner and carries the highest false-positive risk). Findings newly surfaced by this change in default-mode scans are prefixed `[New in v0.5.3]` in their title for one release cycle so existing users notice what changed; the marker is not applied under `--full` (which already ran these scanners before this change).
  - **Migration path**: pass `--legacy-default` to restore the pre-0.5.3 default (Secrets + SAST only). This flag is temporary and will be removed in `v0.6.0`.
  - The startup banner now shows one of three distinct engine lines depending on mode (full / legacy-default / new default) so the active scan scope is always visible.

### Fixed
- **Windows legacy-console crash before report export (`cry/cli.py`)**: Fixed an unhandled `UnicodeEncodeError` (`cp1252` can't encode emoji such as `🚨`/`✓`/`⚠` used in terminal output) that could crash the process while printing the verdict panel — before `-o` JSON/Markdown/SARIF export ran — silently losing the report file on some Windows terminals. `sys.stdout`/`sys.stderr` are now reconfigured at startup to replace unencodable characters instead of raising.
- **`lodash` vulnerable-version regex gap (`cry/scanners/dependencies.py`)**: The regex previously missed `4.17.0`–`4.17.20`; corrected to flag the full vulnerable range up to the actual patched version `4.17.21`.
- **Unsupported-language silent `SHIP` (`cry/scanners/sast.py`, `cry/commands/scan.py`, `cry/models.py`)**: A project containing only unsupported source languages (PHP, Java, Ruby, Go, C#, C/C++, Kotlin, Swift, Rust, Scala) previously scanned clean and returned `SHIP` with no indication that nothing was actually analyzed. Added `detect_unscanned_languages()` and a `coverage` field on `VerdictReport`; terminal and JSON output now report partial coverage explicitly.
- **`requirements.txt`/manifest files miscounted as "docs" in exclusion stats (`cry/exclusions.py`, `cry/scanners/secrets.py`)**: Added `is_dependency_manifest_file()` so manifest files are recorded under their own `manifest` skip-reason instead of being misleadingly counted as documentation.
- **Maven/Composer manifest parsing (`cry/scanners/dependencies.py`)**: Added `pom.xml` and `composer.json` parsing (previously only `package.json`/`requirements.txt` were scanned for vulnerable pinned versions).
- **Dockerfile end-of-life base image detection (`cry/scanners/config_audit.py`)**: Flags EOL base images (`python:2.x`, `node:<=12`, `ubuntu:14.04/16.04`, `centos:6/7`, `debian:7/8/9`, etc.) in Dockerfiles.
- **Legacy Python 2 syntax detection (`cry/scanners/sast.py`)**: Flags bare `print`/`exec` statements and `except X, e:` syntax as an informational finding.
- **Secrets scanner placeholder false positives (`cry/scanners/secrets.py`)**: Added generic `api_key`/`apikey` keyword and repeated-single-character value (`"xxxxxxxxxxxx"`) placeholder detection, without weakening existing fixture-based secret-detection tests.
- **CI lint failure (`cry/scanners/taint.py`)**: A loop variable named `field` shadowed the `field` imported from `dataclasses` (ruff `F402`), which only surfaces when linting the full `cry`/`tests` tree (not per-file checks) — renamed the loop variable.

### Security / Data Accuracy
- **Corrected and audited dependency advisory data (`cry/scanners/dependencies.py`)**: Introduced a `VulnEntry` dataclass carrying an optional `source` advisory URL per entry. Verified against official sources (GHSA/NVD): corrected the Spring4Shell entry's artifact from the incorrect `spring-core` to the actually-affected `spring-webmvc` (GHSA-36p3-wjmg-h94x); corrected PHPMailer's `min_safe` from `5.2.18` to `5.2.20` (5.2.18 itself had a follow-on RCE, CVE-2016-10045, GHSA-5f37-gxvh-23v6); **removed** a `symfony/http-kernel` entry whose cited CVE could not be verified against an official source rather than keeping an unconfirmed claim. The 11 pre-existing npm/pip entries predating this dataclass are marked `source=None` (not yet individually re-audited) and are flagged in their finding description as "not yet individually verified for this entry" pending a full audit.

---

## [0.5.2.1] - 2026-12-02

### Fixed
- **Python Tokenizer Fallback (`cry/scanners/sast.py`, `cry/remediation.py`)**: Fixed unhandled `TabError` (plus `IndentationError`, `TokenError`, `SyntaxError`, `ValueError`, `UnicodeError`, and unexpected exceptions) in Python logical-line construction (`_build_python_logical_statements()`), falling back to existing per-line matching without deferring/suppressing findings and logging a fallback note (`Logical-line analysis unavailable...`); handled NUL-byte `ast.parse()` `ValueError` under Python 3.11 in `_extract_python_yaml_context()`, `_parse_single_python_stmt()`, and `_parse_single_python_statement()`.
- **Per-File Error Isolation Across Scanners (`cry/scanners/base.py`, `cry/scanners/{secrets,sast,taint,dependencies,config_audit,network_footprint}.py`, `cry/commands/scan.py`)**: Wrapped per-file work of all six scanners with `record_file_error()`, `file_error_scope()`, and `active_file_scope()` so an unexpected exception on one file is caught, logged, and recorded as `"could not analyze <file>: <ExceptionType>"` while scanning continues on remaining files; added a non-dict guard for `package.json` manifests.
- **Unanalyzed File Reporting (`cry/models.py`, `cry/reporters/{json_reporter,terminal,sarif,markdown}.py`)**: Exposed `file_errors` and `file_errors_count` on `VerdictReport` (JSON), printed `"could not analyze <file>: <ExceptionType>"` lines and `<VERDICT> (<N> file(s) could not be analyzed)` in terminal summaries and `summary`, added `runs[0].properties.fileErrors` / `fileErrorsCount` in SARIF 2.1.0 output, and added an **Unanalyzed Files** section to Markdown reports.
- **CLI Global Error Handler & Exit Code Mapping (`cry/cli.py`, `cry/commands/scan.py`, `README.md`)**: Added `CryGroup(TyperGroup)` on `app` so unhandled internal exceptions print `"CRY hit an internal error; run with --debug for details"` and exit cleanly with code **`3`**, outputting full tracebacks only when `--debug` or `CRY_DEBUG=1` is enabled; explicitly documented exit code `1` as reserved for `FIX_FIRST` with `--fail-on warning` and exit code `3` for tool, configuration, or internal errors.
- **Release Workflow SHA-256 Comment (`.github/workflows/build-binaries.yml`, `tests/test_action_and_precommit.py`)**: Replaced the malformed 63-character `pyinstaller-6.22.3.tar.gz` sdist digest comment with the PyPI-verified 64-character SHA-256 (`05eb2f5615503e72939a7224d68b4aff572c6b0438ee4a17d0a4b481f399362d`) and added offline validation asserting 40-hex commit SHAs and 64-hex SHA-256 digests across workflow and requirements files.

### Changed
- **Dockerfile Base Image Digest Pin (`Dockerfile`, `tests/test_docker_hygiene.py`)**: Pinned `FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34` (verified multi-arch OCI manifest index via Docker Hub registry API) and added `test_dockerfile_pins_base_image_to_sha256_digest()`.
- **Version Alignment**: Bumped CRY to `0.5.2.1` across `pyproject.toml`, `cry/__init__.py`, `Dockerfile`, `evals/real_apps/manifest.json`, `evals/real_apps/runner.py`, `README.md`, `BENCHMARK.md`, and `docs/GITHUB_SETUP.md`.

---

## [0.5.2] - 2026-11-28

### Added
- **Docker Context Exclusion ([`.dockerignore`](.dockerignore))**: Excludes `.env`, `.env.*` (keeping `.env.example`), `.git`, caches (`__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`), virtual environments, `build/` & `dist/`, `*.sarif`, `.cry-baseline.json`, `node_modules`, and `tests/` / `evals/` / `targets/` clones and caches from container build contexts, plus automated hygiene tests in `tests/test_docker_hygiene.py`.
- **Pinned Build Lockfile ([`requirements-build.txt`](requirements-build.txt)) & Binary SHA-256 Checksums**: Added a pinned Python `3.11+` runtime dependency lockfile generated from the verified `.venv`, and updated `.github/workflows/build-binaries.yml` to generate and upload `<artifact_name>.sha256` files alongside each binary artifact.
- **Deterministic Fix Coverage Listing (`cry fix --list-supported`)**: Added `VERIFIED_FIX_SPECS`, `FixShapeExample`, `VerifiedFixSpec`, `get_supported_verified_fix_specs()`, and `format_supported_verified_fixes()` in `cry/remediation.py` as the single source of truth shared by `derive_verified_fix()` and `cry fix --list-supported`, plus a **What `cry fix` Can and Cannot Repair** section in `README.md` and parity tests in `tests/test_fix_command.py`.
- **PyYAML & Python Logical-Line Tests and Fixtures**: Added `tests/fixtures/yaml_load_vulnerable.py` and `tests/fixtures/yaml_load_safe.py` (covering single-line, multi-line, positional, keyword, and `from yaml import load` cases), along with new unit tests across `tests/test_sast_scanner.py`, `tests/test_fix_command.py`, `tests/test_fingerprints.py`, and `tests/test_action_and_precommit.py`.

### Changed & Fixed
- **Dockerfile Hardening (`Dockerfile`, `README.md`)**: Replaced `COPY . /src` with explicit packaging/source copies (`pyproject.toml`, `README.md`, `LICENSE`, `cry`), created dedicated non-root `USER cry` (`UID`/`GID` `10001`), kept `WORKDIR /workspace`, documented read-only workspace mounts (`-v "$PWD":/workspace:ro`) with separate writable `/reports` mounts, and left a `# TODO` to digest-pin `python:3.11-slim`.
- **Binary Release Workflow Hygiene (`.github/workflows/build-binaries.yml`, `README.md`)**: Pinned `pyinstaller==6.22.3` (official PyPI release `2026-09-12`), installed runtime dependencies from `requirements-build.txt` + `pip install --no-deps .` (with `# TODO`s for cross-OS `--require-hashes` lockfiles and aligning `openai` in `pyproject.toml`), kept `permissions: contents: read` and 40-char SHA-pinned actions, and documented in `README.md` that binaries are unsigned workflow artifacts built on GitHub runners that require checksum verification.
- **Python Logical-Line Matching (`cry/scanners/sast.py`, `cry/rules/catalog/sast.toml`)**:
  - Uses Python's `tokenize` module (`tokenize.generate_tokens`) to assemble multi-line Python statements across parentheses, brackets, braces, and backslash continuations while skipping comments and multiline string constants, reporting the statement's first line (`line_start`) for existing built-in and catalog SAST rules and deduplicating by `(rule_id, file_path, line_start)` so single-line fingerprints remain unchanged.
  - Updated `CRY-DESER-001` and `sast-insecure-deserialization-yaml` with AST validation to catch missing loaders, positional loaders, and `Loader`/`UnsafeLoader`/`FullLoader`/`CLoader`/`CFullLoader` across `yaml.load` and imported `from yaml import load` calls while ignoring `yaml.safe_load`, `SafeLoader`/`CSafeLoader` (keyword or positional), and unrelated `load()` functions.
- **Deterministic Multi-Line `cry fix` Support (`cry/remediation.py`, `cry/commands/fix.py`)**: Extended `_derive_python_yaml_safe_load` to handle single-line and multi-line `yaml.load(f)`, positional `yaml.load(f, yaml.FullLoader)`, and `Loader=...` calls while strictly refusing extra arguments, nested calls, unknown loader variables, and bare `from yaml import load` calls; updated `run_fix` to preserve indentation across dedented multi-line verified fixes and track cumulative line-number deltas across multi-fix runs in a single file.
- **Documentation & Version Alignment**: Bumped CRY to `0.5.2` (`pyproject.toml`, `cry/__init__.py`, `Dockerfile`, `evals/real_apps/manifest.json`, `evals/real_apps/runner.py`, `README.md`, `BENCHMARK.md`, `docs/GITHUB_SETUP.md`) and updated Known Limitations (`README.md`) to clarify that JS/TS line-based matching misses unusual shapes and Python logical-line handling applies to existing rules only.

### Unverified
- Live GitHub Code Scanning SARIF upload behavior (including alert tracking on GitHub without `primaryLocationLineHash`)
- Live execution of the composite GitHub Action (`action.yml`) on a real GitHub repository
- Live creation and in-place updating of sticky PR comments (`cry pr-comment`)
- Live fork-PR read-only token fallback to `$GITHUB_STEP_SUMMARY`
- Container image build and execution of `Dockerfile` (`docker` CLI was not installed in the release verification environment)

---

## [0.5.1] - 2026-11-25

### Fixed
- **Safe `cry fix` Remediation (`cry/remediation.py`, `cry/commands/fix.py`)**:
  - Separated deterministic, context-derived fixes (`fix_kind="verified"`) from generic rule example snippets (`fix_kind="example"`). Terminal and Markdown reports now label example snippets as `Example (not applicable as-is)`, and `cry fix` refuses to write them even with `--yes`.
  - Applied fixes (including AI-suggested `suggested_replacement_code`) now validate project-root path boundaries, reject undefined names introduced in Python AST scope (with rollback), check or deterministically insert required stdlib imports, run `node --check` on JavaScript files (warning on TypeScript or missing `node`), and re-run the matching scanner to roll back automatically if any new finding appears.
  - Deduplicated candidate fixes by `(file_path, line_start)` to prevent stale line shifts when multiple findings hit the same line.
- **Documentation & Taint Label Accuracy (`cry/scanners/taint.py`, `cry/triage/context_graph.py`, `README.md`, `BENCHMARK.md`, `docs/MODELS.md`, `SECURITY.md`)**:
  - Restricted `AST` wording exclusively to Python (`ast.NodeVisitor`), updating JavaScript/TypeScript taint analysis descriptions and context-graph labels to `JS/TS Statement Dataflow` / statement-level analysis with pattern matching.
  - Added a Known Limitations section covering non-parser JS/TS taint tracking, lack of cross-file flows, and verified-only `cry fix` execution, and corrected unverified counts/claims to align with `cry rules --count`.
- **SARIF 2.1.0 Fingerprint Alignment (`cry/reporters/sarif.py`, `tests/test_sarif_and_ci.py`)**:
  - Omitted unverified `partialFingerprints.primaryLocationLineHash` while keeping `"cry/v1"` fingerprints, recorded GitHub's official SARIF documentation reference, normalized empty location URIs to `"."`, and added offline OASIS SARIF 2.1.0 structural validation tests.
- **Baseline CLI Argument Handling (`cry/cli.py`, `cry/commands/scan.py`)**:
  - Added `--use-baseline` to `cry scan` and `cry full` (defaulting to `.cry-baseline.json` in the scan target) and rejected option-like `--baseline` values (starting with `-`) with exit code `3` so `--baseline` no longer swallows adjacent flags.

### Added
- **Baseline Lifecycle Subcommands (`cry/baseline.py`, `cry/commands/baseline.py`)**: Added `cry baseline update` (with explicit CI ratchet warning) and `cry baseline prune` to remove stale baseline entries cleanly.
- **Real-GitHub Verification Runbook (`docs/GITHUB_SETUP.md`)**: Documented a step-by-step scratch-repository test plan covering Action blocker gating, Security-tab SARIF upload, sticky PR comment creation/in-place updates, and read-only fork PR `$GITHUB_STEP_SUMMARY` fallback (live GitHub verification remains pending).

### Security & CI
- **Least-Privilege & Pinned Workflows (`.github/workflows/ci.yml`, `.github/workflows/build-binaries.yml`)**: Enforced `permissions: contents: read` on CI and binary build workflows, pinned all third-party actions in `build-binaries.yml` to full commit SHAs, added a TODO to pin `pyinstaller`, and enabled `ruff format --check` and `mypy` verification in `ci.yml`.

---

## [0.5.0] - 2026-11-22

### Added
- **Deterministic Finding Fingerprints**:
  - Deterministic SHA-256 fingerprint on every `Finding` computed over normalized rule ID, relative file path with standard `/` separators, whitespace-normalized code snippet, and occurrence ordinal.
  - Line-shift resilient: findings retain identical fingerprints when code shifts lines due to unrelated changes.
  - Platform-independent: identical hash across Windows `\` and POSIX `/` file paths.
  - Disambiguated duplicate lines: multiple occurrences of identical lines in a single file receive deterministic ordinal indexes.
  - Exposed across data models (`Finding.fingerprint`, `TriagedFinding.fingerprint`) and JSON/SARIF export schemas.
- **Baseline Snapshots & Historical Tracking**:
  - `cry baseline create [TARGET] [-o .cry-baseline.json]`: generates a cryptographic baseline snapshot of current findings.
  - `cry scan --baseline [.cry-baseline.json]`: filters out previously baselined vulnerabilities from active CI gating.
  - Baseline tracking reports baselined count in terminal, markdown, JSON, and SARIF exports.
  - Stale baseline detection: warns visibly when baseline contains fingerprint entries that no longer match any finding in the codebase.
- **Inline Code Suppressions & `.cryignore`**:
  - Inline suppression directives: `// cry-ignore: <rule-id> reason: <text>` and `# cry-ignore: <rule-id> reason: <text>` on same or preceding line.
  - Mandatory justification: suppression requires a non-empty reason; directives without a reason do not apply and emit a visible warning.
  - `.cryignore` exclusion support: excludes path patterns from scanning (evaluated independently of `.gitignore` and enforced even with `--include-vendor`).
  - `--show-suppressed` flag: displays suppressed and baselined findings with reasons in terminal and markdown reports.
- **OASIS SARIF 2.1.0 Exporter, `--ci` Mode & Git Diff Scanning**:
  - `cry scan --format sarif -o results.sarif` and `--sarif results.sarif`: generates OASIS SARIF 2.1.0 JSON reports compatible with GitHub Code Scanning alerts and IDE viewers.
  - Mapped severity levels (`CRITICAL`/`HIGH` -> `error`, `MEDIUM` -> `warning`, `LOW`/`INFO` -> `note`).
  - Embedded CWE tags only when present (`external/cwe/cwe-xxx`).
  - Partial fingerprints (`primaryLocationLineHash` and `cry/v1`) using deterministic finding fingerprints.
  - Automatic credential redaction: secrets in code snippets are safely masked (`ghp_***`, `sk-***`).
  - Preserves inline and baseline suppressions in SARIF results (`kind: inSource` / `kind: external`).
  - `--ci` mode: non-interactive plain console output (no color escapes or spinners) with deterministic finding ordering.
  - `--changed-only [ref]`: scans only files modified or staged relative to a Git comparison ref (`auto`, `main`, `HEAD~1`, `origin/main`), with visible fallback to full scan when Git is unavailable or ref does not exist.
- **GitHub Composite Action & Pre-Commit Hook**:
  - `action.yml`: Official composite GitHub Action with marketplace branding (`icon: 'shield', color: 'blue'`).
  - Configurable inputs for `path`, `fail-on`, `baseline`, `ai`, `model`, `base-url`, `api-key`, `sarif`, `changed-only`, and `include-vendor`.
  - Secret protection: `api-key` is supplied exclusively via the `CRY_LLM_API_KEY` environment variable and is never echoed in logs or CLI argument vectors.
  - `.pre-commit-hooks.yaml`: Pre-commit hook (`id: cry`) running `cry scan --no-ai --ci --fail-on blocker` on staged files.
  - Native multi-file CLI scanning (`cry scan file1.py file2.js`) for pre-commit integration.
- **Sticky PR Comments with Step Summary Fallback**:
  - `cry pr-comment`: Posts and updates sticky security verdict comments on GitHub Pull Requests using the GitHub REST API.
  - Sticky updating: Uses hidden HTML marker `<!-- cry-pr-comment-marker -->` to update the existing comment on re-runs instead of spamming PR threads.
  - Formats verdict badge, counts table (Blockers, Warnings, Suppressed, Baselined), and top blockers with masked code snippets.
  - Graceful read-only token fallback: Catches `HTTP 403 Forbidden` (standard on fork PRs with default `GITHUB_TOKEN`) and appends the Markdown audit to `$GITHUB_STEP_SUMMARY` without failing the CI pipeline.
  - Auto-detection from CI environment: Resolves PR number, repository, and token from `GITHUB_REF`, `GITHUB_EVENT_PATH`, `GITHUB_REPOSITORY`, and `GITHUB_TOKEN`.
- **Automated Remediation Engine (`cry fix`)**:
  - `cry fix [TARGET]`: Interactive remediation command displaying unified diffs for findings with suggested replacements.
  - Pre-application verification: Compares target file slice with finding's `code_snippet`; refuses to apply if lines changed since scan.
  - Post-application verification & rollback: Re-checks syntax (`ast.parse` for Python, `json.loads` for JSON) after modification; automatically rolls back changes if a syntax error is introduced.
  - Boundary check: Enforces that target files reside strictly inside the scanned project root (`is_relative_to`), refusing to touch outside files.
  - Flags: `--dry-run` (preview diffs without modifying disk) and `--yes` (apply without prompting, with explicit caution notice).
  - Indentation preservation: Automatically matches existing line indentation for clean formatting.

### Changed
- Bumped version to `0.5.0` in `pyproject.toml` and `cry/__init__.py`.
- Updated `BENCHMARK.md` with v0.4.2 vs v0.5.0 benchmark comparison (showing 0 recall drop and 0 new false positives).
- Updated `README.md` with complete documentation for CI gating, SARIF export, GitHub Action, pre-commit hook, `cry fix`, `cry baseline`, and `cry pr-comment`.

---

## [0.4.2] - 2026-11-22

### Added
- **Deterministic CI Exit Codes (`cry scan`, `cry full`)**:
  - Defined standard exit codes: `0` (SHIP), `1` (FIX_FIRST), `2` (DONT_SHIP), `3` (tool or configuration error).
  - Added `--fail-on {blocker,warning,never}` flag (default: `blocker` -> exit code 2 only on blockers, ensuring CI backwards compatibility while gating deployment).
  - Documented CI gating patterns and exit code tables in `README.md` under "Using CRY in CI".
- **Independent Ground-Truth Benchmark & Privacy Sanitization**:
  - Separated regression snapshot (7 blockers, 4 warnings) from independent ground-truth evaluation in `evals/real_apps/manifest.json`.
  - Added independent ground truth for OWASP NodeGoat pinned commit (`c5cb68a7084e4ae7dcc60e6a98768720a81841e8`): 16 confirmed intentional vulnerabilities + 1 unconfirmed.
  - Evaluation runner now reports genuine recall over confirmed ground truth (31.25%: 5 found, 11 missed), listings of missed bugs, unconfirmed findings needing review, downgraded/excluded findings, and skipped files.
  - Relabeled 13-sample dataset as "synthetic regression suite" and removed synthetic baseline row.
  - Eliminated local path and username privacy leaks across `BENCHMARK.md`, runner output, and results JSON via `sanitize_display_path`.
- **Accurate Rule Catalog & Secret Documentation**:
  - Added `cry rules --count` CLI option (reports exact 35 declarative rules: 17 secrets, 18 SAST).
  - Annotated `cry/rules/catalog/secrets.toml` with provider documentation URLs, confidence scores, and format classifications (`exact`, `loose`, `context-based`).
  - Corrected documentation claims to cite exact rule counts and format provenance.
- **Configurable DNS Resolver & Honest Audit Logging**:
  - Replaced "immutable" claims in `cry/network_auth.py` with "append-only local file".
  - Network scan audit write failures now emit a visible warning instead of silently swallowing exceptions.
  - Added `CRY_DOH_RESOLVER` environment variable (defaults to Cloudflare DoH `https://cloudflare-dns.com/dns-query`, supports Google DoH or `system` to use OS resolver).
- **Repository Hygiene & CI**:
  - Added GitHub Actions workflow (`.github/workflows/ci.yml`) using pinned commit SHAs for Python 3.11 and 3.12 running `pytest`, `ruff`, and `mypy`.
  - Added `SECURITY.md` (vulnerability disclosure policy and supported versions).
  - Added `CONTRIBUTING.md` (development setup, testing principles, and PR guidelines).
  - Configured `asyncio_default_fixture_loop_scope = "function"` in `pyproject.toml`.
- **Interactive Menu Multi-Selection & Scan Customization (`cry`)**:
  - Interactive parameter customization in Options 1 (Quick Scan) and 2 (Full Project Audit): toggle `--include-vendor`, `--include-tests-and-docs`, `--all` terminal rollup mode, and direct export to Markdown (`-m`) or JSON (`-o`) without needing manual CLI flags.
  - Interactive benchmark selection (Option 5): choose between Real-App Ground Truth (OWASP NodeGoat pinned commit), Synthetic Regression Suite (13 ground-truth cases), and Side-by-Side Multi-Model Comparisons.
- **Cross-Platform Zero-Virtualenv Runners**:
  - Added Windows launcher `cry.cmd` that dynamically locates Python, virtualenv, or PATH and executes CRY from anywhere.
  - Added macOS/Linux POSIX launcher `scripts/cry.sh`.
  - Added GitHub Actions workflow (`.github/workflows/build-binaries.yml`) building standalone, self-contained single-file binaries (`cry-windows.exe`, `cry-macos`, `cry-linux`) via PyInstaller.
  - Added multi-stage production `Dockerfile` for containerized environments.

### Fixed
- **Unverified Model Name Elimination & Fallback Validation**:
  - Removed unverified `qwen/qwen3.8-27b` from all configs, menu defaults, documentation, and test assertions.
  - Default inference models are restricted strictly to user-configured models (`CRY_MODEL`, `CRY_FALLBACK_MODELS`).
  - Added automatic scan-time validation of configured fallback models against the provider's `/models` endpoint, visibly warning once if a model is unavailable.
- **Taint Analysis & NoSQL Security Analysis**:
  - **JS Taint Analysis Single-Line Resolution**: Resolved false positive where sanitizer assignment and database sink on a single line (e.g. `const id = parseInt(req.query.id); db.query(\`SELECT * FROM u WHERE id = ${id}\`);`) was flagged as SQL injection. Added statement-level splitting and pattern-matching tracking for single-line multi-statements, ternaries (`cond ? parseInt(req.query.id) : 0`), chained calls (`validator.escape(req.query.id.toString())`), and inline template interpolations.
  - **NoSQL Operator Injection (`CRY-NOSQL-002`)**: Expanded rule detection to cover query objects built directly from unvalidated request properties (e.g. `db.users.find({ name: req.body.name, pass: req.body.pass })`) which permit operator injection payloads (e.g. `{"$ne": null}`). The rule flags these as a low-confidence `WARNING` (CWE-943, Medium severity) rather than a deployment blocker, and safely suppresses detection when explicit type casting (`String()`, `parseInt()`, `typeof === "string"`) or schema validation (`zod`, `Joi`, `yup`) is present nearby.
- **Active Model Catalog & Provider Resilience**:
  - Migrated default Groq LLM model from sunset `llama-3.1-8b-instant` to active high-throughput `openai/gpt-oss-20b` (with configurable fallback models).
  - Added OpenRouter secondary fallback support (`CRY_FAILOVER=on`) with Privacy Guard boundaries.
  - Added terminal UX hints in `cry configure` explaining hidden key entry to prevent shoulder-surfing, plus masked key confirmation upon saving.
- **Documentation & CLI Guide**:
  - Updated `cry guide` with `--include-vendor`, `--include-tests-and-docs`, `--all`, and in-repo runners.
  - Updated `README.md` with comprehensive v0.4.2 release highlights and runner cheat sheet.

---

## [0.4.1] - 2026-11-19

### Fixed
- **CLI Architecture & Terminal UX**:
  - Restructured monolithic `cry/cli.py` and `cry/scanners/network.py` into modular command submodules (`cry/commands/`) and network engines (`cry/scanners/network_*.py`).
  - Implemented smart terminal table rollup: displays the top 10 actionable warnings in terminal with categorized summaries for remaining items to eliminate terminal overflow, while preserving full vulnerability details in Markdown (`-m`) and JSON (`-o`) exports. Added `--all` (`-a`) to inspect all items in terminal.
- **Network & Host Intelligence**:
  - Added IPv6 dual-stack socket probing (`AF_INET6` fallback) for `localhost` to reliably probe modern dev servers binding to `::1` (e.g. Vite on Node 18+).
  - Excluded internal security engines, rule catalogs, and benchmark datasets (`evals/datasets`) from self-flagging in network scans.
- **Multi-Model Triage Resilience**:
  - Added automatic JSON salvage from `failed_generation` and constraint-free fallback retry when LLM providers (e.g. Groq) return `HTTP 400 json_validate_failed`.
  - Added resilient JSON cleanup (`_clean_and_parse_json`) supporting markdown fences, trailing commas, and truncated bracket recovery.
  - Sanitized verdict summary banners to prevent raw API error dumps.
- **Accuracy & Noise Reduction**:
  - Filtered false positive credential alarms in documentation files (`.md`, `.rst`, `.txt`, `docs/`) and obvious placeholder examples (`user:password`, `<PASSWORD>`, `xxxx`, `changeme`).
  - Downgraded findings in test, mock, fixture, and build configuration files (`Gruntfile.js`, `webpack.config.js`) from blockers to non-blocking warnings (`TriageStatus.WARNING`) and tagged with file provenance.
  - Added CLI flag `--include-tests-and-docs` to restore full blocker severity when auditing test suites or documentation.
  - Fixed `.gitignore` directory and file exclusion accounting in `cry/exclusions.py` so ignored file counts and reason statistics are accurately recorded in scan summaries.
- **Taint Analysis**:
  - Closed confirmed taint tracking gaps in Python (`ast.NodeVisitor` AST) and JavaScript/TypeScript (statement-level pattern matching): propagated taint across string concatenation, f-strings, `str.format`, `%` formatting, `.join()`, and template literals.
  - Propagated taint across dictionary subscripting (`d["k"]`), list indexing, and attribute access.
  - Integrated sanitizers and allowlist guard checks (`int()`, `float()`, `shlex.quote()`, `DOMPurify.sanitize()`, and domain/path allowlist validation).
- **Vulnerability Detection**:
  - Added detection for NoSQL Injection: MongoDB `$where` clauses with string concatenation or template interpolation (`CRY-NOSQL-001`, Critical, CWE-943) and unvalidated query operator injection (`CRY-NOSQL-002`, High, CWE-943).
  - Added detection for Server-Side Request Forgery (`CRY-SSRF-001`, Critical, CWE-918) flagging dynamic outbound HTTP requests (`needle`, `axios`, `fetch`, `requests`, `httpx`) lacking strict allowlists or normalized IP verification.
- **Real-App Benchmark Harness**:
  - Replaced misleading claims regarding Juice Shop, NodeGoat, and DVWA with an authentic real-app benchmark harness (`cry eval --real-apps`) backed by `evals/real_apps/manifest.json`.
  - Pinned OWASP NodeGoat to commit `c5cb68a7084e4ae7dcc60e6a98768720a81841e8` with documented ground truth (7 blockers, 4 warnings).
  - Relabeled synthetic test samples as "synthetic regression suite" across all code, datasets, and documentation.
  - Rewrote `BENCHMARK.md` to display actual execution outputs, timestamps, and verifiable commit hashes.

### Removed
- Removed off-mission host telemetry and Linux system health monitoring (`cry/system_health.py`, `scripts/system_health.sh`, and `cry check --report`) to focus exclusively on application and network security scanning.

---

## [0.4.0] - 2026-11-18

### Added
- **Rules Catalog Expansion**:
  - **Secrets Catalog (`secrets.toml`)**: Added prefix-based patterns (documented in provider docs where linked in the rule file) for OpenRouter (`sk-or-v1-`), Anthropic (`sk-ant-api03-`), Pinecone (`pcsk_`), LangSmith (`lsv2_pt_`), and Replicate (`r8_`). Added context-aware, Shannon-entropy rules for Cohere and Together AI API keys.
  - **Web & Framework SAST (`sast.toml`)**: Added precision sink rules for Flask/Jinja2 SSTI (`render_template_string`), Prisma raw SQL injection (`$queryRawUnsafe`, `$executeRawUnsafe`), disabled JWT verification (`verify=False`, `ignoreExpiration: true`, `algorithm: 'none'`), CORS reflection with credentials (`Access-Control-Allow-Credentials: true`), and Vue `v-html` non-constant binding without sanitizer.
  - **AI-Application Rules (`sast.toml`)**: Added detection for prompt construction taking untrusted tainted inputs (`CWE-1427`), excessive agency in agent tools (`CWE-1426`), unvalidated LLM output passed to execution sinks (`eval`, `exec`, `subprocess.Popen`), RAG file ingestion, and frontend exposures of server-side AI API tokens.
- **Multi-Model Failover & Privacy Guard**:
  - Opt-in automatic failover (`CRY_FAILOVER=on`) across primary and secondary inference providers on HTTP 429 rate limits or 5xx server errors.
  - **Privacy Guard**: Hard boundary preventing source code targeted at local inference endpoints (`localhost`, `127.0.0.1`, `ollama`) from ever failing over to remote cloud APIs.
  - Provider model validation (`cry check`) querying provider `/models` endpoints.
  - Comprehensive documentation in `docs/MODELS.md` covering model selection, latency, accuracy, cost, and privacy.
  - Interactive configuration wizard in `cry configure` with hidden password prompts (`password=True`).
- **Passive Network Footprint Analysis (`cry net --footprint .`)**:
  - Multi-format IP normalization engine (`cry/network_ip.py`) canonicalizing dword decimal integers (`2130706433`), hex (`0x7f000001`), dotted octal (`0177.0.0.1`), IPv6-mapped IPv4 (`::ffff:127.0.0.1`), AWS IMDSv2 IPv6 (`fd00:ec2::254`), and shortened BSD notation.
  - SSRF obfuscation detection flagging non-standard IP representations designed to bypass regex blocklists.
  - Hardcoded Cloud Metadata and Link-Local address detection in source code and configurations.
  - Passive project footprint mode discovering all declared endpoints without transmitting a single network packet.
- **Authorized Active Network Probing (`cry net TARGET`)**:
  - **Pre-flight Target Authorization Gate**: Mandatory proof of control (DNS TXT record `cry-verification=<token>` or HTTP `/.well-known/cry-challenge.txt`) before probing public hosts.
  - Verification CLI workflow: `cry net TARGET --authorize`.
  - Local scanning safety: Probing loopback or private RFC-1918 subnets requires explicit `--allow-local`.
  - Permanent Cloud Metadata Protection: `169.254.169.254` is strictly prohibited from active probing under all circumstances.
  - **DNS Rebinding Defense**: Real-time IP re-resolution before socket connections aborts if a public domain shifts to internal subnets.
  - **Active TCP Reachability**: Probing default top 15 ports or user-supplied `--ports` (capped at 100 ports max) with short 1.5s timeouts and rate limiting.
  - **Public Database Exposure Alerts**: High/Critical severity alerts when PostgreSQL, MySQL, Redis, MongoDB, or Elasticsearch are exposed on public IPs.
  - **Deep TLS & Cipher Review**: Certificate validity, expiration alerts (< 30 days), weak cipher detection (RC4, 3DES, CBC), and legacy protocol probes (TLS 1.0/1.1) with honest platform OpenSSL limitation documentation.
  - **Edge CDN / WAF Detection**: Informational identification of Cloudflare, CloudFront, Fastly, Akamai, Vercel, Netlify, and Imperva.
  - **Service Offline Detection**: Automatically detects when a target service is offline (`FILTERED`/`CLOSED`) and gracefully skips HTTP security header evaluation, rendering a dedicated `STATUS: SERVICE OFFLINE` indicator.
  - **Audit Logging**: Immutable local scan records written to `~/.cry/audit.log` (with automatic fallback to `.cry/audit.log`).
  - **Non-Certifying Observability Assurance**: Strict policy stating CRY reports technical observations and never claims a host is "secure".

### Changed
- Bumped version to `0.4.0`.
- Expanded interactive CLI menu Option `[3]` into a guided sub-menu with 4 network actions.
- Updated `BENCHMARK.md` with v0.3 vs v0.4 ground-truth metrics.
- Updated `README.md` with modern rules, failover, passive footprinting, and active network authorization guides.

---

## [0.3.0] - 2026-11-17

### Added
- Multi-model evaluation and side-by-side comparison command (`cry eval --compare`).
- Structured JSON and Markdown export for evaluation reports.
- Initial declarative rules engine structure.

### Planned (Not shipped in this release)
- Adoption features planned for future releases:
  - Stable finding fingerprints resilient to line shifts.
  - Baseline support (`cry baseline create`, `cry scan --baseline`).
  - Inline suppressions with mandatory reasons (`cry-ignore: <rule-id> reason: <text>`).
  - Path exclusions with `.cryignore`.
  - SARIF 2.1.0 output export (`cry scan --format sarif -o results.sarif`).
  - Deterministic exit codes (0 = SHIP, 1 = FIX_FIRST, 2 = DONT_SHIP, 3 = Tool Error).
  - GitHub Action (`action.yml`), PR comments, and pre-commit hook.
  - Automated code fix suggestions (`cry fix`).

---

## [0.2.0] - 2026-11-15

### Added
- Initial AST taint dataflow visitor for Python and regex pattern matcher for JavaScript/TypeScript.
- Default exclusions for vendor directories (`node_modules`, `vendor/`), lockfiles, and minified bundles.
- Supply-chain SCA scanner and config audit engines.
- Rich terminal output and interactive welcome menu.
- Synthetic regression evaluation suite of 13 paired test cases scored across OWASP Top 10 categories (derived from synthetic mock test cases, not real-app clones).

---

## [0.1.0] - 2026-11-13
- Initial release of CRY CLI security scanner.
- Regex-based Secrets and SAST scanners.
- LLM-assisted context triage and risk reasoning engine.
