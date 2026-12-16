# ⚡ CRY Security Platform

> **"Know if you're safe to ship."**  
> An open-source application and network security testing & triage platform for indie developers, solo founders, and fast-moving teams. CRY combines multi-engine static scanning, intra-file taint dataflow tracking (Python AST via `ast.NodeVisitor`, JS/TS statement-level pattern matching), zero-dependency declarative rules, BYOM AI model benchmarking, and passive/authorized network footprint discovery to deliver plain-English verdicts (`SHIP`, `FIX_FIRST`, `DONT_SHIP`).

[![Release](https://img.shields.io/badge/release-v0.5.3-blueviolet.svg)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![Code Style](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![Type Checked](https://img.shields.io/badge/types-mypy-blue.svg)](http://mypy-lang.org/)

> [!NOTE]
> ### 🚀 Release v0.5.3 Highlights
> - **⚠️ Default `cry scan` Scope Widened (Breaking Change) & Windows Fix (`v0.5.3`)**: Plain `cry scan` now also runs **Supply-Chain (SCA)** and **Config & Git Audit** (previously `--full`-only); pass `--legacy-default` to keep the old Secrets+SAST-only default for one release cycle (removed in `v0.6.0`). Findings newly surfaced by this change are title-prefixed `[New in v0.5.3]`. Also fixed a Windows legacy-console `UnicodeEncodeError` crash that could silently lose `-o` report files.
> - **Resilience & Integrity Patch (`v0.5.2.1`)**: Restored per-line SAST fallback when Python logical-line tokenization fails (`TabError`, `IndentationError`, `TokenError`, NUL bytes, etc.); isolated per-file failures across all six scanners (`"could not analyze <file>: <ExceptionType>"` surfaced in JSON, terminal, SARIF, and Markdown); global CLI error handler exiting `3` unless `--debug`/`CRY_DEBUG=1`; verified `pyinstaller==6.22.3` sdist SHA-256 and `Dockerfile` `python:3.11-slim` multi-arch `@sha256:...` digest pin.
> - **Hygiene, Logical Lines & Fix Visibility (`v0.5.2`)**: Added `.dockerignore` and non-root `USER cry` container hardening; pinned `pyinstaller==6.22.3`, runtime deps ([`requirements-build.txt`](requirements-build.txt)), and `.sha256` binary checksums; Python `tokenize` multi-line statement matching & full `yaml.load`/`from yaml import load` coverage; and `cry fix --list-supported` shared with the remediation registry.
> * **🛡️ Baseline Snapshots & Stable Fingerprints (`cry baseline`)**: Isolate legacy findings from active CI gates via `.cry-baseline.json`. Deterministic SHA-256 fingerprints ensure findings survive line shifts and code movement.
> * **⚡ Inline Suppressions (`cry-ignore`) & `.cryignore`**: Suppress false alarms directly in code (`// cry-ignore: <rule-id> reason: <text>`). Mandatory non-empty reason enforced. Exclude custom path patterns with `.cryignore`.
> * **📋 OASIS SARIF 2.1.0 & Git Diff Scanning**: Export standard SARIF 2.1.0 (`--format sarif -o results.sarif`) for GitHub Code Scanning alerts. Scan only modified or staged files using `--changed-only [ref]`.
> * **🤖 Composite GitHub Action & Pre-Commit Hook**: Composite GitHub Action (`action.yml`) with `CRY_LLM_API_KEY` env-var isolation; offline staged-file pre-commit hook (`.pre-commit-hooks.yaml`).
> * **💬 Sticky PR Comments (`cry pr-comment`)**: Post and update security verdict comments on GitHub Pull Requests with masked code snippets and `$GITHUB_STEP_SUMMARY` fallback on read-only fork tokens.
> * **🔧 Safe Remediation Engine (`cry fix`)**: Applies only verified context-derived fixes (displaying generic rule templates as `Example (not applicable as-is)` without modifying files), with Python AST scope/import checks, `node --check` on JS, and scanner re-run rollback.
>
> See full details in [CHANGELOG.md](CHANGELOG.md).

---

## 🎯 Why CRY?

AI coding assistants and high-velocity workflows help developers ship faster than ever, but developers without dedicated security operations teams are left unprotected. Traditional security tools often flood terminals with hundreds of noisy warnings without stating what is actually exploitable, while enterprise penetration testing can cost thousands of dollars.

CRY bridges this gap:

1. **Multi-Engine Static & Network Scanning**:
   - **Declarative & Built-In Rules**: `35` catalog rules reported by `cry rules --count` (`17` secret patterns in `cry/rules/catalog/secrets.toml`, `18` SAST patterns in `cry/rules/catalog/sast.toml`), plus `18` built-in secret signatures + Shannon entropy analysis and `15` built-in SAST rules (`SAST_RULES` / `SECRET_RULES` in `cry/scanners/`). Provider documentation links are annotated in `secrets.toml` where applicable.
   - **SAST Vulnerability Scanning**: SQL injection, command injection, dynamic `eval()`, path traversal, prototype pollution, broken crypto, insecure deserialization, Flask/Jinja2 SSTI, Prisma raw queries (`$queryRawUnsafe`), disabled JWT verification, CORS reflection with credentials, and Vue `v-html` XSS.
   - **AI-Application Security**: Pattern detection of prompt concatenation (`CWE-1427`), excessive agency in agent tools (`CWE-1426`), unvalidated LLM output to execution sinks (`eval`/`exec`/`subprocess`), RAG file injection, and frontend AI token exposures.
   - **Supply-Chain SCA**: Dependency manifest auditing (`package.json`, `*requirements*.txt`, `pom.xml`, `composer.json`) flagging malicious lifecycle scripts and vulnerable packages.
   - **Config & Git Hygiene**: Unprotected `.env` files, `.gitignore` coverage gaps, exposed Docker sockets, and debug mode leaks.
   - **Network & SSRF Intelligence**: Detection of Server-Side Request Forgery sinks, Cloud Metadata leaks (AWS/GCP/Azure IMDS `169.254.169.254`), and cleartext HTTP APIs.

2. **Taint Dataflow Analysis & Context Graph**:
   - **Python (`.py`)**: Intra-file AST source-to-sink dataflow tracking via `ast.NodeVisitor`.
   - **JavaScript / TypeScript (`.js`, `.ts`, `.jsx`, `.tsx`)**: Statement-level analysis with pattern matching (splits statements on `;` and tracks variables with regex rules; not AST parser-based).
   - Traces untrusted user inputs (`request.args`, `req.query`, `sys.argv`) through variable assignments and sanitization calls (`int()`, `shlex.quote()`, `DOMPurify.sanitize()`) into execution sinks (`cursor.execute()`, `os.system()`, `open()`, `fetch()`).
   - Structural context graphs capture enclosing function boundaries, decorators, and security middleware for triage.

3. **Zero-Dependency Declarative Rules Engine**:
   - Load and extend rules from `.cryrules.toml`, `.cryrules.yaml`, or `.cryrules.json`.
   - `35` embedded declarative rules in `cry/rules/catalog/` (inspectable via `cry rules` and `cry rules --count`).
   - Built-in regex compilation and positive/negative fixture validation (`cry rules test`).

4. **Bring Your Own Model (BYOM) & AI Benchmarking**:
   - Benchmark candidate AI models (Groq, Ollama, vLLM, OpenAI, Hugging Face) using synthetic regression test cases or real applications (`cry eval`).
   - Side-by-side multi-model comparison (`cry eval --compare model1,model2`) evaluates recall, precision, latency, and token cost across models.

5. **Passive Project Footprint & Authorized Network Scanning (`cry net`)**:
   - **Passive Footprint (Default)**: Running `cry net` or `cry net --footprint .` discovers declared URLs, hosts, and IPs in your codebase without dispatching network packets. Normalizes integer dword, hex, octal, and IPv6-mapped IP formats to catch obfuscated SSRF attempts.
   - **Target Authorization Gate**: Mandatory proof of control (DNS TXT record or HTTP well-known file) before active probes against public hosts.
   - **Safety & Isolation**: Explicit `--allow-local` required for local development targets; permanent blocking of cloud metadata; real-time DNS rebinding defense; and public database/cache exposure alerts.

6. **Offline Heuristic Fallback (Zero LLM Calls)**:
   - Zero LLM API requests and zero token costs with `cry scan --no-ai` or `cry eval --no-ai`.
   - Strictly local execution ensuring source code is not transmitted externally during offline scans.

7. **Smart Noise Reduction & Heuristic Exclusions**:
   - Automatically filters out noisy vendor directories (`node_modules`, `vendor/`, `dist/`, `.next/`, `coverage/`, `.venv`), lockfiles, and minified bundles (`*.min.js`, `*.min.css`).
   - Line-length and source map heuristics flag minified and bundled artifacts even without standard extensions.
   - Respects `.gitignore` rules out-of-the-box and displays full exclusion telemetry in terminal and report outputs.
   - Deep inspection available on demand via `--include-vendor`.

8. **Multi-Model Resilience & Strict Privacy Guard**:
   - Graceful fallback across primary and secondary backup LLM providers when API rate limits (HTTP 429) or transient provider outages occur during triage.
   - **Privacy Guard Guarantee**: Prevents code targeted at local inference endpoints (`localhost`, `127.0.0.1`, `::1`, or private RFC-1918/loopback IPs such as local Ollama/vLLM) from ever failing over to remote cloud APIs.

---

## 🏗️ System Architecture & Design

CRY is engineered as an offline-first, modular pipeline with zero external scanner binary dependencies. Every scan isolates per-file exceptions (`cry/scanners/base.py`), assigns whitespace- and path-normalized SHA-256 fingerprints (`cry/fingerprints.py`), filters suppressions/baselines before AI triage, and strictly separates verified AST/token patches from illustrative examples.

![CRY v0.5.3 High-Level System Architecture](docs/diagrams/01-system-architecture.svg)

> **[Read the full System Design & Architecture Guide →](docs/ARCHITECTURE.md)** (complete class models, module responsibilities, architectural tradeoffs, and 6 SVG diagrams).

### Core Layers & Deep-Dive Diagrams

| Layer | Modules & Responsibilities | Detailed Diagram |
| :--- | :--- | :--- |
| **CLI & Exit Contract** | [`cry/cli.py`](cry/cli.py) (`CryGroup` global boundary exiting `3` on internal errors unless `--debug`/`CRY_DEBUG=1`), [`cry/commands/scan.py`](cry/commands/scan.py) | [End-to-End `cry scan` Pipeline](docs/diagrams/02-scan-dataflow.svg) |
| **Discovery & Scope** | [`cry/exclusions.py`](cry/exclusions.py) (`.cryignore`, `.gitignore`, vendor/lockfile & 64 KB minification heuristics), [`cry/git_diff.py`](cry/git_diff.py) (`--changed-only`) | [High-Level System Architecture](docs/diagrams/01-system-architecture.svg) |
| **Static, Logical-Line & Taint Engines** | [`cry/scanners/`](cry/scanners/) (`secrets`, `sast` 2-pass logical lines + tokenizer error fallback, Python AST & JS statement `taint`, `dependencies`, `config_audit`), [`cry/rules/`](cry/rules/manager.py) (`35` catalog rules + `.cryrules.*`) | [SAST 2-Pass, Recovery & Taint](docs/diagrams/03-sast-taint-recovery.svg) |
| **Identity & Governance** | [`cry/fingerprints.py`](cry/fingerprints.py) (SHA-256 + occurrence index), [`cry/suppressions.py`](cry/suppressions.py) (`cry-ignore` with mandatory `reason:`), [`cry/baseline.py`](cry/baseline.py) (`.cry-baseline.json`) | [End-to-End `cry scan` Pipeline](docs/diagrams/02-scan-dataflow.svg) |
| **Network & Anti-SSRF Gates** | [`cry/network_ip.py`](cry/network_ip.py), [`cry/network_auth.py`](cry/network_auth.py), [`cry/scanners/network_probe.py`](cry/scanners/network_probe.py) (passive footprint, proof-of-control, IMDS hard block, DNS rebinding defense, audit log) | [Passive Footprint & Anti-SSRF Gates](docs/diagrams/04-network-anti-ssrf.svg) |
| **AI Triage & Privacy Guard** | [`cry/triage/`](cry/triage/engine.py) (Smart Hybrid Router, `ContextGraph` enrichment, `LLMClient` candidate failover, `_secondary_active` circuit breaker, offline heuristic fallback) | [Triage Failover & Privacy Guard](docs/diagrams/05-triage-failover-privacy.svg) |
| **Verified Remediation** | [`cry/remediation.py`](cry/remediation.py) (`VERIFIED_FIX_SPECS`), [`cry/commands/fix.py`](cry/commands/fix.py) (AST scope/stdlib import checks, `node --check`, re-scan rollback) | [Verified Remediation & Rollback](docs/diagrams/06-verified-remediation.svg) |
| **Reporters & CI Feedback** | [`cry/reporters/`](cry/reporters/) (`terminal`, `json_reporter`, `markdown`, `sarif` 2.1.0 with `fileErrors` & secret masking), [`cry/commands/pr_comment.py`](cry/commands/pr_comment.py) (`$GITHUB_STEP_SUMMARY` fallback) | [High-Level System Architecture](docs/diagrams/01-system-architecture.svg) |

<details>
<summary>View End-to-End <code>cry scan</code> Pipeline Diagram</summary>

![End-to-End cry scan Pipeline and CI Exit Code Contract](docs/diagrams/02-scan-dataflow.svg)

</details>

### Architecture & Operations Docs

- **[docs/CRY_KNOWLEDGE_REPORT.md](docs/CRY_KNOWLEDGE_REPORT.md)** ([Word `.docx`](docs/CRY_KNOWLEDGE_REPORT.docx)) — Complete project knowledge report with embedded architecture diagrams, system design, operational flows, full rule catalogs, verified test matrix, benchmark breakdowns, and glossary.
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — Detailed system design, Pydantic domain models, sequence flows, resilience boundaries, evaluation harnesses, and packaging layout.
- **[docs/NETWORK.md](docs/NETWORK.md)** — Target ownership verification (`--authorize`), DNS rebinding defense, and active probing policies.
- **[docs/MODELS.md](docs/MODELS.md)** — BYOM model setup, failover configuration, and Privacy Guard isolation.
- **[docs/GITHUB_SETUP.md](docs/GITHUB_SETUP.md)** — Live GitHub Actions, SARIF upload, and PR comment verification checklist.
- **[BENCHMARK.md](BENCHMARK.md)** — Synthetic and OWASP NodeGoat benchmark results and methodology.

---

## 🚀 Quickstart

### 1. Installation Options (Windows, macOS & Linux)

Choose the setup that fits your workflow:

#### Option A: Standalone Global CLI via `pipx` (Recommended — No `.venv` Needed)
`pipx` installs CRY into an isolated environment automatically and places the `cry` executable directly into your system `PATH`. You can run `cry` from **any directory in any terminal** without activating any virtualenv.

**1. Install & Enable `pipx`:**
* **Windows (PowerShell or CMD):**
  ```powershell
  python -m pip install --user pipx
  python -m pipx ensurepath
  ```
  *(Restart PowerShell or your terminal after running `ensurepath`)*
* **macOS:**
  ```bash
  brew install pipx
  pipx ensurepath
  ```
* **Linux (Ubuntu/Debian):**
  ```bash
  sudo apt install pipx
  pipx ensurepath
  ```

**2. Install CRY globally:**
```bash
# Install from local clone:
pipx install .

# Or install directly from GitHub without cloning:
pipx install git+https://github.com/aditya-27bytes/CRY.git
```
*Now open any terminal and simply run `cry` anywhere!*

#### Option B: Standard Global Pip Installation
If you prefer standard `pip` without `pipx`:
```bash
pip install .
# Or user-level:
python -m pip install --user .
```
*(Places `cry` in your Python Scripts/bin folder, accessible everywhere).*

#### Option C: Fast Global Install via `uv`
If you use Astral's fast Python toolchain:
```bash
uv tool install .
# Or run on-demand without installing:
uvx --from . cry --help
```

#### Option D: In-Repo Quick Runner (No Manual Virtualenv Activation)
When working directly inside the cloned repository without activating `.venv`:
* **Windows (PowerShell or CMD):**
  ```powershell
  .\cry.cmd version
  .\cry.cmd full
  ```
* **macOS / Linux:**
  ```bash
  ./scripts/cry.sh version
  ./scripts/cry.sh full
  ```

#### Option E: Standalone Single-File Binary (Zero Python Required)
Build a single, portable executable (`cry.exe` on Windows, `cry` binary on Linux/macOS) with bundled Python runtime and rules:
* **Windows:**
  ```powershell
  pip install -r requirements-build.txt
  pip install --no-deps .
  pip install -c requirements-build.txt pyinstaller==6.22.3
  pyinstaller --onefile --name cry --add-data "cry/rules/catalog;cry/rules/catalog" cry/cli.py
  # Output: dist\cry.exe
  ```
* **macOS / Linux:**
  ```bash
  pip install -r requirements-build.txt
  pip install --no-deps .
  pip install -c requirements-build.txt pyinstaller==6.22.3
  pyinstaller --onefile --name cry --add-data "cry/rules/catalog:cry/rules/catalog" cry/cli.py
  # Output: dist/cry
  ```

> [!WARNING]
> **Unsigned Binaries & Checksum Verification:** Prebuilt binaries produced by [`.github/workflows/build-binaries.yml`](.github/workflows/build-binaries.yml) on GitHub Actions runners (`ubuntu-latest`, `macos-latest`, `windows-latest`) are **unsigned** workflow artifacts (no macOS notarization or Windows Authenticode signature). Always verify the published `.sha256` checksum file downloaded alongside the binary before executing it:
> ```bash
> # Linux:
> sha256sum -c cry-linux-x64.sha256
> # macOS:
> shasum -a 256 -c cry-macos-x64.sha256
> # Windows PowerShell:
> Get-FileHash .\cry-windows-x64.exe -Algorithm SHA256
> ```

#### Option F: Docker (Zero Local Python Runtime Needed)
The container runs as a non-root user (`cry`) with `WORKDIR /workspace`:

```bash
# Build local container:
docker build -t cry-scanner .

# Scan current directory with a read-only workspace mount:
docker run --rm -v "$PWD":/workspace:ro cry-scanner scan . --no-ai

# Scan read-only and write reports to a separate writable mount:
mkdir -p reports
docker run --rm \
  -v "$PWD":/workspace:ro \
  -v "$PWD/reports":/reports \
  cry-scanner scan . --no-ai --json /reports/cry-report.json --markdown /reports/AUDIT.md

# Or export SARIF to the writable mount:
docker run --rm \
  -v "$PWD":/workspace:ro \
  -v "$PWD/reports":/reports \
  cry-scanner scan . --no-ai --format sarif -o /reports/cry.sarif
```
*(In PowerShell on Windows, use `${PWD}` in place of `"$PWD"`.)*

#### Option G: Developer Virtual Environment Setup
If you are developing or contributing to the CRY engine:

```bash
git clone https://github.com/aditya-27bytes/CRY.git
cd CRY
python -m venv .venv
```

##### Activate the Virtual Environment:

* **Windows PowerShell:**
  ```powershell
  .\.venv\Scripts\Activate.ps1
  ```
  *(If PowerShell displays an execution policy restriction: `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`)*

* **Windows Command Prompt (CMD):**
  ```cmd
  .\.venv\Scripts\activate.bat
  ```

* **macOS / Linux:**
  ```bash
  source .venv/bin/activate
  ```

Install CRY in editable development mode:
```bash
pip install -e ".[dev]"
```

Verify the installation:
```bash
cry version
# or: python -m cry version
```

Enable the local pre-push guard so `ruff check`, `ruff format --check`, `mypy`, and `pytest` — the exact same checks `.github/workflows/ci.yml` runs — are caught locally before a failing push instead of after it:
```bash
git config core.hooksPath githooks
```
Skip it for a single push (e.g. a WIP branch) with `git push --no-verify`.

---

### 3. Configure AI Engine & Multi-Model Resilience

CRY supports any OpenAI-compatible API endpoint (Groq, OpenRouter, Ollama, vLLM, LM Studio, OpenAI).

1. Copy the example configuration template:
   ```bash
   cp .env.example .env
   # On Windows PowerShell: Copy-Item .env.example .env
   ```

2. Open `.env` (or run `cry configure`) to set up your primary and backup providers:

   **Option A: Cloud Primary (Groq) + Automatic Secondary Failover (OpenRouter)**
   ```ini
   # --- Primary Provider: Groq Cloud ---
   CRY_LLM_BASE_URL=https://api.groq.com/openai/v1
   CRY_LLM_API_KEY=gsk_your_groq_api_key_here
   CRY_LLM_MODEL=openai/gpt-oss-20b

   # Intra-provider model pool (optional, switched dynamically on HTTP 429 TPM limits)
   # CRY_LLM_FALLBACK_MODELS=model-fallback-1,model-fallback-2

   # --- Secondary Failover Provider: OpenRouter ---
   # Activated automatically if Groq hits total rate limit or transient outage
   CRY_SECONDARY_BASE_URL=https://openrouter.ai/api/v1
   CRY_SECONDARY_API_KEY=sk-or-v1-your_openrouter_key_here
   CRY_SECONDARY_MODEL=meta-llama/llama-3.3-70b-instruct

   # Multi-provider failover switch (on / off)
   CRY_FAILOVER=on
   ```
   > [!NOTE]
   > Model identifiers shown above are illustrative examples. Always verify model IDs against your provider's current list (run `cry check` to query your provider's `/models` endpoint).

   *(Get your free Groq API key at [console.groq.com](https://console.groq.com) and OpenRouter key at [openrouter.ai/keys](https://openrouter.ai/keys)).*

   **Option B: Local Offline via Ollama (No external LLM API calls)**
   ```ini
   CRY_LLM_BASE_URL=http://localhost:11434/v1
   CRY_LLM_API_KEY=ollama
   CRY_LLM_MODEL=llama3.3:70b
   CRY_FAILOVER=off
   ```
   *(Privacy Guard enforces localhost isolation, blocking cloud failover when primary is local).*

3. Validate your configuration and model availability:
   ```bash
   cry check
   # Or using in-repo wrapper: .\cry.cmd check
   ```

---

## 🛠️ CLI Usage Guide

Every command in CRY works as a **seamless, single-line command** with intelligent defaults:

### 1. Launch the Interactive Welcome Menu
```bash
cry
```
Features an interactive terminal menu to scan code, run configuration checks, execute benchmarks, configure LLMs, and inspect rules.

### 2. Full Project Audit (All 5 Scanner Engines)

> [!NOTE]
> **As of `v0.5.3`, plain `cry scan` (no flags) already runs 4 of the 5 engines** — **Secrets**, **SAST**, **Supply-Chain Dependencies (SCA)**, and **Configuration & Git Hygiene**. Only the **Network & SSRF** code-pattern scanner (the slowest engine, with the highest false-positive rate) is gated behind `--full`. Findings that a plain `cry scan` surfaces for the first time because of this change are prefixed `[New in v0.5.3]` in their title for one release cycle. To restore the old pre-0.5.3 default (Secrets + SAST only), pass `--legacy-default` (temporary, removed in `v0.6.0`).

`cry full` adds the Network & SSRF engine on top of the default scan, for a complete end-to-end audit across all 5 engines:
```bash
# Deep full-project audit (adds Network & SSRF on top of the default 4 engines):
cry full

# Or equivalent alias:
cry scan full

# Restore pre-0.5.3 default scope (Secrets + SAST only):
cry scan --legacy-default

# Run offline without LLM:
cry full --no-ai

# Display all findings in the terminal without truncation:
cry full --all
```

### 3. Network Security & IP Host Intelligence
CRY provides passive footprint analysis by default and strictly authorized active network scanning:

```bash
# 1. Passive Project Network Footprint (Default — zero network packets dispatched):
cry net --footprint .
cry net .

# 2. Scan Local Development Service (--allow-local required for localhost / RFC-1918):
cry net localhost:8000 --allow-local
cry net 127.0.0.1:3000 --allow-local

# 3. Prove Ownership of Public Host (Required before probing public targets):
cry net myapp.com --authorize

# 4. Authorized Active Network Audit (Probes ports, database exposures, TLS, and headers):
cry net myapp.com
cry net myapp.com --deep --ports 80,443,5432,6379,8080 -y

# 5. Export network intelligence audit to Markdown:
cry net . -m NET_REPORT.md
```

> See [docs/NETWORK.md](docs/NETWORK.md) for complete details on the target authorization gate, proof of control methods (DNS TXT & HTTP well-known), DNS rebinding defense, and legal use policy.

### 4. Scan Codebases & Single Files
```bash
# Scan current directory with intelligent defaults (auto-skips vendor, minified, and gitignored files):
# Runs Secrets + SAST + Supply-Chain (SCA) + Config & Git by default since v0.5.3; add --full for Network/SSRF too.
cry scan

# Scan specific local path:
cry scan ./my-project
cry scan ./src/routes/auth.py

# Include third-party vendor directories, minified bundles, and lockfiles:
cry scan --include-vendor
cry full --include-vendor

# Include test fixtures, build configs (e.g. Gruntfile), and documentation at full blocker severity:
cry scan --include-tests-and-docs
cry full --include-tests-and-docs

# Display all findings in the terminal without compacting or truncation:
cry scan --all
cry full --all
```

### 5. Scan a Public Git Repository
Shallow-clones into a temporary sandbox, executes scanners and AI triage, outputs the audit report, and cleans up automatically:
```bash
cry scan https://github.com/OWASP/NodeGoat
```

### 6. Fast Deterministic Offline Mode (No LLM Required)
```bash
cry scan --no-ai
cry full --no-ai
```

### 7. Export Audit Reports (Markdown, JSON, & SARIF)
```bash
# Export GitHub/GitLab PR-ready Markdown audit:
cry full -m AUDIT.md
cry scan src/ -m AUDIT.md

# Export machine-readable JSON for CI/CD pipelines:
cry full -o report.json
cry scan src/ -o report.json

# Export standard OASIS SARIF 2.1.0 for GitHub Code Scanning alerts:
cry scan --format sarif -o results.sarif
cry full --sarif results.sarif
```

### 8. Baseline Snapshots & Incremental Adoption (`cry baseline`)
Manage legacy security findings so you can gate on new vulnerabilities without breaking existing builds:
```bash
# Snapshot all current findings into .cry-baseline.json:
cry baseline create .

# Scan repository ignoring findings recorded in default .cry-baseline.json:
cry scan . --use-baseline
cry full --use-baseline

# Or specify a custom baseline snapshot file path:
cry scan --baseline path/to/custom-baseline.json
cry full -b path/to/custom-baseline.json

# Safely remove resolved/stale entries from baseline without hiding new issues:
cry baseline prune .

# Manually re-record all current findings (never automate in CI; inspect diff first):
cry baseline update .

# Inspect baselined and suppressed findings in terminal:
cry scan --use-baseline --show-suppressed
```
*Note: `--baseline PATH` requires an explicit file path so subsequent flags are not consumed as a filename; pass `--use-baseline` to use `<target>/.cry-baseline.json` automatically.*

### 9. Inline Code Suppressions (`cry-ignore`) & `.cryignore`
Suppress false alarms directly in source code or exclude files:
```javascript
// On same line:
const origin = req.headers.origin; // cry-ignore: CRY-CORS-001 reason: public CDN endpoint

// On preceding line:
// cry-ignore: CRY-SQLI-001 reason: internal migration script with validated table names
cursor.execute(f"CREATE TABLE {table_name} (id INT)")
```
> [!IMPORTANT]
> **Mandatory Reason**: Every `cry-ignore` directive requires a non-empty `reason: <explanation>`. Directives without reasons are rejected with a visible warning and will not suppress the finding.

To exclude file paths, add glob patterns to `.cryignore`:
```gitignore
# In .cryignore:
tests/fixtures/**
legacy/**/*.min.js
```

### 10. Git Diff Change Detection (`--changed-only`)
Speed up PR checks by scanning only modified or staged files relative to a Git ref:
```bash
# Auto-detect comparison branch (main, master, HEAD):
cry scan --changed-only

# Specify comparison ref:
cry scan --changed-only origin/main
cry scan --changed-only HEAD~1
```
*Note: If Git is missing or the ref does not exist, CRY emits a visible warning and safely falls back to a full scan.*

### 11. Safe Automated Remediation (`cry fix`)
Preview unified diffs and apply verified, context-derived patches:
```bash
# List rule IDs and code shapes eligible for deterministic verified fixes:
cry fix --list-supported

# Scan and interactively evaluate verified fixes:
cry fix

# Inspect proposed code diffs without modifying files on disk:
cry fix --dry-run

# Evaluate fixes from a saved scan report:
cry fix --report report.json

# Apply verified fixes without interactive prompts (example-only fixes are still never written):
cry fix --yes
```
*Safety guarantees: Only deterministic, context-derived fixes (or AI/report replacements passing full checks) may be applied; generic templates are labeled **`Example (not applicable as-is)`** and skipped even with `--yes`. Patched Python files undergo AST undefined-variable and import validation (and JS files run `node --check` when `node` is installed), plus matching-scanner re-execution with automatic rollback if any check fails or any new finding is introduced. Test/fixture files are skipped by default (`--include-tests` opts in) and paths outside the project root are refused.*

#### What `cry fix` Can and Cannot Repair
Findings without a deterministic verified fix are reported as **`Example (not applicable as-is)`** for manual reference and are **never written to disk**, even with `--yes`. Output of `cry fix --list-supported`:

```text
Supported deterministic verified fixes in `cry fix`:
(Findings without a verified fix are displayed as `Example (not applicable as-is)` and are never written to disk.)

- CRY-DESER-001 [.py]: Replace unsafe yaml.load(...) with yaml.safe_load(data)
    * yaml.load(data) -> yaml.safe_load(data)
    * yaml.load(data, <Loader|UnsafeLoader|FullLoader|CLoader|CFullLoader>) -> yaml.safe_load(data)
    * yaml.load(data, Loader=<Loader|UnsafeLoader|FullLoader|CLoader|CFullLoader>) -> yaml.safe_load(data)
    * Multi-line yaml.load(...) with 1 data argument and optional unsafe loader -> yaml.safe_load(data)
- sast-insecure-deserialization-yaml [.py]: Replace unsafe yaml.load(...) with yaml.safe_load(data)
    * yaml.load(data) -> yaml.safe_load(data)
    * yaml.load(data, <Loader|UnsafeLoader|FullLoader|CLoader|CFullLoader>) -> yaml.safe_load(data)
    * yaml.load(data, Loader=<Loader|UnsafeLoader|FullLoader|CLoader|CFullLoader>) -> yaml.safe_load(data)
    * Multi-line yaml.load(...) with 1 data argument and optional unsafe loader -> yaml.safe_load(data)
- CRY-SSL-001 [.py]: Enable TLS certificate verification (verify=False -> verify=True)
    * call(..., verify=False) -> call(..., verify=True) (single unambiguous keyword)
- CRY-SSL-001 [.js, .ts, .jsx, .tsx, .mjs, .cjs]: Enable TLS certificate verification (rejectUnauthorized: false -> true)
    * { ..., rejectUnauthorized: false, ... } -> rejectUnauthorized: true
- CRY-DEBUG-001 [.py]: Disable debug mode in assignment or app.run call
    * DEBUG = True / app.debug = True -> False
    * app.run(..., debug=True) -> app.run(..., debug=False)
- CRY-CSRF-001 [.py]: Re-enable CSRF configuration flag (False -> True)
    * WTF_CSRF_ENABLED = False / csrf_enabled = False / enable_csrf = False -> True
- sast-jwt-verification-disabled [.py]: Re-enable JWT signature verification ('verify_signature': False -> True)
    * {"verify_signature": False} / options={"verify_signature": False} -> True
- sast-jwt-verification-disabled [.js, .ts, .jsx, .tsx, .mjs, .cjs]: Re-enable JWT expiration validation (ignoreExpiration: true -> false)
    * { ..., ignoreExpiration: true, ... } -> ignoreExpiration: false

Refused automatically: calls with extra arguments, nested calls, unknown loader variables, bare `from yaml import load` calls, and rules not listed above.
```

### 12. Sticky PR Comments (`cry pr-comment`)
Publish and update security audit verdicts on GitHub Pull Requests:
```bash
# Post or update sticky comment on PR #42 (auto-detects repo and token from environment):
cry pr-comment --report report.json --pr 42

# Provide explicit repository and token:
cry pr-comment -r report.json --pr 42 --repo owner/repo --token $GITHUB_TOKEN
```
*Note: On fork PRs where `GITHUB_TOKEN` is read-only (`HTTP 403`), CRY automatically falls back to appending the report to `$GITHUB_STEP_SUMMARY` without failing your pipeline.*

### 13. Bring Your Own Model (BYOM) & AI Benchmarking
Test your own custom models (Groq, Ollama, vLLM, OpenAI, Hugging Face) on 13 ground-truth security evaluation cases:
```bash
# Benchmark your active configured model or offline baseline:
cry eval
cry eval --no-ai

# Benchmark a specific model with report export:
cry eval --model llama3.3:70b -m BENCHMARK.md

# Compare multiple AI models side-by-side with automated recommendation:
cry eval --compare "openai/gpt-oss-120b,llama-3.3-70b-versatile"
```

### 14. Declarative Rules Catalog & Testing
Inspect and validate the embedded Semgrep/Gitleaks catalog or your custom `.cryrules.yaml`:
```bash
# View all active security rules directly:
cry rules

# Filter rules by category:
cry rules -c SECRET_EXPOSURE
cry rules -c INJECTION

# Validate all regexes for syntax errors and ReDoS risks:
cry rules test
```

### 15. Interactive Configuration Wizard
Configure or switch your LLM provider (Groq, Ollama, Custom API) at any time:
```bash
cry configure
```

### 16. Configuration & Readiness Check
Inspect scanner readiness, provider reachability, model availability, and API key presence:
```bash
# Validate scanners, provider reachability, and model availability
cry check
```

---

## 🤖 Using CRY in CI

CRY provides standardized, predictable process exit codes designed for automated CI/CD gating (GitHub Actions, GitLab CI, Bitbucket Pipelines, pre-commit/pre-push hooks):

| Exit Code | Verdict / Meaning | Details |
| :---: | :--- | :--- |
| **`0`** | `SHIP` | Clean repository or findings within failure threshold (safe to ship). |
| **`1`** | `FIX_FIRST` | Reserved strictly for non-blocking warnings when gated with `--fail-on warning`. |
| **`2`** | `DONT_SHIP` | Deployment blocked. Critical production security blocker or active credential leak detected. |
| **`3`** | `ERROR` | Tool, configuration, or unhandled internal error (e.g. missing target path, Git clone failure, invalid CLI flags, or unexpected internal exception — run with `--debug` or `CRY_DEBUG=1` for full traceback). |

### Failure Policy (`--fail-on`)

Control pipeline pass/fail thresholds using `--fail-on {blocker,warning,never}`:

- **`--fail-on blocker` (Default)**: Fails with exit code `2` **only on confirmed blockers** (`DONT_SHIP`). Non-blocking warnings (`FIX_FIRST`, such as mock test secrets or build configs) exit with code `0` so pipelines and existing builds are not broken by non-production warnings.
- **`--fail-on warning`**: Fails strictly on any security finding: exits with code `2` on blockers (`DONT_SHIP`) and code `1` on warnings (`FIX_FIRST`).
- **`--fail-on never`**: Always exits with code `0` regardless of scan findings (useful for advisory scans, PR summary generation, or metrics collection).

### CI Examples

All third-party GitHub Actions are pinned to full commit SHAs following OpenSSF Scorecard supply chain security recommendations.

#### 1. Offline Scan on Push
Runs a fast, deterministic offline security scan on push and blocks the pipeline only on confirmed critical security blockers (`DONT_SHIP`):
```yaml
name: Security Scan (Offline)

on:
  push:
    branches: ["main"]

permissions:
  contents: read

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Check out repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: Set up Python
        uses: actions/setup-python@42375524e23c412d93fb67b491fce71c38 # v5.4.0
        with:
          python-version: "3.11"

      - name: Run CRY Scan
        uses: aditya-27bytes/CRY@v0.5.3 # TODO: pin to release commit SHA after publishing v0.5.3
        with:
          ai: "false"
          fail-on: "blocker"
```

#### 2. Scan with AI Triage (Repository Secret)
Runs automated AI triage on pull requests using a repository secret (API key is passed via environment variable and never echoed in logs):
```yaml
name: Security Audit with AI Triage

on:
  pull_request:
    branches: ["main"]

permissions:
  contents: read

jobs:
  security-triage:
    runs-on: ubuntu-latest
    steps:
      - name: Check out repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: Set up Python
        uses: actions/setup-python@42375524e23c412d93fb67b49958b491fce71c38 # v5.4.0
        with:
          python-version: "3.11"

      - name: Run CRY with AI Triage
        uses: aditya-27bytes/CRY@v0.5.3 # TODO: pin to release commit SHA after publishing v0.5.3
        with:
          ai: "true"
          model: "llama-3.3-70b-versatile"
          api-key: ${{ secrets.CRY_LLM_API_KEY }}
          fail-on: "blocker"
```

#### 3. SARIF Upload to GitHub Code Scanning
Generates SARIF 2.1.0 output (`cry scan --format sarif -o results.sarif`) and uploads it via `github/codeql-action/upload-sarif` (with checked-out source files so `upload-sarif` computes `primaryLocationLineHash` per [GitHub's SARIF support documentation](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning#providing-data-to-track-code-scanning-alerts-across-runs); CRY emits its own fingerprint in `partialFingerprints["cry/v1"]`).

> [!IMPORTANT]
> **Live Upload Status**: SARIF generation is validated structurally offline against SARIF 2.1.0 fields, but upload and alert rendering via `upload-sarif` have **not yet been verified on a live GitHub repository**. See [docs/GITHUB_SETUP.md](docs/GITHUB_SETUP.md) for the scratch-repository test checklist.

```yaml
name: Security Code Scanning (SARIF)

on:
  push:
    branches: ["main"]

permissions:
  contents: read
  security-events: write

jobs:
  sarif-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Check out repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: Set up Python
        uses: actions/setup-python@42375524e23c412d93fb67b49958b491fce71c38 # v5.4.0
        with:
          python-version: "3.11"

      - name: Run CRY SARIF Export
        uses: aditya-27bytes/CRY@v0.5.3 # TODO: pin to release commit SHA after publishing v0.5.3
        with:
          ai: "false"
          sarif: "results.sarif"
          fail-on: "never"

      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@b56ba49b26e50535fa1e7f7db0f4f7b4765d80d1 # v3.28.10
        with:
          sarif_file: results.sarif
```

---

## 🪝 Pre-Commit Hook

CRY provides an automated pre-commit hook that scans staged files locally before commits are created. It runs offline by default and blocks only on confirmed blockers (`DONT_SHIP`):

Add to your `.pre-commit-config.yaml`:
```yaml
repos:
  - repo: https://github.com/aditya-27bytes/CRY
    rev: v0.5.3
    hooks:
      - id: cry
```

Runs strictly offline (`cry scan --no-ai --ci --fail-on blocker`) on staged files passed by `pre-commit`, with no LLM network latency. Measure exact execution speed on your own repository using `pre-commit run cry --all-files`.

---

## 📊 Benchmark Evaluation Suites

CRY includes two benchmark evaluation suites:

### 1. Real-App Benchmark & Regression Snapshot (OWASP NodeGoat)
Evaluates CRY against the pinned OWASP NodeGoat benchmark commit (`c5cb68a7084e4ae7dcc60e6a98768720a81841e8`):
```bash
# Run real-app benchmark against pinned NodeGoat commit
cry eval --real-apps
```
- **Independent Ground-Truth Recall**: **`31.25%`** (5 confirmed vulnerabilities detected out of 16 confirmed intentional flaws in NodeGoat, transparently listing all 11 rule gaps such as commented-out CSRF/helmet middleware and template autoescape settings).
- **Regression Snapshot (Invariance Check)**: **`7` blockers** and **`4` warnings** consistently detected (0 regression diffs).

### 2. Synthetic Regression Suite
A 13-sample regression suite (`evals/results/v0.4.json`) covering standard vulnerability patterns and safe traps:
```bash
# Run regression suite with heuristic fallback
cry eval --no-ai
```
See [BENCHMARK.md](BENCHMARK.md) for full execution logs, methodology, and version comparisons.

---

## 🧪 Running Automated Tests

```bash
# Run full pytest test suite (27 test files, 247 test cases)
pytest -v

# Run linter, formatting check, and static type checker
ruff check cry tests
ruff format --check cry tests
mypy cry tests
```

---

## 🛡️ Known Limitations & Security Model

### 1. What Is NOT Detected or Supported
Based on static analysis constraints and observed during the OWASP NodeGoat real-app benchmark:
* **JS/TS Line-Based SAST & Statement Taint Are Not Parser-Based**: JavaScript and TypeScript SAST pattern matching operates per line, so unusual or multi-line JS/TS code shapes (such as calls or expressions split across lines) can still be missed. JS/TS taint tracking uses statement-level splitting (`;`) and regex pattern matching rather than a full JS/TS AST parser; complex multi-line control flows, destructuring patterns, closures, or indirect assignments may be missed or misclassified. Only Python uses `ast.NodeVisitor` and `tokenize` logical-line assembly.
* **Python Logical-Line Handling Applies to Existing Rules Only**: Multi-line statement joining via Python's `tokenize` module evaluates existing built-in and catalog SAST rules against continuation statements (plus AST validation for `yaml.load` / `from yaml import load`), and does not introduce new rule categories or cross-statement dataflow beyond `PythonTaintVisitor`.
* **Cross-File Flows Are Not Tracked**: Taint dataflow analysis operates strictly within single files. Untrusted values passed across module imports, callbacks across separate files, or global event buses are not tracked.
* **`cry fix` Only Applies Verified Fixes**: `cry fix` applies only deterministic, context-derived fixes listed by `cry fix --list-supported` (or AI/report replacements passing AST scope, import, syntax/`node --check`, and re-scan checks). Generic rule snippets are shown as `Example (not applicable as-is)` and never written to disk, even with `--yes`. JS syntax validation requires `node` in `PATH` and skips TS/JSX files with a warning.
* **Second-Order Vulnerabilities**: Untrusted input stored in a database, cache, or filesystem and retrieved in a separate request cycle is not traced.
* **Template-Based XSS in Custom Engines**: Template injection or DOM XSS where output is rendered through custom template filters outside standard DOM insertion sinks.
* **Business Logic & Access Control Flaws**: Broken Object Level Authorization (IDORs where entity ownership is not validated), workflow bypasses, and privilege escalation logic.
* **Session Lifecycle & Server CSRF State**: Server-side session expiration policies, token revocation state machines, and cookie security flags handled by external reverse proxies.
* **Runtime-Only Vulnerabilities**: Race conditions, thread-safety bugs, memory leaks, and timing side-channels that require active program execution to detect.

### 2. Languages Actually Supported
* **Python (`.py`)**: Intra-file AST taint analysis (`ast.NodeVisitor`), syntax validation, and regex/catalog SAST rules evaluated on both physical lines and `tokenize`-joined logical statements (existing rules only).
* **JavaScript & TypeScript (`.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.vue`)**: Statement-level taint pattern matching (not AST parser-based) and line-based regex/catalog SAST rules.
* **Pattern & Manifest Auditing**: **JSON**, **YAML**, **TOML**, **Dockerfile** (`FROM`/`ENV`), **Docker Compose** (`docker-compose*.yml`/`.yaml`), `package.json`, `*requirements*.txt`, `pom.xml`, `composer.json`.
* **Partial Coverage Disclosure**: If a project contains no statically analyzed Python/JS/TS files, `detect_unscanned_languages()` records detected unsupported source extensions in `VerdictReport.coverage` (`coverage.partial = True`) instead of silently reporting clean coverage.
* **Plaintext Secret Scanning**: UTF-8 text files across the repository (excluding binary files, vendor directories, and minified bundles unless `--include-vendor` is passed).

### 3. Active Network Scanning Authorization Gate
* **Mandatory Pre-flight Proof of Control**: Active probing (`cry net TARGET`) enforces proof of target ownership before probing (DNS TXT verification token `cry-verify-...` or HTTP `/.well-known/cry-challenge.txt`).
* **Local Network Safety**: Probing loopback (`127.0.0.1`, `localhost`) or private RFC-1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) requires explicit `--allow-local`.
* **Permanent Cloud Metadata Protection**: Cloud metadata IP addresses (`169.254.169.254`, `fd00:ec2::254`) are refused from active probing under all circumstances.
* **Observability Assurance**: CRY reports technical observations at scan time only (open ports, TLS attributes, HTTP headers) and never certifies a host as "secure".

### 4. Data Privacy & Egress Disclosure (What Leaves Your Machine)
* **Offline Mode (`cry scan --no-ai`)**: **Sends nothing.** Zero LLM API requests and zero network calls are performed during offline static scanning; analysis runs locally.
* **Hosted AI Triage (`--ai`)**: When AI triage is configured and enabled with a cloud provider (e.g., Groq, OpenRouter), CRY transmits code snippets and file context of flagged potential vulnerabilities to the provider's API endpoint (`CRY_LLM_BASE_URL`). Never configure a public cloud API key if your repository policy forbids sending source code to third-party model providers.
* **Local Inference (Ollama / vLLM)**: When using a local inference endpoint (`localhost` / `127.0.0.1`), model inference requests go only to your configured local endpoint.
* **Multi-Model Failover Boundaries**: Model failover (`CRY_FAILOVER=on`) only activates when explicitly enabled in `.env`, and strictly operates cloud-to-cloud. If your primary LLM is configured as a local endpoint, CRY's Privacy Guard blocks failover to cloud endpoints.
* **DNS Ownership Verification**: Running `cry net TARGET --authorize` sends DNS-over-HTTPS (DoH) queries to **Cloudflare's public DNS service** (`https://cloudflare-dns.com/dns-query`) by default (configurable via `CRY_DOH_RESOLVER`) containing `name={hostname}&type=TXT`. No source code, project files, or credentials are sent to Cloudflare; only the target hostname being authorized is queried.

---

## 📜 Version History & Releases

| Version | Release Date | Key Updates & Capabilities |
| :--- | :--- | :--- |
| **`v0.5.3`** | 2026-12-16 | **Default Scan Scope Widened (Breaking) & Windows Fix**: Plain `cry scan` now runs Supply-Chain (SCA) and Config & Git Audit by default (previously `--full`-only); `--legacy-default` restores the old Secrets+SAST-only default for one release cycle (removed in `v0.6.0`); newly-surfaced findings are title-prefixed `[New in v0.5.3]`. Fixed a pre-existing Windows legacy-console `UnicodeEncodeError` that could crash the scan before `-o` report export ran. Also: `--format` invalid-value rejection (exit `3`), `manifest` exclusion stats category, `pom.xml`/`composer.json` SCA parsing, Dockerfile EOL base image detection, legacy Python 2 detection, corrected/removed unverifiable dependency advisories (Spring4Shell artifact, PHPMailer safe version, unverifiable `symfony/http-kernel` entry removed), and `githooks/pre-push` running CI's exact checks locally. |
| **`v0.5.2.1`** | 2026-12-02 | **Tokenizer Fallback, Per-File Error Isolation & Integrity Fixes**: Fixed `TabError`/malformed Python crash in SAST logical-line builder by falling back to per-line matching with warning notes; isolated per-file errors (`could not analyze <file>: <ExceptionType>`) across all six scanners in JSON/terminal/SARIF/Markdown; added top-level CLI error handler (`--debug`/`CRY_DEBUG=1`, exit code `3` vs `1` for `FIX_FIRST`); corrected `pyinstaller-6.22.3.tar.gz` sdist SHA-256 comment + workflow hash validation test; and pinned `Dockerfile` `python:3.11-slim` to verified multi-arch `@sha256:` digest. |
| **`v0.5.2`** | 2026-11-28 | **Docker/Binary Hygiene, Python Logical Lines & Fix Visibility**: Added `.dockerignore` and non-root `USER cry` container hardening (with digest-pin TODO); pinned `pyinstaller==6.22.3`, `requirements-build.txt`, and `.sha256` checksums in `build-binaries.yml`; Python `tokenize` multi-line statement scanning for existing rules + full `yaml.load`/`from yaml import load` coverage; and `cry fix --list-supported` powered by `VERIFIED_FIX_SPECS`. *(Live GitHub Action/SARIF/PR comment integration and local Docker build remain unverified.)* |
| **`v0.5.1`** | 2026-11-25 | **Hardening, Safety & Documentation Accuracy**: Verified-only `cry fix` (`cry/remediation.py`) with Python AST undefined-name scope checks, stdlib import validation/auto-insertion, `node --check`, and scanner re-run rollback; example snippets marked `Example (not applicable as-is)` and never auto-written; Python-only AST vs. JS/TS statement-level taint claims; GitHub-aligned SARIF (`cry/v1` without unverified `primaryLocationLineHash`); `--use-baseline` & option validation plus `cry baseline update`/`prune`; SHA-pinned least-privilege CI workflows; [`docs/GITHUB_SETUP.md`](docs/GITHUB_SETUP.md). |
| **`v0.5.0`** | 2026-11-22 | **CI/CD Automation, Baselines & Remediation Engine**: Deterministic finding fingerprints; baseline snapshots (`cry baseline`); reason-enforced inline suppressions (`cry-ignore`) & `.cryignore`; OASIS SARIF 2.1.0 exporter (`--format sarif`); Git diff change scanning (`--changed-only`); composite GitHub Action (`action.yml`); pre-commit hook (`.pre-commit-hooks.yaml`); sticky PR comments (`cry pr-comment`) with `$GITHUB_STEP_SUMMARY` fallback; initial `cry fix` with Python AST/JSON syntax rollback. *(Live GitHub Action/SARIF/PR comment integration unverified on a live repo at v0.5.0 release time.)* |
| **`v0.4.2`** | 2026-11-21 | **Interactive Menu Customization & Cross-Platform Runners**: Added scan parameter customization prompts to `cry` menu (`--include-vendor`, `--include-tests-and-docs`, `--all`, export to Markdown/JSON); zero-virtualenv runners (`cry.cmd`, `scripts/cry.sh`, PyInstaller binaries, Docker); Groq active model catalog (`openai/gpt-oss-20b`); OpenRouter secondary failover; terminal hidden key UX. |
| **`v0.4.1`** | 2026-11-19 | **CLI Modularization & Real-App Harness**: Modular `cry/commands/` architecture; terminal warning rollup (< 10 rows); dual-stack IPv6 socket probing; Python AST taint tracking & JS/TS statement pattern matching; NoSQL injection & SSRF rules; OWASP NodeGoat real-app benchmark harness with pinned commit ground truth. |
| **`v0.4.0`** | 2026-11-18 | **Network Security & Failover**: Passive network footprint scanner (`cry net --footprint`); target authorization gate; multi-model failover with Privacy Guard; 35 declarative rules & AI application security rules. |

See [CHANGELOG.md](CHANGELOG.md) for the complete chronological change history.

---

## 📄 License
Apache 2.0. See [LICENSE](LICENSE) for details.
