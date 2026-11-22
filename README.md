# ⚡ CRY Security Platform

> **"Know if you're safe to ship."**  
> An open-source application and network security testing & triage platform for indie developers, solo founders, and fast-moving teams. CRY combines multi-engine static scanning, AST taint dataflow tracking, zero-dependency declarative rules, BYOM AI model benchmarking, and automated project network footprint discovery to deliver plain-English verdicts (`SHIP`, `FIX_FIRST`, `DONT_SHIP`) with exact copy-paste replacement code diffs.

[![Release](https://img.shields.io/badge/release-v0.5.0-blueviolet.svg)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![Code Style](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![Type Checked](https://img.shields.io/badge/types-mypy-blue.svg)](http://mypy-lang.org/)

> [!NOTE]
> ### 🚀 Release v0.5.0 Highlights
> * **🛡️ Baseline Snapshots & Stable Fingerprints (`cry baseline`)**: Isolate legacy findings from active CI gates via `.cry-baseline.json`. Deterministic SHA-256 fingerprints ensure findings survive line shifts and code movement.
> * **⚡ Inline Suppressions (`cry-ignore`) & `.cryignore`**: Suppress false alarms directly in code (`// cry-ignore: <rule-id> reason: <text>`). Mandatory non-empty reason enforced. Exclude custom path patterns with `.cryignore`.
> * **📋 OASIS SARIF 2.1.0 & Git Diff Scanning**: Export standard SARIF 2.1.0 (`--format sarif -o results.sarif`) for GitHub Code Scanning alerts. Scan only modified or staged files using `--changed-only [ref]`.
> * **🤖 Official GitHub Action & Pre-Commit Hook**: Composite GitHub Action (`action.yml`) with secret isolation and pinned SHAs; sub-second staged-file pre-commit hook (`.pre-commit-hooks.yaml`).
> * **💬 Sticky PR Comments (`cry pr-comment`)**: Post and update security verdict comments on GitHub Pull Requests with masked code snippets and `$GITHUB_STEP_SUMMARY` fallback on read-only fork tokens.
> * **🔧 Automated Remediation Engine (`cry fix`)**: Interactive code patching with unified diffs, AST syntax validation, automated rollback on parse errors, and workspace boundary enforcement.
>
> See full details in [CHANGELOG.md](CHANGELOG.md).

---

## 🎯 Why CRY?

AI coding assistants and high-velocity workflows help developers ship faster than ever, but developers without dedicated security operations teams are left unprotected. Traditional security tools flood terminals with 400+ noisy warnings without stating what is actually exploitable, while enterprise penetration testing costs thousands of dollars.

CRY bridges this gap:

1. **Multi-Engine Static & Network Scanning**:
   - **Secrets Detection**: 35 declarative security rules (17 secrets signatures documented in provider docs where linked in the rule file) + Shannon entropy analysis (OpenRouter, Anthropic, Pinecone, LangSmith, Replicate, Cohere, Together AI, Stripe, AWS, GitHub, Supabase, Hugging Face, Slack, Twilio, SendGrid, database URIs). Run `cry rules --count` to verify the active rule count.
   - **SAST Vulnerability Scanning**: SQL injection, command injection, dynamic `eval()`, path traversal, prototype pollution, broken crypto, insecure deserialization, Flask/Jinja2 SSTI, Prisma raw queries (`$queryRawUnsafe`), disabled JWT verification, CORS reflection with credentials, and Vue `v-html` XSS.
   - **AI-Application Security**: Direct detection of tainted prompt construction (`CWE-1427`), excessive agency in agent tools (`CWE-1426`), unvalidated LLM output to execution sinks (`eval`/`exec`/`subprocess`), RAG file injection, and frontend AI token exposures.
   - **Supply-Chain SCA**: Dependency manifest auditing (`package.json`, `requirements.txt`) flagging malicious lifecycle scripts and vulnerable packages.
   - **Config & Git Hygiene**: Unprotected `.env` files, `.gitignore` coverage gaps, exposed Docker sockets, and debug mode leaks.
   - **Network & SSRF Intelligence**: Detection of Server-Side Request Forgery sinks, Cloud Metadata leaks (AWS/GCP/Azure IMDS `169.254.169.254`), and cleartext HTTP APIs.

2. **AST Taint Dataflow Analysis & Context Graph**:
   - Source-to-sink dataflow tracking in Python (`ast.NodeVisitor`) and JavaScript/TypeScript.
   - Traces untrusted user inputs (`request.args`, `req.query`, `sys.argv`) through variable assignments and sanitization boundaries (`int()`, `shlex.quote()`, `DOMPurify.sanitize()`) into execution sinks (`cursor.execute()`, `os.system()`, `open()`, `fetch()`).
   - Structural context graphs capture enclosing function boundaries, decorators, and security middleware to eliminate false alarms.

3. **Zero-Dependency Declarative Rules Engine**:
   - Load and extend rules from `.cryrules.toml`, `.cryrules.yaml`, or `.cryrules.json`.
   - 17+ embedded high-signal rules curated from Gitleaks and Semgrep/OWASP standards.
   - Fast built-in rule validation and testing (`cry rules test`).

4. **Bring Your Own Model (BYOM) & AI Benchmarking**:
   - Benchmark candidate AI models (Groq, Ollama, vLLM, OpenAI, Hugging Face) using synthetic regression test cases or real applications (`cry eval`).
   - Side-by-side multi-model comparison (`cry eval --compare model1,model2`) evaluates recall, precision, latency, and token cost across models.

5. **Passive Project Footprint & Authorized Network Scanning (`cry net`)**:
   - **Passive Footprint (Default)**: Running `cry net` or `cry net --footprint .` discovers every declared URL, host, and IP in your codebase without dispatching any network packets. Normalizes integer dword, hex, octal, and IPv6-mapped IP formats to catch obfuscated SSRF attempts.
   - **Target Authorization Gate**: Mandatory proof of control (DNS TXT record or HTTP well-known file) before active probes against public hosts.
   - **Safety & Isolation**: Explicit `--allow-local` required for local development targets; permanent blocking of cloud metadata; real-time DNS rebinding defense; and public database/cache exposure alerts.

6. **100% Offline Heuristic Fallback**:
   - Zero external API calls, zero latency, and zero token costs with `cry scan --no-ai` or `cry eval --no-ai`.
   - 100% private security analysis ensuring no proprietary source code ever leaves your machine.

7. **Smart Noise Reduction & Heuristic Exclusions**:
   - Automatically filters out noisy vendor directories (`node_modules`, `vendor/`, `dist/`, `.next/`, `coverage/`, `.venv`), lockfiles, and minified bundles (`*.min.js`, `*.min.css`).
   - Line-length and source map heuristics flag minified and bundled artifacts even without standard extensions.
   - Respects `.gitignore` rules out-of-the-box and displays full exclusion telemetry in terminal and report outputs.
   - Deep inspection available on demand via `--include-vendor`.

8. **Multi-Model Resilience & Strict Privacy Guard**:
   - Graceful fallback across primary and secondary backup LLM providers when API rate limits (HTTP 429) or transient provider outages occur during triage.
   - **Privacy Guard Guarantee**: Prevents code targeted at local models (`localhost`, `127.0.0.1`, `ollama`) from ever failing over to remote cloud APIs.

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
  pip install pyinstaller
  pyinstaller --onefile --name cry --add-data "cry/rules/catalog;cry/rules/catalog" cry/cli.py
  # Output: dist\cry.exe
  ```
* **macOS / Linux:**
  ```bash
  pip install pyinstaller
  pyinstaller --onefile --name cry --add-data "cry/rules/catalog:cry/rules/catalog" cry/cli.py
  # Output: dist/cry
  ```
*(You can also download prebuilt binaries from GitHub Releases generated by our automated cross-platform build workflow).*

#### Option F: Docker (Zero Local Python Runtime Needed)
```bash
# Build local container:
docker build -t cry-scanner .

# Scan current directory:
docker run --rm -v ${PWD}:/workspace cry-scanner scan .
```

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

   **Option B: 100% Private Offline via Ollama (Zero data leaves your machine)**
   ```ini
   CRY_LLM_BASE_URL=http://localhost:11434/v1
   CRY_LLM_API_KEY=ollama
   CRY_LLM_MODEL=llama3.3:70b
   CRY_FAILOVER=off
   ```
   *(Privacy Guard automatically enforces localhost isolation, strictly blocking any external cloud failover).*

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
Scans the entire project end-to-end across **Secrets**, **SAST**, **Supply-Chain Dependencies (SCA)**, **Configuration & Git Hygiene**, and **Network & SSRF Security**:
```bash
# Deep full-project audit:
cry full

# Or equivalent alias:
cry scan full

# Run 100% offline without LLM:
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

# Scan repository ignoring previously baselined vulnerabilities:
cry scan --baseline .cry-baseline.json
cry full -b .cry-baseline.json

# Inspect baselined and suppressed findings in terminal:
cry scan --show-suppressed
```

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

### 11. Automated Remediation Engine (`cry fix`)
Preview unified diffs and interactively apply recommended code patches:
```bash
# Scan and interactively prompt to apply fixes:
cry fix

# Inspect proposed code diffs without modifying files on disk:
cry fix --dry-run

# Apply fixes from a saved scan report:
cry fix --report report.json

# Batch apply fixes without interactive prompts (risky):
cry fix --yes
```
*Safety features: Pre-application checks verify target lines still match the finding; post-application checks verify file syntax (Python AST/JSON) and roll back automatically if a syntax error is introduced; boundary checks refuse to touch any file outside the project root.*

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
| **`1`** | `FIX_FIRST` | Non-blocking warnings or medium flaws present. Returned only when gated with `--fail-on warning`. |
| **`2`** | `DONT_SHIP` | Deployment blocked. Critical production security blocker or active credential leak detected. |
| **`3`** | `ERROR` | Scanner tool or configuration error (e.g. non-existent target path, Git clone failure, invalid CLI flags). |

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

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Check out repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: Set up Python
        uses: actions/setup-python@42375524e23c412d93fb67b49958b491fce71c38 # v5.4.0
        with:
          python-version: "3.11"

      - name: Run CRY Scan
        uses: aditya-27bytes/CRY@main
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
        uses: aditya-27bytes/CRY@main
        with:
          ai: "true"
          model: "llama-3.3-70b-versatile"
          api-key: ${{ secrets.CRY_LLM_API_KEY }}
          fail-on: "blocker"
```

#### 3. SARIF Upload to GitHub Code Scanning
Generates standard OASIS SARIF 2.1.0 output and uploads findings to GitHub Code Scanning (Security $\rightarrow$ Code scanning alerts):
```yaml
name: Security Code Scanning (SARIF)

on:
  push:
    branches: ["main"]

permissions:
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
        uses: aditya-27bytes/CRY@main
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
    rev: v0.5.0
    hooks:
      - id: cry
```

Execution speed on staged files is sub-second (~0.05s on typical multi-file commits), ensuring zero developer friction.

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
# Run full pytest test suite (189 passing unit tests)
pytest -v

# Run linter and type checker
ruff check .
ruff format --check .
mypy cry
```

---

## 🛡️ Known Limitations & Security Model

### 1. What Is NOT Detected
Based on static analysis constraints and confirmed during the OWASP NodeGoat real-app benchmark:
* **Inter-file & Inter-procedural Taint Flow**: Taint dataflow tracking operates within individual files. Tainted values passed across module imports, callbacks across distant files, or global event buses are not tracked.
* **Second-Order Vulnerabilities**: Untrusted input stored in a database, cache, or filesystem and retrieved in a separate request cycle is not traced.
* **Template-Based XSS in Custom Engines**: Template injection or DOM XSS where output is rendered through custom template filters outside standard DOM insertion sinks.
* **Business Logic & Access Control Flaws**: Broken Object Level Authorization (IDORs where entity ownership is not validated), workflow bypasses, and privilege escalation logic.
* **Session Lifecycle & Server CSRF State**: Server-side session expiration policies, token revocation state machines, and cookie security flags handled by external reverse proxies.
* **Runtime-Only Vulnerabilities**: Race conditions, thread-safety bugs, memory leaks, and timing side-channels that require active program execution to detect.

### 2. Languages Actually Supported
* **First-Class AST Taint Tracking & Syntax Analysis**: **Python** (`.py`), **JavaScript** (`.js`, `.jsx`, `.mjs`, `.cjs`), and **TypeScript** (`.ts`, `.tsx`, `.vue`).
* **Pattern & Manifest Auditing**: **JSON**, **YAML**, **TOML**, **Dockerfile**, `package.json`, `requirements.txt`.
* **Plaintext Secret Scanning**: All UTF-8 text files across the repository (excluding binary files, vendor directories, and minified bundles).

### 3. Active Network Scanning Authorization Gate
* **Mandatory Pre-flight Proof of Control**: Active probing (`cry net TARGET`) strictly requires verified proof of target ownership before probing (DNS TXT verification token `cry-verify-...` or HTTP `/.well-known/cry-challenge.txt`).
* **Local Network Safety**: Probing loopback (`127.0.0.1`, `localhost`) or private RFC-1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) requires explicit `--allow-local`.
* **Permanent Cloud Metadata Protection**: Cloud metadata IP addresses (`169.254.169.254`, `fd00:ec2::254`) are permanently blocked from active probing under all circumstances.
* **Observability Assurance**: CRY reports technical observations at scan time only (open ports, TLS attributes, HTTP headers) and never certifies a host as "secure".

### 4. Data Privacy & Egress Disclosure (What Leaves Your Machine)
* **Offline Mode (`cry scan --no-ai`)**: **Sends nothing.** 0 bytes and zero network packets leave your machine. All scanning and heuristic triage are 100% local.
* **Hosted AI Triage (`--ai`)**: When AI triage is configured and enabled with a cloud provider (e.g., Groq, OpenRouter), CRY transmits code snippets and file context of flagged potential vulnerabilities to the provider's API endpoint (`CRY_LLM_BASE_URL`). Never configure a public cloud API key if your repository policy forbids sending source code to third-party model providers.
* **Local Inference (Ollama / vLLM)**: When using a local inference endpoint (`localhost` / `127.0.0.1`), model inference remains strictly local on your machine.
* **Multi-Model Failover Boundaries**: Model failover (`CRY_FAILOVER=on`) only activates when explicitly enabled in `.env`, and strictly operates cloud-to-cloud. If your primary LLM is configured as a local endpoint, CRY's Privacy Guard permanently enforces isolation and will **never fail over from a local endpoint to a cloud endpoint**.
* **DNS Ownership Verification**: Running `cry net TARGET --authorize` sends DNS-over-HTTPS (DoH) queries to **Cloudflare's public DNS service** (`https://cloudflare-dns.com/dns-query`) containing `name={hostname}&type=TXT`. No source code, project files, or credentials are ever sent to Cloudflare; only the target hostname being authorized is queried.

---

## 📜 Version History & Releases

| Version | Release Date | Key Updates & Capabilities |
| :--- | :--- | :--- |
| **`v0.5.0`** | 2026-11-22 | **CI/CD Automation, Baselines & Remediation Engine**: Deterministic finding fingerprints; baseline snapshots (`cry baseline`); reason-enforced inline suppressions (`cry-ignore`) & `.cryignore`; standard OASIS SARIF 2.1.0 exporter (`--format sarif`); Git diff change scanning (`--changed-only`); official composite GitHub Action (`action.yml`); sub-second pre-commit hook (`.pre-commit-hooks.yaml`); sticky PR comments (`cry pr-comment`) with `$GITHUB_STEP_SUMMARY` fallback; interactive automated remediation engine (`cry fix`) with AST syntax validation and rollback safety. |
| **`v0.4.2`** | 2026-11-21 | **Interactive Menu Customization & Cross-Platform Runners**: Added scan parameter customization prompts to `cry` menu (`--include-vendor`, `--include-tests-and-docs`, `--all`, export to Markdown/JSON); zero-virtualenv runners (`cry.cmd`, `scripts/cry.sh`, PyInstaller binaries, Docker); Groq active model catalog migration (`openai/gpt-oss-20b`); OpenRouter secondary failover; terminal hidden key UX. |
| **`v0.4.1`** | 2026-11-19 | **CLI Modularization & Real-App Harness**: Modular `cry/commands/` architecture; terminal warning rollup (< 10 rows); dual-stack IPv6 socket probing; intra-file AST taint tracking; NoSQL injection & SSRF rules; OWASP NodeGoat real-app benchmark harness with pinned commit ground truth. |
| **`v0.4.0`** | 2026-11-18 | **Network Security & Failover**: Passive network footprint scanner (`cry net --footprint`); target authorization gate; multi-model failover with Privacy Guard; 35 declarative rules & AI application security rules. |

See [CHANGELOG.md](CHANGELOG.md) for the complete chronological change history.

---

## 📄 License
Apache 2.0. See [LICENSE](LICENSE) for details.
