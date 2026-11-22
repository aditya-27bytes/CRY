# Contributing to CRY

Thank you for your interest in contributing to CRY! CRY is an open-source security scanner designed for indie developers, startups, and small engineering teams who need fast, actionable application security testing without enterprise complexity.

---

## 🛠️ Development Setup

### Prerequisites
- Python **3.11** or **3.12**
- Git

### Setup Instructions

1. **Clone the repository:**
   ```bash
   git clone https://github.com/aditya-27bytes/CRY.git
   cd CRY
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python -m venv .venv

   # On Linux / macOS:
   source .venv/bin/activate

   # On Windows (PowerShell):
   .\.venv\Scripts\Activate.ps1
   # On Windows (cmd):
   .\.venv\Scripts\activate.bat
   ```

3. **Install editable package with development dependencies:**
   ```bash
   pip install --upgrade pip
   pip install -e ".[dev]"
   ```

---

## 📐 Ground Rules & Engineering Principles

When contributing code, rules, or documentation to CRY, adhere strictly to the following standards:

1. **Strict Offline Capability**:
   - Offline scanning (`cry scan --no-ai` or `CRY_MODE=offline`) must **always** work with zero network calls. Never introduce mandatory network calls into SAST, secrets, or heuristics scanning.
2. **Deterministic Tests**:
   - Unit and integration tests must **never** make calls to the real internet. All external network interactions (DoH DNS, HTTP APIs, LLM endpoints) must be mocked or stubbed.
3. **No Weakening Tests**:
   - Never weaken or delete a test simply to make a suite pass. If a test's assertion is legitimately flawed or outdated due to an architectural change, document why in the commit and PR description.
4. **Fixture Discipline for Detection Changes**:
   - Every vulnerability detection rule change or addition **must** include both a **vulnerable** fixture and a **safe** fixture (e.g. in `evals/datasets/samples/` or test suites) to demonstrate true positive detection and false positive resistance. Never edit existing ground-truth fixtures to force a test pass.
5. **Verified Evidence**:
   - Never invent model names, token formats, regex prefixes, CWE IDs, or benchmark recall figures. Token formats must link to official provider documentation. Benchmark scores must be generated directly by running the evaluation harness (`cry eval`).
6. **Privacy & Redaction**:
   - The CLI, runners, and reports must never log or output local machine usernames, user profile directories (e.g., `C:\Users\...`, `/home/...`), or plain-text API secrets.

---

## 🧪 Quality Assurance & Pre-Flight Checks

Before opening a pull request or submitting changes, ensure all quality gates pass cleanly:

1. **Test Suite**:
   ```bash
   pytest
   ```
2. **Linting and Formatting**:
   ```bash
   ruff check cry tests
   ```
3. **Static Type Checking**:
   ```bash
   mypy cry
   ```
4. **Rule Catalog Integrity**:
   ```bash
   cry rules test
   ```

All of these checks run automatically in the GitHub Actions CI pipeline on Python 3.11 and 3.12 with pinned actions.

---

## 🚀 Submitting a Pull Request

1. Create a feature branch from `main`:
   ```bash
   git checkout -b feature/your-feature-name
   ```
2. Commit your changes with clear, descriptive commit messages conforming to Conventional Commits:
   ```bash
   git commit -m "fix(taint): handle single-line sanitizer and sink boundary"
   ```
3. Push to your fork and submit a Pull Request targeting `main`.
4. Ensure all CI workflow checks pass on your PR.

---

## 🔒 Security Vulnerabilities

If you discover a security vulnerability in CRY itself, please do **not** open a public issue. Review our [SECURITY.md](SECURITY.md) for responsible disclosure guidelines.
