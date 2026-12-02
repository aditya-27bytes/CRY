# GitHub Actions, SARIF & PR Comment Live Verification Guide

> [!IMPORTANT]
> **Unverified Live Status Notice**
> As of **v0.5.2.1**, CRY's GitHub Action (`action.yml`), SARIF ingestion via `github/codeql-action/upload-sarif`, sticky PR comments (`cry pr-comment`), and `$GITHUB_STEP_SUMMARY` fallback have **only been tested offline with mocked HTTP calls (`tests/test_pr_comment.py`, `tests/test_sarif_and_ci.py`, `tests/test_action_and_precommit.py`)**.
>
> **Do not claim any of these integrations work on GitHub.com until you execute this checklist on a real scratch repository and verify each expected result.**

---

## Prerequisites

1. Create a dedicated **public scratch GitHub repository** (e.g. `your-user/cry-scratch-test`), initialized with a `main` branch.
   - *Why public?* GitHub Code Scanning (`Security` -> `Code scanning`) is available free on public repositories (private repositories require GitHub Advanced Security / Code Security licensing).
2. A second GitHub account (or a Personal Access Token / restricted `pull-requests: read` permission block) for scenario **(d)** (fork PR with read-only token).
3. Push **CRY** (`v0.5.2.1`) to `aditya-27bytes/CRY` first, and note the exact 40-character release commit SHA (`git rev-parse HEAD`) for pinning `uses: aditya-27bytes/CRY@<RELEASE_SHA>` (every third-party workflow reference below should replace `<CRY_RELEASE_SHA>` with that real SHA before committing).

---

## Test (a): Composite Action Runs and Fails on a Confirmed Blocker

### Setup
1. In your scratch repository, add `.github/workflows/cry-action-test.yml`:
   ```yaml
   name: CRY Action Blocker Test

   on:
     push:
       branches: ["*"]
     pull_request:
       branches: ["main"]

   permissions:
     contents: read

   jobs:
     cry-gate:
       runs-on: ubuntu-latest
       steps:
         - name: Check out repository
           uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

         - name: Set up Python
           uses: actions/setup-python@42375524e23c412d93fb67b49958b491fce71c38 # v5.4.0
           with:
             python-version: "3.11"

         - name: Run CRY Composite Action
           uses: aditya-27bytes/CRY@<CRY_RELEASE_SHA> # TODO: set real commit SHA of v0.5.2.1
           with:
             path: "src"
             ai: "false"
             fail-on: "blocker"
   ```
2. Add a deliberate critical vulnerability in **application code** (avoid `tests/`, `mocks/`, or `fixtures/` so CRY classifies it as a production blocker rather than a non-blocking test warning), e.g. `src/vuln.py`:
   ```python
   def run_eval(raw: str):
       return eval(raw)
   ```
3. Commit and push to a branch (`test/blocker-gate`) or `main`.

### Expected Result
- The GitHub Actions workflow `CRY Action Blocker Test` triggers and installs CRY via `action.yml`.
- Step `Run CRY Composite Action` prints `DEPLOYMENT BLOCKED` in CI plain mode (`--ci --no-ai`), reports the `CRY-EVAL-001` blocker in `src/vuln.py:2`, and **fails with process exit code `2`** (red `X` on the workflow check).
- Replacing `eval(raw)` with safe non-vulnerable code (e.g. `return raw.strip()`) and pushing re-runs the job, exits **`0`**, and shows a green checkmark with `SAFE TO SHIP`.

---

## Test (b): SARIF Export & GitHub Code Scanning Alerts (`Security` Tab)

> Reference: [GitHub Docs — SARIF support for code scanning](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning#providing-data-to-track-code-scanning-alerts-across-runs). CRY sets `partialFingerprints["cry/v1"]` and omits `primaryLocationLineHash` so `upload-sarif` computes GitHub's native line hash from checked-out files.

### Setup
1. Ensure **Code scanning** is enabled on the scratch repository (`Settings` -> `Code security and analysis`, or allowed by default on public repositories).
2. Add `.github/workflows/cry-sarif-test.yml`:
   ```yaml
   name: CRY SARIF Upload Test

   on:
     push:
       branches: ["main"]

   permissions:
     contents: read
     security-events: write

   jobs:
     sarif-upload:
       runs-on: ubuntu-latest
       steps:
         - name: Check out repository
           uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

         - name: Set up Python
           uses: actions/setup-python@42375524e23c412d93fb67b49958b491fce71c38 # v5.4.0
           with:
             python-version: "3.11"

         - name: Run CRY and Export SARIF
           uses: aditya-27bytes/CRY@<CRY_RELEASE_SHA> # TODO: set real commit SHA of v0.5.2.1
           with:
             path: "src"
             ai: "false"
             sarif: "results.sarif"
             fail-on: "never"

         - name: Upload SARIF to GitHub Code Scanning
           uses: github/codeql-action/upload-sarif@b56ba49b26e50535fa1e7f7db0f4f7b4765d80d1 # v3.28.10
           with:
             sarif_file: results.sarif
   ```
3. Ensure `src/vuln.py` contains a reproducible finding (e.g. `eval(raw)` or `yaml.load(data)`), then push to `main`.

### Expected Result
- Step `Run CRY and Export SARIF` writes `results.sarif` in SARIF `2.1.0` format (`cry/v1` in `partialFingerprints`, `%SRCROOT%` relative path `src/vuln.py`).
- Step `Upload SARIF to GitHub Code Scanning` completes without schema rejection or missing-path warnings.
- Open the scratch repository's **Security** tab -> **Code scanning**:
  - An open alert appears under tool **CRY** (version `0.5.2.1`), mapped to severity `Error` (`level: "error"`), displaying rule details, remediation Markdown, and the highlighted snippet on `src/vuln.py`.
- Pushing a clean commit replacing `eval(raw)` re-uploads SARIF and automatically transitions that alert to **Closed / Fixed** without creating duplicate alerts.

---

## Test (c): Sticky PR Comment Created & Updated in Place

### Setup
1. Add `.github/workflows/cry-pr-comment-test.yml`:
   ```yaml
   name: CRY Sticky PR Comment Test

   on:
     pull_request:
       branches: ["main"]

   permissions:
     contents: read
     pull-requests: write

   jobs:
     pr-comment:
       runs-on: ubuntu-latest
       steps:
         - name: Check out repository
           uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

         - name: Set up Python
           uses: actions/setup-python@42375524e23c412d93fb67b491fce71c38 # v5.4.0
           with:
             python-version: "3.11"

         - name: Install CRY
           run: pip install "git+https://github.com/aditya-27bytes/CRY.git@<CRY_RELEASE_SHA>"

         - name: Scan PR Code (Advisory Exit 0 to Always Post Comment)
           run: cry scan src --no-ai --ci -o report.json --fail-on never

         - name: Post or Update Sticky PR Comment
           env:
             GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
           run: cry pr-comment --report report.json
   ```
2. Ensure `main` is clean (`src/app.py` without blockers).
3. Create branch `test/pr-sticky` with a blocker in `src/app.py` (e.g. `eval(user_input)`) and open a Pull Request against `main`.

### Expected Result (Push 1 — Comment Creation)
- Step `Post or Update Sticky PR Comment` logs: `Successfully posted new sticky PR comment to <owner>/<repo>#<pr_number>`.
- On the GitHub PR conversation timeline, a single comment appears with:
  - Header `## 🛡️ CRY Security Audit` and hidden HTML marker `<!-- cry-pr-comment-marker -->`.
  - Verdict badge `🔴 DO NOT SHIP (Blockers Detected)` and counts table showing **Blockers: 1**.
  - Top blockers detail block with masked snippet and commit SHA / CI run link.

### Expected Result (Push 2 — In-Place Sticky Update)
4. Push a second commit to the **same PR branch** `test/pr-sticky` that fixes `src/app.py` (e.g. `return user_input.strip()`).
5. Wait for `CRY Sticky PR Comment Test` to finish.
- Step `Post or Update Sticky PR Comment` logs: `Successfully updated sticky PR comment #<comment_id> on <owner>/<repo>#<pr_number>`.
- **Only ONE CRY comment exists on the PR thread** (no duplicate second comment posted); its body now displays verdict `🟢 SAFE TO SHIP` (`Blockers: 0`) and the new commit short SHA.

---

## Test (d): Fork PR Read-Only Token Falls Back to `$GITHUB_STEP_SUMMARY`

On standard GitHub `pull_request` workflows triggered from a **public fork**, GitHub issues a read-only `GITHUB_TOKEN` (cannot write PR comments, returning `HTTP 403 Forbidden`).

### Setup
Option 1 (True Fork PR):
1. Fork the scratch repository to a secondary GitHub account.
2. Push a branch with a sample finding to the fork and open a PR targeting `main` on the upstream scratch repository (ensure `.github/workflows/cry-pr-comment-test.yml` is already on `main`).
3. Approve running workflows on the fork PR if prompted in the upstream Actions tab.

Option 2 (Explicit Read-Only Simulation on Branch PR):
1. Copy `.github/workflows/cry-pr-comment-test.yml` to a workflow with restricted permissions:
   ```yaml
   permissions:
     contents: read
     pull-requests: read
   ```
2. Open/push a PR so `GITHUB_TOKEN` only has read permission on PR comments.

### Expected Result
- `cry pr-comment --report report.json` sends `GET /repos/<owner>/<repo>/issues/<pr>/comments` (succeeds on public repo `200`, then `POST` receives `403`, or `GET` receives `403`).
- Instead of crashing the job, CRY catches `HTTP 403 Forbidden` and prints:
  `⚠ Fallback Notice: GitHub PR comments API failed (HTTP 403 Forbidden ...). Successfully appended security verdict to $GITHUB_STEP_SUMMARY.`
- The workflow step exits **`0`** (green).
- No comment is posted on the PR timeline, and opening the workflow run's **Summary** page (`https://github.com/<owner>/<repo>/actions/runs/<run_id>`) renders the full **🛡️ CRY Security Audit** verdict badge, table, and findings Markdown directly under **Summary**.

---

## Verification Sign-Off Log

Fill in only after observing each scenario on GitHub:

| Scenario | Scratch Repo Run URL | Date | Verified Result (Pass / Fail + Notes) |
| :--- | :--- | :--- | :--- |
| **(a)** Composite Action fails on blocker | *(not yet run)* | — | Pending live verification |
| **(b)** SARIF upload in Security tab | *(not yet run)* | — | Pending live verification |
| **(c)** Sticky PR comment create + in-place update | *(not yet run)* | — | Pending live verification |
| **(d)** Fork read-only token `$GITHUB_STEP_SUMMARY` fallback | *(not yet run)* | — | Pending live verification |
