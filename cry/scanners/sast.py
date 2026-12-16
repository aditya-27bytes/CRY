"""SAST scanner: detects dangerous code patterns common in AI-generated and indie web apps.

Scans source files (Python, JavaScript, TypeScript) for high-risk patterns including:
- SQL injection via string concatenation/interpolation
- Command injection via os.system / exec / eval
- Hardcoded CORS wildcards
- Disabled security features (CSRF, SSL verification)
- Dangerous deserialization (pickle.loads on untrusted data)
- Missing authentication/authorization indicators

Runs 100% in native Python using regex pattern matching — no external binaries required.
"""

import ast
import io
import keyword
import logging
import re
import textwrap
import tokenize
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cry.exclusions import (
    ExclusionStats,
    GitIgnoreMatcher,
    is_build_or_task_file,
    is_documentation_file,
    is_test_or_fixture_file,
    should_skip_path,
)
from cry.models import Category, Finding, Severity
from cry.remediation import FixKind, derive_verified_fix
from cry.scanners.base import BaseScanner, active_file_scope, file_error_scope, record_file_error
from cry.scanners.taint import analyze_taint_in_javascript, analyze_taint_in_python

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Directories and safe paths to skip/annotate
# ---------------------------------------------------------------------------
LIKELY_SAFE_PATHS: set[str] = {
    "test",
    "tests",
    "testing",
    "mock",
    "mocks",
    "fixture",
    "fixtures",
    "example",
    "examples",
    "sample",
    "samples",
    "spec",
    "specs",
}


def _is_in_safe_path(file_path: Path) -> bool:
    """Check if file lives under a test/mock/fixture directory."""
    parts = {p.lower() for p in file_path.parts}
    return not parts.isdisjoint(LIKELY_SAFE_PATHS)


# ---------------------------------------------------------------------------
# File extensions this scanner handles
# ---------------------------------------------------------------------------
SCANNABLE_EXTENSIONS: set[str] = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".mjs",
    ".cjs",
    ".vue",
}

# ---------------------------------------------------------------------------
# Common source-code languages CRY's SAST/taint engine does not statically
# analyze, used only to disclose partial coverage (see detect_unscanned_languages).
# ---------------------------------------------------------------------------
UNSUPPORTED_SOURCE_LANGUAGES: dict[str, str] = {
    ".php": "PHP",
    ".java": "Java",
    ".rb": "Ruby",
    ".go": "Go",
    ".cs": "C#",
    ".cpp": "C++",
    ".cc": "C++",
    ".c": "C",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".swift": "Swift",
    ".rs": "Rust",
    ".scala": "Scala",
}


def detect_unscanned_languages(target_dir: Path, include_vendor: bool = False) -> set[str]:
    """Detect languages present in target_dir that CRY's SAST engine cannot analyze.

    Returns an empty set unless the project has zero files in a scannable
    language (.py/.js/.ts/...), since that's the case where a plain SHIP
    verdict would be misleading: CRY ran, but checked nothing meaningful.
    """
    if not target_dir.is_dir():
        return set()

    gitignore = GitIgnoreMatcher(target_dir) if not include_vendor else None
    found_scannable = False
    found_unsupported: set[str] = set()

    for file_path in target_dir.rglob("*"):
        if not file_path.is_file():
            continue
        decision = should_skip_path(
            file_path, target_dir, include_vendor=include_vendor, gitignore=gitignore
        )
        if decision.skip:
            continue
        ext = file_path.suffix.lower()
        if ext in SCANNABLE_EXTENSIONS:
            found_scannable = True
            break
        if ext in UNSUPPORTED_SOURCE_LANGUAGES:
            found_unsupported.add(UNSUPPORTED_SOURCE_LANGUAGES[ext])

    return set() if found_scannable else found_unsupported


# ---------------------------------------------------------------------------
# Directories to skip (same as secrets scanner)
# ---------------------------------------------------------------------------
SKIP_DIRS: set[str] = {
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "node_modules",
    ".next",
    ".nuxt",
    "dist",
    "build",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    ".tox",
    ".egg-info",
}


class SASTRule:
    """A single static analysis detection rule."""

    def __init__(
        self,
        rule_id: str,
        title: str,
        description: str,
        pattern: re.Pattern[str],
        category: Category,
        severity: Severity,
        cwe_id: str,
        languages: set[str],
        fix_hint: str,
        suggested_fix: str = "",
        language_fixes: dict[str, tuple[str, str]] | None = None,
    ) -> None:
        self.rule_id = rule_id
        self.title = title
        self.description = description
        self.pattern = pattern
        self.category = category
        self.severity = severity
        self.cwe_id = cwe_id
        self.languages = languages  # file extensions this rule applies to
        self.fix_hint = fix_hint
        self.suggested_fix = suggested_fix
        self.language_fixes = language_fixes or {}

    def get_fix(self, file_ext: str) -> tuple[str, str]:
        """Return (fix_hint, suggested_fix) tailored to the target file's language."""
        if file_ext in self.language_fixes:
            return self.language_fixes[file_ext]
        return self.fix_hint, self.suggested_fix


# ---------------------------------------------------------------------------
# Rule definitions
# ---------------------------------------------------------------------------
SAST_RULES: list[SASTRule] = [
    # ── SQL Injection ──
    SASTRule(
        rule_id="CRY-SQLI-001",
        title="SQL Injection via String Concatenation",
        description="User input is concatenated directly into an SQL query string. "
        "An attacker can inject arbitrary SQL to read, modify, or delete database contents.",
        pattern=re.compile(
            r"""(?:execute|query|raw|run)\s*\(\s*(?:['"][^'"]*['"]\s*\+\s*|f['"][^'"]*\{|`[^`]*\$\{|['"][^'"]*['"]\s*%\s*|[a-zA-Z0-9_$.]+(?:\s*,\s*|\s*\)))""",
            re.IGNORECASE,
        ),
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        cwe_id="CWE-89",
        languages={".py", ".js", ".ts", ".jsx", ".tsx"},
        fix_hint="Use parameterized queries with placeholders instead of string concatenation.",
        suggested_fix='cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
        language_fixes={
            ".py": (
                "Pass query parameters as a tuple to the DB-API execute method.",
                'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
            ),
            ".js": (
                "Use parameterized query placeholders ($1, $2 or ?) in db.query().",
                'await db.query("SELECT * FROM users WHERE id = $1", [userId]);',
            ),
            ".ts": (
                "Use parameterized query placeholders ($1, $2 or ?) in db.query().",
                'await db.query("SELECT * FROM users WHERE id = $1", [userId]);',
            ),
            ".jsx": (
                "Use parameterized query placeholders ($1, $2 or ?) in db.query().",
                'await db.query("SELECT * FROM users WHERE id = $1", [userId]);',
            ),
            ".tsx": (
                "Use parameterized query placeholders ($1, $2 or ?) in db.query().",
                'await db.query("SELECT * FROM users WHERE id = $1", [userId]);',
            ),
        },
    ),
    SASTRule(
        rule_id="CRY-SQLI-002",
        title="SQL Injection via f-string / Template Literal",
        description="An f-string or template literal constructs an SQL query with embedded variables.",
        pattern=re.compile(
            r"""\b(?:SELECT\s+.+?\s+FROM|INSERT\s+INTO\s+\w+|UPDATE\s+\w+\s+SET|DELETE\s+FROM\s+\w+|DROP\s+TABLE\s+\w+)\s+.+(?:\{[a-zA-Z_]|` ?\$\{|\+\s*\w+\s*\+)""",
            re.IGNORECASE,
        ),
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        cwe_id="CWE-89",
        languages={".py", ".js", ".ts", ".jsx", ".tsx"},
        fix_hint="Pass user variables as query parameters instead of embedding them in the SQL string.",
        suggested_fix='cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
        language_fixes={
            ".py": (
                "Pass user variables as query parameters instead of embedding them in the SQL string.",
                'cursor.execute("SELECT * FROM users WHERE name LIKE %s", (f"%{search_term}%",))',
            ),
            ".js": (
                "Pass user variables as query parameters ($1, $2) instead of template literals.",
                'await db.query("SELECT * FROM products WHERE name LIKE $1", [`%${searchTerm}%`]);',
            ),
            ".ts": (
                "Pass user variables as query parameters ($1, $2) instead of template literals.",
                'await db.query("SELECT * FROM products WHERE name LIKE $1", [`%${searchTerm}%`]);',
            ),
            ".jsx": (
                "Pass user variables as query parameters ($1, $2) instead of template literals.",
                'await db.query("SELECT * FROM products WHERE name LIKE $1", [`%${searchTerm}%`]);',
            ),
            ".tsx": (
                "Pass user variables as query parameters ($1, $2) instead of template literals.",
                'await db.query("SELECT * FROM products WHERE name LIKE $1", [`%${searchTerm}%`]);',
            ),
        },
    ),
    # ── Command Injection ──
    SASTRule(
        rule_id="CRY-CMDI-001",
        title="Command Injection via os.system or subprocess with shell=True",
        description="User-controlled input may be passed to a system shell command, "
        "allowing arbitrary command execution on the server.",
        pattern=re.compile(
            r"""(?:os\.(?:system|popen)\s*\(|subprocess\.(?:call|run|Popen)\s*\(.*shell\s*=\s*True)""",
        ),
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        cwe_id="CWE-78",
        languages={".py"},
        fix_hint="Use subprocess.run() with a list of arguments and shell=False.",
        suggested_fix='subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, check=True)',
    ),
    # ── Path Traversal ──
    SASTRule(
        rule_id="CRY-PATH-001",
        title="Path Traversal via Untrusted File Operation",
        description="User-controlled path is passed to a filesystem operation without validation. "
        "An attacker can traverse directories (e.g., via '../') to access or modify arbitrary files.",
        pattern=re.compile(
            r"""\b(?:open|fs\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync))\s*\(\s*([^,\)]+)""",
            re.IGNORECASE,
        ),
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        cwe_id="CWE-22",
        languages={".py", ".js", ".ts", ".jsx", ".tsx"},
        fix_hint="Normalize the path and verify it stays inside the allowed directory via Path.resolve.",
        suggested_fix='safe_path = (BASE_DIR / filename).resolve()\nif not safe_path.is_relative_to(BASE_DIR):\n    raise PermissionError("Access denied")',
        language_fixes={
            ".py": (
                "Normalize the path and verify it stays inside the allowed directory via Path.resolve.",
                'safe_path = (BASE_DIR / filename).resolve()\nif not safe_path.is_relative_to(BASE_DIR):\n    raise PermissionError("Access denied")',
            ),
            ".js": (
                "Resolve and validate path against the base directory using path.resolve and path.relative.",
                'const safePath = path.resolve(BASE_DIR, filename);\nif (!safePath.startsWith(BASE_DIR)) throw new Error("Invalid path");',
            ),
            ".ts": (
                "Resolve and validate path against the base directory using path.resolve and path.relative.",
                'const safePath = path.resolve(BASE_DIR, filename);\nif (!safePath.startsWith(BASE_DIR)) throw new Error("Invalid path");',
            ),
        },
    ),
    # ── Dangerous eval/exec ──
    SASTRule(
        rule_id="CRY-EVAL-001",
        title="Use of eval() or exec() on Dynamic Input",
        description="eval() or exec() executes arbitrary code. If the input comes from a user, "
        "this is a remote code execution vulnerability.",
        pattern=re.compile(
            r"""\b(?:eval|exec)\s*\(\s*(?!['"](?:true|false|null|undefined)['"]\s*\))""",
        ),
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        cwe_id="CWE-95",
        languages={".py", ".js", ".ts", ".jsx", ".tsx"},
        fix_hint="Replace eval/exec with a safe parser (e.g. json.loads, ast.literal_eval).",
        suggested_fix="import json\ndata = json.loads(user_input)",
        language_fixes={
            ".py": (
                "Replace eval/exec with a safe parser (e.g. json.loads, ast.literal_eval).",
                "import json\ndata = json.loads(user_input)",
            ),
            ".js": (
                "Replace eval() with JSON.parse() or a safe expression parser.",
                "const data = JSON.parse(userInput);",
            ),
            ".ts": (
                "Replace eval() with JSON.parse() or a safe expression parser.",
                "const data: unknown = JSON.parse(userInput);",
            ),
            ".jsx": (
                "Replace eval() with JSON.parse().",
                "const data = JSON.parse(userInput);",
            ),
            ".tsx": (
                "Replace eval() with JSON.parse().",
                "const data: unknown = JSON.parse(userInput);",
            ),
        },
    ),
    # ── CORS Wildcard ──
    SASTRule(
        rule_id="CRY-CORS-001",
        title="CORS Allows All Origins (Wildcard *)",
        description="Access-Control-Allow-Origin is set to '*', allowing any website to make "
        "authenticated requests to your API if credentials are also allowed.",
        pattern=re.compile(
            r"""(?:Access-Control-Allow-Origin|cors.*origin|allow_origin)\s*[=:]\s*['"]?\*['"]?""",
            re.IGNORECASE,
        ),
        category=Category.MISCONFIGURATION,
        severity=Severity.MEDIUM,
        cwe_id="CWE-942",
        languages={".py", ".js", ".ts", ".jsx", ".tsx"},
        fix_hint="Restrict CORS to specific trusted origins instead of '*'.",
        suggested_fix='allow_origins=["https://yourdomain.com", "https://app.yourdomain.com"]',
        language_fixes={
            ".py": (
                "Restrict CORS to specific trusted origins instead of '*'.",
                'allow_origins=["https://yourdomain.com", "https://app.yourdomain.com"]',
            ),
            ".js": (
                "Restrict CORS origins in middleware instead of allowing wildcard '*'.",
                'app.use(cors({ origin: ["https://yourdomain.com"], credentials: true }));',
            ),
            ".ts": (
                "Restrict CORS origins in middleware instead of allowing wildcard '*'.",
                'app.use(cors({ origin: ["https://yourdomain.com"], credentials: true }));',
            ),
        },
    ),
    # ── Disabled CSRF Protection ──
    SASTRule(
        rule_id="CRY-CSRF-001",
        title="CSRF Protection Disabled",
        description="CSRF middleware or protection appears to be explicitly disabled.",
        pattern=re.compile(
            r"""(?:(?:csrf|enable_csrf|csrf_enabled|WTF_CSRF_ENABLED)\s*[=:]\s*(?:false|False|0)|csrf\.disable\s*\(\))""",
            re.IGNORECASE,
        ),
        category=Category.MISCONFIGURATION,
        severity=Severity.HIGH,
        cwe_id="CWE-352",
        languages={".py", ".js", ".ts", ".jsx", ".tsx"},
        fix_hint="Enable CSRF protection. Use built-in middleware (e.g. csurf, Django CSRF).",
        suggested_fix="WTF_CSRF_ENABLED = True  # Always enable CSRF in production",
        language_fixes={
            ".py": (
                "Enable CSRF protection. Use built-in middleware (e.g. csurf, Django CSRF).",
                "WTF_CSRF_ENABLED = True  # Always enable CSRF in production",
            ),
            ".js": (
                "Enable CSRF protection middleware on mutating HTTP methods.",
                'const csrf = require("csurf");\napp.use(csrf({ cookie: true }));',
            ),
            ".ts": (
                "Enable CSRF protection middleware on mutating HTTP methods.",
                'import csrf from "csurf";\napp.use(csrf({ cookie: true }));',
            ),
        },
    ),
    # ── Disabled SSL Verification ──
    SASTRule(
        rule_id="CRY-SSL-001",
        title="SSL/TLS Certificate Verification Disabled",
        description="SSL certificate verification is disabled, making the connection "
        "vulnerable to man-in-the-middle attacks.",
        pattern=re.compile(
            r"""(?:verify\s*=\s*False|rejectUnauthorized\s*[=:]\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0)""",
        ),
        category=Category.MISCONFIGURATION,
        severity=Severity.HIGH,
        cwe_id="CWE-295",
        languages={".py", ".js", ".ts", ".jsx", ".tsx"},
        fix_hint="Always verify SSL certificates in production. Remove verify=False.",
        suggested_fix="response = requests.get(url, verify=True)",
        language_fixes={
            ".py": (
                "Always verify SSL certificates in production. Remove verify=False.",
                "response = requests.get(url, verify=True)",
            ),
            ".js": (
                "Always verify SSL certificates in production. Remove rejectUnauthorized: false.",
                "const res = await fetch(url); // Standard fetch validates TLS certificates",
            ),
            ".ts": (
                "Always verify SSL certificates in production. Remove rejectUnauthorized: false.",
                "const res = await fetch(url); // Standard fetch validates TLS certificates",
            ),
        },
    ),
    # ── Dangerous Deserialization ──
    SASTRule(
        rule_id="CRY-DESER-001",
        title="Unsafe Deserialization (pickle / yaml.load)",
        description="pickle.loads() or yaml.load() without SafeLoader or CSafeLoader can execute arbitrary code "
        "when deserializing untrusted data.",
        pattern=re.compile(
            r"""(?:pickle\.loads?\s*\(|\byaml\.load\s*\((?![^()]*\bC?SafeLoader\b)|(?<!\.)\bload\s*\((?![^()]*\bC?SafeLoader\b))""",
        ),
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        cwe_id="CWE-502",
        languages={".py"},
        fix_hint="Use json instead of pickle, or yaml.safe_load() instead of yaml.load().",
        suggested_fix="data = yaml.safe_load(content)  # or json.loads(content)",
    ),
    # ── Debug Mode in Production ──
    SASTRule(
        rule_id="CRY-DEBUG-001",
        title="Debug Mode Enabled",
        description="Application debug mode is enabled. This can leak stack traces, "
        "environment variables, and internal paths to attackers.",
        pattern=re.compile(
            r"""(?:DEBUG\s*=\s*True|app\.debug\s*=\s*True|\.run\s*\([^)]*debug\s*=\s*True)""",
        ),
        category=Category.MISCONFIGURATION,
        severity=Severity.MEDIUM,
        cwe_id="CWE-215",
        languages={".py"},
        fix_hint="Set DEBUG=False in production. Use environment variables to toggle debug mode.",
        suggested_fix='DEBUG = os.environ.get("DEBUG", "0") == "1"',
    ),
    # ── Hardcoded JWT Secret ──
    SASTRule(
        rule_id="CRY-JWT-001",
        title="Hardcoded JWT Secret Key",
        description="JWT signing secret is hardcoded in source code rather than loaded from "
        "a secure environment variable.",
        pattern=re.compile(
            r"""(?:jwt_secret|JWT_SECRET|SECRET_KEY|secret_key)\s*[=:]\s*['"][^'"]{8,}['"]""",
            re.IGNORECASE,
        ),
        category=Category.AUTHENTICATION,
        severity=Severity.HIGH,
        cwe_id="CWE-798",
        languages={".py", ".js", ".ts", ".jsx", ".tsx"},
        fix_hint="Load secrets from environment variables: os.environ['JWT_SECRET']",
        suggested_fix='JWT_SECRET = os.environ["JWT_SECRET"]',
        language_fixes={
            ".py": (
                "Load secrets from environment variables: os.environ['JWT_SECRET']",
                'JWT_SECRET = os.environ["JWT_SECRET"]',
            ),
            ".js": (
                "Load secrets from environment variables: process.env.JWT_SECRET",
                "const JWT_SECRET = process.env.JWT_SECRET;",
            ),
            ".ts": (
                "Load secrets from environment variables: process.env.JWT_SECRET",
                "const JWT_SECRET: string = process.env.JWT_SECRET!;",
            ),
        },
    ),
    # ── Open Redirect ──
    SASTRule(
        rule_id="CRY-REDIR-001",
        title="Potential Open Redirect",
        description="A redirect destination is taken directly from user input (query parameter) "
        "without validation, enabling phishing attacks.",
        pattern=re.compile(
            r"""(?:\bres\.)?\bredirect\s*\([^)]*(?:req|request|url|target|dest|next|return|to)""",
            re.IGNORECASE,
        ),
        category=Category.MISCONFIGURATION,
        severity=Severity.MEDIUM,
        cwe_id="CWE-601",
        languages={".py", ".js", ".ts", ".jsx", ".tsx"},
        fix_hint="Validate redirect URLs against an allowlist of trusted domains.",
        suggested_fix="if target_url in ALLOWED_DOMAINS:\n    redirect(target_url)",
        language_fixes={
            ".py": (
                "Validate redirect URLs against an allowlist of trusted domains.",
                "if target_url in ALLOWED_DOMAINS:\n    redirect(target_url)",
            ),
            ".js": (
                "Validate redirect URLs against an allowlist of trusted domains.",
                "if (ALLOWED_DOMAINS.includes(targetUrl)) res.redirect(targetUrl);",
            ),
            ".ts": (
                "Validate redirect URLs against an allowlist of trusted domains.",
                "if (ALLOWED_DOMAINS.includes(targetUrl)) res.redirect(targetUrl);",
            ),
        },
    ),
    # ── NoSQL Injection ($where clause) ──
    SASTRule(
        rule_id="CRY-NOSQL-001",
        title="NoSQL Injection via $where Clause",
        description="MongoDB/Mongoose $where evaluation clause contains dynamic string concatenation or template interpolation. "
        "An attacker can inject arbitrary JavaScript expressions to bypass authentication filters, exfiltrate data, or execute denial of service loops.",
        pattern=re.compile(
            r"""(?:(?:\$where|['"]\$where['"])\s*:\s*(?:f?(?:"[^"]*"|'[^']*')\s*\+|f['"][^'"]*\{|`[^`]*\$\{|[a-zA-Z0-9_$]+)|\$where\s*\(\s*(?:f?(?:"[^"]*"|'[^']*')\s*\+|f['"][^'"]*\{|`[^`]*\$\{|[a-zA-Z0-9_$]+))""",
            re.IGNORECASE,
        ),
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        cwe_id="CWE-943",
        languages={".py", ".js", ".ts", ".jsx", ".tsx"},
        fix_hint="Avoid $where clauses. Use standard MongoDB query operators ($eq, $gt, $in) with typed and validated values.",
        suggested_fix="allocations.find({ userId: parsedUserId, stocks: { $gt: Number(threshold) } })",
        language_fixes={
            ".py": (
                "Avoid $where clauses. Use standard MongoDB query operators with typed and validated values.",
                'db.allocations.find({"userId": int(user_id), "stocks": {"$gt": float(threshold)}})',
            ),
            ".js": (
                "Avoid $where clauses. Use standard MongoDB query operators ($eq, $gt, $in) with typed and validated values.",
                "allocations.find({ userId: parsedUserId, stocks: { $gt: Number(threshold) } });",
            ),
            ".ts": (
                "Avoid $where clauses. Use standard MongoDB query operators ($eq, $gt, $in) with typed and validated values.",
                "allocations.find({ userId: parsedUserId, stocks: { $gt: Number(threshold) } });",
            ),
        },
    ),
    # ── NoSQL Operator Injection ──
    SASTRule(
        rule_id="CRY-NOSQL-002",
        title="NoSQL Operator Injection via Unsanitized Query",
        description="Untrusted user input flows directly into a MongoDB/Mongoose query selector without type validation or sanitization. "
        "Attackers can inject query operators (such as {'$gt': ''} or {'$ne': null}) to bypass authentication or access restricted documents.",
        pattern=re.compile(
            r"""\.(?:find|findOne|update|updateOne|updateMany|delete|deleteOne|deleteMany|countDocuments)\s*\(\s*(?:\{[^}]*\breq\.(?:body|query|params)|req\.(?:body|query|params)|(?:params|query|filter|userInput)\b)"""
        ),
        category=Category.INJECTION,
        severity=Severity.MEDIUM,
        cwe_id="CWE-943",
        languages={".py", ".js", ".ts", ".jsx", ".tsx"},
        fix_hint="Enforce strict types (e.g. String(), parseInt()) or validate query objects with a schema before querying MongoDB.",
        suggested_fix="db.users.find({ name: String(req.body.name), pass: String(req.body.pass) })",
        language_fixes={
            ".py": (
                "Enforce strict types or validate query dict with a schema before querying MongoDB.",
                'collection.find({"userId": int(request.args.get("userId"))})',
            ),
            ".js": (
                "Enforce strict types (e.g. String(), parseInt()) or validate query objects with a schema.",
                "db.users.find({ name: String(req.body.name), pass: String(req.body.pass) });",
            ),
            ".ts": (
                "Enforce strict types (e.g. String(), parseInt()) or validate query objects with a schema.",
                "db.users.find({ name: String(req.body.name), pass: String(req.body.pass) });",
            ),
        },
    ),
    # ── Server-Side Request Forgery (SSRF) ──
    SASTRule(
        rule_id="CRY-SSRF-001",
        title="Server-Side Request Forgery (SSRF) via Dynamic HTTP Client",
        description="An outbound HTTP request is issued to a user-controlled or dynamically constructed URL without allowlist validation. "
        "An attacker can target internal microservices, loopback interfaces (localhost), or cloud metadata endpoints (169.254.169.254).",
        pattern=re.compile(
            r"""\b(?:needle\.(?:get|post|put|delete|request)|needle|axios\.(?:get|post|put|delete|request)|axios|fetch|requests\.(?:get|post|put|delete|request)|httpx\.(?:get|post|put|delete|request|Client))\s*\(\s*([^,\)]+)""",
            re.IGNORECASE,
        ),
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        cwe_id="CWE-918",
        languages={".py", ".js", ".ts", ".jsx", ".tsx"},
        fix_hint="Validate destination URLs against an allowlist of trusted domains and resolve DNS to block private/internal IP addresses.",
        suggested_fix="if (ALLOWED_DOMAINS.includes(targetUrl)) {\n    await needle.get(targetUrl, callback);\n}",
        language_fixes={
            ".py": (
                "Validate destination URLs against an allowlist of trusted domains and resolve DNS to block private IP addresses.",
                "if target_url in ALLOWED_DOMAINS:\n    response = requests.get(target_url, timeout=5)",
            ),
            ".js": (
                "Validate destination URLs against an allowlist of trusted domains and resolve DNS to block private IP addresses.",
                "if (ALLOWED_DOMAINS.includes(targetUrl)) {\n    needle.get(targetUrl, callback);\n}",
            ),
            ".ts": (
                "Validate destination URLs against an allowlist of trusted domains and resolve DNS to block private IP addresses.",
                "if (ALLOWED_DOMAINS.includes(targetUrl)) {\n    await axios.get(targetUrl);\n}",
            ),
        },
    ),
]


def _should_skip_file(
    file_path: Path,
    max_size_mb: int = 5,
    base_dir: Path | None = None,
    include_vendor: bool = False,
    gitignore: GitIgnoreMatcher | None = None,
) -> bool:
    """Determine if a file should be skipped."""
    b_dir = base_dir or file_path.parent
    decision = should_skip_path(
        file_path,
        b_dir,
        include_vendor=include_vendor,
        gitignore=gitignore,
        max_file_size_mb=max_size_mb,
    )
    if decision.skip:
        return True

    if file_path.suffix.lower() not in SCANNABLE_EXTENSIONS:
        return True

    # Skip unit test implementation files (containing assertions/mock test data)
    name_lower = file_path.name.lower()
    if name_lower.startswith("test_") and name_lower.endswith(".py"):
        return True
    return name_lower.endswith(("_test.py", ".spec.ts", ".test.ts", ".spec.js", ".test.js"))


def _extract_non_code_lines(source_text: str, extension: str) -> set[int]:
    """Find line numbers that are docstrings, multi-line string constants, or block comments."""
    non_code_lines: set[int] = set()
    if extension == ".py":
        try:
            tree = ast.parse(source_text)
            for node in ast.walk(tree):
                if isinstance(
                    node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
                ):
                    if (
                        node.body
                        and isinstance(node.body[0], ast.Expr)
                        and isinstance(node.body[0].value, ast.Constant)
                        and isinstance(node.body[0].value.value, str)
                    ):
                        doc = node.body[0]
                        for line_no in range(doc.lineno, (doc.end_lineno or doc.lineno) + 1):
                            non_code_lines.add(line_no)
                elif (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and node.lineno
                    and node.end_lineno
                    and node.end_lineno > node.lineno
                ):
                    for line_no in range(node.lineno, node.end_lineno + 1):
                        non_code_lines.add(line_no)
        except Exception:
            pass
    return non_code_lines


_CACHED_CATALOG_SAST_RULES: dict[str, list[Any]] = {}


def _get_catalog_sast_rules(base_dir: Path, extension: str) -> list[Any]:
    """Load and cache external catalog SAST rules for the specified extension."""
    if extension not in _CACHED_CATALOG_SAST_RULES:
        try:
            from cry.rules.manager import RuleManager

            mgr = RuleManager(workspace_dir=base_dir)
            _CACHED_CATALOG_SAST_RULES[extension] = mgr.get_sast_rules(extension)
        except Exception:
            _CACHED_CATALOG_SAST_RULES[extension] = []
    return _CACHED_CATALOG_SAST_RULES[extension]


_UNSAFE_PYTHON_SKIP_PREFIXES: tuple[str, ...] = (
    "#",
    "//",
    "/*",
    "*",
    "<!--",
    "title=",
    "description=",
    "fix_hint=",
    "suggested_fix=",
    "code_snippet=",
    "pattern=",
    'r"""',
    "r'''",
    '"""',
    "'''",
)

_FSTRING_NO_SPACE_TYPES: set[int] = {
    getattr(tokenize, name)
    for name in ("FSTRING_START", "FSTRING_MIDDLE", "FSTRING_END")
    if hasattr(tokenize, name)
}

_SKIP_STATEMENT_TOKENS: set[int] = {
    tokenize.ENCODING,
    tokenize.NL,
    tokenize.INDENT,
    tokenize.DEDENT,
    tokenize.COMMENT,
    tokenize.ENDMARKER,
}


@dataclass
class _LogicalStatement:
    """Single logical Python statement assembled across continuation lines."""

    start_line: int
    end_line: int
    joined_text: str
    raw_text: str


@dataclass
class _PythonYamlContext:
    """File-level PyYAML import aliases relevant to yaml.load detection."""

    yaml_modules: set[str]
    yaml_load_names: set[str]
    safe_loader_names: set[str]


def _extract_python_yaml_context(source_text: str) -> _PythonYamlContext:
    """Collect `yaml` module aliases, `from yaml import load` names, and safe loader aliases."""
    yaml_modules: set[str] = {"yaml"}
    yaml_load_names: set[str] = set()
    safe_loader_names: set[str] = {"SafeLoader", "CSafeLoader"}

    try:
        tree = ast.parse(source_text)
    except (SyntaxError, ValueError):
        return _PythonYamlContext(
            yaml_modules=yaml_modules,
            yaml_load_names=yaml_load_names,
            safe_loader_names=safe_loader_names,
        )

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "yaml":
                    yaml_modules.add(alias.asname or "yaml")
        elif isinstance(node, ast.ImportFrom) and node.module == "yaml":
            for alias in node.names:
                bound_name = alias.asname or alias.name
                if alias.name == "load":
                    yaml_load_names.add(bound_name)
                elif alias.name in ("SafeLoader", "CSafeLoader"):
                    safe_loader_names.add(bound_name)

    return _PythonYamlContext(
        yaml_modules=yaml_modules,
        yaml_load_names=yaml_load_names,
        safe_loader_names=safe_loader_names,
    )


def _parse_single_python_stmt(code: str) -> ast.stmt | None:
    """Parse a single Python statement (or compound header ending with `:`) into an AST stmt."""
    stripped = code.strip()
    if not stripped:
        return None
    candidate = stripped
    if stripped.endswith(":") and not stripped.startswith(("def ", "class ", "@")):
        candidate = f"{stripped}\n    pass"
    try:
        tree = ast.parse(candidate)
    except (SyntaxError, ValueError):
        return None
    if len(tree.body) != 1:
        return None
    return tree.body[0]


def _is_safe_yaml_loader_expr(expr: ast.AST, yaml_ctx: _PythonYamlContext) -> bool:
    """Return True strictly when `expr` references SafeLoader or CSafeLoader."""
    if isinstance(expr, ast.Name):
        return expr.id in yaml_ctx.safe_loader_names
    return (
        isinstance(expr, ast.Attribute)
        and isinstance(expr.value, ast.Name)
        and expr.value.id in yaml_ctx.yaml_modules
        and expr.attr in ("SafeLoader", "CSafeLoader")
    )


def _is_unsafe_python_deser_statement(
    stmt_text: str,
    rule_id: str,
    yaml_ctx: _PythonYamlContext,
    *,
    in_multiline_span: bool,
    is_per_line_pass: bool,
) -> bool:
    """Verify via Python AST whether a deserialization candidate actually uses unsafe pickle/yaml.load."""
    stmt = _parse_single_python_stmt(textwrap.dedent(stmt_text))
    if stmt is None:
        if is_per_line_pass and in_multiline_span:
            # Defer incomplete physical lines inside a multi-line call to the logical-line pass
            return False
        if rule_id == "CRY-DESER-001" and re.search(r"\bpickle\.loads?\s*\(", stmt_text):
            return True
        if re.search(r"\byaml\.load\s*\(", stmt_text):
            return not re.search(r"\bC?SafeLoader\b", stmt_text)
        return False

    for node in ast.walk(stmt):
        if not isinstance(node, ast.Call):
            continue

        if (
            rule_id == "CRY-DESER-001"
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "pickle"
            and node.func.attr in ("load", "loads")
        ):
            return True

        is_yaml_load = (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in yaml_ctx.yaml_modules
            and node.func.attr == "load"
        ) or (isinstance(node.func, ast.Name) and node.func.id in yaml_ctx.yaml_load_names)

        if not is_yaml_load:
            continue

        loader_kws = [kw for kw in node.keywords if kw.arg == "Loader"]
        if loader_kws and len(node.args) <= 1:
            if len(loader_kws) == 1 and _is_safe_yaml_loader_expr(loader_kws[0].value, yaml_ctx):
                continue
            return True

        if len(node.args) == 2 and not loader_kws:
            if _is_safe_yaml_loader_expr(node.args[1], yaml_ctx):
                continue
            return True

        # Missing loader, positional non-SafeLoader, extra args, or mixed args
        return True

    return False


def _join_python_tokens(tokens: list[tokenize.TokenInfo]) -> str:
    """Join statement tokens into a single-line string preserving lexical boundaries."""
    parts: list[str] = []
    prev_tok: tokenize.TokenInfo | None = None

    for tok in tokens:
        text_piece = re.sub(r"\s*\r?\n\s*", " ", tok.string)
        if prev_tok is None:
            parts.append(text_piece)
            prev_tok = tok
            continue

        if tok.start[0] == prev_tok.end[0]:
            gap = max(0, tok.start[1] - prev_tok.end[1])
            parts.append((" " * gap) + text_piece)
        else:
            prev_str = prev_tok.string
            cur_str = tok.string
            no_space_after_prev = prev_str in (".", "(", "[", "{") and not keyword.iskeyword(
                prev_str
            )
            no_space_before_cur = cur_str in (".", ")", "]", "}", ",", ":") or (
                cur_str == "(" and not keyword.iskeyword(prev_str)
            )
            fstring_adjacent = (
                tok.type in _FSTRING_NO_SPACE_TYPES or prev_tok.type in _FSTRING_NO_SPACE_TYPES
            )
            sep = "" if (no_space_after_prev or no_space_before_cur or fstring_adjacent) else " "
            parts.append(sep + text_piece)

        prev_tok = tok

    return "".join(parts).strip()


def _extract_python_logical_statements(
    source_text: str,
    raw_lines: list[str],
    non_code_lines: set[int],
) -> list[_LogicalStatement]:
    """Group Python tokens into logical statements across parentheses, brackets, braces, and backslashes."""
    if "\x00" in source_text:
        raise ValueError("source code cannot contain null bytes")

    statements: list[_LogicalStatement] = []
    buf: list[tokenize.TokenInfo] = []

    def _flush() -> None:
        nonlocal buf
        if not buf:
            return
        start_line = buf[0].start[0]
        end_line = max(buf[-1].end[0], start_line)
        if not all(ln in non_code_lines for ln in range(start_line, end_line + 1)):
            joined = _join_python_tokens(buf)
            raw_text = "\n".join(raw_lines[start_line - 1 : end_line])
            if joined:
                statements.append(
                    _LogicalStatement(
                        start_line=start_line,
                        end_line=end_line,
                        joined_text=joined,
                        raw_text=raw_text,
                    )
                )
        buf = []

    for tok in tokenize.generate_tokens(io.StringIO(source_text).readline):
        if tok.type in _SKIP_STATEMENT_TOKENS:
            continue
        if tok.type == tokenize.NEWLINE:
            _flush()
            continue
        buf.append(tok)

    _flush()
    return statements


def _logical_line_fallback(
    relative_path: str,
    exc: BaseException,
    notes: list[str] | None,
) -> tuple[list[_LogicalStatement], set[int]]:
    """Record a warning note and return empty logical statements to fall back to per-line matching."""
    note = (
        f"Logical-line analysis unavailable for {relative_path} "
        f"({type(exc).__name__}); falling back to per-line matching."
    )
    logger.warning("%s", note)
    if notes is not None:
        notes.append(note)
    return [], set()


def _build_python_logical_statements(
    source_text: str,
    raw_lines: list[str],
    non_code_lines: set[int],
    *,
    relative_path: str,
    notes: list[str] | None = None,
) -> tuple[list[_LogicalStatement], set[int]]:
    """Assemble Python logical statements, falling back safely to per-line matching on any error."""
    try:
        logical_stmts = _extract_python_logical_statements(source_text, raw_lines, non_code_lines)
        multiline_span_lines: set[int] = set()
        for stmt in logical_stmts:
            if stmt.end_line > stmt.start_line:
                multiline_span_lines.update(range(stmt.start_line, stmt.end_line + 1))
        return logical_stmts, multiline_span_lines
    except (tokenize.TokenError, TabError, UnicodeError) as exc:
        return _logical_line_fallback(relative_path, exc, notes)
    except (IndentationError, ValueError) as exc:
        return _logical_line_fallback(relative_path, exc, notes)
    except SyntaxError as exc:
        return _logical_line_fallback(relative_path, exc, notes)
    except Exception as exc:
        return _logical_line_fallback(relative_path, exc, notes)


def _evaluate_text_against_rules(
    match_text: str,
    snippet_text: str,
    line_start: int,
    line_end: int,
    raw_stmt_for_fix: str,
    *,
    file_path: Path,
    relative_path: str,
    extension: str,
    content: str,
    lines: list[str],
    base_dir: Path,
    in_safe_path: bool,
    yaml_ctx: _PythonYamlContext | None,
    in_multiline_span: bool,
    is_per_line_pass: bool,
    findings: list[Finding],
    seen_rule_locs: set[tuple[str, str, int]],
    matched_lines_by_rule: dict[tuple[str, str], set[int]],
    skip_rules_matching_range: tuple[int, int] | None = None,
    errors: list[str] | None = None,
) -> None:
    """Match built-in and catalog SAST rules against a physical or logical line without duplication."""
    stripped = match_text.strip()
    if not stripped or stripped.startswith(_UNSAFE_PYTHON_SKIP_PREFIXES):
        return

    def _already_recorded(rule_id: str) -> bool:
        if (rule_id, relative_path, line_start) in seen_rule_locs:
            return True
        if skip_rules_matching_range is not None:
            r_start, r_end = skip_rules_matching_range
            prev_lines = matched_lines_by_rule.get((rule_id, relative_path), set())
            if any(r_start <= ln <= r_end for ln in prev_lines):
                return True
        return False

    def _record_finding(f: Finding) -> None:
        findings.append(f)
        seen_rule_locs.add((f.rule_id or "", relative_path, line_start))
        matched_lines_by_rule.setdefault((f.rule_id or "", relative_path), set()).add(line_start)

    for rule in SAST_RULES:
        if extension not in rule.languages:
            continue
        if _already_recorded(rule.rule_id):
            continue
        if not rule.pattern.search(match_text):
            continue

        if (
            rule.rule_id == "CRY-DESER-001"
            and extension == ".py"
            and yaml_ctx is not None
            and not _is_unsafe_python_deser_statement(
                raw_stmt_for_fix,
                rule.rule_id,
                yaml_ctx,
                in_multiline_span=in_multiline_span,
                is_per_line_pass=is_per_line_pass,
            )
        ):
            continue

        # Prisma tagged template forms ($queryRaw`...` or $executeRaw`...`)
        # are safely parameterized by Prisma and must NOT be flagged as raw template literal SQLi.
        if rule.rule_id == "CRY-SQLI-002" and re.search(
            r"prisma\.\$(?:queryRaw|executeRaw)\s*`", match_text
        ):
            continue

        description = rule.description
        if in_safe_path:
            description += " (This file is in a test/mock directory — verify if this file is deployed to production)."

        taint = None
        try:
            if extension == ".py":
                taint = analyze_taint_in_python(file_path, line_start)
            elif extension in {".ts", ".tsx", ".js", ".jsx"}:
                taint = analyze_taint_in_javascript(content, line_start)
        except Exception as exc:
            record_file_error(
                file_path,
                base_dir,
                exc,
                scanner_name="cry-taint",
                errors=errors,
                logger=logger,
            )
            taint = None

        if rule.rule_id == "CRY-SQLI-001":
            is_direct_syntax = any(s in match_text for s in ("+", 'f"', "f'", "`", "%"))
            if not is_direct_syntax and (taint is None or not taint.is_tainted):
                continue

        if rule.rule_id == "CRY-PATH-001" and (taint is None or not taint.is_tainted):
            continue

        if rule.rule_id == "CRY-NOSQL-001":
            is_direct_concat = any(s in match_text for s in ("+", "${", 'f"', "f'"))
            if not is_direct_concat and (taint is not None and not taint.is_tainted):
                continue

        if rule.rule_id == "CRY-NOSQL-002":
            if taint is not None and not taint.is_tainted:
                continue
            nearby_start = max(0, line_start - 15)
            nearby_end = min(len(lines), line_start + 15)
            nearby_text = "\n".join(lines[nearby_start:nearby_end])

            has_cast_or_schema = bool(
                re.search(
                    r"""\b(?:String|parseInt|parseFloat|Number)\s*\(\s*req\.(?:body|query|params)"""
                    r"""|\.toString\s*\(\s*\)"""
                    r"""|typeof\s+req\.(?:body|query|params)[a-zA-Z0-9_$.]*\s*===?\s*['"]string['"]"""
                    r"""|typeof\s+[a-zA-Z0-9_$]+\s*===?\s*['"]string['"]"""
                    r"""|(?:schema|validator|joi|zod|yup)\.(?:validate|parse|safeParse|object)"""
                    r"""|\b(?:check|body|query)\s*\([^)]*\)\.(?:isString|isLength|isEmail)"""
                    r"""|mongo-sanitize|sanitize\s*\(""",
                    nearby_text,
                    re.IGNORECASE,
                )
            )
            if has_cast_or_schema or (
                "String(" in match_text
                and "req.body" in match_text
                and not re.search(r":\s*req\.body\b", match_text)
            ):
                continue

        if rule.rule_id == "CRY-SSRF-001":
            m_call = rule.pattern.search(match_text)
            if m_call:
                arg_val = m_call.group(1).strip()
                is_static_literal = (
                    arg_val.startswith(('"', "'"))
                    and arg_val.endswith(('"', "'"))
                    and not any(s in arg_val for s in ("+", "${", "%"))
                )
                if is_static_literal:
                    continue
            is_direct_source = any(
                src in match_text
                for src in (
                    "req.query",
                    "req.params",
                    "req.body",
                    "request.args",
                    "request.GET",
                    "request.POST",
                    "request.form",
                    "request.values",
                )
            )
            if not is_direct_source and (taint is None or not taint.is_tainted):
                continue

        if taint and not taint.is_tainted and taint.confidence < 0.3:
            continue

        confidence = 1.0
        t_src = None
        t_sink = None
        if taint:
            confidence = taint.confidence
            t_src = taint.source
            t_sink = taint.sink
            if taint.explanation and taint.is_tainted:
                flow_tag = "Python AST Dataflow" if extension == ".py" else "Statement Dataflow"
                description += f" [{flow_tag}: {taint.explanation}]"

        if rule.rule_id == "CRY-NOSQL-002":
            confidence = 0.40

        rule_fix_hint, rule_suggested_fix = rule.get_fix(extension)
        verified_patch = derive_verified_fix(rule.rule_id, raw_stmt_for_fix, extension)
        effective_fix = verified_patch if verified_patch is not None else rule_suggested_fix
        effective_kind: FixKind = "verified" if verified_patch is not None else "example"

        _record_finding(
            Finding(
                id=f"sast-{uuid.uuid4().hex[:12]}",
                tool="cry-sast",
                rule_id=rule.rule_id,
                title=rule.title,
                description=description,
                category=rule.category,
                severity=rule.severity,
                file_path=relative_path,
                line_start=line_start,
                line_end=line_end,
                code_snippet=snippet_text,
                cwe_id=rule.cwe_id,
                fix_hint=rule_fix_hint,
                suggested_fix=effective_fix,
                fix_kind=effective_kind,
                raw_evidence=f"Rule: {rule.rule_id} | Fix: {rule_fix_hint}",
                confidence=confidence,
                taint_source=t_src,
                taint_sink=t_sink,
            )
        )

    # Check external declarative SAST rules
    for ext_rule in _get_catalog_sast_rules(base_dir, extension):
        if _already_recorded(ext_rule.rule_id):
            continue
        if any(f.line_start == line_start and f.title == ext_rule.name for f in findings):
            continue
        for pat in ext_rule.compile_patterns(re.IGNORECASE):
            if pat.search(match_text):
                if (
                    ext_rule.rule_id == "sast-insecure-deserialization-yaml"
                    and extension == ".py"
                    and yaml_ctx is not None
                    and not _is_unsafe_python_deser_statement(
                        raw_stmt_for_fix,
                        ext_rule.rule_id,
                        yaml_ctx,
                        in_multiline_span=in_multiline_span,
                        is_per_line_pass=is_per_line_pass,
                    )
                ):
                    break

                desc = ext_rule.description
                if in_safe_path:
                    desc += " (This file is in a test/mock directory — verify if this file is deployed to production)."
                rule_fix_hint, rule_suggested_fix = (
                    ext_rule.fix_hint,
                    (ext_rule.suggested_fix or ""),
                )
                ext_verified = derive_verified_fix(ext_rule.rule_id, raw_stmt_for_fix, extension)
                ext_fix = ext_verified if ext_verified is not None else rule_suggested_fix
                ext_kind: FixKind = "verified" if ext_verified is not None else "example"
                _record_finding(
                    Finding(
                        id=f"sast-{uuid.uuid4().hex[:12]}",
                        tool="cry-sast",
                        rule_id=ext_rule.rule_id,
                        title=ext_rule.name,
                        description=desc,
                        category=ext_rule.category,
                        severity=ext_rule.severity,
                        file_path=relative_path,
                        line_start=line_start,
                        line_end=line_end,
                        code_snippet=snippet_text,
                        cwe_id=ext_rule.cwe_id,
                        fix_hint=rule_fix_hint,
                        suggested_fix=ext_fix,
                        fix_kind=ext_kind,
                        raw_evidence=f"External Rule: {ext_rule.rule_id} | Fix: {rule_fix_hint}",
                        confidence=ext_rule.confidence,
                    )
                )
                break


# ---------------------------------------------------------------------------
# Legacy Python 2 syntax detection (unambiguous Python-2-only constructs that
# are a SyntaxError under Python 3; flagged for runtime/legacy awareness).
# ---------------------------------------------------------------------------
_PYTHON2_SYNTAX_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*print\s+[^(=\s]"),
    re.compile(r"^\s*exec\s+[^(=\s]"),
    re.compile(r"^\s*except\s+[\w.]+\s*,\s*\w+\s*:"),
)


def _detect_python2_syntax(lines: list[str]) -> int | None:
    """Return the 1-indexed line number of the first classic Python-2-only construct, if any."""
    for line_num, line in enumerate(lines, start=1):
        if line.strip().startswith("#"):
            continue
        for pattern in _PYTHON2_SYNTAX_PATTERNS:
            if pattern.search(line):
                return line_num
    return None


def _scan_file_inner(
    file_path: Path,
    base_dir: Path,
    include_tests_and_docs: bool = False,
    notes: list[str] | None = None,
    errors: list[str] | None = None,
) -> list[Finding]:
    """Internal per-file SAST implementation."""
    findings: list[Finding] = []
    if not file_path.is_file():
        return findings

    try:
        relative_path = str(file_path.relative_to(base_dir))
    except ValueError:
        relative_path = file_path.name
    extension = file_path.suffix.lower()

    content = file_path.read_text(encoding="utf-8", errors="ignore")

    # Avoid self-flagging of the rule definitions inside this scanner itself
    if file_path.name == "sast.py" and "scanners" in file_path.parts:
        return findings

    non_code_lines = _extract_non_code_lines(content, extension)
    in_safe_path = _is_in_safe_path(file_path)
    lines = content.splitlines()

    yaml_ctx: _PythonYamlContext | None = None
    logical_stmts: list[_LogicalStatement] = []
    multiline_span_lines: set[int] = set()
    if extension == ".py":
        yaml_ctx = _extract_python_yaml_context(content)
        logical_stmts, multiline_span_lines = _build_python_logical_statements(
            content,
            lines,
            non_code_lines,
            relative_path=relative_path,
            notes=notes,
        )
        py2_line = _detect_python2_syntax(lines)
        if py2_line is not None:
            findings.append(
                Finding(
                    id=f"sast-{uuid.uuid4().hex[:12]}",
                    tool="cry-sast",
                    rule_id="CRY-LEGACY-PY2",
                    title="Legacy Python 2 Syntax Detected",
                    description=(
                        "This file uses Python 2-only syntax (e.g. a bare `print`/`exec` "
                        "statement or an `except Exception, e:` clause). Python 2 reached "
                        "end-of-life in January 2020; AST-based taint analysis is degraded to "
                        "per-line regex matching for this file."
                    ),
                    category=Category.OTHER,
                    severity=Severity.INFO,
                    file_path=relative_path,
                    line_start=py2_line,
                    line_end=py2_line,
                    code_snippet=lines[py2_line - 1].strip()[:200],
                    fix_hint="Migrate this file to Python 3 syntax (e.g. `2to3` or manual porting).",
                    raw_evidence=lines[py2_line - 1].strip(),
                )
            )

    seen_rule_locs: set[tuple[str, str, int]] = set()
    matched_lines_by_rule: dict[tuple[str, str], set[int]] = {}

    # 1. Per-line pass (preserves exact legacy snippets/line numbers/fingerprints)
    for line_num, line in enumerate(lines, start=1):
        if line_num in non_code_lines:
            continue
        _evaluate_text_against_rules(
            match_text=line,
            snippet_text=line.strip()[:200],
            line_start=line_num,
            line_end=line_num,
            raw_stmt_for_fix=line,
            file_path=file_path,
            relative_path=relative_path,
            extension=extension,
            content=content,
            lines=lines,
            base_dir=base_dir,
            in_safe_path=in_safe_path,
            yaml_ctx=yaml_ctx,
            in_multiline_span=line_num in multiline_span_lines,
            is_per_line_pass=True,
            findings=findings,
            seen_rule_locs=seen_rule_locs,
            matched_lines_by_rule=matched_lines_by_rule,
            errors=errors,
        )

    # 2. Python logical-line pass for multi-line statements (parens, brackets, braces, `\`)
    if extension == ".py":
        for stmt in logical_stmts:
            if stmt.end_line <= stmt.start_line:
                continue
            stmt_snippet = re.sub(r"\s+", " ", stmt.raw_text).strip()[:200]
            _evaluate_text_against_rules(
                match_text=stmt.joined_text,
                snippet_text=stmt_snippet,
                line_start=stmt.start_line,
                line_end=stmt.end_line,
                raw_stmt_for_fix=stmt.raw_text,
                file_path=file_path,
                relative_path=relative_path,
                extension=extension,
                content=content,
                lines=lines,
                base_dir=base_dir,
                in_safe_path=in_safe_path,
                yaml_ctx=yaml_ctx,
                in_multiline_span=True,
                is_per_line_pass=False,
                findings=findings,
                seen_rule_locs=seen_rule_locs,
                matched_lines_by_rule=matched_lines_by_rule,
                skip_rules_matching_range=(stmt.start_line, stmt.end_line),
                errors=errors,
            )

    if not include_tests_and_docs:
        is_test_or_build = is_test_or_fixture_file(file_path, base_dir) or is_build_or_task_file(
            file_path
        )
        if is_test_or_build:
            for f in findings:
                f.severity = Severity.LOW
                if not f.title.startswith("[Test/Build Fixture]"):
                    f.title = f"[Test/Build Fixture] {f.title}"
                f.description = f"[Test/Build Fixture] {f.description}"

    return findings


def scan_file(
    file_path: Path,
    base_dir: Path,
    include_tests_and_docs: bool = False,
    notes: list[str] | None = None,
    errors: list[str] | None = None,
) -> list[Finding]:
    """Scan a single source file for dangerous code patterns with error isolation."""
    try:
        with active_file_scope(file_path, base_dir):
            if errors is not None:
                with file_error_scope(errors, base_dir):
                    return _scan_file_inner(
                        file_path,
                        base_dir,
                        include_tests_and_docs=include_tests_and_docs,
                        notes=notes,
                        errors=errors,
                    )
            return _scan_file_inner(
                file_path,
                base_dir,
                include_tests_and_docs=include_tests_and_docs,
                notes=notes,
                errors=errors,
            )
    except Exception as exc:
        record_file_error(
            file_path,
            base_dir,
            exc,
            scanner_name="cry-sast",
            errors=errors,
            logger=logger,
        )
        return []


def scan_directory(
    target_dir: Path,
    max_file_size_mb: int = 5,
    include_vendor: bool = False,
    stats: ExclusionStats | None = None,
    include_tests_and_docs: bool = False,
    notes: list[str] | None = None,
    errors: list[str] | None = None,
) -> list[Finding]:
    """Scan an entire directory tree for dangerous code patterns.

    Args:
        target_dir: Root directory to scan.
        max_file_size_mb: Skip files larger than this.
        include_vendor: Whether to include vendor/minified/gitignored files.
        stats: Optional ExclusionStats instance to track skipped files.
        include_tests_and_docs: Whether to scan test fixtures and build scripts at full severity.

    Returns:
        List of normalized Finding objects.
    """
    findings: list[Finding] = []

    if not target_dir.is_dir():
        return findings

    gitignore = GitIgnoreMatcher(target_dir) if not include_vendor else None

    for file_path in target_dir.rglob("*"):
        if not file_path.is_file():
            continue
        decision = should_skip_path(
            file_path,
            target_dir,
            include_vendor=include_vendor,
            gitignore=gitignore,
            max_file_size_mb=max_file_size_mb,
        )
        if decision.skip:
            if stats and decision.reason:
                stats.record_skip(file_path, decision.reason)
            continue
        if file_path.suffix.lower() not in SCANNABLE_EXTENSIONS:
            continue
        if not include_tests_and_docs and is_documentation_file(file_path):
            continue
        try:
            findings.extend(
                scan_file(
                    file_path,
                    target_dir,
                    include_tests_and_docs=include_tests_and_docs,
                    notes=notes,
                    errors=errors,
                )
            )
        except Exception as exc:
            record_file_error(
                file_path,
                target_dir,
                exc,
                scanner_name="cry-sast",
                errors=errors,
                logger=logger,
            )

    return findings


class SASTScanner(BaseScanner):
    """SAST scanner adapter conforming to BaseScanner."""

    @property
    def name(self) -> str:
        return "cry-sast"

    @property
    def description(self) -> str:
        return "Static analysis scanner for dangerous code patterns and OWASP vulnerabilities."

    def is_available(self) -> bool:
        return True

    def scan_file(
        self,
        file_path: Path,
        base_dir: Path,
        include_tests_and_docs: bool = False,
        notes: list[str] | None = None,
        errors: list[str] | None = None,
    ) -> list[Finding]:
        """Scan a single file directly."""
        return scan_file(
            file_path,
            base_dir,
            include_tests_and_docs=include_tests_and_docs,
            notes=notes,
            errors=errors,
        )

    async def scan(
        self,
        target: Path | str,
        include_vendor: bool = False,
        stats: ExclusionStats | None = None,
        include_tests_and_docs: bool = False,
        notes: list[str] | None = None,
        errors: list[str] | None = None,
    ) -> list[Finding]:
        target_path = Path(target)
        if target_path.is_file():
            return scan_file(
                target_path,
                target_path.parent,
                include_tests_and_docs=include_tests_and_docs,
                notes=notes,
                errors=errors,
            )
        if target_path.is_dir():
            return scan_directory(
                target_path,
                include_vendor=include_vendor,
                stats=stats,
                include_tests_and_docs=include_tests_and_docs,
                notes=notes,
                errors=errors,
            )
        return []
