"""Dependency & Supply-Chain Scanner for CRY.

Scans manifest files (package.json, requirements.txt, pyproject.toml) for:
- Known vulnerable library versions with high-severity CVEs
- Unpinned or wildcard package dependencies (*, latest)
- Unencrypted HTTP package repository indexes (susceptible to MitM)
- Suspicious pre/postinstall lifecycle scripts executing remote commands
"""

import json
import logging
import re
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from cry.models import Category, Finding, Severity
from cry.scanners.base import BaseScanner, record_file_error

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class VulnEntry:
    """A single known-vulnerable package version entry backed by an advisory.

    `source` is the official advisory URL (GHSA/NVD/OSV/vendor) this entry was
    verified against. It is `None` for legacy entries that predate this field
    and have not yet been individually re-audited — treat those as unverified
    pending audit, not as confirmed-accurate.
    """

    vuln_regex: str
    min_safe: str
    cwe: str
    title: str
    description: str
    source: str | None = None


# Directories to skip
SKIP_DIRS: set[str] = {
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "dist",
    "build",
}

# Known vulnerable npm packages: name -> VulnEntry
# NOTE: these 6 entries predate the `source` field and have not yet been individually
# re-audited against an official advisory URL (GHSA/NVD/OSV) — see Known limitations.
NPM_VULNERABLE_PACKAGES: dict[str, VulnEntry] = {
    "lodash": VulnEntry(
        r"^4\.(?:[0-9]|1[0-6])\.|^4\.17\.(?:[0-9]|1[0-9]|20)\b",
        "4.17.21",
        "CWE-1321",
        "Prototype Pollution in lodash",
        "Versions of lodash before 4.17.21 are vulnerable to Prototype Pollution via zipObjectDeep and defaultsDeep.",
    ),
    "axios": VulnEntry(
        r"^(?:0\.|1\.[0-5]\.)",
        "1.6.0",
        "CWE-918",
        "SSRF & Confidentiality Leak in axios",
        "Versions of axios prior to 1.6.0 leak custom Authorization headers during cross-origin redirects.",
    ),
    "jsonwebtoken": VulnEntry(
        r"^[0-8]\.",
        "9.0.0",
        "CWE-287",
        "Insecure Key Verification in jsonwebtoken",
        "Versions of jsonwebtoken prior to 9.0.0 allow algorithm confusion (e.g. none, RS256/HS256 confusion).",
    ),
    "express": VulnEntry(
        r"^(?:[0-3]\.|4\.(?:[0-9]|1[0-8])\.)",
        "4.19.2",
        "CWE-601",
        "Open Redirect / IP Whitelist Bypass in express",
        "Versions of express prior to 4.19.2 contain an open redirect and request routing bypass vulnerability.",
    ),
    "minimist": VulnEntry(
        r"^(?:0\.|1\.[0-1]\.)",
        "1.2.6",
        "CWE-1321",
        "Prototype Pollution in minimist",
        "Versions of minimist prior to 1.2.6 allow attackers to manipulate Object.prototype via malicious CLI arguments.",
    ),
    "tar": VulnEntry(
        r"^(?:[0-5]\.|6\.[0-1]\.)",
        "6.2.1",
        "CWE-22",
        "Arbitrary File Overwrite via Path Traversal in tar",
        "Versions of tar prior to 6.2.1 allow directory traversal during archive extraction.",
    ),
}

# Known vulnerable Python packages: name -> VulnEntry
# NOTE: these 5 entries predate the `source` field and have not yet been individually
# re-audited against an official advisory URL (GHSA/NVD/OSV) — see Known limitations.
PY_VULNERABLE_PACKAGES: dict[str, VulnEntry] = {
    "requests": VulnEntry(
        r"^(?:[0-1]\.|2\.(?:[0-9]|1[0-9]|2[0-9]|30)\.)",
        "2.31.0",
        "CWE-200",
        "Leaked Proxy-Authorization in requests",
        "requests prior to 2.31.0 automatically forwards Proxy-Authorization headers to destination servers on redirect.",
    ),
    "urllib3": VulnEntry(
        r"^(?:[0-1]\.(?:[0-9]|1[0-9]|2[0-5])\.|2\.0\.[0-6]$)",
        "1.26.18 / 2.0.7",
        "CWE-444",
        "Request Smuggling & Header Injection in urllib3",
        "urllib3 prior to 1.26.18 and 2.0.7 mishandles strip header logic, enabling request smuggling.",
    ),
    "flask": VulnEntry(
        r"^(?:[0-1]\.|2\.[0-1]\.)",
        "2.2.5",
        "CWE-200",
        "Cookie Disclosure in Flask",
        "Flask prior to 2.2.5 leaks sensitive session cookie contents under specific error handling conditions.",
    ),
    "jinja2": VulnEntry(
        r"^(?:[0-2]\.|3\.[0]\.)",
        "3.1.3",
        "CWE-1336",
        "HTML/Sandbox Attribute Injection in Jinja2",
        "Jinja2 prior to 3.1.3 allows cross-site scripting and template sandbox escape via compiler attribute manipulation.",
    ),
    "pyyaml": VulnEntry(
        r"^[0-5]\.[0-3]\.",
        "5.3.1",
        "CWE-502",
        "Arbitrary Code Execution in PyYAML",
        "PyYAML before 5.3.1 uses yaml.load without safe loader by default, allowing remote arbitrary code execution.",
    ),
}

# Known vulnerable Maven artifacts: (groupId, artifactId) -> VulnEntry
MAVEN_VULNERABLE_PACKAGES: dict[tuple[str, str], VulnEntry] = {
    ("org.apache.logging.log4j", "log4j-core"): VulnEntry(
        r"^2\.(?:[0-9]|1[0-6])\.|^2\.17\.0\b",
        "2.17.1",
        "CWE-502",
        "Remote Code Execution in log4j-core (Log4Shell)",
        "log4j-core 2.0-beta9 through 2.17.0 (Java 8+ line) is vulnerable to Log4Shell (CVE-2021-44228) and "
        "related JNDI lookup remote code execution issues via crafted log messages. 2.17.1 is the current "
        "fixed release for the Java 8+ line per the Apache Log4j security page.",
        source="https://github.com/advisories/GHSA-jfh8-c2jp-5v3q",
    ),
    ("org.springframework", "spring-webmvc"): VulnEntry(
        r"^5\.[0-2]\.|^5\.3\.(?:[0-9]|1[0-7])\b",
        "5.3.18",
        "CWE-918",
        "Spring4Shell RCE in spring-webmvc",
        "spring-webmvc 5.3.0-5.3.17 and 5.2.0-5.2.19 (and older unsupported lines) is vulnerable to "
        "Spring4Shell (CVE-2022-22965) remote code execution on JDK 9+ when deployed as a WAR to Apache "
        "Tomcat. Fixed in 5.3.18 / 5.2.20.",
        source="https://github.com/advisories/GHSA-36p3-wjmg-h94x",
    ),
}

# Known vulnerable Composer (PHP) packages: name -> VulnEntry
COMPOSER_VULNERABLE_PACKAGES: dict[str, VulnEntry] = {
    "phpmailer/phpmailer": VulnEntry(
        r"^[0-4]\.|^5\.[01]\.|^5\.2\.(?:[0-9]|1[0-7])\b",
        "5.2.20",
        "CWE-78",
        "Remote Code Execution in PHPMailer",
        "PHPMailer 5.0.0 through 5.2.17 allows remote attackers to execute arbitrary code via crafted "
        "Sender/From properties (CVE-2016-10033, fixed in 5.2.18). That fix was itself incomplete against a "
        "follow-on RCE (CVE-2016-10045); upgrade to >=5.2.20 rather than stopping at 5.2.18.",
        source="https://github.com/PHPMailer/PHPMailer/security/advisories/GHSA-5f37-gxvh-23v6",
    ),
}


def _should_skip(path: Path) -> bool:
    return any(p in SKIP_DIRS for p in path.parts)


def _describe_vuln(entry: VulnEntry, installed: str) -> str:
    """Build a finding description, citing the advisory source when the entry has one."""
    desc = f"{entry.description} (Installed: {installed}, Required: >={entry.min_safe})"
    if entry.source:
        desc += f" Source: {entry.source}"
    else:
        desc += " [Advisory source not yet individually verified for this entry.]"
    return desc


def _scan_package_json_inner(file_path: Path, base_dir: Path) -> list[Finding]:
    """Scan a package.json file for dangerous scripts, wildcards, and known CVEs."""
    findings: list[Finding] = []
    if not file_path.is_file():
        return findings
    rel_path = str(file_path.relative_to(base_dir))

    content = file_path.read_text(encoding="utf-8", errors="ignore")
    data = json.loads(content)
    if not isinstance(data, dict):
        raise ValueError("package.json root must be a JSON object")

    # 1. Audit lifecycle scripts for dangerous remote execution
    scripts = data.get("scripts", {})
    if isinstance(scripts, dict):
        for script_name in ("preinstall", "install", "postinstall", "prepublish"):
            cmd = scripts.get(script_name, "")
            if isinstance(cmd, str) and re.search(
                r"\b(?:curl|wget|nc|bash\s+-c|sh\s+-c|powershell)\b", cmd, re.IGNORECASE
            ):
                findings.append(
                    Finding(
                        id=f"dep-{uuid.uuid4().hex[:12]}",
                        tool="cry-sca",
                        title=f"Dangerous Package Lifecycle Script ({script_name})",
                        description=f"Package script '{script_name}' executes remote network downloads or shell commands ({cmd[:80]}). This is a common attack vector in malicious supply-chain packages.",
                        category=Category.INSECURE_DEPENDENCY,
                        severity=Severity.CRITICAL,
                        file_path=rel_path,
                        line_start=1,
                        line_end=1,
                        code_snippet=f'"{script_name}": "{cmd}"',
                        cwe_id="CWE-78",
                        fix_hint=f"Remove arbitrary shell commands from '{script_name}' script. Run explicit local build scripts instead.",
                        suggested_fix=f'"{script_name}": "node ./scripts/build.js"',
                        raw_evidence=f"Suspicious lifecycle command: {cmd}",
                    )
                )

    # 2. Audit dependencies & devDependencies
    all_deps: dict[str, str] = {}
    if isinstance(data.get("dependencies"), dict):
        all_deps.update(data["dependencies"])
    if isinstance(data.get("devDependencies"), dict):
        all_deps.update(data["devDependencies"])

    for pkg_name, version_str in all_deps.items():
        clean_version = str(version_str).strip().lstrip("^~>=<")

        # Check for wildcard or unpinned resolution
        if version_str in ("*", "latest", ""):
            findings.append(
                Finding(
                    id=f"dep-{uuid.uuid4().hex[:12]}",
                    tool="cry-sca",
                    title=f"Wildcard Package Version ({pkg_name}: {version_str})",
                    description=f"Package '{pkg_name}' specifies a wildcard or floating version ('{version_str}'). A compromised upstream release will be automatically pulled into your production builds without review.",
                    category=Category.INSECURE_DEPENDENCY,
                    severity=Severity.HIGH,
                    file_path=rel_path,
                    line_start=1,
                    line_end=1,
                    code_snippet=f'"{pkg_name}": "{version_str}"',
                    cwe_id="CWE-829",
                    fix_hint=f"Pin '{pkg_name}' to a specific semantic release version (e.g. ^1.2.3 or 1.2.3).",
                    suggested_fix=f'"{pkg_name}": "^1.0.0"',
                    raw_evidence=f"Wildcard version: {version_str}",
                )
            )

        # Check for unencrypted HTTP git/tarball URLs
        if str(version_str).startswith("http://"):
            findings.append(
                Finding(
                    id=f"dep-{uuid.uuid4().hex[:12]}",
                    tool="cry-sca",
                    title=f"Insecure Unencrypted HTTP Package URL ({pkg_name})",
                    description=f"Package '{pkg_name}' fetches from an unencrypted HTTP URL ({version_str}). Attackers on local networks can intercept and inject malicious code via Man-in-the-Middle (MitM).",
                    category=Category.INSECURE_DEPENDENCY,
                    severity=Severity.HIGH,
                    file_path=rel_path,
                    line_start=1,
                    line_end=1,
                    code_snippet=f'"{pkg_name}": "{version_str}"',
                    cwe_id="CWE-319",
                    fix_hint=f"Use secure HTTPS or npm registry URLs for '{pkg_name}'.",
                    suggested_fix=f'"{pkg_name}": "{str(version_str).replace("http://", "https://")}"',
                    raw_evidence=f"Insecure URL: {version_str}",
                )
            )

        # Check against known vulnerable versions
        if pkg_name in NPM_VULNERABLE_PACKAGES:
            entry = NPM_VULNERABLE_PACKAGES[pkg_name]
            if re.search(entry.vuln_regex, clean_version):
                findings.append(
                    Finding(
                        id=f"dep-{uuid.uuid4().hex[:12]}",
                        tool="cry-sca",
                        title=entry.title,
                        description=_describe_vuln(entry, version_str),
                        category=Category.INSECURE_DEPENDENCY,
                        severity=Severity.HIGH,
                        file_path=rel_path,
                        line_start=1,
                        line_end=1,
                        code_snippet=f'"{pkg_name}": "{version_str}"',
                        cwe_id=entry.cwe,
                        fix_hint=f"Upgrade '{pkg_name}' to version >={entry.min_safe} or run `npm update {pkg_name}`.",
                        suggested_fix=f'"{pkg_name}": "^{entry.min_safe}"',
                        raw_evidence=f"Matched vulnerable version pattern: {clean_version}",
                    )
                )

    return findings


def scan_package_json(
    file_path: Path,
    base_dir: Path,
    errors: list[str] | None = None,
) -> list[Finding]:
    """Scan a package.json file for dangerous scripts, wildcards, and known CVEs with error isolation."""
    try:
        return _scan_package_json_inner(file_path, base_dir)
    except Exception as exc:
        record_file_error(
            file_path,
            base_dir,
            exc,
            scanner_name="cry-sca",
            errors=errors,
            logger=logger,
        )
        return []


def _scan_requirements_txt_inner(file_path: Path, base_dir: Path) -> list[Finding]:
    """Scan a requirements.txt file for unencrypted indexes, wildcards, and known CVEs."""
    findings: list[Finding] = []
    if not file_path.is_file():
        return findings
    rel_path = str(file_path.relative_to(base_dir))

    content = file_path.read_text(encoding="utf-8", errors="ignore")

    for line_num, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        # Check for unencrypted index URLs
        if line.startswith(("--index-url", "--extra-index-url")) and "http://" in line:
            findings.append(
                Finding(
                    id=f"dep-{uuid.uuid4().hex[:12]}",
                    tool="cry-sca",
                    title="Insecure Plaintext Package Index (HTTP)",
                    description="pip is configured to download Python packages over unencrypted HTTP. An attacker on the network can tamper with wheel files to achieve Remote Code Execution (RCE).",
                    category=Category.INSECURE_DEPENDENCY,
                    severity=Severity.HIGH,
                    file_path=rel_path,
                    line_start=line_num,
                    line_end=line_num,
                    code_snippet=line,
                    cwe_id="CWE-319",
                    fix_hint="Change package index URLs to use HTTPS.",
                    suggested_fix=line.replace("http://", "https://"),
                    raw_evidence=line,
                )
            )

        # Parse package name and version
        match = re.match(r"^([a-zA-Z0-9_\-]+)\s*(?:(==|>=|<=|~=)\s*([0-9a-zA-Z_\.\-]+))?", line)
        if match:
            pkg_name = match.group(1).lower()
            version = match.group(3) or ""

            if pkg_name in PY_VULNERABLE_PACKAGES and version:
                entry = PY_VULNERABLE_PACKAGES[pkg_name]
                if re.search(entry.vuln_regex, version):
                    findings.append(
                        Finding(
                            id=f"dep-{uuid.uuid4().hex[:12]}",
                            tool="cry-sca",
                            title=entry.title,
                            description=_describe_vuln(entry, version),
                            category=Category.INSECURE_DEPENDENCY,
                            severity=Severity.HIGH,
                            file_path=rel_path,
                            line_start=line_num,
                            line_end=line_num,
                            code_snippet=line,
                            cwe_id=entry.cwe,
                            fix_hint=f"Upgrade '{pkg_name}' to version >={entry.min_safe} in requirements.txt.",
                            suggested_fix=f"{pkg_name}>={entry.min_safe}",
                            raw_evidence=f"Vulnerable version pinned: {version}",
                        )
                    )

    return findings


def scan_requirements_txt(
    file_path: Path,
    base_dir: Path,
    errors: list[str] | None = None,
) -> list[Finding]:
    """Scan a requirements.txt file with per-file error isolation."""
    try:
        return _scan_requirements_txt_inner(file_path, base_dir)
    except Exception as exc:
        record_file_error(
            file_path,
            base_dir,
            exc,
            scanner_name="cry-sca",
            errors=errors,
            logger=logger,
        )
        return []


def _local_tag(tag: str) -> str:
    """Strip an XML namespace URI (e.g. '{http://...}dependency' -> 'dependency')."""
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _scan_pom_xml_inner(file_path: Path, base_dir: Path) -> list[Finding]:
    """Scan a Maven pom.xml file for known vulnerable (groupId, artifactId, version) triples."""
    findings: list[Finding] = []
    if not file_path.is_file():
        return findings
    rel_path = str(file_path.relative_to(base_dir))

    root = ET.fromstring(file_path.read_text(encoding="utf-8", errors="ignore"))

    for dep in root.iter():
        if _local_tag(dep.tag) != "dependency":
            continue
        group_id = artifact_id = version = ""
        for child in dep:
            local = _local_tag(child.tag)
            if local == "groupId":
                group_id = (child.text or "").strip()
            elif local == "artifactId":
                artifact_id = (child.text or "").strip()
            elif local == "version":
                version = (child.text or "").strip()

        key = (group_id, artifact_id)
        if key in MAVEN_VULNERABLE_PACKAGES and version:
            entry = MAVEN_VULNERABLE_PACKAGES[key]
            if re.search(entry.vuln_regex, version):
                findings.append(
                    Finding(
                        id=f"dep-{uuid.uuid4().hex[:12]}",
                        tool="cry-sca",
                        title=entry.title,
                        description=_describe_vuln(entry, version),
                        category=Category.INSECURE_DEPENDENCY,
                        severity=Severity.CRITICAL,
                        file_path=rel_path,
                        line_start=1,
                        line_end=1,
                        code_snippet=f"<artifactId>{artifact_id}</artifactId><version>{version}</version>",
                        cwe_id=entry.cwe,
                        fix_hint=f"Upgrade '{group_id}:{artifact_id}' to version >={entry.min_safe}.",
                        suggested_fix=f"<version>{entry.min_safe}</version>",
                        raw_evidence=f"Matched vulnerable version pattern: {version}",
                    )
                )

    return findings


def scan_pom_xml(
    file_path: Path,
    base_dir: Path,
    errors: list[str] | None = None,
) -> list[Finding]:
    """Scan a Maven pom.xml file with per-file error isolation."""
    try:
        return _scan_pom_xml_inner(file_path, base_dir)
    except Exception as exc:
        record_file_error(
            file_path,
            base_dir,
            exc,
            scanner_name="cry-sca",
            errors=errors,
            logger=logger,
        )
        return []


def _scan_composer_json_inner(file_path: Path, base_dir: Path) -> list[Finding]:
    """Scan a Composer (PHP) composer.json file for known vulnerable package versions."""
    findings: list[Finding] = []
    if not file_path.is_file():
        return findings
    rel_path = str(file_path.relative_to(base_dir))

    content = file_path.read_text(encoding="utf-8", errors="ignore")
    data = json.loads(content)
    if not isinstance(data, dict):
        raise ValueError("composer.json root must be a JSON object")

    all_deps: dict[str, str] = {}
    if isinstance(data.get("require"), dict):
        all_deps.update(data["require"])
    if isinstance(data.get("require-dev"), dict):
        all_deps.update(data["require-dev"])

    for pkg_name, version_str in all_deps.items():
        if pkg_name not in COMPOSER_VULNERABLE_PACKAGES:
            continue
        clean_version = str(version_str).strip().lstrip("^~>=<v")
        entry = COMPOSER_VULNERABLE_PACKAGES[pkg_name]
        if re.search(entry.vuln_regex, clean_version):
            findings.append(
                Finding(
                    id=f"dep-{uuid.uuid4().hex[:12]}",
                    tool="cry-sca",
                    title=entry.title,
                    description=_describe_vuln(entry, version_str),
                    category=Category.INSECURE_DEPENDENCY,
                    severity=Severity.CRITICAL,
                    file_path=rel_path,
                    line_start=1,
                    line_end=1,
                    code_snippet=f'"{pkg_name}": "{version_str}"',
                    cwe_id=entry.cwe,
                    fix_hint=f"Upgrade '{pkg_name}' to version >={entry.min_safe} via `composer update {pkg_name}`.",
                    suggested_fix=f'"{pkg_name}": "^{entry.min_safe}"',
                    raw_evidence=f"Matched vulnerable version pattern: {clean_version}",
                )
            )

    return findings


def scan_composer_json(
    file_path: Path,
    base_dir: Path,
    errors: list[str] | None = None,
) -> list[Finding]:
    """Scan a Composer composer.json file with per-file error isolation."""
    try:
        return _scan_composer_json_inner(file_path, base_dir)
    except Exception as exc:
        record_file_error(
            file_path,
            base_dir,
            exc,
            scanner_name="cry-sca",
            errors=errors,
            logger=logger,
        )
        return []


def _scan_dependency_manifest(
    file_path: Path,
    base_dir: Path,
    errors: list[str] | None = None,
) -> list[Finding]:
    """Dispatch a single dependency manifest file safely with error isolation."""
    name = file_path.name.lower()
    try:
        if name == "package.json":
            return scan_package_json(file_path, base_dir, errors=errors)
        if "requirements" in name and name.endswith(".txt"):
            return scan_requirements_txt(file_path, base_dir, errors=errors)
        if name == "pom.xml":
            return scan_pom_xml(file_path, base_dir, errors=errors)
        if name == "composer.json":
            return scan_composer_json(file_path, base_dir, errors=errors)
    except Exception as exc:
        record_file_error(
            file_path,
            base_dir,
            exc,
            scanner_name="cry-sca",
            errors=errors,
            logger=logger,
        )
    return []


def scan_dependencies(
    target_dir: Path,
    errors: list[str] | None = None,
) -> list[Finding]:
    """Scan all dependency manifests in the target directory."""
    findings: list[Finding] = []

    if target_dir.is_file():
        return _scan_dependency_manifest(target_dir, target_dir.parent, errors=errors)

    for file_path in target_dir.rglob("*"):
        if not file_path.is_file() or _should_skip(file_path):
            continue
        findings.extend(_scan_dependency_manifest(file_path, target_dir, errors=errors))

    return findings


class DependencyScanner(BaseScanner):
    """Dependency / Software Composition Analysis (SCA) scanner."""

    @property
    def name(self) -> str:
        return "cry-sca"

    @property
    def description(self) -> str:
        return "Software Composition Analysis (SCA) for vulnerable packages and insecure dependency manifests."

    def is_available(self) -> bool:
        return True

    def scan_file(
        self,
        file_path: Path,
        base_dir: Path,
        errors: list[str] | None = None,
    ) -> list[Finding]:
        return _scan_dependency_manifest(file_path, base_dir, errors=errors)

    async def scan(
        self,
        target: Path | str,
        errors: list[str] | None = None,
    ) -> list[Finding]:
        target_path = Path(target).resolve()
        return scan_dependencies(target_path, errors=errors)
