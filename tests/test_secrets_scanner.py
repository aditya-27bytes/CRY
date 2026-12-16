"""Tests for the secrets scanner."""

from pathlib import Path

from cry.models import Category, Severity
from cry.scanners.secrets import scan_directory, scan_file

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_detects_stripe_live_key() -> None:
    """Must detect hardcoded Stripe live secret key."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    stripe_findings = [f for f in findings if "Stripe" in f.title]
    assert len(stripe_findings) >= 1
    assert stripe_findings[0].severity == Severity.CRITICAL
    assert stripe_findings[0].category == Category.SECRET_EXPOSURE


def test_detects_aws_access_key() -> None:
    """Must detect AWS Access Key ID (AKIA...)."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    aws_findings = [f for f in findings if "AWS" in f.title]
    assert len(aws_findings) >= 1
    assert aws_findings[0].severity == Severity.CRITICAL


def test_detects_database_connection_string() -> None:
    """Must detect database connection string with embedded password."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    db_findings = [f for f in findings if "Database" in f.title]
    assert len(db_findings) >= 1
    assert db_findings[0].severity == Severity.CRITICAL


def test_detects_hardcoded_password() -> None:
    """Must detect hardcoded password assignment."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    pwd_findings = [f for f in findings if "Password" in f.title or "password" in f.title.lower()]
    assert len(pwd_findings) >= 1


def test_safe_app_has_no_secrets() -> None:
    """Safe app loading secrets from env vars should produce no secret findings."""
    findings = scan_file(FIXTURES_DIR / "safe_app.py", FIXTURES_DIR)
    # Filter to only secret-category findings
    secret_findings = [f for f in findings if f.category == Category.SECRET_EXPOSURE]
    assert len(secret_findings) == 0


def test_redacts_secrets_in_snippet() -> None:
    """Code snippets must partially redact the secret value."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    stripe_findings = [f for f in findings if "Stripe" in f.title]
    if stripe_findings:
        snippet = stripe_findings[0].code_snippet or ""
        # The full key should NOT appear in the snippet
        assert "sk_live_4eC39HqLyjWDarjtT1zdp7dc" not in snippet
        # But partial redaction should be visible
        assert "..." in snippet


def test_placeholder_api_key_not_flagged(tmp_path: Path) -> None:
    """Regression: 'your_api_key_here' and '<YOUR_API_KEY>' must not be reported as secrets."""
    f1 = tmp_path / "a.py"
    f1.write_text('API_KEY = "your_api_key_here"\n', encoding="utf-8")
    assert scan_file(f1, tmp_path) == []

    f2 = tmp_path / "b.py"
    f2.write_text('API_KEY = "<YOUR_API_KEY>"\n', encoding="utf-8")
    assert scan_file(f2, tmp_path) == []


def test_placeholder_repeated_character_not_flagged(tmp_path: Path) -> None:
    """Regression: a value made of one repeated character (e.g. 'xxxxxxxxxxxx') is a placeholder."""
    f = tmp_path / "c.py"
    f.write_text('SECRET = "xxxxxxxxxxxx"\n', encoding="utf-8")
    assert scan_file(f, tmp_path) == []


def test_template_placeholder_syntax_not_flagged(tmp_path: Path) -> None:
    """${API_KEY} and {{ api_key }} template placeholders must not be reported as secrets."""
    f1 = tmp_path / "a.py"
    f1.write_text('API_KEY = "${API_KEY}"\n', encoding="utf-8")
    assert scan_file(f1, tmp_path) == []

    f2 = tmp_path / "b.py"
    f2.write_text('API_KEY = "{{ api_key }}"\n', encoding="utf-8")
    assert scan_file(f2, tmp_path) == []


def test_aws_example_key_fixture_is_not_suppressed_by_placeholder_heuristics() -> None:
    """Near-miss guard: the canonical AWS-docs 'EXAMPLE' key must still be reported.

    Placeholder suppression must never become a blanket 'example' substring match —
    it would silently swallow this real, committed test fixture.
    """
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    aws_findings = [f for f in findings if "AWS" in f.title]
    assert len(aws_findings) >= 1


def test_realistic_secret_still_flagged_despite_short_repeated_runs(tmp_path: Path) -> None:
    """A realistic-looking secret must still be reported (placeholder heuristics must not overreach)."""
    f = tmp_path / "d.py"
    f.write_text(
        'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"\n', encoding="utf-8"
    )
    findings = scan_file(f, tmp_path)
    assert len(findings) >= 1


def test_scan_directory_returns_findings() -> None:
    """Scanning the fixtures directory should return multiple findings."""
    findings = scan_directory(FIXTURES_DIR)
    assert len(findings) > 0
    # All findings should have required fields
    for f in findings:
        assert f.id is not None
        assert f.tool == "cry-secrets"
        assert f.file_path is not None
        assert f.line_start is not None
        assert f.line_start > 0
