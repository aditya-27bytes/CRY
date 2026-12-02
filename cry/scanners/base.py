"""Base scanner abstraction and shared error-isolation utilities for CRY scanners."""

import logging
from abc import ABC, abstractmethod
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from cry.models import Finding

_ACTIVE_FILE_ERRORS: ContextVar[list[str] | None] = ContextVar(
    "cry_active_file_errors", default=None
)
_ACTIVE_BASE_DIR: ContextVar[Path | None] = ContextVar("cry_active_base_dir", default=None)
_ACTIVE_FILE_PATH: ContextVar[Path | None] = ContextVar("cry_active_file_path", default=None)


def get_active_file_errors() -> list[str] | None:
    """Return the active per-file error collector list, if set in context."""
    return _ACTIVE_FILE_ERRORS.get()


def get_active_base_dir() -> Path | None:
    """Return the active base directory used for formatting relative file paths."""
    return _ACTIVE_BASE_DIR.get()


def get_active_file_path() -> Path | None:
    """Return the active file currently being analyzed, if set in context."""
    return _ACTIVE_FILE_PATH.get()


@contextmanager
def file_error_scope(errors: list[str] | None, base_dir: Path | None = None) -> Iterator[None]:
    """Bind an optional error list and base directory to the current scan execution context."""
    t_err = _ACTIVE_FILE_ERRORS.set(errors)
    t_dir = _ACTIVE_BASE_DIR.set(base_dir)
    try:
        yield
    finally:
        _ACTIVE_BASE_DIR.reset(t_dir)
        _ACTIVE_FILE_ERRORS.reset(t_err)


@contextmanager
def active_file_scope(file_path: Path, base_dir: Path | None = None) -> Iterator[None]:
    """Bind the active file path (and optional base_dir) for nested analysis calls such as taint."""
    t_file = _ACTIVE_FILE_PATH.set(file_path)
    t_dir = _ACTIVE_BASE_DIR.set(base_dir) if base_dir is not None else None
    try:
        yield
    finally:
        if t_dir is not None:
            _ACTIVE_BASE_DIR.reset(t_dir)
        _ACTIVE_FILE_PATH.reset(t_file)


def format_file_error(file_path: Path, base_dir: Path | None, exc: BaseException) -> str:
    """Format a normalized per-file scanner failure entry."""
    rel_path = file_path.name
    if base_dir is not None:
        try:
            rel_path = str(file_path.relative_to(base_dir)).replace("\\", "/")
        except ValueError:
            rel_path = file_path.name
    return f"could not analyze {rel_path}: {type(exc).__name__}"


def record_file_error(
    file_path: Path,
    base_dir: Path | None,
    exc: BaseException,
    *,
    scanner_name: str,
    errors: list[str] | None = None,
    logger: logging.Logger | None = None,
) -> str:
    """Log and record an unexpected per-file exception without aborting the scan."""
    target_errors = errors if errors is not None else _ACTIVE_FILE_ERRORS.get()
    resolved_base = base_dir if base_dir is not None else _ACTIVE_BASE_DIR.get()
    msg = format_file_error(file_path, resolved_base, exc)
    active_logger = logger or logging.getLogger(scanner_name)
    active_logger.warning("[%s] %s (%s)", scanner_name, msg, exc)
    if target_errors is not None and msg not in target_errors:
        target_errors.append(msg)
    return msg


def count_distinct_error_files(file_errors: list[str]) -> int:
    """Count distinct filenames across 'could not analyze <file>: <ExceptionType>' messages."""
    files: set[str] = set()
    prefix = "could not analyze "
    for entry in file_errors:
        if entry.startswith(prefix) and ": " in entry[len(prefix) :]:
            files.add(entry[len(prefix) :].rsplit(": ", 1)[0])
        else:
            files.add(entry)
    return len(files)


class BaseScanner(ABC):
    """Abstract interface for security scanners."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the scanner (e.g. 'gitleaks', 'semgrep', 'nuclei')."""
        pass

    @property
    @abstractmethod
    def description(self) -> str:
        """Brief description of what this scanner checks."""
        pass

    @abstractmethod
    def is_available(self) -> bool:
        """Check if scanner binary or dependency is installed and available."""
        pass

    @abstractmethod
    async def scan(self, target: Path | str) -> list[Finding]:
        """Execute the scan against a local directory or remote URL.

        Args:
            target: Directory path (for SAST/Secrets) or URL string (for DAST).

        Returns:
            List of normalized Finding objects.
        """
        pass
