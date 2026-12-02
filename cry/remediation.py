"""Deterministic fix derivation and post-patch verification for `cry fix`.

Enforces strict separation between:
(a) Deterministic, context-derived replacements provably safe for the exact matched code.
(b) Generic illustrative example snippets that must never be blindly written to disk.
"""

from __future__ import annotations

import ast
import builtins
import json
import re
import shutil
import subprocess
import textwrap
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from cry.models import Finding

FixKind = Literal["verified", "example"]
ReplacementKind = Literal["verified", "ai", "example"]

# Strict set of stdlib module names that can be added deterministically at module top
# when a context-valid replacement requires them. Third-party modules are never auto-added.
AUTO_ADDABLE_STDLIB_MODULES: set[str] = {
    "ast",
    "hashlib",
    "hmac",
    "html",
    "json",
    "os",
    "pathlib",
    "re",
    "secrets",
    "shlex",
    "subprocess",
}

_BUILTIN_NAMES: set[str] = set(dir(builtins)) | {
    "__name__",
    "__file__",
    "__doc__",
    "__package__",
    "__spec__",
    "__annotations__",
}


@dataclass
class ValidationOutcome:
    """Result of validating a proposed code patch before keeping it on disk."""

    ok: bool
    error: str | None = None
    warnings: list[str] = field(default_factory=list)
    newly_introduced_undefined: list[str] = field(default_factory=list)
    missing_imports: list[str] = field(default_factory=list)
    added_imports: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 1. Deterministic Context-Derived Fix Builders
# ---------------------------------------------------------------------------


def _split_trailing_py_comment(line: str) -> tuple[str, str]:
    """Split trailing Python inline comment safely, respecting quoted strings."""
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote is not None:
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
        elif ch == "#":
            code_part = line[:idx].rstrip()
            comment_part = line[idx:]
            sep = line[len(code_part) : idx]
            return code_part, f"{sep}{comment_part}"
    return line, ""


def _parse_single_python_statement(code: str) -> ast.stmt | None:
    """Parse a single Python statement (or `with ...:` / `if ...:` header) into an AST stmt."""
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


_UNSAFE_YAML_LOADER_NAMES: frozenset[str] = frozenset(
    {"Loader", "UnsafeLoader", "FullLoader", "CLoader", "CFullLoader"}
)


def _is_named_unsafe_yaml_loader(expr: ast.AST) -> bool:
    """Return True strictly for explicit PyYAML unsafe loader names/attributes."""
    if isinstance(expr, ast.Name):
        return expr.id in _UNSAFE_YAML_LOADER_NAMES
    return (
        isinstance(expr, ast.Attribute)
        and isinstance(expr.value, ast.Name)
        and expr.value.id == "yaml"
        and expr.attr in _UNSAFE_YAML_LOADER_NAMES
    )


def _has_outer_call_parent(root: ast.AST, target: ast.AST) -> bool:
    """Return True if `target` appears inside an enclosing `ast.Call`."""

    def _walk(node: ast.AST, in_call: bool) -> bool:
        if node is target:
            return in_call
        next_in_call = in_call or isinstance(node, ast.Call)
        return any(_walk(child, next_in_call) for child in ast.iter_child_nodes(node))

    return _walk(root, False)


def _derive_python_yaml_safe_load(code: str) -> str | None:
    """Derive `yaml.safe_load(<arg>)` preserving LHS and exact single data argument."""
    stripped = textwrap.dedent(code).strip()
    stmt = _parse_single_python_statement(stripped)
    if stmt is None:
        return None

    target_call: ast.Call | None = None
    for node in ast.walk(stmt):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "yaml"
            and node.func.attr == "load"
        ):
            if target_call is not None:
                return None  # Multiple calls in statement: refuse ambiguous rewrite
            target_call = node

    if target_call is None or len(target_call.args) < 1:
        return None

    if _has_outer_call_parent(stmt, target_call):
        return None

    if any(isinstance(a, ast.Starred) for a in target_call.args):
        return None
    if any(kw.arg is None for kw in target_call.keywords):
        return None

    # Allow strictly: yaml.load(data), yaml.load(data, <UnsafeLoader>),
    # or yaml.load(data, Loader=<UnsafeLoader>) — never extra args or unknown loaders.
    if len(target_call.args) > 2 or len(target_call.keywords) > 1:
        return None
    if len(target_call.args) == 2 and target_call.keywords:
        return None

    if len(target_call.args) == 2 and not _is_named_unsafe_yaml_loader(target_call.args[1]):
        return None
    if len(target_call.keywords) == 1:
        kw = target_call.keywords[0]
        if kw.arg != "Loader" or not _is_named_unsafe_yaml_loader(kw.value):
            return None

    arg0 = target_call.args[0]
    if any(isinstance(sub, ast.Call) for sub in ast.walk(arg0)):
        return None

    arg0_src = ast.get_source_segment(stripped, arg0)
    call_src = ast.get_source_segment(stripped, target_call)
    if not arg0_src or "\n" in arg0_src or not call_src or call_src not in stripped:
        return None

    new_call = f"yaml.safe_load({arg0_src})"
    rewritten = stripped.replace(call_src, new_call, 1)
    # Verify rewritten statement parses cleanly
    if _parse_single_python_statement(rewritten) is None:
        return None
    return rewritten


def _derive_python_keyword_bool_flip(
    code: str, keyword_name: str, from_val: bool, to_val: bool
) -> str | None:
    """Flip an exact keyword literal (e.g. verify=False -> verify=True, debug=True -> debug=False)."""
    stripped = code.strip()
    stmt = _parse_single_python_statement(stripped)
    if stmt is None:
        return None

    matches: list[ast.keyword] = []
    for node in ast.walk(stmt):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if (
                    kw.arg == keyword_name
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is from_val
                ):
                    matches.append(kw)

    if len(matches) != 1:
        return None

    kw = matches[0]
    kw_seg = ast.get_source_segment(stripped, kw)
    if not kw_seg or kw_seg not in stripped:
        return None

    target_lit = str(from_val)
    replacement_lit = str(to_val)
    updated_kw = re.sub(rf"\b{target_lit}\b", replacement_lit, kw_seg, count=1)
    if updated_kw == kw_seg:
        return None

    rewritten = stripped.replace(kw_seg, updated_kw, 1)
    if _parse_single_python_statement(rewritten) is None:
        return None
    return rewritten


def _derive_python_assign_bool_flip(
    code: str, allowed_names: set[str], from_val: bool, to_val: bool
) -> str | None:
    """Flip a simple `<NAME> = <from_val>` or `app.debug = True` boolean assignment."""
    stripped = code.strip()
    stmt = _parse_single_python_statement(stripped)
    if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1:
        return None
    if not (isinstance(stmt.value, ast.Constant) and stmt.value.value is from_val):
        return None

    target = stmt.targets[0]
    target_name = ""
    if isinstance(target, ast.Name):
        target_name = target.id
    elif isinstance(target, ast.Attribute):
        target_name = target.attr

    if target_name.lower() not in {n.lower() for n in allowed_names}:
        return None

    lhs_seg = ast.get_source_segment(stripped, target)
    if not lhs_seg:
        return None

    rewritten = f"{lhs_seg} = {to_val}"
    if _parse_single_python_statement(rewritten) is None:
        return None
    return rewritten


@dataclass(frozen=True)
class FixShapeExample:
    """Documented code shape and test sample paired with a deterministic fix builder."""

    shape: str
    sample_code: str
    sample_extension: str


@dataclass(frozen=True)
class VerifiedFixSpec:
    """Authoritative registry entry linking rule IDs, languages, documented shapes, and handler."""

    rule_id: str
    extensions: tuple[str, ...]
    summary: str
    shapes: tuple[FixShapeExample, ...]
    handler: Callable[[str], str | None]


def _fix_python_yaml_load(code_part: str) -> str | None:
    if not re.search(r"\byaml\s*\.\s*load\b", code_part):
        return None
    return _derive_python_yaml_safe_load(code_part)


def _fix_python_ssl_verify(code_part: str) -> str | None:
    return _derive_python_keyword_bool_flip(code_part, "verify", False, True)


def _fix_python_debug_mode(code_part: str) -> str | None:
    rewritten = _derive_python_assign_bool_flip(code_part, {"DEBUG", "debug"}, True, False)
    if rewritten is not None:
        return rewritten
    return _derive_python_keyword_bool_flip(code_part, "debug", True, False)


def _fix_python_csrf_enabled(code_part: str) -> str | None:
    return _derive_python_assign_bool_flip(
        code_part, {"WTF_CSRF_ENABLED", "csrf_enabled", "enable_csrf"}, False, True
    )


def _fix_python_jwt_verify_signature(code_part: str) -> str | None:
    m_vs = re.search(r"""(['"]verify_signature['"]\s*:\s*)False\b""", code_part)
    if not m_vs or _parse_single_python_statement(code_part) is None:
        return None
    candidate = code_part[: m_vs.start()] + m_vs.group(1) + "True" + code_part[m_vs.end() :]
    if _parse_single_python_statement(candidate) is None:
        return None
    return candidate


def _fix_js_reject_unauthorized(raw_stripped: str) -> str | None:
    matches = list(re.finditer(r"(\brejectUnauthorized\s*:\s*)false\b", raw_stripped))
    if len(matches) != 1:
        return None
    m = matches[0]
    return raw_stripped[: m.start()] + m.group(1) + "true" + raw_stripped[m.end() :]


def _fix_js_jwt_ignore_expiration(raw_stripped: str) -> str | None:
    matches = list(re.finditer(r"(\bignoreExpiration\s*:\s*)true\b", raw_stripped))
    if len(matches) != 1:
        return None
    m = matches[0]
    return raw_stripped[: m.start()] + m.group(1) + "false" + raw_stripped[m.end() :]


_YAML_SHAPES: tuple[FixShapeExample, ...] = (
    FixShapeExample(
        shape="yaml.load(data) -> yaml.safe_load(data)",
        sample_code="data = yaml.load(f)",
        sample_extension=".py",
    ),
    FixShapeExample(
        shape="yaml.load(data, <Loader|UnsafeLoader|FullLoader|CLoader|CFullLoader>) -> yaml.safe_load(data)",
        sample_code="data = yaml.load(f, yaml.FullLoader)",
        sample_extension=".py",
    ),
    FixShapeExample(
        shape="yaml.load(data, Loader=<Loader|UnsafeLoader|FullLoader|CLoader|CFullLoader>) -> yaml.safe_load(data)",
        sample_code="data = yaml.load(f, Loader=yaml.Loader)",
        sample_extension=".py",
    ),
    FixShapeExample(
        shape="Multi-line yaml.load(...) with 1 data argument and optional unsafe loader -> yaml.safe_load(data)",
        sample_code="data = yaml.load(\n    f,\n    yaml.FullLoader,\n)",
        sample_extension=".py",
    ),
)

_JS_EXTS: tuple[str, ...] = (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")

# Single source of truth used by BOTH `derive_verified_fix` and `cry fix --list-supported`.
VERIFIED_FIX_SPECS: tuple[VerifiedFixSpec, ...] = (
    VerifiedFixSpec(
        rule_id="CRY-DESER-001",
        extensions=(".py",),
        summary="Replace unsafe yaml.load(...) with yaml.safe_load(data)",
        shapes=_YAML_SHAPES,
        handler=_fix_python_yaml_load,
    ),
    VerifiedFixSpec(
        rule_id="sast-insecure-deserialization-yaml",
        extensions=(".py",),
        summary="Replace unsafe yaml.load(...) with yaml.safe_load(data)",
        shapes=_YAML_SHAPES,
        handler=_fix_python_yaml_load,
    ),
    VerifiedFixSpec(
        rule_id="CRY-SSL-001",
        extensions=(".py",),
        summary="Enable TLS certificate verification (verify=False -> verify=True)",
        shapes=(
            FixShapeExample(
                shape="call(..., verify=False) -> call(..., verify=True) (single unambiguous keyword)",
                sample_code="response = requests.get(url, verify=False)",
                sample_extension=".py",
            ),
        ),
        handler=_fix_python_ssl_verify,
    ),
    VerifiedFixSpec(
        rule_id="CRY-SSL-001",
        extensions=_JS_EXTS,
        summary="Enable TLS certificate verification (rejectUnauthorized: false -> true)",
        shapes=(
            FixShapeExample(
                shape="{ ..., rejectUnauthorized: false, ... } -> rejectUnauthorized: true",
                sample_code="const opts = { rejectUnauthorized: false };",
                sample_extension=".js",
            ),
        ),
        handler=_fix_js_reject_unauthorized,
    ),
    VerifiedFixSpec(
        rule_id="CRY-DEBUG-001",
        extensions=(".py",),
        summary="Disable debug mode in assignment or app.run call",
        shapes=(
            FixShapeExample(
                shape="DEBUG = True / app.debug = True -> False",
                sample_code="app.debug = True",
                sample_extension=".py",
            ),
            FixShapeExample(
                shape="app.run(..., debug=True) -> app.run(..., debug=False)",
                sample_code="app.run(debug=True)",
                sample_extension=".py",
            ),
        ),
        handler=_fix_python_debug_mode,
    ),
    VerifiedFixSpec(
        rule_id="CRY-CSRF-001",
        extensions=(".py",),
        summary="Re-enable CSRF configuration flag (False -> True)",
        shapes=(
            FixShapeExample(
                shape="WTF_CSRF_ENABLED = False / csrf_enabled = False / enable_csrf = False -> True",
                sample_code="WTF_CSRF_ENABLED = False",
                sample_extension=".py",
            ),
        ),
        handler=_fix_python_csrf_enabled,
    ),
    VerifiedFixSpec(
        rule_id="sast-jwt-verification-disabled",
        extensions=(".py",),
        summary="Re-enable JWT signature verification ('verify_signature': False -> True)",
        shapes=(
            FixShapeExample(
                shape='{"verify_signature": False} / options={"verify_signature": False} -> True',
                sample_code='options = {"verify_signature": False}',
                sample_extension=".py",
            ),
        ),
        handler=_fix_python_jwt_verify_signature,
    ),
    VerifiedFixSpec(
        rule_id="sast-jwt-verification-disabled",
        extensions=_JS_EXTS,
        summary="Re-enable JWT expiration validation (ignoreExpiration: true -> false)",
        shapes=(
            FixShapeExample(
                shape="{ ..., ignoreExpiration: true, ... } -> ignoreExpiration: false",
                sample_code="const opts = { ignoreExpiration: true };",
                sample_extension=".js",
            ),
        ),
        handler=_fix_js_jwt_ignore_expiration,
    ),
)


def get_supported_verified_fix_specs() -> tuple[VerifiedFixSpec, ...]:
    """Return the authoritative list of verified fix specs used by `cry fix`."""
    return VERIFIED_FIX_SPECS


def format_supported_verified_fixes() -> str:
    """Format `cry fix --list-supported` output directly from `VERIFIED_FIX_SPECS`."""
    lines: list[str] = [
        "Supported deterministic verified fixes in `cry fix`:",
        "(Findings without a verified fix are displayed as `Example (not applicable as-is)` and are never written to disk.)",
        "",
    ]
    for spec in VERIFIED_FIX_SPECS:
        exts = ", ".join(spec.extensions)
        lines.append(f"- {spec.rule_id} [{exts}]: {spec.summary}")
        for shape in spec.shapes:
            lines.append(f"    * {shape.shape}")
    lines.append("")
    lines.append(
        "Refused automatically: calls with extra arguments, nested calls, unknown loader variables, bare `from yaml import load` calls, and rules not listed above."
    )
    return "\n".join(lines)


def derive_verified_fix(
    rule_id: str,
    line_text: str,
    extension: str,
) -> str | None:
    """Return a deterministic, context-derived fix for exact safe patterns, else None.

    Only rewrites whose full context is preserved without inventing variables or
    changing runtime semantics return a non-None string. Everything else returns None
    so `cry fix` displays the generic hint/example as 'Example (not applicable as-is)'.
    """
    ext = extension.lower()
    raw_stripped = textwrap.dedent(line_text).strip()
    if not raw_stripped:
        return None

    if ext == ".py":
        if "\n" in raw_stripped:
            code_part, trailing_comment = raw_stripped, ""
        else:
            code_part, trailing_comment = _split_trailing_py_comment(raw_stripped)

        for spec in VERIFIED_FIX_SPECS:
            if spec.rule_id == rule_id and ext in spec.extensions:
                rewritten = spec.handler(code_part)
                if rewritten is not None:
                    return f"{rewritten}{trailing_comment}"
        return None

    if ext in _JS_EXTS:
        # Ignore comment lines
        if raw_stripped.startswith(("//", "/*", "*")):
            return None

        for spec in VERIFIED_FIX_SPECS:
            if spec.rule_id == rule_id and ext in spec.extensions:
                rewritten = spec.handler(raw_stripped)
                if rewritten is not None:
                    return rewritten
        return None

    return None


# ---------------------------------------------------------------------------
# 2. Python AST Scope, Undefined-Name, and Import Analysis
# ---------------------------------------------------------------------------


def _collect_binding_names(target: ast.AST, out: set[str]) -> None:
    """Recursively collect target identifier names bound by assignment/for/with."""
    if isinstance(target, ast.Name):
        out.add(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            _collect_binding_names(elt, out)
    elif isinstance(target, ast.Starred):
        _collect_binding_names(target.value, out)


def _collect_scope_bindings(
    node: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
) -> set[str]:
    """Collect names locally bound directly inside a module, function, or class body."""
    bound: set[str] = set()

    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
        if node.args.vararg:
            all_args.append(node.args.vararg)
        if node.args.kwarg:
            all_args.append(node.args.kwarg)
        for arg in all_args:
            bound.add(arg.arg)

    def _walk_body(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            for sub in ast.walk(stmt):
                # Do not cross into nested function/class scopes when gathering this scope's locals
                if sub is not stmt and isinstance(
                    sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        bound.add(sub.name)
                    continue
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    bound.add(sub.name)
                elif isinstance(sub, ast.Import):
                    for alias in sub.names:
                        bound.add(alias.asname or alias.name.split(".")[0])
                elif isinstance(sub, ast.ImportFrom):
                    for alias in sub.names:
                        if alias.name != "*":
                            bound.add(alias.asname or alias.name)
                elif isinstance(sub, ast.Assign):
                    for t in sub.targets:
                        _collect_binding_names(t, bound)
                elif isinstance(sub, ast.AnnAssign):
                    if sub.value is not None:
                        _collect_binding_names(sub.target, bound)
                elif isinstance(sub, (ast.For, ast.AsyncFor)):
                    _collect_binding_names(sub.target, bound)
                elif isinstance(sub, (ast.With, ast.AsyncWith)):
                    for item in sub.items:
                        if item.optional_vars is not None:
                            _collect_binding_names(item.optional_vars, bound)
                elif isinstance(sub, ast.ExceptHandler):
                    if sub.name:
                        bound.add(sub.name)
                elif isinstance(sub, ast.NamedExpr):
                    bound.add(sub.target.id)

    _walk_body(node.body)
    return bound


def _collect_undefined_loads_in_range(
    tree: ast.Module,
    start_line: int,
    end_line: int,
) -> tuple[set[str], set[str]]:
    """Find Load names within [start_line, end_line] that are undefined in lexical scope.

    Returns:
        (undefined_names, newly_seen_attribute_bases)
    """
    undefined: set[str] = set()
    attr_bases_undefined: set[str] = set()

    def _visit(node: ast.AST, env_stack: list[set[str]]) -> None:
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            local_bound = _collect_scope_bindings(node)
            next_stack = [*env_stack, local_bound]
            for child in ast.iter_child_nodes(node):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and child is node.args:
                    continue
                _visit(child, next_stack)
            return

        if isinstance(node, ast.ClassDef):
            # Evaluate decorators & bases in enclosing scope, body with class scope
            for dec in node.decorator_list:
                _visit(dec, env_stack)
            for base in node.bases:
                _visit(base, env_stack)
            for kw in node.keywords:
                _visit(kw.value, env_stack)
            cls_bound = _collect_scope_bindings(node)
            # In Python, nested methods inside classes do NOT resolve against class body locals,
            # so class body bindings are only visible directly inside class-level statements.
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    _visit(stmt, env_stack)
                else:
                    _visit(stmt, [*env_stack, cls_bound])
            return

        if isinstance(node, ast.Lambda):
            lam_bound: set[str] = {
                a.arg
                for a in (
                    list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
                )
            }
            if node.args.vararg:
                lam_bound.add(node.args.vararg.arg)
            if node.args.kwarg:
                lam_bound.add(node.args.kwarg.arg)
            _visit(node.body, [*env_stack, lam_bound])
            return

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            comp_bound: set[str] = set()
            for gen in node.generators:
                _visit(gen.iter, [*env_stack, comp_bound])
                _collect_binding_names(gen.target, comp_bound)
                for if_expr in gen.ifs:
                    _visit(if_expr, [*env_stack, comp_bound])
            for child in ast.iter_child_nodes(node):
                if not isinstance(child, ast.comprehension):
                    _visit(child, [*env_stack, comp_bound])
            return

        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            lineno = getattr(node, "lineno", 0)
            if start_line <= lineno <= end_line:
                base_id = node.value.id
                in_scope = base_id in _BUILTIN_NAMES or any(base_id in s for s in env_stack)
                if not in_scope:
                    attr_bases_undefined.add(base_id)

        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            lineno = getattr(node, "lineno", 0)
            if start_line <= lineno <= end_line:
                in_scope = node.id in _BUILTIN_NAMES or any(node.id in s for s in env_stack)
                if not in_scope:
                    undefined.add(node.id)
            return

        for child in ast.iter_child_nodes(node):
            _visit(child, env_stack)

    _visit(tree, [])
    return undefined, attr_bases_undefined


def _insert_python_imports(content: str, modules: list[str]) -> tuple[str, int]:
    """Deterministically insert `import <mod>` statements at module top.

    Returns (updated_content, number_of_lines_inserted).
    """
    lines = content.splitlines(keepends=True)
    insert_idx = 0

    try:
        tree = ast.parse(content)
    except SyntaxError:
        return content, 0

    # Place after module docstring and `from __future__` imports
    for stmt in tree.body:
        is_first_docstring = (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
            and stmt is tree.body[0]
        )
        is_future_import = isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__"
        if is_first_docstring or is_future_import:
            insert_idx = stmt.end_lineno or stmt.lineno
        else:
            break

    # Skip blank lines immediately following docstring / __future__ if placing before existing imports
    while insert_idx < len(lines) and not lines[insert_idx].strip():
        insert_idx += 1

    import_lines = [f"import {mod}\n" for mod in sorted(set(modules))]
    new_lines = lines[:insert_idx] + import_lines + lines[insert_idx:]
    return "".join(new_lines), len(import_lines)


def prepare_and_validate_python_patch(
    original_content: str,
    patched_lines: list[str],
    orig_start_line: int,
    orig_end_line: int,
    repl_line_count: int,
    file_path: Path,
) -> tuple[str, ValidationOutcome]:
    """Validate patched Python file, checking imports and newly introduced undefined names.

    Deterministically adds unambiguous missing stdlib module imports (`os`, `json`, etc.)
    when needed by the patch, and refuses if non-stdlib imports are missing or if any
    newly introduced variable/identifier is undefined in scope.
    """
    new_content = "".join(patched_lines)

    # 1. Syntax check on candidate content
    try:
        new_tree = ast.parse(new_content, filename=str(file_path))
    except SyntaxError as e:
        return new_content, ValidationOutcome(
            ok=False,
            error=f"Python SyntaxError: {e.msg} at line {e.lineno}",
        )

    try:
        orig_tree = ast.parse(original_content, filename=str(file_path))
    except SyntaxError:
        orig_tree = None

    repl_end_line = orig_start_line + max(1, repl_line_count) - 1

    # 2. Compute undefined Load names at target range before and after replacement
    orig_undef: set[str] = set()
    if orig_tree is not None:
        orig_undef, _ = _collect_undefined_loads_in_range(orig_tree, orig_start_line, orig_end_line)

    new_undef, new_attr_bases = _collect_undefined_loads_in_range(
        new_tree, orig_start_line, repl_end_line
    )

    newly_undefined = sorted(new_undef - orig_undef)
    if not newly_undefined:
        return new_content, ValidationOutcome(ok=True)

    # 3. Distinguish missing stdlib module imports vs arbitrary undefined variables/non-stdlib modules
    addable_imports: list[str] = []
    remaining_undefined: list[str] = []
    missing_non_stdlib: list[str] = []

    for name in newly_undefined:
        if name in new_attr_bases:
            if name in AUTO_ADDABLE_STDLIB_MODULES:
                addable_imports.append(name)
            else:
                missing_non_stdlib.append(name)
        else:
            remaining_undefined.append(name)

    if missing_non_stdlib:
        return new_content, ValidationOutcome(
            ok=False,
            error=(
                "Replacement requires missing non-stdlib import(s) that cannot be added deterministically: "
                + ", ".join(missing_non_stdlib)
            ),
            missing_imports=missing_non_stdlib,
        )

    if remaining_undefined:
        return new_content, ValidationOutcome(
            ok=False,
            error=(
                "Replacement introduces undefined variable(s) in scope: "
                + ", ".join(remaining_undefined)
            ),
            newly_introduced_undefined=remaining_undefined,
        )

    # All newly undefined names are unambiguous stdlib modules accessed as attributes (e.g. `json.loads`)
    updated_content, added_count = _insert_python_imports(new_content, addable_imports)
    if added_count == 0:
        return new_content, ValidationOutcome(
            ok=False,
            error="Could not deterministically add required import(s): "
            + ", ".join(addable_imports),
            missing_imports=addable_imports,
        )

    # Re-parse and re-check after adding imports
    try:
        final_tree = ast.parse(updated_content, filename=str(file_path))
    except SyntaxError as e:
        return new_content, ValidationOutcome(
            ok=False,
            error=f"Adding imports caused Python SyntaxError: {e.msg} at line {e.lineno}",
        )

    final_undef, _ = _collect_undefined_loads_in_range(
        final_tree,
        orig_start_line + added_count,
        repl_end_line + added_count,
    )
    residual_undef = sorted(final_undef - orig_undef)
    if residual_undef:
        return updated_content, ValidationOutcome(
            ok=False,
            error=(
                "Replacement still has undefined identifier(s) after adding imports: "
                + ", ".join(residual_undef)
            ),
            newly_introduced_undefined=residual_undef,
        )

    return updated_content, ValidationOutcome(
        ok=True,
        added_imports=sorted(set(addable_imports)),
    )


def check_js_required_imports(
    original_content: str,
    replacement: str,
) -> ValidationOutcome:
    """Verify non-global library identifiers introduced in a JS/TS patch are declared/imported."""
    known_external_modules = {
        "DOMPurify",
        "validator",
        "execFile",
        "execFileSync",
        "spawn",
        "path",
        "fs",
        "crypto",
        "csurf",
        "needle",
        "axios",
        "prisma",
    }
    missing: list[str] = []
    for mod in sorted(known_external_modules):
        # Flag if replacement introduces `<mod>.` or `<mod>(` and original file does not mention/import it
        introduces = bool(re.search(rf"\b{re.escape(mod)}\s*(?:\.|\()", replacement))
        if introduces and not re.search(rf"\b{re.escape(mod)}\b", original_content):
            missing.append(mod)

    if missing:
        return ValidationOutcome(
            ok=False,
            error=(
                "JS/TS replacement requires module/identifier(s) not declared in file: "
                + ", ".join(missing)
            ),
            missing_imports=missing,
        )
    return ValidationOutcome(ok=True)


_KNOWN_GENERIC_EXAMPLE_PATTERNS: tuple[str, ...] = (
    'subprocess.run(["ping", "-c", "1", host]',
    'execFile("ping", ["-c", "1", host]',
    'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
    'cursor.execute("SELECT * FROM users WHERE name LIKE %s",',
    'cursor.execute("SELECT * FROM items WHERE id = %s", (item_id,))',
    'await db.query("SELECT * FROM users WHERE id = $1", [userId]);',
    'await db.query("SELECT * FROM products WHERE name LIKE $1",',
    'await db.query("SELECT * FROM items WHERE id = $1", [itemId]);',
    "import json\ndata = json.loads(user_input)",
    "const data = JSON.parse(userInput);",
    "const data: unknown = JSON.parse(userInput);",
    "response = requests.get(url, verify=True)",
    'API_KEY = os.environ["API_KEY"]',
    "const API_KEY = process.env.API_KEY;",
)


def is_known_generic_example(snippet: str) -> bool:
    """Detect whether a snippet matches CRY's built-in illustrative example templates."""
    s = snippet.strip()
    return any(s.startswith(prefix) or s == prefix for prefix in _KNOWN_GENERIC_EXAMPLE_PATTERNS)


def validate_patched_file_syntax(file_path: Path, content: str) -> ValidationOutcome:
    """Validate syntax/parse integrity of a patched non-Python file (JSON, JS/TS)."""
    suffix = file_path.suffix.lower()

    if suffix == ".json":
        try:
            json.loads(content)
            return ValidationOutcome(ok=True)
        except json.JSONDecodeError as e:
            return ValidationOutcome(ok=False, error=f"JSON parse error: {e}")

    if suffix in {".js", ".cjs", ".mjs"}:
        node_bin = shutil.which("node")
        if not node_bin:
            return ValidationOutcome(
                ok=True,
                warnings=[
                    "Node.js ('node') binary not found; JavaScript syntax validation was skipped."
                ],
            )
        try:
            proc = subprocess.run(
                [node_bin, "--check", str(file_path)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.returncode != 0:
                err_msg = (proc.stderr or proc.stdout or "syntax error").strip()
                first_line = err_msg.splitlines()[0] if err_msg else "Node syntax error"
                return ValidationOutcome(
                    ok=False,
                    error=f"Node syntax check failed: {first_line}",
                )
            return ValidationOutcome(ok=True)
        except Exception as e:
            return ValidationOutcome(
                ok=True,
                warnings=[f"JavaScript validation skipped ({e})."],
            )

    if suffix in {".ts", ".tsx", ".jsx"}:
        return ValidationOutcome(
            ok=True,
            warnings=[
                f"TypeScript/JSX parser validation skipped ('node --check' does not support {suffix})."
            ],
        )

    return ValidationOutcome(ok=True)


# ---------------------------------------------------------------------------
# 3. Post-Patch Matching Scanner Re-Run
# ---------------------------------------------------------------------------


def collect_matching_scanner_findings(
    file_path: Path,
    project_root: Path,
    tool_name: str | None = None,
) -> list[Finding]:
    """Run the matching local static scanner(s) on `file_path` and apply inline suppressions."""
    from cry.fingerprints import assign_fingerprints
    from cry.scanners.sast import scan_file as sast_scan_file
    from cry.scanners.secrets import scan_file as secrets_scan_file
    from cry.suppressions import apply_inline_suppressions

    t = (tool_name or "").lower()
    findings: list[Finding] = []
    if "secret" in t:
        findings.extend(secrets_scan_file(file_path, project_root, include_tests_and_docs=True))
    elif "sast" in t:
        findings.extend(sast_scan_file(file_path, project_root, include_tests_and_docs=True))
    else:
        findings.extend(secrets_scan_file(file_path, project_root, include_tests_and_docs=True))
        findings.extend(sast_scan_file(file_path, project_root, include_tests_and_docs=True))

    apply_inline_suppressions(findings, base_dir=project_root)
    assign_fingerprints(findings, base_dir=project_root)
    return [f for f in findings if not f.is_suppressed]
