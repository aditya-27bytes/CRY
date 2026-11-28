"""Safe PyYAML deserialization test fixture (must produce zero CWE-502 findings)."""

import yaml
from yaml import CSafeLoader, SafeLoader, load


def safe_load_single_and_multiline(raw: str) -> tuple[object, object]:
    one = yaml.safe_load(raw)
    two = yaml.safe_load(raw)
    return one, two


def safe_loader_keyword_and_positional_single(raw: str) -> list[object]:
    a = yaml.load(raw, Loader=yaml.SafeLoader)
    b = yaml.load(raw, Loader=yaml.CSafeLoader)
    c = yaml.load(raw, yaml.SafeLoader)
    d = yaml.load(raw, yaml.CSafeLoader)
    return [a, b, c, d]


def safe_loader_multiline_keyword_and_positional(raw: str) -> list[object]:
    a = yaml.load(
        raw,
        Loader=yaml.SafeLoader,
    )
    b = yaml.load(
        raw,
        Loader=yaml.CSafeLoader,
    )
    c = yaml.load(
        raw,
        yaml.SafeLoader,
    )
    d = yaml.load(
        raw,
        yaml.CSafeLoader,
    )
    e = load(raw, SafeLoader)
    f_cs = load(raw, CSafeLoader)
    g_ml = load(
        raw,
        SafeLoader,
    )
    h_ml = load(
        raw,
        Loader=CSafeLoader,
    )
    return [a, b, c, d, e, f_cs, g_ml, h_ml]


def safe_comments_ignored(raw: str) -> object:
    # yaml.load(raw) in comment should be ignored
    return yaml.safe_load(
        # yaml.load(raw, Loader=yaml.FullLoader) inside multi-line parens must be ignored
        raw
    )
