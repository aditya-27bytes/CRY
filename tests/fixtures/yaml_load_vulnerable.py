"""Vulnerable PyYAML deserialization test fixture (single-line, multi-line, positional, keyword)."""

import yaml
from yaml import CFullLoader, CLoader, FullLoader, Loader, UnsafeLoader, load


def load_missing_single(raw: str) -> object:
    return yaml.load(raw)


def load_missing_multiline(raw: str) -> object:
    return yaml.load(raw)


def load_positional_variants(raw: str, custom_loader: object) -> list[object]:
    a = yaml.load(raw, yaml.Loader)
    b = yaml.load(raw, yaml.FullLoader)
    c = yaml.load(raw, yaml.UnsafeLoader)
    d = yaml.load(raw, yaml.CLoader)
    e = yaml.load(raw, yaml.CFullLoader)
    f_pos = yaml.load(raw, custom_loader)
    return [a, b, c, d, e, f_pos]


def load_keyword_variants(raw: str) -> list[object]:
    a = yaml.load(raw, Loader=yaml.Loader)
    b = yaml.load(raw, Loader=yaml.FullLoader)
    c = yaml.load(raw, Loader=yaml.UnsafeLoader)
    d = yaml.load(raw, Loader=yaml.CLoader)
    e = yaml.load(raw, Loader=yaml.CFullLoader)
    return [a, b, c, d, e]


def load_multiline_positional_and_keyword(raw: str) -> tuple[object, object]:
    pos_ml = yaml.load(
        raw,
        yaml.FullLoader,
    )
    kw_ml = yaml.load(
        raw,
        Loader=yaml.CFullLoader,
    )
    return pos_ml, kw_ml


def load_from_yaml_import_variants(raw: str) -> list[object]:
    a = load(raw)
    b = load(raw, FullLoader)
    c = load(raw, Loader=UnsafeLoader)
    d = load(raw, CLoader)
    e = load(
        raw,
        CFullLoader,
    )
    f_kw = load(
        raw,
        Loader=Loader,
    )
    return [a, b, c, d, e, f_kw]
