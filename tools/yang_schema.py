"""YANG のモジュールから、データの木の「置いてよいキー」を読む (validate_yang.py の知らないキーの検査に使う)。

pyang を使わない小さな読み手。このリポジトリのモジュールが使う文だけを扱う:
module / submodule / include / container / list / leaf / leaf-list / grouping / uses / augment。
choice・case は使っていない (使ったら case の子を親に開く)。ほかの文 (type・description・must など) は木に入れない。

  schema = load(Path("yang"))      # {"network-model": {...}}。葉は None、container・list は子の dict
"""
from __future__ import annotations

import re
from pathlib import Path

_TOKEN = re.compile(r'''\s+|//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'[^']*'|[{};]|[^\s{};"']+''', re.S)
NODE = {"container", "list", "leaf", "leaf-list", "choice", "case"}


def _tokens(text: str) -> list[str]:
    out = []
    for m in _TOKEN.finditer(text):
        t = m.group(0)
        if t.isspace() or t.startswith("//") or t.startswith("/*"):
            continue
        out.append(t)
    return out


def _parse(tokens: list[str]) -> list[tuple]:
    """文の木: [(キーワード, 引数, [子の文])]。引数の文字列は + でつないだものも 1 つにする。"""
    pos = 0

    def stmts() -> list[tuple]:
        nonlocal pos
        res = []
        while pos < len(tokens) and tokens[pos] != "}":
            kw = tokens[pos]
            pos += 1
            arg = []
            while tokens[pos] not in ("{", ";"):
                if tokens[pos] != "+":
                    t = tokens[pos]
                    arg.append(t[1:-1] if t[:1] in "\"'" else t)
                pos += 1
            kids = []
            if tokens[pos] == "{":
                pos += 1
                kids = stmts()
                pos += 1               # }
            else:
                pos += 1               # ;
            res.append((kw, "".join(arg), kids))
        return res

    return stmts()


def _local(name: str) -> str:
    return name.split(":")[-1]


def load(root: Path) -> dict:
    """root の *.yang を読み、最上位の container の木を返す。"""
    mods = [_parse(_tokens(p.read_text(encoding="utf-8"))) for p in sorted(Path(root).glob("*.yang"))]
    bodies = [kids for m in mods for (kw, _, kids) in m if kw in ("module", "submodule")]
    groupings: dict[str, list] = {}
    for body in bodies:
        def collect(stmts):
            for kw, arg, kids in stmts:
                if kw == "grouping":
                    groupings[arg] = kids
                if kids:
                    collect(kids)
        collect(body)

    def build(stmts: list, into: dict, depth: int = 0) -> None:
        for kw, arg, kids in stmts:
            if kw in ("choice", "case"):
                build(kids, into, depth)
            elif kw in ("container", "list"):
                node = into.get(arg)
                if not isinstance(node, dict):
                    node = into[arg] = {}
                build(kids, node, depth)
            elif kw in ("leaf", "leaf-list"):
                into.setdefault(arg, None)
            elif kw == "uses":
                g = groupings.get(_local(arg))
                if g is not None and depth < 50:
                    build(g, into, depth + 1)

    tree: dict = {}
    for body in bodies:
        build([s for s in body if s[0] in ("container", "list", "leaf", "leaf-list", "uses")], tree)
    for body in bodies:
        for kw, arg, kids in body:
            if kw != "augment":
                continue
            node = tree
            for step in [_local(x) for x in arg.strip("/").split("/")]:
                nxt = node.get(step) if isinstance(node, dict) else None
                if not isinstance(nxt, dict):
                    nxt = node[step] = {}
                node = nxt
            build(kids, node)
    return tree


def unknown_keys(data, schema: dict, path: str) -> list[tuple[str, str, list[str]]]:
    """データの中の知らないキー: [(場所, キー, その場所で置いてよいキー)]。葉の値の中は見ない。"""
    out = []
    if isinstance(data, list):
        for i, x in enumerate(data):
            out += unknown_keys(x, schema, f"{path}[{i}]")
        return out
    if not isinstance(data, dict):
        return out
    for k, v in data.items():
        if k not in schema:
            out.append((path, str(k), sorted(schema)))
        elif isinstance(schema[k], dict):
            out += unknown_keys(v, schema[k], f"{path}.{k}")
    return out
