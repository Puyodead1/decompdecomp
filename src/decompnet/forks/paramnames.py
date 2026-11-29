"""Parameter names from evidence: a finished file's placeholder parameters (`arg0`, `farg1`, Ghidra's `param_2`)
named only where something shows what the argument is (#ADDON 2, 3, 11).

A GameCube game's app-made project had about 300 definitions and 14,000 prototype lines with placeholder
parameters; its hand-cleaned copy named them from these, and found guessed names wrong more than once ("a wrong
name is worse than `unk`"). So a name comes only from:

1. **the definition**: a prototype of a function takes the parameter names of its definition in the project (a
   `static` one only in its own file);
2. **the SDK's header**: a definition (and its prototypes) without names takes the prototype in the headers of the
   kit the console names (the Dolphin SDK's `OSCreateAlarm(OSAlarm *alarm)`). Two sources that disagree give no name;
3. **the callee**: a parameter the function passes on, never changed, as an argument of a call whose parameter
   there has a name, takes that name (#ADDON 3: `RayHitsTerrain` passed its 3rd and 4th straight to
   `Ray_CastCell`, whose names showed the guessed ones were a slot off);
4. **its one use**: a `void *` parameter only ever cast into a typed local `drone` is `droneArg` (#ADDON 2), and the
   type stays `void *` (typing it can move registers);
5. **no use**: a parameter the function never reads is `unused` (`unused1`, `unused2`, ... for several: #ADDON 11).

Nothing else gets a name: no `dummyArg`, no `pArg` (an auto-renamer's, rejected by hand), and fields stay `unkXX`. A
name already meaning something in the function (a local, another parameter, a field it reads: `blend` for the
parameter stored in `->blend`, #ADDON 3) isn't given. These are text transforms: the engine keeps the file only when
its unit's object is the same (ForkEngine.tidy_file), so a name a macro also has can't slip through.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .csource import _blank, at_file_scope

PLACEHOLDER = re.compile(r"(?:f?arg|param_)\d+")  # m2c's (arg0, farg0 for floats), Ghidra's (param_1)
# locals a decompiler names by register or stack slot: not something to name a parameter after
_LOCAL_PLACEHOLDER = re.compile(r"(?:var|temp|phi|saved_reg)_\w*|sp[0-9A-Fa-f]+|unk\w*|f?arg\d+|param_\d+|local_\w+")
# what's too vague to make `xArg` of (#ADDON 2: `pArg` was rejected)
_VAGUE = {"ptr", "tmp", "temp", "dummy", "data", "obj", "param", "arg", "val", "value", "self", "this", "buf"}
KEYWORDS = frozenset("""auto break case char const continue default do double else enum extern float for goto if
inline int long register restrict return short signed sizeof static struct switch typedef union unsigned void volatile
while asm _Bool bool class new delete this true false template typename namespace operator virtual""".split())
_BASE_TYPES = frozenset("char short int long float double void signed unsigned _Bool bool".split())
_QUALIFIERS = frozenset("const volatile register restrict struct union enum".split())

_PREPROCESSOR = re.compile(r"^[ \t]*#(?:[^\n\\]|\\.)*(?:\\\n(?:[^\n\\]|\\.)*)*", re.M | re.S)
_DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)", re.M)
# `type name(params)` then `{` or `;`; the parameters may hold one level of parentheses (a function pointer's)
_HEADER = re.compile(r"(?<![\w)\]])([A-Za-z_][\w \t\n*]*?[\s*])([A-Za-z_]\w*)\s*\(([^;{}()]*(?:\([^;{}()]*\)[^;{}()]*)*)\)"
                     r"\s*([{;])")
_IDENT = re.compile(r"[A-Za-z_]\w*")
_FUNCTION_POINTER = re.compile(r"\(\s*\*+\s*(?:const\s+)?([A-Za-z_]\w*)\s*\)")
_CALL = re.compile(r"(?<![\w.>])([A-Za-z_]\w*)\s*\(")
_CAST = r"\(\s*(?:const\s+|volatile\s+|struct\s+|union\s+)*[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s*\**\s*\)"


@dataclass
class Param:
    name: str | None
    span: tuple[int, int] | None  # where the name is in the text
    text: str  # the declaration as written ("void *arg0")


@dataclass
class Function:
    name: str
    start: int  # the name's
    params: list[Param]
    body: tuple[int, int] | None  # from `{` to after `}`; None for a prototype
    static: bool
    variadic: bool = False
    begin: int = 0  # the header's (its return type)
    params_span: tuple[int, int] = (0, 0)  # between the parentheses


@dataclass
class Signature:
    names: tuple[str | None, ...]
    variadic: bool


def _code(text: str) -> str:
    """`text` with comments, strings and preprocessor lines blanked, the same length."""
    blank = _blank(text)
    return _PREPROCESSOR.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), blank)


def _split_top(text: str, offset: int) -> list[tuple[str, int]]:
    """`text` split at its top-level commas: (part, where it starts)."""
    out, depth, last = [], 0, 0
    for i, c in enumerate(text):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append((text[last:i], offset + last))
            last = i + 1
    out.append((text[last:], offset + last))
    return out


def _param(part: str, at: int) -> Param:
    """One parameter's declaration: its name and where it is (None for a type alone: `u32`, `struct Foo *`)."""
    if m := _FUNCTION_POINTER.search(part):
        return Param(m.group(1), (at + m.start(1), at + m.end(1)), part.strip())
    m = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*$", part)
    if not m:
        return Param(None, None, part.strip())
    words = [w for w in _IDENT.findall(part[:m.start(1)]) if w not in _QUALIFIERS]
    if m.group(1) in _BASE_TYPES or m.group(1) in _QUALIFIERS or not (words or "*" in part[:m.start(1)]):
        return Param(None, None, part.strip())
    return Param(m.group(1), (at + m.start(1), at + m.end(1)), part.strip())


def _close(code: str, at: int) -> int:
    """After the `}` closing the `{` at `at`."""
    depth = 0
    for i in range(at, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(code)


def functions(text: str) -> list[Function]:
    """The file-scope function definitions and prototypes in `text`."""
    code, out = _code(text), []
    pos = 0
    while m := _HEADER.search(code, pos):
        pos = m.end()
        head, name = m.group(1), m.group(2)
        if name in KEYWORDS or any(w in {"return", "else", "typedef", "goto", "case"} for w in _IDENT.findall(head)):
            continue
        if not at_file_scope(text, m.start(2)):
            continue
        params, variadic = [], False
        raw = m.group(3)
        if raw.strip() not in ("", "void"):
            for part, at in _split_top(raw, m.start(3)):
                if part.strip() == "...":
                    variadic = True
                else:
                    params.append(_param(part, at))
        body = None
        if m.group(4) == "{":
            body = (m.end(4) - 1, _close(code, m.end(4) - 1))
            pos = body[1]
        begin = m.start(1) + len(head) - len(head.lstrip())
        out.append(Function(name, m.start(2), params, body, bool(re.search(r"\bstatic\b", head)), variadic, begin,
                            (m.start(3), m.end(3))))
    return out


def placeholder(name: str | None) -> bool:
    return bool(name and PLACEHOLDER.fullmatch(name))


def _good(name: str | None) -> bool:
    return bool(name) and not placeholder(name) and name not in KEYWORDS and not name.startswith("__")


@lru_cache(maxsize=4096)
def _read(path: Path, mtime: int) -> tuple[tuple[str, bool, bool, Signature], ...]:
    """(function, static, a definition, its parameters' names) of each function in the file."""
    try:
        text = path.read_text(errors="replace", encoding="utf-8")
    except OSError:
        return ()
    return tuple((f.name, f.static, f.body is not None, Signature(tuple(p.name for p in f.params), f.variadic))
                 for f in functions(text))


def _parsed(path: Path) -> tuple[tuple[str, bool, bool, Signature], ...]:
    try:
        return _read(path, path.stat().st_mtime_ns)
    except OSError:
        return ()


_SDK: dict[tuple, dict[str, list[Signature]]] = {}  # the last SDK read, by its headers and their times


def _sdk(headers: list[Path]) -> dict[str, list[Signature]]:
    """What the SDK's headers declare, read again only when one changes (a Dolphin SDK has 10,000 of them: 7 s)."""
    key = []
    for path in headers:
        try:
            key.append((path, path.stat().st_mtime_ns))
        except OSError:
            continue
    key = tuple(key)
    if key not in _SDK:
        out: dict[str, list[Signature]] = {}
        for path, mtime in key:
            for name, _, _, sig in _read.__wrapped__(path, mtime):
                out.setdefault(name, []).append(sig)
        _SDK.clear()
        _SDK[key] = out
    return _SDK[key]


@dataclass
class Index:
    """What the project's definitions and the SDK's headers say each function's parameters are called."""
    definitions: dict[str, list[tuple[Path, bool, Signature]]] = field(default_factory=dict)
    sdk: dict[str, list[Signature]] = field(default_factory=dict)

    @classmethod
    def of(cls, sources: list[Path], headers: list[Path] = ()) -> Index:
        """From the project's files (`sources`: its sources and headers) and the SDK's headers (`headers`)."""
        index = cls(sdk=_sdk(list(headers)))
        for path in sources:
            for name, static, definition, sig in _parsed(path):
                if definition:
                    index.definitions.setdefault(name, []).append((path, static, sig))
        return index

    def names(self, function: str, count: int, file: Path | None, variadic: bool = False) -> list[str | None]:
        """Each of `function`'s `count` parameters' name, as seen from `file`: its definition's (a static one in
        `file` itself, else every other one, which must agree), else the SDK's; None where they disagree or say
        nothing."""
        defs = self.definitions.get(function, [])
        own = [sig for path, static, sig in defs if static and path == file]
        tiers = [own or [sig for path, static, sig in defs if not static or path.suffix.lower() in (".h", ".hpp")],
                 self.sdk.get(function, [])]
        out: list[str | None] = []
        for i in range(count):
            name = None
            for tier in tiers:
                said = {s.names[i] for s in tier if len(s.names) == count and s.variadic == variadic
                        and _good(s.names[i])}
                if len(said) > 1:
                    break  # (two sources disagree: no name, not the next tier's)
                if said:
                    name = said.pop()
                    break
            out.append(name)
        return out


def _uses(code: str, name: str, start: int, end: int) -> list[int]:
    """Where `name` is used as a variable in code[start:end] (not as a field: `.name`, `->name`)."""
    return [m.start() for m in re.finditer(rf"(?<![\w.])(?<!->){re.escape(name)}(?!\w)", code[start:end])]


def _written(code: str, name: str, start: int, end: int) -> bool:
    n = re.escape(name)
    return bool(re.search(rf"(?<![\w.])(?<!->){n}\s*(?:[-+*/%&|^]|<<|>>)?=(?!=)|(?<![\w.])(?<!->){n}\s*(?:\+\+|--)"
                          rf"|(?:\+\+|--|&)\s*{n}(?!\w)", code[start:end]))


def _call_args(code: str, open_: int) -> tuple[list[tuple[str, int]], int] | None:
    """The arguments of the call whose `(` is at `open_`, and after its `)`."""
    depth = 0
    for i in range(open_, len(code)):
        if code[i] == "(":
            depth += 1
        elif code[i] == ")":
            depth -= 1
            if depth == 0:
                inner = code[open_ + 1:i]
                return ([] if not inner.strip() else _split_top(inner, open_ + 1)), i + 1
    return None


def _passed_on(code: str, f: Function, name: str, index: Index, file: Path | None) -> str | None:
    """The name a callee gives the argument `name` is passed on as, unchanged; None if none or callees disagree."""
    start, end = f.body
    if _written(code, name, start, end):
        return None
    said: set[str] = set()
    for m in _CALL.finditer(code, start, end):
        callee = m.group(1)
        if callee in KEYWORDS:
            continue
        got = _call_args(code, m.end() - 1)
        if not got:
            continue
        args = got[0]
        for i, (arg, _) in enumerate(args):
            if re.fullmatch(rf"\s*(?:{_CAST}\s*)*{re.escape(name)}\s*", arg):
                n = index.names(callee, len(args), file)[i]
                if n:
                    said.add(n)
    return said.pop() if len(said) == 1 else None


def _cast_into(code: str, f: Function, p: Param) -> str | None:
    """`xArg` for a `void *` parameter whose every use is `x = (T *)param`, x a named local."""
    if not re.fullmatch(r"(?:const\s+)?void\s*\*\s*" + re.escape(p.name), p.text):
        return None
    start, end = f.body
    uses = _uses(code, p.name, start, end)
    into = re.compile(rf"(?<![\w.])(?<!->)([A-Za-z_]\w*)\s*=\s*{_CAST}\s*{re.escape(p.name)}(?!\w)")
    locals_ = {m.group(1) for m in into.finditer(code, start, end)}
    if not uses or len(locals_) != 1 or len(list(into.finditer(code, start, end))) != len(uses):
        return None
    x = locals_.pop()
    if _LOCAL_PLACEHOLDER.fullmatch(x) or x.lower() in _VAGUE or len(x) < 3:
        return None
    return f"{x}Arg"


def _taken(code: str, f: Function, file_scope: set[str]) -> set[str]:
    """The names a new parameter name may not be: anything the function's text names (fields included) and what
    the file declares or defines outside functions."""
    end = f.body[1] if f.body else max((p.span[1] for p in f.params if p.span), default=f.start)
    return set(_IDENT.findall(code[f.start:end])) | file_scope


def _file_scope(code: str, found: list[Function]) -> set[str]:
    """The names the file declares outside its functions: globals, functions, types (not struct fields, nor
    initialisers' or prototypes' parameter names, which a parameter may share)."""
    chars, depth = list(code), 0
    for i, c in enumerate(code):
        if c == "{":
            depth += 1
        elif c == "}":
            depth = max(0, depth - 1)
        elif depth and c != "\n":
            chars[i] = " "
    for f in found:
        chars[f.params_span[0]:f.params_span[1]] = " " * (f.params_span[1] - f.params_span[0])
    return set(_IDENT.findall("".join(chars)))


def renames(text: str, index: Index, file: Path | None = None) -> dict[int, dict[str, str]]:
    """{function's start: {placeholder: name}} for every file-scope function in `text` with evidence."""
    if not re.search(rf"\b{PLACEHOLDER.pattern}\b", text):  # (most finished files, asked again each link run)
        return {}
    code = _code(text)
    found = functions(text)
    file_scope = _file_scope(code, found) | set(_DEFINE.findall(text))
    out: dict[int, dict[str, str]] = {}
    here: dict[tuple[str, int], dict[int, str]] = {}  # what this file's definitions are named, for its prototypes
    for f in sorted(found, key=lambda f: f.body is None):  # (definitions first)
        slots = [i for i, p in enumerate(f.params) if placeholder(p.name)]
        if not slots:
            continue
        given = index.names(f.name, len(f.params), file, f.variadic)
        if f.body is None and (mine := here.get((f.name, len(f.params)))):
            given = [g or mine.get(i) for i, g in enumerate(given)]
        new: dict[str, str] = {}
        if f.body is not None and not re.search(r"\basm\b|__asm", code[f.begin:f.body[1]]):
            unused = [i for i in slots if not given[i] and not _uses(code, f.params[i].name, *f.body)]
            for i in slots:
                p = f.params[i]
                if given[i]:
                    new[p.name] = given[i]
                elif i in unused:
                    new[p.name] = "unused" if len(unused) == 1 else f"unused{unused.index(i) + 1}"
                elif n := _passed_on(code, f, p.name, index, file) or _cast_into(code, f, p):
                    new[p.name] = n
        elif f.body is None:
            new = {f.params[i].name: given[i] for i in slots if given[i]}
        taken = _taken(code, f, file_scope) - set(new)
        counts: dict[str, int] = {}
        for n in new.values():
            counts[n] = counts.get(n, 0) + 1
        new = {old: n for old, n in new.items() if counts[n] == 1 and n not in taken and _good(n)}
        if new:
            out[f.start] = new
            if f.body is not None:
                here[(f.name, len(f.params))] = {i: new[p.name] for i, p in enumerate(f.params) if p.name in new}
    return out


def with_names(text: str, index: Index, file: Path | None = None) -> tuple[str, list[str]]:
    """`text` with its placeholder parameters named from evidence, and what was named ("OSCreateAlarm: arg0 ->
    alarm")."""
    plan = renames(text, index, file)
    if not plan:
        return text, []
    code = _code(text)
    edits: list[tuple[int, int, str]] = []
    said: list[str] = []
    for f in functions(text):
        new = plan.get(f.start)
        if not new:
            continue
        for p in f.params:
            if p.name in new:
                edits.append((*p.span, new[p.name]))
        if f.body is not None:
            for old, n in new.items():
                edits += [(f.body[0] + at, f.body[0] + at + len(old), n) for at in _uses(code, old, *f.body)]
        said.append(f"{f.name}: " + ", ".join(f"{old} -> {n}" for old, n in new.items()))
    for start, end, n in sorted(edits, reverse=True):
        text = text[:start] + n + text[end:]
    return text, said
