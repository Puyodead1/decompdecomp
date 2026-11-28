"""A function set aside (hand-written assembly, code no compiler makes, the agents' "no C makes this"), written into
its source file as CodeWarrior takes assembly in C: `asm void f(void) { nofralloc ... }`, from dtk's assembly of the
unit. A file whose every other function matched could then be built from its source and linked (a hand-cleaned
GameCube game linked OSCache.c, OSContext.c and 36 more files this way, where decompdecomp left them linking the
original's object for want of these functions). The function stays set aside: no agent gets it.

What CodeWarrior's assembler takes differs from what dtk writes, and these were tried on GC/1.2.5n:
- `sym@sda21(r13)` is `sym(r13)` and `li r3, sym@sda21` is `li r3, sym`: the relocation is SDA21 when `sym` is
  declared as a small object (an array, a big one, makes it ADDR16), and the linker sets the base register;
- `@ha`, `@h` and `@l` are as dtk writes them; `bl f` needs `f` declared as a function, data any object;
- the paired-single quantization registers are numbers (`qr0`: `0`);
- dtk's local labels `.L_8006A34C` are `L_8006A34C` (CodeWarrior's labels are plain names);
- condition register bits are numbers (`crclr cr1eq`: `crclr 6`, `mtfsb1 cr6gt`: `mtfsb1 25`), and special
  registers too, read from the word (it encodes `HID2` as SPR 1010, the game's is 920, and doesn't know `USDA`);
- a mnemonic it doesn't know (`twui`) is written as its word, `opword 0x...`, with dtk's text beside it, and so is
  any other word it encodes otherwise: the caller compares each word with the original's.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_INSN = re.compile(r"^/\*\s*([0-9A-Fa-f]{8})\s+[0-9A-Fa-f]{8}\s+((?:[0-9A-Fa-f]{2}\s){4})\s*\*/\s*(.*?)\s*$")
_LABEL = re.compile(r"^\.L_([0-9A-Fa-f]+):\s*$")
_FN = re.compile(r"^\.fn\s+([^\s,]+)\s*,\s*(\w+)\s*$")
_END = re.compile(r"^\.endfn\s+(\S+)\s*$")
_SYM = re.compile(r"^\.sym\s+([^\s,]+)\s*,\s*\w+\s*$")
_RELOC = re.compile(r"([A-Za-z_.$@?][\w.$@?]*)@(sda21|ha|h|l)\b")
_NAME = re.compile(r"[A-Za-z_]\w*")
# a branch to a symbol (not one of the function's labels): b, bl, bla, beq, bne+..., bdnz...
_BRANCH = re.compile(r"^(b[a-z]*[+-]?)\s+(?:(?:cr\d|\d)\s*,\s*)?([A-Za-z_.$@?][\w.$@?]*)\s*$")
_QR = re.compile(r"\bqr([0-7])\b")
_COMMENT = re.compile(r"\s*/\*.*?\*/")
_CRBIT = re.compile(r"\b(?:cr([0-7]))?(lt|gt|eq|so|un)\b")
_BITS = {"lt": 0, "gt": 1, "eq": 2, "so": 3, "un": 3}
_UNKNOWN = {"twui"}  # (mnemonics CodeWarrior's assembler doesn't take: written as their word)


@dataclass
class Function:
    """A function of dtk's assembly, as CodeWarrior's assembler reads it."""
    name: str
    scope: str  # global, local, weak
    start: int  # its address
    lines: list[tuple[int | None, str, int]] = field(default_factory=list)  # (offset or None for a label, text, word)
    calls: set[str] = field(default_factory=set)  # names branched to: declared as functions
    small: set[str] = field(default_factory=set)  # names reached through r13/r2 (SDA21): declared as small objects
    data: set[str] = field(default_factory=set)  # names addressed by @ha/@h/@l: declared as objects
    entries: set[str] = field(default_factory=set)  # its other ways in (.sym): CodeWarrior wants them declared
    words: set[int] = field(default_factory=set)  # offsets always written as their word (a mnemonic it doesn't know)

    def needs(self) -> dict[str, str]:
        """Each name the body uses -> its declaration, for a file where nothing declares it before the function: a
        function for a branch, a small object for SDA21 (an array would be ADDR16), any object for @ha/@l."""
        kinds = {n: "data" for n in self.data}
        kinds.update({n: "small" for n in self.small})
        kinds.update({n: "function" for n in self.calls | self.entries})
        kinds.pop(self.name, None)
        return {n: declaration(n, k) for n, k in kinds.items()}

    @staticmethod
    def diagnose(log: str) -> tuple[str, str, tuple[str, str] | None] | None:
        """What a failed compile of the file says about a name: ("undeclared", name, None), a name the assembly uses
        that nothing declares before it (CodeWarrior takes it for a label); ("redeclared", name, its type as first
        declared: (return type, parameters) or None when that can't be written back); None: something else."""
        if m := re.search(r"illegal use of label \((\w+)\)|undefined label '(\w+)'", log):
            return "undeclared", m.group(1) or m.group(2), None
        if m := re.search(r"identifier '(\w+)[^']*' redeclared\s*#?\s*was declared as: '([^']*)'", log):
            return "redeclared", m.group(1), _signature(m.group(2))
        return None

    def render(self, signature: tuple[str, str] | None = None, raw: frozenset[int] = frozenset()) -> str:
        """The definition: `signature` (its return type, its parameters in their parentheses) as the file declares
        the function elsewhere, else `void f(void)`; `raw`, offsets whose instruction is written as its word."""
        ret, params = signature or ("void", "(void)")
        static = "static " if self.scope == "local" else ""
        weak = "__declspec(weak) " if self.scope == "weak" else ""
        out = [f"{weak}{static}asm {ret.strip()} {self.name}{params.strip()} {{", "    nofralloc"]
        for at, text, word in self.lines:
            if at is None:
                out.append(f"    {text}" if text.startswith("entry ") else f"{text}:")
            elif at in raw or at in self.words or text.startswith(".4byte"):
                out.append(f"    opword 0x{word:08X} /* {text} */" if not text.startswith(".4byte")
                           else f"    opword 0x{word:08X}")
            else:
                out.append(f"    {text}")
        out.append("}")
        return "\n".join(out) + "\n"


def from_unit(text: str, symbol: str) -> Function | None:
    """`symbol`'s function in dtk's assembly of its unit, if it's .text code this can write (.init's would need its
    section named in the C, and isn't done yet)."""
    m = re.search(rf"^\.fn {re.escape(symbol)},.*?^\.endfn {re.escape(symbol)}[ \t]*\r?$", text, re.M | re.S)
    if m is None:
        return None
    section = None
    for s in _SECTION.finditer(text, 0, m.start()):
        section = s.group(1)
    return parse(m.group(0)) if section == ".text" else None


# dtk opens its code with a bare `.text`, its data with `.section .data, "wa"`
_SECTION = re.compile(r"^(?:\.section\s+)?(\.(?:text|init|ctors|dtors|data|rodata|bss|sdata2?|sbss2?|extab|extabindex))\b",
                      re.M)


def _signature(declared: str) -> tuple[str, str] | None:
    """CodeWarrior's spelling of a function's type (`int (const char *, ...)`) as (return type, parameters), for an
    asm function defined as it was declared; None for one whose return type has parentheses of its own (a function
    returning a pointer to a function)."""
    declared = declared.strip()
    if not declared.endswith(")") or "(" not in declared:
        return None
    depth = 0
    for k in range(len(declared) - 1, -1, -1):
        depth += {")": 1, "(": -1}.get(declared[k], 0)
        if depth == 0:
            ret, params = declared[:k].strip(), declared[k:]
            return (ret, params) if ret and "(" not in ret and ")" not in ret else None
    return None


def declaration(name: str, kind: str) -> str:
    """How a name the body uses is declared for it, when nothing in the file declares it."""
    return {"function": f"void {name}();", "small": f"extern char {name};"}.get(kind, f"extern char {name}[];")


def parse(block: str) -> Function | None:
    """dtk's `.fn ... .endfn` block as CodeWarrior's assembler reads it; None for one it can't write (a name C can't
    spell, a branch into another function's label, a line it doesn't know)."""
    lines = [ln for ln in block.splitlines() if ln.strip()]
    if not lines or not (head := _FN.match(lines[0].strip())) or not _END.match(lines[-1].strip()):
        return None
    if not _NAME.fullmatch(head.group(1)):
        return None
    labels = {m.group(1).upper() for ln in lines if (m := _LABEL.match(ln.strip()))}
    fn = Function(head.group(1), head.group(2), -1)
    for ln in lines[1:-1]:
        ln = ln.strip()
        if ln.startswith(("#", ".hidden")):  # (dtk's note of where the next symbol is; a symbol's visibility)
            continue
        if m := _SYM.match(ln):  # another way in (the runtime's _savegpr_14...): CodeWarrior's `entry`, declared
            if not _NAME.fullmatch(m.group(1)):
                return None
            fn.lines.append((None, f"entry {m.group(1)}", 0))
            fn.entries.add(m.group(1))
            continue
        if m := _LABEL.match(ln):
            fn.lines.append((None, f"L_{m.group(1).upper()}", 0))
            continue
        m = _INSN.match(ln)
        if not m:
            return None
        address, word = int(m.group(1), 16), int(m.group(2).replace(" ", ""), 16)
        if fn.start < 0:
            fn.start = address
        text = _COMMENT.sub("", m.group(3)).strip()
        if not text.startswith(".4byte"):
            converted = _instruction(text, labels, fn, word)
            if converted is None:
                return None
            if converted.partition(" ")[0] in _UNKNOWN:
                fn.words.add(address - fn.start)
            text = converted
        fn.lines.append((address - fn.start, text, word))
    if not fn.lines:
        return None
    first = next((at for at, _, _ in fn.lines if at is not None), None)
    return fn if first == 0 else None


def _instruction(text: str, labels: set[str], fn: Function, word: int) -> str | None:
    def local(m: re.Match) -> str:
        return f"L_{m.group(1).upper()}"

    if '"' in text:
        return None  # (a quoted name, `"@36_800D57E0"@ha`: MWCC's constants, which C can't spell)

    for m in re.finditer(r"\.L_([0-9A-Fa-f]+)\b", text):
        if m.group(1).upper() not in labels:
            return None  # (into another function: no label of this one)
    text = re.sub(r"\.L_([0-9A-Fa-f]+)\b", local, text)
    for m in _RELOC.finditer(text):
        name, kind = m.group(1), m.group(2)
        if not _NAME.fullmatch(name):
            return None  # (a name C can't spell: MWCC's @1234 constants, dtk's ...data.0)
        (fn.small if kind == "sda21" else fn.data).add(name)
    text = re.sub(r"@sda21\b", "", text)
    mnemonic, _, operands = text.partition(" ")
    if m := _BRANCH.match(text):
        target = m.group(2)
        if not target.startswith("L_"):
            if not _NAME.fullmatch(target):
                return None
            fn.calls.add(target)
    if mnemonic.startswith("psq_"):
        text = _QR.sub(r"\1", text)
    elif mnemonic.startswith(("cr", "mtfsb")):
        text = f"{mnemonic} " + _CRBIT.sub(lambda b: str(4 * int(b.group(1) or 0) + _BITS[b.group(2)]), operands)
    elif mnemonic in ("mfspr", "mtspr"):
        swapped = (word >> 11) & 0x3FF  # (the SPR's halves are swapped in the word)
        spr = ((swapped & 0x1F) << 5) | (swapped >> 5)
        first, _, second = operands.partition(",")
        text = f"mfspr {first.strip()}, {spr}" if mnemonic == "mfspr" else f"mtspr {spr}, {second.strip()}"
    return text
