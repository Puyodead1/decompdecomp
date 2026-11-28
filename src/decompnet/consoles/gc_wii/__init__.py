"""GameCube and Wii: two consoles on one processor (PowerPC, the Gekko and the Broadway) with one way of working:
a dtk-template project (decomp-toolkit splits the game) built with Metrowerks CodeWarrior, PROJECT mode.

- scratch.py: a dtk-template project for the user's game, from a disc image (ISO, GCM, RVZ, WIA, WBFS, CISO, GCZ)
  or a program (DOL): the game's id, its modules (RELs), the first build that must rebuild it byte for byte. It also
  reads and writes configure.py for each source file's own CodeWarrior version (issue #26).
- template_paths.py: the new project's build generator patched to quote its tools' paths (which may have spaces).
- guides/mwcc.md: what agents read about matching CodeWarrior's code.
- libraries.toml: CodeWarrior's own libraries every game links (its runtime, MSL, MetroTRK) and Nintendo's SDK, for
  the library finder.
- sdk.py: their functions by their code, from the signatures of the dtk decompdecomp installs.
- asmfn.py: a set-aside function as CodeWarrior's `asm` function, from dtk's assembly, so its file can link.

dtk projects someone published are forked like any public decomp: forks/ reads their layout (forks/dtksplits.py).
Its demo game is projects/demo-gc (the Demo Quest game built with CodeWarrior GC 1.3.2).
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from .. import BETA, PROJECT, REBUILD_CHECK, Compiler, Console

GC_VERSIONS = ["GC/1.0", "GC/1.1", "GC/1.1p1", "GC/1.2.5", "GC/1.2.5n", "GC/1.3", "GC/1.3.2", "GC/1.3.2r", "GC/2.0",
               "GC/2.0p1", "GC/2.5", "GC/2.6", "GC/2.7", "GC/3.0a3", "GC/3.0a3.2", "GC/3.0a3.3", "GC/3.0a3.4",
               "GC/3.0a5", "GC/3.0a5.2"]
WII_VERSIONS = ["Wii/0x4201_127", "Wii/1.0RC1", "Wii/1.0a", "Wii/1.0", "Wii/1.1", "Wii/1.3", "Wii/1.5", "Wii/1.6",
                "Wii/1.7"]
DETAIL_BYTES = 300  # of a failed rebuild's last line, shown on the project
SMALL = 64 << 20  # a program (DOL) is smaller than this; a disc image is read in place


def _from_scratch(manifest: dict) -> bool:
    """Whether decompdecomp made the project from the user's own game (a public dtk decomp's cloned here has no
    manifest, and a console that can't tell lets the project's build decide its compilers)."""
    return manifest.get("created") == "from scratch" and bool(manifest.get("version"))


class GameCube(Console):
    id = "gc"
    name = "GameCube"
    short = "GameCube"
    status = BETA  # BETA until its conformance test passes and one real game rebuilt byte for byte (CodeWarrior and dtk
    # can't run in public CI, and nothing has been tested end to end yet)
    arch = "ppc"
    big_endian = True
    mode = PROJECT
    layout = "dtk-template"
    compilers = tuple(Compiler(v, f"CodeWarrior {v}") for v in GC_VERSIONS)
    packs = (("mwcc", "CodeWarrior, the compilers of GameCube and Wii games (proprietary)"),)
    # Nintendo's libraries, the user's own copies: their code in a game set aside by the library finder (kits/dolphin.py)
    kits = ("dolphin-sdk",)
    # The SDK's own libraries, whose objects its decomps keep under dolphin/<library>/ (dolphin/os/OSAlarm.c);
    # CodeWarrior's (MSL_C, Runtime, TRK_MINNOW_DOLPHIN) and the rest (thp, a wheel maker's lg) keep their archive's
    # name, as a hand-split GameCube game has them (library_file)
    sdk_folder = "dolphin"
    sdk_libraries = frozenset({"ai", "am", "amc", "ar", "arq", "ax", "axart", "axfx", "base", "card", "db", "demo",
                               "dsp", "dtk", "dvd", "exi", "fileCache", "G2D", "gba", "gd", "gx", "hio", "mcc", "mix",
                               "mtx", "os", "pad", "perf", "seq", "si", "sp", "support", "syn", "texPalette", "vi"})
    guides = ("ppc", "mwcc", "cpp")
    compiler_guide = "mwcc"  # CodeWarrior's register and stack rules decide most of what's left
    compiler_family = "mwcc"
    thunk_names = True  # MWCC names a class's this-adjust thunks @N@<mangled override> (#300); Wii inherits it
    m2c = "ppc-mwcc"
    ram = (0x80000000, 0x81800000)
    demo = "demo-gc"
    demo_tools = ("mwcc", "dtk", "gc-wii-binutils", "objdiff-cli", "sjiswrap", "dtk-template", "wibo")
    own_features = frozenset({REBUILD_CHECK})
    usual = "GC/1.3.2"  # what most of its games were built with: the default until the game says otherwise
    compiler_config = (".decomp.wtf.json", "configure.py", "config/**/*")  # Object(...) versions, splits.txt
    disc_kinds = ("gc", "packed")  # what scratch.disc_kind says its discs are (a compressed one can be either's)

    def sniff(self, head: bytes, file) -> bool:
        from . import scratch

        if scratch.disc_kind(head) in self.disc_kinds:
            return True
        if not isinstance(file, Path):
            return scratch.is_dol(bytes(file))
        return file.stat().st_size < SMALL and scratch.is_dol(file.read_bytes())

    def library_file(self, member) -> str | None:
        folder = f"{self.sdk_folder}/{member.library}" if member.library in self.sdk_libraries else member.library
        return f"{folder}/{member.name}{'.cpp' if member.cpp else '.c'}"

    def upload_name(self, data: bytes) -> str:
        from . import scratch

        return "main.dol" if scratch.is_dol(data) else "game.iso"

    def default_compiler(self, info: dict, splat_guess: str) -> str:
        return self.usual

    def create_project(self, root: Path, game: Path, *, compiler: str | None = None, log=print) -> dict:
        from . import scratch

        return scratch.create(root, game, compiler=compiler, log=log)

    def game_info(self, game: Path) -> dict:
        from . import scratch

        info = scratch.game_info(game)
        return info | {"sha1": hashlib.sha1(info["dol"]).hexdigest()}  # the main program decides which game it is

    def tool_args(self) -> list[str]:
        from . import scratch

        return scratch.tool_args()

    def identity(self, path: Path) -> str | None:
        """The disc's main program (any disc format; a DOL on its own too): the same game in another disc format is
        the same game."""
        from ...forks.project import ForkError
        from . import scratch

        with open(path, "rb") as f:
            head = f.read(0x440)
        try:
            if scratch.is_dol(head if path.stat().st_size >= SMALL else path.read_bytes()) or \
                    scratch.disc_kind(head) is not None:
                return hashlib.sha1(scratch.game_info(path)["dol"]).hexdigest()
        except ForkError:
            pass
        return None

    def library_catalog(self) -> list:
        """CodeWarrior's runtime, MSL and MetroTRK (libraries.toml): no one may publish their code, so no signature
        finds them; their names do, which the game's symbols or dtk's analysis give them (Wii's too)."""
        from importlib import resources

        from ... import libid

        return libid.read_catalog(resources.files(__package__).joinpath("libraries.toml").read_text(encoding="utf-8"),
                                  "CodeWarrior's libraries")

    def library_signatures(self) -> list:
        """Nintendo's SDK and CodeWarrior's libraries by their code: the signatures of the dtk decompdecomp installs
        (sdk.py), each of the library its name is in library_catalog, the rest the SDK's."""
        from . import sdk

        return sdk.signatures(self.library_catalog())

    def rename_symbol(self, fp, version: str, old: str, new: str) -> dict:
        """dtk's symbols.txt (the game's, and each module's): `old = .section:0x...` becomes `new = ...`."""
        import re

        from ...forks.project import ForkError

        saved = {}
        for path in sorted((fp.root / "config" / version).rglob("symbols.txt")):
            text = path.read_text(encoding="utf-8")
            if re.search(rf"^{re.escape(new)}\s*=", text, re.M):
                raise ForkError(f"{new} is a symbol of the game already")
            changed = re.sub(rf"^{re.escape(old)}(?=\s*=)", new, text, flags=re.M)
            if changed != text:
                saved[path] = text
                path.write_text(changed, encoding="utf-8")
        if not saved:
            raise ForkError(f"{old} isn't one of the game's symbols")
        return saved

    def check_rebuild(self, fp, version: str, log=print) -> dict:
        from . import scratch

        ok, tail = fp.verify(log=log)
        diff = scratch.differing_files(fp.root, version, tail) or []
        return {"identical": ok, "detail": "identical" if ok else f"{len(diff)} files differ: {', '.join(diff[:8])}"
                if diff else (tail.strip().splitlines() or ["the build failed"])[-1][-DETAIL_BYTES:]}

    def asm_function(self, fp, unit, symbol: str):
        """A set-aside function as CodeWarrior's `asm` function, from dtk's assembly of its unit (asmfn.py)."""
        from ...forks import drafts
        from . import asmfn

        path = drafts.find_asm(fp.root, unit.name, symbol, None)
        try:
            return asmfn.from_unit(path.read_text(errors="replace", encoding="utf-8"), symbol) if path else None
        except OSError:
            return None

    def file_compiler(self, fp, source: str) -> str | None:
        """Each source file's own CodeWarrior version: its Object(...) in configure.py names one when it needs another
        than the project's (issue #26: a GameCube game whose code matched with GC/1.2.5 and GC/1.1 where the project
        built everything with GC/1.3.2). `source` "": the project's own, for the engine's "does it have per-file
        compilers" question. None: not a project decompdecomp made from scratch, whose build decides alone."""
        from . import scratch

        manifest = fp.manifest or {}
        if not _from_scratch(manifest):
            return None
        own = scratch.configured_compiler(fp.root) or manifest.get("compiler") or self.usual
        return own if not source else scratch.object_compiler(fp.root, fp.src_dir(), source) or own

    def set_file_compiler(self, fp, source: str, compiler: str) -> str:
        """Write a source file's CodeWarrior version into configure.py's Object(...) for it: try_compiler switches the
        file with it, and keeps the switch only when its functions match."""
        from ...forks.project import ForkError
        from . import scratch

        manifest = fp.manifest or {}
        if not _from_scratch(manifest):
            raise ForkError("this project's own build sets its compilers")
        own = scratch.configured_compiler(fp.root) or manifest.get("compiler") or self.usual
        scratch.set_file_compiler(fp.root, fp.src_dir(), source, compiler, own)
        return "configure.py"

    def file_ranges(self, fp) -> dict[str, list[tuple[int, int]]]:
        """Where each source file's code is, from the program's and its modules' splits.txt (Settings switches the
        files whose code is in an address range)."""
        from . import scratch

        manifest = fp.manifest or {}
        return scratch.file_ranges(fp.root, manifest["version"], fp.src_dir()) if _from_scratch(manifest) else {}

    def set_own_compiler(self, fp, compiler: str, sources: list[str]) -> list[str]:
        """Make `compiler` the project's own (configure.py's config.linker_version and the manifest) with each of
        `sources` keeping the version it had: an Object naming its own only where that differs, as Settings' "for the
        whole game" leaves the files that still match with theirs."""
        from ...forks.project import ForkError
        from . import scratch

        manifest = fp.manifest or {}
        if not _from_scratch(manifest):
            raise ForkError("this project's own build sets its compilers")
        own = scratch.configured_compiler(fp.root) or manifest.get("compiler") or self.usual
        scratch.set_own_compiler(fp.root, fp.src_dir(), compiler, own, sources)
        fp.update_manifest(compiler=compiler)
        return ["configure.py", ".decomp.wtf.json"]

    def trial_command(self, command: list[str], copy: Path, folder: Path, out: Path) -> tuple[list[str], Path] | None:
        """CodeWarrior's compile of a file (mwcceppc, through sjiswrap or wibo or neither: dtk-template's, scratch
        projects' and published ones' alike) run on a copy of it: a try the permuter, search_flags or an agent's
        trial doesn't keep then builds in a folder of its own, and the project's file is neither rewritten nor built
        twice (written, then put back). The copy keeps the file's name (CodeWarrior's __FILE__ is the name alone),
        and the file's folder is searched first for its includes, where CodeWarrior looks first for the file itself
        (its default `-cwd include`). Not without one -c and one -o, or where the build chose its own include
        semantics (-cwd, -gccinc, -I-): the try is built in the project."""
        names = [Path(a.replace("\\", "/")).name.lower() for a in command]
        if not any(n.startswith("mwcceppc") for n in names) or command.count("-c") != 1 or command.count("-o") != 1:
            return None
        if any(a.lower().startswith(("-cwd", "-gccinc", "-i-")) for a in command):
            return None
        at_c, at_o = command.index("-c"), command.index("-o")
        if max(at_c, at_o) + 1 >= len(command):
            return None
        args = list(command)
        args[at_c + 1], args[at_o + 1] = str(copy), str(out)
        first = next((k for k, a in enumerate(args) if a in ("-i", "-I", "-ir") or a.startswith("-I")), at_c)
        args[first:first] = ["-i", str(folder)]
        return [a for a in args if a != "-MMD"], out / (copy.stem + ".o")


class Wii(GameCube):
    id = "wii"
    name = "Wii"
    short = "Wii"
    compilers = tuple(Compiler(v, f"CodeWarrior {v}") for v in WII_VERSIONS)
    ram = (0x80000000, 0x94000000)  # MEM1, then MEM2
    demo = ""  # none yet: the GameCube demo's tests cover the same code
    usual = "Wii/1.0"
    sdk_folder = "revolution"  # (the Revolution SDK's libraries: revolution/os/OSAlarm.c)
    sdk_libraries = frozenset({"ai", "arc", "ax", "axart", "axfx", "base", "bte", "card", "cnt", "cx", "darch", "db",
                               "dsp", "dvd", "enc", "esp", "euart", "exi", "fs", "gd", "gx", "hio2", "homebuttonLib",
                               "ipc", "kpad", "mem", "mix", "mtx", "nand", "net", "nwc24", "os", "pad", "rso", "sc",
                               "si", "sp", "tpl", "usb", "vf", "vi", "wenc", "wpad", "wud"})
    disc_kinds = ("wii",)  # its programs (DOLs) and compressed discs are taken for a GameCube's, and told apart later

    def sniff(self, head: bytes, file) -> bool:
        from . import scratch

        return scratch.disc_kind(head) in self.disc_kinds


GAMECUBE = GameCube()
WII = Wii()
