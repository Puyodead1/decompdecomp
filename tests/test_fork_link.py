"""The end of a decomp is a linked file: when the last function of a file matches, decompdecomp marks it Matching in
configure.py, the game is built from the C and the project's checksum check must still pass; once linked, no change
may make the built game differ.

The project here is a dtk-template in miniature: configure.py lists objects as Matching/NonMatching and writes
build.ninja (which reruns it when it changes) and objdiff.json; the "game" is the code and data of each object the
link uses (the compiled one for a Matching file, the original's otherwise); build/ok checks it against game.sha1.
"""

import hashlib
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from decompnet import toolchains
from decompnet.app.engine import RomNetwork
from decompnet.compiler import compile_source
from decompnet.project import compiler_config

from .handmade import write_compiler

pytestmark = pytest.mark.skipif(
    toolchains.installed("gcc-2.7.2-kmc") is None or toolchains.installed("objdiff-cli") is None
    or not shutil.which("git") or not shutil.which("ninja"), reason="needs gcc-2.7.2-kmc, objdiff-cli, git, ninja")

ADD = "int add(int a, int b) {\n    return a + b;\n}\n"
SUB = "int sub(int a, int b) {\n    return a - b;\n}\n"

CONFIGURE = '''\
import json, re, sys
from pathlib import Path

Matching, NonMatching = True, False


def Object(linked, src):
    return linked, src


objects = [
    Object(NonMatching, "math.c"),
]
'''

CONFIGURE_TAIL = '''
PY = {python}
CC = {compiler}
lines = [
    "rule configure", f"  command = {{PY}} configure.py", "  generator = 1",
    "build build.ninja: configure | configure.py",
    "rule cc", f"  command = {{CC}} $in $out",
    "rule game", f"  command = {{PY}} link.py $out $in",
    "rule check", f"  command = {{PY}} check.py $in $out",
]
units, game = [], []
for linked, src in objects:
    stem = Path(src).stem
    lines.append(f"build build/src/{{stem}}.o: cc src/{{src}}")
    game.append(f"build/src/{{stem}}.o" if linked else f"expected/{{stem}}.o")
    units.append({{"name": stem, "target_path": f"expected/{{stem}}.o", "base_path": f"build/src/{{stem}}.o",
                  "metadata": {{"source_path": f"src/{{src}}", "complete": linked}}}})
lines += [f"build build/game.bin: game {{' '.join(game)}}", "build build/ok: check game.sha1 | build/game.bin",
          "build all_source: phony " + " ".join(f"build/src/{{Path(s).stem}}.o" for _, s in objects), ""]
Path("build.ninja").write_text("\\n".join(lines))
Path("objdiff.json").write_text(json.dumps({{"custom_make": "ninja", "units": units}}))
'''


LINK = '''\
import sys
from io import BytesIO
from elftools.elf.elffile import ELFFile
out = b""
for p in sys.argv[2:]:  # the code, then the data, of every object the link uses
    elf = ELFFile(BytesIO(open(p, "rb").read()))
    out += b"".join(elf.get_section_by_name(n).data() for n in (".text", ".rodata", ".data")
                    if elf.get_section_by_name(n) is not None)
open(sys.argv[1], "wb").write(out)
'''

CHECK = '''\
import hashlib, sys
want = open(sys.argv[1]).read().split()[0]
got = hashlib.sha1(open("build/game.bin", "rb").read()).hexdigest()
if got != want:
    sys.exit(f"build/game.bin: FAILED (sha1 {got}, expected {want})")
open(sys.argv[2], "w").write("ok\\n")
print("1 files OK")
'''


def _run(cwd: Path, *argv: str) -> None:
    subprocess.run(argv, cwd=cwd, check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@t", "HOME": str(cwd)})


@pytest.fixture
def fork(tmp_path):
    repo = tmp_path / "upstream"
    (repo / "src").mkdir(parents=True)
    (repo / "expected").mkdir()
    (repo / "src" / "math.c").write_text(ADD)  # sub isn't decompiled yet
    (repo / "expected" / "math.c").write_text(ADD + "\n" + SUB)
    flags = ["-G0", "-mips3", "-mgp32", "-mfp32", "-O2"]
    cfg = compiler_config(repo, {"compiler": {"toolchain": "gcc-2.7.2-kmc", "flags": flags}})
    result = compile_source(cfg, "", ADD + "\n" + SUB)
    assert result.ok, result.log
    (repo / "expected" / "math.o").write_bytes(result.obj)
    (repo / "expected" / "math.c").unlink()
    command = write_compiler(repo, flags)
    quote = subprocess.list2cmdline if sys.platform == "win32" else shlex.join
    python = quote([sys.executable]).replace("$", "$$")
    (repo / "configure.py").write_text(CONFIGURE + CONFIGURE_TAIL.format(python=repr(python), compiler=repr(command)))
    (repo / "link.py").write_text(LINK)
    (repo / "check.py").write_text(CHECK)
    _run(repo, sys.executable, "-c", LINK, "game.bin", "expected/math.o")
    (repo / "game.sha1").write_text(hashlib.sha1((repo / "game.bin").read_bytes()).hexdigest() + "  build/game.bin\n")
    (repo / "game.bin").unlink()
    (repo / ".gitignore").write_text("build/\nbuild.ninja\nobjdiff.json\n")
    _run(repo, "git", "init", "-q", "-b", "main")
    _run(repo, "git", "add", "-A")
    _run(repo, "git", "commit", "-q", "-m", "initial")
    (tmp_path / "work").mkdir()
    net = RomNetwork(tmp_path / "app.db", tmp_path / "work")
    slug = net.forks.clone(str(repo), name="Linking", platform="n64", log=lambda *_: None)
    fp = net.forks.get(slug)[1]
    assert fp.run([sys.executable, "configure.py"])[0]
    assert fp.build_all()[0] and fp.verify()[0]
    net.forks.check(slug, log=lambda *_: None)
    agent, _ = net.local_agent("agent-1")
    return net, slug, agent, fp


def _wait_linking(net, slug, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        state = net.forks._linking.get(slug)
        if state and not state["running"]:
            return
        time.sleep(0.1)
    raise AssertionError("linking didn't finish")


def test_the_last_match_of_a_file_links_it_into_the_game(fork):
    net, slug, agent, fp = fork
    assert fp.link_states()["src/math.c"][0] == "NonMatching"
    out = net.compile_and_diff(agent, "sub", SUB, slug)
    assert out.startswith("✅ MATCH") and "linking the file" in out, out
    _wait_linking(net, slug)
    assert fp.link_states()["src/math.c"][0] == "Matching"
    assert fp.unit("math").complete and fp.verify()[0]
    log = fp.git("log", "--format=%s", "-3")[1]
    assert "Link math.c" in log and "Match sub" in log, log
    assert fp.git("status", "--short", "configure.py")[1].strip() == ""
    assert net.store.one("SELECT 1 FROM events WHERE kind='link' AND detail='src/math.c'")
    assert net.forks.get(slug)[2]["measures"]["complete_code_percent"] == 100


def test_a_linked_file_must_keep_building_the_same_game(fork):
    net, slug, agent, fp = fork
    net.compile_and_diff(agent, "sub", SUB, slug)
    _wait_linking(net, slug)
    path = fp.root / "src" / "math.c"
    before = path.read_text()
    # every function still matches, but the game built from the file would have one more function in it
    out = net.forks.edit_file(agent, slug, "src/math.c", "", "int extra(void) {\n    return 0;\n}\n", "a helper")
    assert out.startswith("❌") and "byte for byte" in out and "FAILED" in out, out
    assert path.read_text() == before and fp.verify()[0]


def test_nothing_unfinished_is_linked(fork):
    net, slug, agent, fp = fork
    res = net.forks.link(slug, log=lambda *_: None)
    assert res["linked"] == [] and fp.link_states()["src/math.c"][0] == "NonMatching"


def test_a_file_whose_data_differs_says_what_and_stays_unlinked(fork):
    net, slug, agent, fp = fork
    out = net.forks.edit_file(agent, slug, "src/math.c", "", "int gCount = 3;", "a global the original hasn't")
    assert out.startswith("✅"), out
    out = net.compile_and_diff(agent, "sub", SUB, slug)
    assert out.startswith("✅ MATCH") and "its data must match too" in out and "gCount" in out, out
    status = net.forks.file_status(slug, "src/math.c")
    assert "not linked yet" in status and "2/2 functions match" in status and "gCount" in status, status
    res = net.forks.link(slug, log=lambda *_: None)
    # (its object holds data the original's doesn't: said without a build of the game, forks/linkcheck.py)
    why = res["failed"]["src/math.c"]
    assert res["linked"] == [] and "wasn't tried" in why and ".data" in why and "gCount" in why, res
    assert fp.link_states()["src/math.c"][0] == "NonMatching" and fp.verify()[0]
    assert "The last try to link it failed" in net.forks.file_status(slug, "src/math.c")
    assert net.forks.file_status(slug, "sub").startswith("## src/math.c")


TENTH = "double tenth(void) {\n    return k;\n}\n"


def test_a_finished_file_is_tidied_and_each_change_kept_only_if_its_object_allows(fork, tmp_path):
    net, slug, agent, fp = fork
    proj, unit = net.forks.get(slug)[0], fp.unit("math")
    assert net.forks.tidy(slug) == {}  # (sub isn't decompiled yet: not a finished file)
    # the original holds the constant (a double: GCC pools those, as MWCC pools floats); the C reads it as an extern
    flags = ["-G0", "-mips3", "-mgp32", "-mfp32", "-O2"]
    built = compile_source(compiler_config(tmp_path, {"compiler": {"toolchain": "gcc-2.7.2-kmc", "flags": flags}}),
                           "", "const double k = 0.1;\n" + TENTH + ADD)
    assert built.ok, built.log
    (fp.root / "expected" / "math.o").write_bytes(built.obj)
    path = fp.root / "src" / "math.c"
    path.write_text("extern const double k;\nextern int nobody;\nint unused_helper(int a);\n" + TENTH + ADD)
    fp.git("commit", "-q", "-am", "an extern of the file's own constant")
    done = net.forks.tidy_file(proj, fp, "src/math.c")
    assert len(done) == 2 and "literals" in done[0] and "nobody" in done[1] and "unused_helper" in done[1], done
    assert path.read_text() == "double tenth(void) {\n    return 0.1;\n}\n" + ADD
    assert fp.git("log", "-1", "--format=%s")[1] == "Tidy math.c" and fp.git("status", "--short", "src")[1] == ""
    # a constant whose literal isn't the original's value: the code points at other bytes, and nothing is kept
    path.write_text("extern const double k;\n" + TENTH + ADD)
    fp.git("commit", "-q", "-am", "the extern again")
    (fp.root / "expected" / "math.o").write_bytes(compile_source(
        compiler_config(tmp_path, {"compiler": {"toolchain": "gcc-2.7.2-kmc", "flags": flags}}),
        "", "const double k = 0.1;\n" + TENTH + ADD).obj)
    assert net.forks.same_object(proj, fp, unit, path, "double tenth(void) {\n    return 0.25;\n}\n" + ADD,
                                 data_may_change=True)[0] is False
    assert path.read_text() == "extern const double k;\n" + TENTH + ADD


def test_a_padding_array_goes_where_the_compilers_alignment_lays_the_data_out_the_same(fork, tmp_path):
    """A GameCube game's files had gap_... arrays written to fill the layout (#ADDON 5): the compiler aligns each
    variable itself."""
    net, slug, agent, fp = fork
    proj = net.forks.get(slug)[0]
    flags = ["-G0", "-mips3", "-mgp32", "-mfp32", "-O2"]
    data = "char a = 1;\nint b = 2;\n"
    built = compile_source(compiler_config(tmp_path, {"compiler": {"toolchain": "gcc-2.7.2-kmc", "flags": flags}}),
                           "", data + ADD)
    assert built.ok, built.log
    (fp.root / "expected" / "math.o").write_bytes(built.obj)
    path = fp.root / "src" / "math.c"
    path.write_text("char a = 1;\nchar gap_00_80001001_data[3] = {0};\nint b = 2;\n" + ADD)
    fp.git("commit", "-q", "-am", "a padding array")
    done = net.forks.tidy_file(proj, fp, "src/math.c")
    assert any("padding array" in d and "gap_00_80001001_data" in d for d in done), done
    assert path.read_text() == data + ADD and fp.git("log", "-1", "--format=%s")[1] == "Tidy math.c"


def test_a_finished_files_placeholder_parameters_are_named_from_evidence(fork, tmp_path):
    """#ADDON 2, 3, 11: a parameter passed on takes the callee's name (its definition is in another file), one
    never read is `unused`, a prototype takes its definition's names; the object stays the same."""
    net, slug, agent, fp = fork
    proj = net.forks.get(slug)[0]
    flags = ["-G0", "-mips3", "-mgp32", "-mfp32", "-O2"]
    code = "int clamp(int value);\nint add(int a, int b) {\n    return clamp(a);\n}\n"
    built = compile_source(compiler_config(tmp_path, {"compiler": {"toolchain": "gcc-2.7.2-kmc", "flags": flags}}),
                           "", code)
    assert built.ok, built.log
    (fp.root / "expected" / "math.o").write_bytes(built.obj)
    (fp.root / "src" / "clamp.c").write_text("int clamp(int value) {\n    return value;\n}\n")
    path = fp.root / "src" / "math.c"
    path.write_text("int clamp(int arg0);\nint add(int arg0, int arg1) {\n    return clamp(arg0);\n}\n")
    fp.git("add", "-A")
    fp.git("commit", "-q", "-m", "placeholders")
    done = net.forks.tidy_file(proj, fp, "src/math.c")
    assert any("3 parameters named" in d and "clamp: arg0 -> value; add: arg0 -> value, arg1 -> unused" in d for d in done), done
    assert path.read_text() == "int clamp(int value);\nint add(int value, int unused) {\n    return clamp(value);\n}\n"
    assert fp.git("log", "-1", "--format=%s")[1] == "Tidy math.c"


def test_a_tidied_file_is_tidied_again_once_evidence_names_its_parameters(fork):
    """A file is tidied once a version; a definition written since in another file is new evidence for it."""
    net, slug, agent, fp = fork
    path = fp.root / "src" / "math.c"
    path.write_text(ADD.replace("int a,", "int arg0,").replace("a + b", "arg0 + b"))
    fp.git("commit", "-q", "-am", "a placeholder")
    assert net.compile_and_diff(agent, "sub", SUB, slug).startswith("✅ MATCH")
    _wait_linking(net, slug)
    net.forks.tidy(slug)
    assert "int add(int arg0, int b)" in path.read_text()  # (nothing names it yet)
    assert net.forks.tidy(slug) == {}
    (fp.root / "src" / "notes.c").write_text("int add(int first, int second) {\n    return first + second;\n}\n")
    fp.git("add", "-A")
    fp.git("commit", "-q", "-m", "another copy of add, named")
    done = net.forks.tidy(slug)
    assert any("add: arg0 -> first" in d for d in done.get("src/math.c", [])), done
    assert "int add(int first, int b) {\n    return first + b;" in path.read_text()


def test_a_machine_pass_is_kept_only_when_the_object_stays_the_same(fork):
    net, slug, agent, fp = fork
    proj, unit = net.forks.get(slug)[0], fp.unit("math")
    path = fp.root / "src" / "math.c"
    assert net.forks.same_object(proj, fp, unit, path, "/* tidied */\n" + ADD) == (True, "")
    assert path.read_text().startswith("/* tidied */")
    kept, why = net.forks.same_object(proj, fp, unit, path, "static int helper(int a) {\n    return a * 3;\n}\n"
                                      "int use(int a) {\n    return helper(a);\n}\n" + ADD)
    assert not kept and "differs" in why, why
    assert path.read_text() == "/* tidied */\n" + ADD  # (put back, and built again)
    kept, why = net.forks.same_object(proj, fp, unit, path, ADD + "this isn't C\n")
    assert not kept and "doesn't compile" in why and path.read_text() == "/* tidied */\n" + ADD
