"""Each file's data in a dtk-template project that gave its files only code (forks/dtkdata.py; tests/test_gc.py gives
the GameCube demo's files theirs and checks the game still builds)."""

from decompnet.forks import dtkdata
from decompnet.forks.dtksplits import FileSplit, Splits

HEADER = "Sections:\n\t.text       type:code align:4\n\t.rodata     type:rodata align:8\n\t.data       type:data align:8\n" \
         "\t.bss        type:bss align:8"


def files():
    return [FileSplit("a.c", {".text": (0x100, 0x200)}), FileSplit("b.c", {".text": (0x200, 0x300)}),
            FileSplit("c.c", {".text": (0x300, 0x400)}), FileSplit("d.c", {".text": (0x400, 0x500), ".bss": (0x2010, 0x2020)})]


SYMS = {
    "a1": (".data", 0x1000, 8),       # only a's code
    "loose": (".data", 0x1008, 4),    # no code's: stays with the file before it
    "b0": (".data", 0x100C, 4),       # b's and c's, not a's: b starts here (4-aligned is enough for dtk)
    "b1": (".data", 0x1010, 8),
    "c1": (".data", 0x1018, 8),
    "g": (".data", 0x1020, 8),        # only a's, but after c's: a global placed out of code order, nobody's part
    "a_bss": (".bss", 0x2000, 4),
    "d_own": (".bss", 0x2010, 0x10),  # (d's already)
    "late": (".bss", 0x2020, 4),      # a's, but after d's part: a comes before d in the link, so it isn't a's
    "r0": (".rodata", 0x3000, 4),     # before a's first: a's part starts here, the section's start
    "r1": (".rodata", 0x3004, 4),
}
USES = {"a.c": {"a1", "g", "a_bss", "late", "r1", "memcpy"}, "b.c": {"b0", "b1"}, "c.c": {"b0", "c1"},
        "d.c": {"d_own"}}


def test_each_file_gets_the_stretch_its_code_uses_in_link_order():
    """A GameCube game's files covered only .text, so objdiff compared 0 bytes of data, each finished file was linked,
    and its C's constants collided with dtk's auto units: every link failed."""
    given = dtkdata.parts(files(), SYMS, USES)
    assert given == {
        "a.c": {".rodata": (0x3000, 0x3008), ".data": (0x1000, 0x100C), ".bss": (0x2000, 0x2010)},  # (up to d's)
        "b.c": {".data": (0x100C, 0x1018)},
        "c.c": {".data": (0x1018, 0x1020)},
    }


def test_a_linked_file_gets_nothing_and_its_data_stays_out_of_the_others():
    """A linked file's object is built from its C: data given to it was defined twice (an undefined RTTI record when
    a GameCube game's first try gave a linked file some)."""
    given = dtkdata.parts(files(), SYMS, USES, skip={"b.c"})
    assert "b.c" not in given
    assert given["a.c"][".data"] == (0x1000, 0x100C) and given["c.c"][".data"] == (0x1018, 0x1020)


def test_a_cut_with_no_aligned_symbol_gives_the_next_file_nothing():
    syms = {"a1": (".data", 0x1000, 2), "b1": (".data", 0x1002, 2), "z": (".data", 0x1010, 4)}
    given = dtkdata.parts(files()[:2], syms, {"a.c": {"a1"}, "b.c": {"b1"}})
    assert given == {"a.c": {".data": (0x1000, 0x1010)}}  # (to the next aligned symbol: dtk starts a split there)


def test_a_part_never_ends_where_dtk_cant_start_the_next_split():
    """A Wii game's whole build stopped at dtk's "Invalid alignment for split: auto_07_80386021_rodata": a file's
    .rodata, the last part before a file that keeps its own, ended before a string at an odd address. What's between
    it and the next aligned symbol is no code's and stays with the file before it; every part starts and ends
    aligned."""
    fs = files()[:3]
    fs[2].sections[".rodata"] = (0x3040, 0x3050)  # (c's, kept)
    syms = {"a1": (".rodata", 0x3000, 0x17), "s1": (".rodata", 0x3017, 0xA), "s2": (".rodata", 0x3021, 0xE),
            "s3": (".rodata", 0x302F, 0x11), "b1": (".rodata", 0x3040, 8), "t": (".rodata", 0x3050, 3),
            "u": (".rodata", 0x3053, 5)}
    uses = {"a.c": {"a1", "s1"}, "b.c": set(), "c.c": {"b1"}}
    given = dtkdata.parts(fs, syms, uses, skip={"c.c"})
    assert given == {"a.c": {".rodata": (0x3000, 0x3040)}}  # (not 0x3021: up to c's)
    # the section's last part: the rest of it, no symbol cut (no split after it to start)
    given = dtkdata.parts(files()[:1], {"t": (".rodata", 0x3050, 3), "u": (".rodata", 0x3053, 6)}, {"a.c": {"t"}})
    assert given == {"a.c": {".rodata": (0x3050, 0x3059)}}
    parts = dtkdata.parts(files(), SYMS, USES)
    assert all(lo % dtkdata.ALIGN == 0 and hi % dtkdata.ALIGN == 0 for f in parts.values() for lo, hi in f.values())


def test_data_is_known_by_its_address_not_its_name():
    """dtk names another file's local symbol name_<address> in the objects that refer to it, and MWCC's local names
    repeat from file to file: read by name, a GameCube game's OS strings were nobody's and stayed with the game file
    before them."""
    rows = [("@84", ".data", 0x1000, 4), ("@84", ".data", 0x1004, 4), ("@85", ".data", 0x1008, 4),
            ("@85", ".data", 0x100C, 4)]
    uses = {"a.c": {"@84"}, "b.c": {"@84", "@85_00001008"}, "c.c": {"@85_0000100C"}}
    # (a's @84 and b's are the same name: no telling which is whose, so they say nothing; b's @85 is its own)
    assert dtkdata.parts(files()[:3], rows, uses) == {"b.c": {".data": (0x1000, 0x100C)},
                                                     "c.c": {".data": (0x100C, 0x1010)}}
    address = dtkdata.resolver(rows)
    assert (address("@85_00001008"), address("@84"), address("@84_00001234"), address("memcpy")) == (0x1008, None,
                                                                                                    None, None)


def test_a_kept_part_fences_the_order_around_it():
    """A linked file's part fixes the order: a GameCube game's vtable before a linked file's .data, used by a later
    file, made that file's part start before the linked one's and end at it, and the rest of its data was nobody's."""
    fs = files()
    fs[1].sections[".data"] = (0x1010, 0x1018)  # b's, linked
    syms = {"a1": (".data", 0x1000, 8), "vt": (".data", 0x1008, 8), "b1": (".data", 0x1010, 8),
            "c1": (".data", 0x1018, 8), "c2": (".data", 0x1020, 8)}
    given = dtkdata.parts(fs, syms, {"a.c": {"a1"}, "b.c": {"b1"}, "c.c": {"vt", "c1", "c2"}}, skip={"b.c"})
    assert given == {"a.c": {".data": (0x1000, 0x1010)}, "c.c": {".data": (0x1018, 0x1028)}}


def test_data_given_before_a_file_was_split_goes_to_the_file_whose_code_uses_it():
    """split_file moved code, not data: the new file's data stayed with the first part (a GameCube game's OS strings
    in a game file's .data, ADDON 5 §1), and dtk's auto units held only literals of the files around them."""
    fs = [FileSplit("a.c", {".text": (0x100, 0x200), ".data": (0x1000, 0x1018)}),
          FileSplit("os.c", {".text": (0x200, 0x300)}), FileSplit("c.c", {".text": (0x300, 0x400)})]
    syms = {"a1": (".data", 0x1000, 8), "@84": (".data", 0x1008, 0x10), "lit": (".data", 0x1018, 8)}
    uses = {"a.c": {"a1"}, "os.c": {"@84_00001008"}, "c.c": {"lit"}}
    plan = dtkdata.again(fs, syms, uses, fixed=set())
    assert plan == {"a.c": {".data": (0x1000, 0x1008)}, "os.c": {".data": (0x1008, 0x1018)},
                    "c.c": {".data": (0x1018, 0x1020)}}
    assert dtkdata.apply("Sections:\n\t.text type:code\n\t.data type:data", fs, plan, again=True) == 3
    assert fs[1].sections == {".text": (0x200, 0x300), ".data": (0x1008, 0x1018)}
    assert dtkdata.again(fs, syms, uses, fixed=set()) == {}  # (worked out again: nothing changes)
    # a file that keeps its part (linked, or refused) isn't touched, and nothing of its is given away
    fs[0].sections[".data"] = (0x1000, 0x1018)
    assert dtkdata.again(fs, syms, uses, fixed={"a.c"}) == {"os.c": {}}
    # one that loses all its data has none left
    dtkdata.apply("Sections:\n\t.text type:code\n\t.data type:data", fs, {"os.c": {}}, again=True)
    assert fs[1].sections == {".text": (0x200, 0x300)}


def test_the_parts_go_into_splits_in_the_sections_order():
    sp = Splits(HEADER, files())
    n = dtkdata.apply(sp.header, sp.files, dtkdata.parts(sp.files, SYMS, USES))
    assert n == 3
    text = sp.render()
    assert list(sp.files[0].sections) == [".text", ".rodata", ".data", ".bss"]
    assert Splits.parse(text).files[0].sections == sp.files[0].sections


def test_link_asks_for_data_only_for_files_that_have_none(tmp_path, monkeypatch):
    """link: a finished file whose splits give it no data section gets its data before it's linked; one that has
    data already, or that splits.txt doesn't list, doesn't ask."""
    from pathlib import Path
    from types import SimpleNamespace

    from decompnet.app.forkengine import ForkEngine

    splits = tmp_path / "splits.txt"
    splits.write_text(Splits(HEADER, files()).render())
    fp = SimpleNamespace(kind=lambda: "dtk", linkable=lambda: True, src_dir=lambda: "src", root=tmp_path)
    forks = ForkEngine.__new__(ForkEngine)
    monkeypatch.setattr(ForkEngine, "_modules", lambda self, fp, cfg: {"main": SimpleNamespace(splits=Path(splits))})
    assert forks._code_only(fp, {}, ["src/a.c", "src/d.c", "src/x.c"]) == ["src/a.c"]
    assert forks._code_only(fp, {}, []) == []


def test_a_function_dtk_names_back_is_renamed_in_its_c(tmp_path):
    """dtk names a local symbol name_<address> while another object refers to it and plain name once that data is
    the file's own: a GameCube game's long2str_8009C164 became long2str, its C kept the old name, objdiff paired
    nothing, and the data step took every file's data back without a word."""
    from types import SimpleNamespace

    from decompnet.app import forkengine as fe

    rep = {"units": [{"name": "main/text", "functions": [{"name": "long2str", "fuzzy_match_percent": 0},
                                                        {"name": "other", "fuzzy_match_percent": 100}]}]}
    lost = {("main/text", "long2str_8009C164"), ("main/text", "gone_80001234"), ("main/text", "plain")}
    assert fe._named_back(lost, rep) == {("main/text", "long2str_8009C164"): "long2str"}
    assert fe._matched_in(rep) == {("main/text", "other")}

    (tmp_path / "src").mkdir()
    (tmp_path / "include").mkdir()
    (tmp_path / "src" / "text.c").write_text("void long2str_8009C164(void) {}\nint long2str_8009C1640;\n")
    (tmp_path / "include" / "text.h").write_text("void long2str_8009C164(void);\n")
    (tmp_path / "src" / "other.c").write_text("void other(void) {}\n")
    saved = fe.ForkEngine.__new__(fe.ForkEngine)._rename_words(SimpleNamespace(root=tmp_path),
                                                               {"long2str_8009C164": "long2str"})
    assert sorted(p.name for p in saved) == ["text.c", "text.h"]
    assert (tmp_path / "src" / "text.c").read_text() == "void long2str(void) {}\nint long2str_8009C1640;\n"
    assert (tmp_path / "include" / "text.h").read_text() == "void long2str(void);\n"


def test_the_data_step_is_tried_again_by_a_new_copy_of_the_app(monkeypatch):
    """A failed data step was recorded once and never tried again: the update that fixed it changed nothing."""
    import json
    from types import SimpleNamespace

    from decompnet import __version__
    from decompnet.app.forkengine import ForkEngine

    assert ForkEngine._data_tried({"data_tried": ["src/a.c"]})["files"] == set()  # (what earlier copies recorded)
    assert ForkEngine._data_tried({"data_tried": {"version": "0.1", "files": ["src/a.c"]}})["files"] == set()

    state = {"config": {}}
    forks = ForkEngine.__new__(ForkEngine)
    forks.net = SimpleNamespace(store=SimpleNamespace(one=lambda q, i: {"config": json.dumps(state["config"])}))
    monkeypatch.setattr(ForkEngine, "_save_cfg", lambda self, proj, cfg: state.update(config=cfg))
    cfg = {}
    forks._note_data_try({"id": 1}, cfg, ["src/a.c", "src/b.c"])
    forks._note_data_try({"id": 1}, cfg, ["src/a.c", "src/b.c"], error="2 function(s) stopped matching")
    t = ForkEngine._data_tried(state["config"])
    assert t == {"files": {"src/a.c", "src/b.c"}, "failed": {"src/a.c", "src/b.c"},
                 "error": "2 function(s) stopped matching"}
    assert cfg["data_tried"]["version"] == __version__
    forks._note_data_try({"id": 1}, cfg, ["src/a.c"], error="")
    assert ForkEngine._data_tried(state["config"])["failed"] == {"src/b.c"}


def test_data_only_other_data_points_at_goes_with_that_data():
    """A table of pointers to strings is one file's (its code uses the table), and so are the strings, which no code
    uses: read from code alone, a GameCube game's 28 .rodata strings went to the file before their owner's."""
    fs = [FileSplit("a.c", {".text": (0x100, 0x200)}), FileSplit("b.c", {".text": (0x200, 0x300)})]
    syms = {
        "a_msg": (".rodata", 0x3000, 8),   # a's code's
        "s0": (".rodata", 0x3008, 8),      # b's table's strings: no code uses them
        "s1": (".rodata", 0x3010, 8),
        "b_msg": (".rodata", 0x3018, 8),   # b's code's
        "table": (".data", 0x1000, 8),     # b's code's: points at s0 and s1
    }
    uses = {"a.c": {"a_msg"}, "b.c": {"table", "b_msg"}}
    assert dtkdata.parts(fs, syms, uses)["a.c"][".rodata"] == (0x3000, 0x3018)  # (code alone: they stay with a)
    refs = {0x1000: {0x3008}, 0x1004: {0x3010}}
    given = dtkdata.parts(fs, syms, uses, refs=refs)
    assert given["a.c"][".rodata"] == (0x3000, 0x3008) and given["b.c"][".rodata"] == (0x3008, 0x3020)
    # a string both files' data points at is neither's to move
    both = {0x1000: {0x3008}, 0x1004: {0x3010}, 0x3000: {0x3008}}
    assert dtkdata.parts(fs, syms, uses, refs=both)["b.c"][".rodata"] == (0x3010, 0x3020)
