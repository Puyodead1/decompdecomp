"""Parameter names from evidence (forks/paramnames.py): only a definition, the SDK's header, a callee, a cast or no use
names a placeholder parameter, and nothing that would mean something else in the function is given."""

from pathlib import Path

from decompnet.forks import paramnames as names
from decompnet.forks.paramnames import Index


def _index(tmp_path: Path, files: dict[str, str], sdk: dict[str, str] | None = None) -> Index:
    paths, headers = [], []
    for name, text in files.items():
        (tmp_path / name).write_text(text)
        paths.append(tmp_path / name)
    for name, text in (sdk or {}).items():
        (tmp_path / name).write_text(text)
        headers.append(tmp_path / name)
    return Index.of(paths, headers)


def test_a_prototype_takes_its_definitions_names(tmp_path):
    index = _index(tmp_path, {"ray.c": "s32 Ray_CastCell(Vec *start, Vec *end, f32 *t, Hit *hitInfo) {\n    return 0;\n}\n"})
    text = "s32 Ray_CastCell(Vec *arg0, Vec *arg1, f32 *arg2, Hit *arg3);\nvoid g(void) {}\n"
    new, said = names.with_names(text, index, tmp_path / "other.c")
    assert new.startswith("s32 Ray_CastCell(Vec *start, Vec *end, f32 *t, Hit *hitInfo);"), new
    assert said == ["Ray_CastCell: arg0 -> start, arg1 -> end, arg2 -> t, arg3 -> hitInfo"]


def test_an_sdk_function_takes_the_headers_names_in_its_body_too(tmp_path):
    sdk = {"OSAlarm.h": "void OSCreateAlarm(OSAlarm *alarm);\nvoid OSSetAlarm(OSAlarm *alarm, OSTime tick, "
                        "OSAlarmHandler handler);\n"}
    text = ("void OSCreateAlarm(OSAlarm *arg0) {\n    arg0->handler = 0;\n    arg0->tag = 0;\n}\n"
            "void OSSetAlarm(OSAlarm *arg0, OSTime arg1, OSAlarmHandler arg2) {\n    arg0->handler = arg2;\n"
            "    Insert(arg0, arg1);\n}\n")
    index = _index(tmp_path, {"OSAlarm.c": text}, sdk)
    new, _ = names.with_names(text, index, tmp_path / "OSAlarm.c")
    assert "void OSCreateAlarm(OSAlarm *alarm) {\n    alarm->handler = 0;\n    alarm->tag = 0;" in new, new
    # (`handler` is also a field the function writes: the parameter stored there gets no name that reads the same)
    assert "OSSetAlarm(OSAlarm *alarm, OSTime tick, OSAlarmHandler arg2)" in new and "Insert(alarm, tick)" in new


def test_a_parameter_passed_straight_on_takes_the_callees_name(tmp_path):
    files = {"cell.c": "s32 Ray_CastCell(Vec *start, Vec *end, f32 *t, Hit *hitInfo) {\n    return 0;\n}\n",
             "terrain.c": "s32 RayHitsTerrain(Vec *arg0, Vec *arg1, f32 *arg2, Hit *arg3) {\n"
                          "    if (arg3 == 0) return 0;\n    return Ray_CastCell(arg0, arg1, (f32 *)arg2, arg3);\n}\n"}
    index = _index(tmp_path, files)
    new, _ = names.with_names(files["terrain.c"], index, tmp_path / "terrain.c")
    assert new.startswith("s32 RayHitsTerrain(Vec *start, Vec *end, f32 *t, Hit *hitInfo) {"), new
    assert "return Ray_CastCell(start, end, (f32 *)t, hitInfo);" in new
    # one the function changes first isn't what the callee gets
    text = "s32 Step(Vec *arg0, Vec *arg1, f32 *arg2, Hit *arg3) {\n    arg2 += 1;\n    return Ray_CastCell(arg0, arg1, arg2, arg3);\n}\n"
    new, _ = names.with_names(text, index, tmp_path / "step.c")
    assert "Step(Vec *start, Vec *end, f32 *arg2, Hit *hitInfo)" in new, new


def test_callees_that_disagree_give_no_name(tmp_path):
    files = {"a.c": "void A(s32 count) {}\nvoid B(s32 index) {}\n",
             "c.c": "void C(s32 arg0) {\n    A(arg0);\n    B(arg0);\n}\n"}
    index = _index(tmp_path, files)
    assert names.with_names(files["c.c"], index, tmp_path / "c.c")[1] == []


def test_a_prototype_takes_what_its_definition_in_the_same_file_is_named_now(tmp_path):
    text = "static void Cb(s32 arg0);\nvoid Go(void) {\n    Cb(1);\n}\nstatic void Cb(s32 arg0) {\n    gDone = 1;\n}\n"
    new, _ = names.with_names(text, _index(tmp_path, {"cb.c": text}), tmp_path / "cb.c")
    assert new.startswith("static void Cb(s32 unused);") and "static void Cb(s32 unused) {" in new, new


def test_a_void_pointer_cast_into_one_local_is_named_after_it_and_keeps_its_type(tmp_path):
    text = "void Drone_Tick(void *arg0) {\n    Drone *drone = (Drone *)arg0;\n    drone->speed = 0;\n}\n"
    new, _ = names.with_names(text, _index(tmp_path, {"drone.c": text}), tmp_path / "drone.c")
    assert "void Drone_Tick(void *droneArg) {\n    Drone *drone = (Drone *)droneArg;" in new, new
    # a vague local makes no name (#ADDON 2: `pArg` was rejected)
    text = "void Tick(void *arg0) {\n    Drone *p = (Drone *)arg0;\n    p->speed = 0;\n}\n"
    assert names.with_names(text, _index(tmp_path, {"tick.c": text}), tmp_path / "tick.c")[1] == []


def test_parameters_never_read_are_unused(tmp_path):
    text = "void Cb(s32 arg0) {\n    gDone = 1;\n}\nvoid Two(s32 arg0, s32 arg1, s32 arg2) {\n    gDone = arg1;\n}\n"
    new, _ = names.with_names(text, _index(tmp_path, {"cb.c": text}), tmp_path / "cb.c")
    assert "void Cb(s32 unused) {" in new and "void Two(s32 unused1, s32 arg1, s32 unused2) {" in new, new
    # an asm function reads its parameters' registers: no C use shows
    text = "asm void Read(s32 arg0) {\n    nofralloc\n    lwz r3, 0(r3)\n    blr\n}\n"
    assert names.with_names(text, _index(tmp_path, {"read.c": text}), tmp_path / "read.c")[1] == []


def test_no_name_that_already_means_something_where_it_goes(tmp_path):
    sdk = {"os.h": "void Set(s32 value, s32 count);\nvoid Same(s32 size, s32 size2);\n"}
    text = ("s32 gCount;\nvoid Set(s32 arg0, s32 arg1) {\n    s32 value = arg0;\n    gList[value] = arg1;\n}\n"
            "#define count 3\n")
    new, said = names.with_names(text, _index(tmp_path, {"set.c": text}, sdk), tmp_path / "set.c")
    assert said == [], new  # `value` is a local, `count` a macro
    # struct fields and other prototypes' parameters don't stop a name
    text = ("typedef struct { s32 value; } Box;\nvoid Other(s32 count);\n"
            "void Set(s32 arg0, s32 arg1) {\n    gA = arg0;\n    gB = arg1;\n}\n")
    new, _ = names.with_names(text, _index(tmp_path, {"set.c": text}, sdk), tmp_path / "set.c")
    assert "void Set(s32 value, s32 count) {\n    gA = value;\n    gB = count;" in new, new


def test_names_only_where_the_sources_agree_and_static_functions_stay_in_their_file(tmp_path):
    files = {"a.c": "static void Help(s32 speed) {}\n", "b.c": "static void Help(s32 size) {}\n",
             "c.c": "void Help(s32 arg0);\nstatic void Other(s32 arg0);\nstatic void Other(s32 width) {}\n"}
    index = _index(tmp_path, files)
    new, _ = names.with_names(files["c.c"], index, tmp_path / "c.c")
    assert "void Help(s32 arg0);" in new and "static void Other(s32 width);" in new, new
    # the SDK and a definition that disagree: the definition's
    index = _index(tmp_path, {"d.c": "void Wait(s32 ticks) {}\n"}, {"d.h": "void Wait(s32 time);\n"})
    assert names.with_names("void Wait(s32 arg0);\n", index, tmp_path / "e.c")[0] == "void Wait(s32 ticks);\n"


def test_comments_strings_and_fields_named_like_a_placeholder_stay(tmp_path):
    text = ('void Log(s32 arg0) {\n    /* arg0 is the id */\n    Print("arg0", gObj->arg0, gS.arg0);\n}\n')
    new, _ = names.with_names(text, _index(tmp_path, {"log.c": text}), tmp_path / "log.c")
    assert new == text.replace("s32 arg0", "s32 unused"), new


def test_what_reads_as_a_header_but_isnt_is_left_alone(tmp_path):
    text = ("typedef void (*Cb)(s32 arg0);\nstruct S { void (*fn)(s32 arg0); };\n"
            "void F(void) {\n    if (x) {\n        G(1);\n    }\n    extern void H(s32 arg0);\n}\n")
    found = [f.name for f in names.functions(text)]
    assert found == ["F"], found
