"""Set-aside functions written as CodeWarrior's asm functions (consoles/gc_wii/asmfn.py), from dtk's assembly: what
a hand-cleaned GameCube game did to link 38 files whose only unmatched functions were set aside. The engine's side
(ForkEngine.write_set_aside, which compiles and compares) is tested on the demo game in tests/test_gc.py."""

from decompnet.consoles.gc_wii import asmfn

UNIT = """.include "macros.inc"
.file "text_80068CBC.c"

.text
.balign 4

# .text:0x0 | 0x8006A338 | size: 0x30
.fn DCInvalidateRange, global
/* 8006A338 00067178  28 04 00 00 */\tcmplwi r4, 0x0
/* 8006A33C 0006717C  4C 81 00 20 */\tblelr
/* 8006A340 00067180  54 65 06 FF */\tclrlwi. r5, r3, 27
/* 8006A344 00067184  41 82 00 08 */\tbeq .L_8006A34C
/* 8006A348 00067188  38 84 00 20 */\taddi r4, r4, 0x20
.L_8006A34C:
/* 8006A34C 0006718C  38 84 00 1F */\taddi r4, r4, 0x1f
/* 8006A350 00067190  54 84 D9 7E */\tsrwi r4, r4, 5
/* 8006A354 00067194  7C 89 03 A6 */\tmtctr r4
.L_8006A358:
/* 8006A358 00067198  7C 00 1B AC */\tdcbi r0, r3
/* 8006A35C 0006719C  38 63 00 20 */\taddi r3, r3, 0x20
/* 8006A360 000671A0  42 00 FF F8 */\tbdnz .L_8006A358
/* 8006A364 000671A4  4E 80 00 20 */\tblr
.endfn DCInvalidateRange

.fn __OSSaveFPUContext, local
/* 8006AAB0 000678F0  80 6D 80 00 */\tlwz r3, __OSCurrentContext@sda21(r13)
/* 8006AAB4 000678F4  38 A2 80 08 */\tli r5, lbl_803C79C8@sda21
/* 8006AAB8 000678F8  3C 80 80 0D */\tlis r4, g_table@ha
/* 8006AABC 000678FC  38 84 57 E0 */\taddi r4, r4, g_table@l
/* 8006AAC0 00067900  7C 78 E2 A6 */\tmfspr r3, HID2
/* 8006AAC4 00067904  F0 05 01 C8 */\tpsq_st f0, 0x1c8(r5), 0, qr0
/* 8006AAC8 00067908  48 00 00 01 */\tbl OSReport
/* 8006AACC 0006790C  00 00 00 00 */\t.4byte 0x00000000 /* invalid */
/* 8006AAD0 00067910  4B FF FF F0 */\tb DCInvalidateRange
.endfn __OSSaveFPUContext

.section .data, "wa"
.fn __fstLoad, global
/* 80073ECC 00070D0C  4E 80 00 20 */\tblr
.endfn __fstLoad
"""


def test_a_function_is_written_as_codewarrior_reads_assembly():
    fn = asmfn.from_unit(UNIT, "DCInvalidateRange")
    assert fn is not None and fn.scope == "global" and fn.start == 0x8006A338 and fn.needs() == {}
    text = fn.render()
    assert text.startswith("asm void DCInvalidateRange(void) {\n    nofralloc\n    cmplwi r4, 0x0\n")
    assert "    beq L_8006A34C\n" in text and "\nL_8006A34C:\n" in text and "    bdnz L_8006A358\n" in text
    assert text.endswith("    blr\n}\n")
    # declared as the file declares it
    assert fn.render(("BOOL", "(void *, u32)")).startswith("asm BOOL DCInvalidateRange(void *, u32) {")


def test_names_it_uses_are_declared_as_codewarrior_needs_them():
    fn = asmfn.from_unit(UNIT, "__OSSaveFPUContext")
    assert fn is not None
    # SDA21 only for a small object (an array is ADDR16); a branch target must be a function
    assert fn.needs() == {"__OSCurrentContext": "extern char __OSCurrentContext;",
                          "lbl_803C79C8": "extern char lbl_803C79C8;", "g_table": "extern char g_table[];",
                          "OSReport": "void OSReport();", "DCInvalidateRange": "void DCInvalidateRange();"}
    text = fn.render()
    assert text.startswith("static asm void __OSSaveFPUContext(void) {")  # (dtk's local: static)
    assert "    lwz r3, __OSCurrentContext(r13)\n" in text and "    li r5, lbl_803C79C8\n" in text
    assert "    lis r4, g_table@ha\n    addi r4, r4, g_table@l\n" in text
    assert "    psq_st f0, 0x1c8(r5), 0, 0\n" in text and "    opword 0x00000000\n" in text
    # a special register by its number (CodeWarrior's HID2 is another), a word it encodes otherwise as the word
    assert "    mfspr r3, 920\n" in text
    assert "    opword 0x7C78E2A6 /* mfspr r3, 920 */\n" in fn.render(raw=frozenset({0x10}))


def test_condition_bits_are_numbers_and_unknown_mnemonics_words():
    block = (".fn f, global\n/* 80000000 00000000  4C C6 31 82 */\tcrclr cr1eq\n"
             "/* 80000004 00000004  FF A0 00 4C */\tmtfsb1 cr6gt\n"
             "/* 80000008 00000008  0F E0 00 00 */\ttwui r0, 0x0\n"
             "/* 8000000C 0000000C  7C 7A 03 A6 */\tmtspr USDA, r3\n.endfn f\n")
    text = asmfn.parse(block).render()
    assert "    crclr 6\n    mtfsb1 25\n    opword 0x0FE00000 /* twui r0, 0x0 */\n" in text
    assert "    mtspr 26, r3\n" in text


def test_what_it_cant_write_is_left_alone():
    assert asmfn.from_unit(UNIT, "__fstLoad") is None  # (not .text)
    assert asmfn.from_unit(UNIT, "nothere") is None
    quoted = '.fn f, global\n/* 80000000 00000000  3C 60 80 0D */\tlis r3, "@36_800D57E0"@ha\n.endfn f\n'
    assert asmfn.parse(quoted) is None  # (a name C can't spell)
    elsewhere = ".fn f, global\n/* 80000000 00000000  48 00 00 08 */\tb .L_80000100\n.endfn f\n"
    assert asmfn.parse(elsewhere) is None  # (into another function)


def test_other_ways_in_are_entries():
    block = (".fn __save_fpr, global\n# .text:0x5C | 0x800961C0 | size: 0x0\n.sym _savefpr_14, global\n"
             "/* 800961C0 00093000  D9 CB FF 70 */\tstfd f14, -0x90(r11)\n.sym _savefpr_15, global\n"
             "/* 800961C4 00093004  D9 EB FF 78 */\tstfd f15, -0x88(r11)\n.endfn __save_fpr\n")
    fn = asmfn.parse(block)
    assert fn is not None and fn.needs() == {"_savefpr_14": "void _savefpr_14();", "_savefpr_15": "void _savefpr_15();"}
    assert "    nofralloc\n    entry _savefpr_14\n    stfd f14, -0x90(r11)\n    entry _savefpr_15\n" in fn.render()


def test_the_compilers_word_on_a_name():
    log = ("### mwcceppc.exe Compiler:\n#      12: bl nofunc\n#   Error:    ^\n#   undefined label 'nofunc'\n")
    assert asmfn.Function.diagnose(log) == ("undeclared", "nofunc", None)
    log = "#   illegal use of label (g_x), can only use label difference in this \n"
    assert asmfn.Function.diagnose(log) == ("undeclared", "g_x", None)
    log = ("#   identifier 'OSReport(const char *, ...)' redeclared\n#   was declared as: 'int (const char *, ...)'\n"
           "#   now declared as: 'void (...)'\n")
    assert asmfn.Function.diagnose(log) == ("redeclared", "OSReport", ("int", "(const char *, ...)"))
    log = "#   identifier 'g' redeclared\n#   was declared as: 'float'\n"
    assert asmfn.Function.diagnose(log) == ("redeclared", "g", None)
    assert asmfn.Function.diagnose("#   syntax error\n") is None
