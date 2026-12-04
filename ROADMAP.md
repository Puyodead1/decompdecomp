# Roadmap

What's planned for decompdecomp, roughly in order, and why. Every item keeps the rule that matters most: a match is
byte-identical after linking (ROM mode) or objdiff 100% (fork mode). Nothing here accepts code that only does the
same thing.

Every console gets every feature it can: one pipeline, ROM mode and project mode alike. A "—" in the table below is
a gap to close, each with its item here (CONTRIBUTING.md, "Every console gets every feature").

Want to work on one? Open an issue first, so two people don't build the same thing. CONTRIBUTING.md has the rest.

PS2 compiler packs now run on macOS: Sony EE-GCC 2.9/2.96/3.2 through an optional
local Linux runner, SN Systems EE-GCC and CodeWarrior through wibo. Physical Intel
Mac and retail-game verification remain planned; Apple Silicon checks use the
homemade PS2 demo. Arbitrary imported Make/Ninja builds in the VM remain planned.

## What works where

Each feature and the platforms it covers today. A — is a gap: pick one up (the notes under the table say where to
start). Keep this table true when a feature ships or reaches another platform. Each column's code is its console's
folder, `src/decompnet/consoles/<id>/`; a new console adds a column (CONTRIBUTING.md, "Consoles").

| Feature | N64 | PS1 | PS2 | PS3 | PS4 | PSP | GBA | GameCube · Wii | Windows PC | Xbox | DS | Linux (x86) | V.Flash | Public decomps |
| :-- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| Status | recommended | beta | beta | beta | beta | beta | beta | beta | beta | beta | beta | beta | beta | the project's own |
| Start from your own copy | ✓ | ✓ | ✓ | ✓ decrypted EBOOT.ELF | ✓ decrypted ELF | ✓ unencrypted or decrypted program and modules (ISO, CSO, CHD) | ✓ ROM | ✓ | ✓ | ✓ default.xbe, .xiso or Redump .iso | ✓ | ✓ an i386 ELF program with its symbol table | ✓ disc image, or the disc's files | fork by address |
| Judge | link · compare | link · compare | link · compare | link · compare | objdiff | link · compare | link · compare | objdiff | objdiff | objdiff | objdiff | link · compare | objdiff | objdiff |
| Machine drafts (m2c, Ghidra for x86) | ✓ | ✓ | ✓ | — | ✓ Ghidra | ✓ | ✓ (m2c `gba-gcc-c`) | ✓ | ✓ Ghidra | ✓ Ghidra | — (no assembly to read) | ✓ Ghidra (the whole program at once) | ✓ | by architecture |
| Autopilot: free matches from drafts | ✓ | ✓ | ✓ | twins only | — | ✓ | ✓ (demo: 34 matches) | ✓ | ✓ exact drafts of tiny shapes (32-bit); Ghidra's made compilable | ✓ as PC | twins only (no drafts yet) | ✓ Ghidra's made compilable (demo: 25 of 96) | ✓ | — |
| Drafts follow the header, made in the background; `redraft` | ✓ | ✓ | ✓ | — | — | ✓ | ✓ (m2c and `redraft`) | — | ✓ Ghidra's | ✓ Ghidra's | — | ✓ Ghidra's, in the background; `redraft` | — | — |
| C++ methods drafted as `Class::method` | — | — | ✓ | — | — | ✓ | — | — | ✓ (RTTI, and classes from the vtables constructors store) | ✓ (RTTI, vtables) | — | — | — | — |
| Twins: free matches from identical code | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ (ran; no pairs in demo) | ✓ | ✓ | ✓ | ✓ | ✓ (ran; no pairs in demo) | ✓ | ✓ |
| Permuter on near misses | ✓ | ✓ | ✓ | ✓ | — | ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ (demo: 200 → 10) | ✓ | ✓ |
| Hand-written assembly set aside | ✓ | ✓ | ✓ | ✓ (`sc` stubs) | — | ✓ | ✓ (`_call_via` helpers, `svc`/`swi` stubs) | ✓ | Visual C++'s exception-handling stubs (64-bit: the funclets its exception data names) | Visual C++'s exception-handling stubs | BIOS call stubs, pieces of functions | the C runtime's start-up code | the CPU's mode and caches, pieces of functions | MIPS, PowerPC, ARM's BIOS stubs and pieces of functions |
| Source splitting (`split_file`) | — | — | — | — | — | — | — | ✓ | ✓ | ✓ | ✓ | — | ✓ (`split_unit`) | by project |
| Each file's data given to it, so it can link (files that cover only code) | — | — | — | — | — | — | — | ✓ from scratch (`give_data`, before a file links) | — | — | — | — | — | the project's own |
| Set-aside functions written into their files as assembly, so the file can link (`write_set_aside`) | — | — | — | — | — | — | — | ✓ (CodeWarrior's asm functions from dtk's assembly, each compared word for word and relocation for relocation with the original's; on a GameCube game's assembly 4,674 of 4,710 functions compile to the original's words, the rest use names C can't spell) | — | — | — | — | — | — |
| A finished file's data handed out as a job (`claim_function`: every function matches, its data doesn't) | — | — | — | — | — | — | — | ✓ (up to 16 KiB left to write, a zeroed global counting as one definition; a room's members too) | — | — | — | — | — | ✓ where files link |
| Pieces of functions joined to their function | — | — | — | — | — | — | — | — | ✓ (`scratch.merge_pieces`; 64-bit: .pdata's extents, none to join) | ✓ (`scratch.merge_pieces`) | ✓ (`recover.merge_pieces`) | — | — | — |
| Agents' verdict "no C makes this" (3 agents of 2 models: set aside, red in the map) | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| The SDK's own inline functions from your copy (`sdk_inline`: an asm block like OSInitFastCast, no agent asm) | — | — | — | — | — | — | — | ✓ | — | — | — | — | — | — their own headers |
| Check again (and before helpers start, once after each update) | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | partly: code no C makes set aside; no new analysis yet | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Kernel stubs set aside and named | — | set aside (BIOS calls) | ✓ | ✓ import stubs (NIDs) and `sc` calls | — | set aside, named by library and NID | set aside (BIOS calls) | — | ✓ import thunks | ✓ import thunks, named from the kernel export list | — (BIOS calls set aside, not named) | library calls by their PLT stubs' names | — | — |
| SDK library code found by your copy, named and set aside | ✓ libultra 2.0I-2.0L and n_audio without your SDK, by the fingerprints it ships (`Console.library_prints`: decompals/ultralib's rebuild), named and set aside (not run on a game yet) | — | — | — | — | — | — | ✓ your Dolphin or Revolution SDK's libraries, set aside by the library finder (a 2001 SDK: 178 of a game's 20,000 functions; not named yet); without your copy, the SDK functions dtk's signatures know are named and set aside | the C runtime (Visual C++'s libraries) | ✓ your XDK's libraries | ✓ your NitroSDK, TwlSDK, NitroSystem, WiFi, DWC and CodeWarrior runtime libraries | — | — | — |
| Libraries found and set aside (`libid/`: the game's text, the catalog's constants, the DLLs and .so files it loads (`Console.linked_libraries`) and their headers' inline wrappers, your signature files: ours, FLIRT `.pat`/`.sig`, Ghidra `.fidb`; agents' `report_library`); their source fetched into `libs/` | ✓ (same code as Linux; not run on a game yet) | ✓ (not run on a game yet) | ✓ (not run on a game yet) | ✓ (not run on a game yet) | — | ✓ (not run on a game yet) | ✓ (not run on a game yet) | ✓ (CodeWarrior's runtime, MSL and MetroTRK by their names: 306 of a 20,000-function GameCube game's set aside; 20 at the seams between them left open. Nintendo's SDK and CodeWarrior's libraries also by the signatures in the pinned dtk, read from the installed tool: 675 functions, named and set aside; not run on a game yet) | ✓ (RSA's MD5 set aside on three games; zlib, libpng, libjpeg, FMOD, Bink named; OpenGL, GLUT and its glut.h wrappers, OpenAL, DirectX from the DLLs loaded) | ✓ (not run on a game yet) | ✓ (ran; the SDK's own code is the import's) | ✓ (a 2008 program: zlib, libpng, Lua, Theora, Vorbis, TinyXML, SDL_mixer, Scaleform named; OpenGL, SDL, OGRE, Cg from the .so files loaded) | — | listed only: the project says what's its game's |
| Function-end reports (`report_boundary`) | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ (2-byte boundaries) | — | ✓ (agents agree, the rebuild checks) | ✓ | — | ✓ (approved on the project page; a cut on an instruction's start) | — | — |
| Your own compiler (Setup: another build of one it has) | ✓ | ✓ | ✓ | ✓ your SDK | — | ✓ | ✓ | — | ✓ your Visual C++ (x86 and x64 copies): 32-bit and 64-bit games the pack's build doesn't match exactly | ✓ your XDK | — | — | — | the project's own build |
| Additional period compiler profiles (SN64 GCC, SGI IDO, GNU variants) | ✓ (IDO 4.1 and the SGI kits: Linux only; EGCS 1.1.2-4 and GCC 4.4.0: Linux, Windows through WSL 2; the rest: Linux, macOS, Windows through WSL 2, but the SN64 2.8.1 and 0004 kits not on Windows) | — | — | — | — | — | — | — | — | — | — | — | — | — |
| Compiler ranges and suggestions | ✓ | ✓ | ✓ | ✓ (ps3dev GCC, your SDK's) | — | ✓ | — | from scratch: per source file (`try_compiler`, Settings); else the project's build | per source file (`try_compiler`, Settings) | per source file (`try_compiler`, Settings): Visual C++ 7.0 / 7.1, your XDK's own | from scratch: per source file (`try_compiler`, Settings); else the project's build | ✓ (`try_compiler`, suggestions) | flags file by file | the project's build |
| Flag search (`search_flags`) | ✓ | ✓ | ✓ | ✓ | — | ✓ | — | — (the project's flags only) | per source file: every Visual C++ flag that changes code, by version (`consoles/pc/clflags.py`), swept or named (`flags=`) | per source file (the PC's catalogue) | — (the project's flags only) | ✓ | ✓ file by file | the project's build |
| Find better compiler settings from saved C | ✓ | ✓ | ✓ | ✓ | — project mode | ✓ | ✓ | — project mode | — project mode | — project mode | — project mode | not run yet | — project mode | — public builds |
| Compiler map and the judge's survey | ✓ | ✓ | ✓ | — | — | ✓ | — | ✓ from scratch: per source file (its own compilers, nearest first); else the project's build | ✓ per source file, Rich header | the XDK build's compiler (no Rich header: one per game) | ✓ from scratch: per source file (its own compilers, nearest first); else the project's build | — | — | — |
| Range checks: a range applies after its neighbours confirm it | ✓ | ✓ | ✓ | — | — | ✓ | — | ✓ from scratch: per source file; else the project's build | ✓ over source files | ✓ | ✓ from scratch: per source file; else the project's build | — | — | — |
| C++ classes from the code (`get_class`) | ✓ | ✓ | ✓ | — | — | ✓ | — | — | ✓ (named by RTTI where the program has it) | ✓ (RTTI where the program has it) | — | ✓ (x86 reader; the demo is C) | — | — |
| Struct layouts from loads and stores (`guess_struct`) | ✓ | ✓ | ✓ | — | — | ✓ | — | — | ✓ | ✓ | — | ✓ (and the STABS prototypes) | — | — |
| Processor observations in compile feedback and briefs (frame size, register chains and swaps, delay slots) | ✓ ROM and project mode | ✓ (not run on a PS1 game yet) | ✓ (not run on a PS2 game yet) | — | — | ✓ (not run on a PSP game yet) | — | — | — | — | — | — | — | MIPS projects |
| The game's own debug symbols: names, types, prototypes | — | — | ✓ symbol table, STABS, DWARF 1; the compiler of each object file | names (types and prototypes: —) | — | ✓ symbol table, DWARF 1 | — | — | ✓ PDB (Visual C++ 6.0's PDB 2.0, MSF 7.00), linker map, COFF symbols (64-bit games': untested) | — (an XBE has none) | — | ✓ symbol table, STABS or DWARF 2+: source files, types, prototypes, locals | — | — |
| Twins across your games | ✓ | ✓ | ✓ | ✓ | — | ✓ | — | ✓ (between project-mode games; not run on two GameCube games yet) | ✓ (between PC projects) | ✓ (as PC's; not run on two Xbox games yet) | ✓ (between project-mode games; not run on two DS games yet) | ran (a game's programs shared only functions under 32 bytes) | — | — |
| Named Claude accounts, assigned per helper; recorded usage per account | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Shared knowledge (two models agree) | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Tidy each source file once it's polished (shared types in one header, names, dead declarations) | — | — | — | — | — | — | — | ✓ | ✓ | ✓ | ✓ | the functions' own declarations, into the shared header | ✓ | ✓ |
| Polish matched code (still matching) | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Real names for the game's symbols (`rename_symbol`) | ✓ | ✓ | ✓ | ✓ | ✓ functions | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | dtk and ds-decomp projects |
| Globals tab: the game's data symbols beside their `D_` address names | ✓ shared path | ✓ shared path | ✓ shared path | ✓ shared path | — | ✓ shared path | ✓ shared path | — | — | — | — | ✓ shared path | — | — |
| Save and restore (`progress/`, Open a saved project); remember each project's save destination | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | partly: the project's git, best attempts saved; a new copy starts without them | partly: the project's git, best attempts saved; a new copy starts without them | the project's git; best attempts saved; the PE view made again from your XBE or disc | partly: the project's git, best attempts saved; a new copy starts without them | ✓ | partly: the project's git, best attempts saved; a new copy starts without them | the project's git; best attempts saved |
| Saved README preserves notes, with completion bar and function map | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Reimport: a new split, matched work kept (Settings) | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | — | ✓ (Ghidra again, the newest rules) | ✓ | — | ✓ | — | — |
| Rebuildable export | ✓ | ✓ | ✓ | — | — | ✓ | ✓ | the project | the project (`ninja rebuild`) | the project (`ninja rebuild` writes your default.xbe back, byte for byte) | the project | ✓ (byte for byte where each source file lies, its functions back in one C file, its data C; and, where all of it is source, `make` builds it as plain C with the system's gcc and libraries (NON_MATCHING where only other C matches), `make match` without decompdecomp links a new program whose code and data may move, `make port` the same C built by the system's GCC) | in place (`ninja rebuild`) | the project |
| Close C for the plain build (Close enough: use in plain builds) | — | — | — | — | — | — | — | — | — | — | — | ✓ (C you choose for a function no C matches yet: the plain build compiles it, `#ifdef NON_MATCHING` beside its assembly in its file, which the matching build keeps; checked to compile, else its assembly again) | — | — |
| Progress bars for foreground jobs | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Public project build prerequisite hints | — | — | — | — | — | — | — | — | — | — | — | — | — | ✓ (observed missing cross tools; Make-specific checks) |
| Verified objdiff references for public Splat projects | — | — | — | — | — | — | — | — | — | — | — | — | — | ✓ N64 and PS1 simple code splits; — overlays and nested builds |
| Find a game in a local library by declared SHA-1 | — | — | — | — | — | — | — | — | — | — | — | — | — | ✓ N64, including supported original ROM versions and byte orders; exact-file splat; — dtk, configure and whole-disc PS |
| Rooms: decompile together | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | not run yet | ✓ | ✓ |

Where to start on a gap:
- **PS4**: Linux x86-64 imports decrypted ELF and judges with strict objdiff. Synthetic tests cover leaf functions and same-file,
  cross-file and import calls, including rejection of incorrect callees and code. The checked rows are covered by the demo
  conformance tests. Other rows stay “—” until exercised through the real PS4 engine: twins, permuting, polishing,
  `saves/README` cards, rooms, shared knowledge, Check again and verdicts need console-specific validation. Autopilot,
  header-aware drafts, compiler switching/surveys, source splitting, piece joining, class/structure recovery, reimport and
  whole-game export remain implementation gaps. Encrypted SELF/PKG and PRX modules are unsupported.
- **Long C++ names in exports and Windows paths.** Progress saves shorten source filenames to fit a filesystem
  component, but ROM exports still write the full symbol name (`rom/export_build.py`), and the save change does not
  account for Windows' 260-character path limit. Extend the same safe naming and path handling to exports and check
  complete paths on Windows.
- **C++ method drafts on N64 and PS1 (#232).** Their packed compilers build C only, so their briefs keep m2c's C
  instead of a `Class::method` draft that can never compile. Packing a C++-capable build (its `cc1plus`) and marking
  it `cplusplus` in `toolchains.toml` would give them method drafts, as the PS2's compilers already do.
- **Public project build prerequisite hints** run in `ForkProject.run` for public checkouts. The other columns
  describe starting a game from scratch and do not use public-project setup.
- **PowerPC (GameCube, Wii) and ARM (DS) readers.** For these processors, class recovery and struct layouts would
  work on a project's objects in fork mode, not on a ROM; the readers are the part to write (CodeWarrior's vtable
  pointer is often not at offset 0). x86 has its reader (`arch/x86_fields.py`): PC classes and struct layouts come
  from it (`Console.classes`, `Console.structs`); PowerPC and ARM readers (`arch/ppc.py`, `arch/arm.py`, their
  `Arch.field_accesses`) would give GameCube, Wii and DS the same through those parts.
- **Xbox** shares the Windows PC column's code (`consoles/xbox/` only makes the program); a gap there is usually
  a PC gap.
- **Windows PC**: autopilot's Ghidra drafts compile, but rarely match beyond the tiny shapes exact drafts cover:
  Ghidra drafts a delinked object without its callees' prototypes, so a method call loses `this` and a callee's
  arguments are guessed (a draft fed the project's headers, through a Ghidra script that applies them, is the next
  step). Games built with Visual C++ 6.0 to 2010 and 2017 can match; 2015's and 2019 and newer's build with 2017's,
  2012-2013's with 2010's, a 64-bit game with 2017's 64-bit compiler or, for any other build, your own x64 copy: Newer
  Windows games, below, is the plan for the packs' own compilers. A class’s constructors are one real name
  (`CFoo::CFoo`), so of two at two addresses (a copy constructor) only one can be written as a constructor:
  names.py would need the mangled signature in "names". A game's own DLLs come along when its folder or .exe is
  given by path; a dropped .exe comes alone (a browser doesn't hand over the folder), a project made before can't take
  its DLLs in yet (Reimport analyses the programs a project has), a project restored or cloned asks only for the .exe
  (`ForkProject.needs` names one file: the DLLs go in `orig/` by hand, as its README says), and a game whose .exe
  can't start (for ARM, mostly /GL, protected) can't start from its DLLs either. Visual C++ 2017 inlines a file's small
  functions into their callers, defined before them or after: a project's file that holds two of the original's (about 4 KiB
  of functions each) needs `split_file` where the second starts before its callers match (the guide says so).
- **Windows PC debug symbols** (`consoles/pc/debuginfo.py`): Ghidra's function boundaries stay Ghidra's, though a
  PDB gives each function's size; CodeView embedded in the program (NB09, NB11: Visual C++ 4-5 with /PDB:NONE)
  and Visual C++ 4's 16-bit type records aren't read; a class's methods aren't written into its struct (C++ calls a
  method only through a declaration in the class), and optimised code's register locals (2005's S_LOCAL ranges)
  aren't listed. A game's PDB has to be beside its program, or dropped with it, at import: a project made before
  can't take one in yet.
- **Compiler comparison in project mode** needs a source-file trial and an objdiff-backed apply path for each project
  console. The current saved-C comparison panel runs on ROM projects, including GBA and PS3.
- **Function-end reports** cut MIPS, ARM/Thumb and PPC functions (`engine._cut`) and, in project mode, a console's own
  (`Console.cut_function`: PC's functions.json). DS and GameCube/Wii projects need theirs, so their agents aren't
  offered `report_boundary` yet.
- **Tidying a ROM project**: its C is the database's, one function at a time, after one shared header, so there's no
  file to tidy (`app/readable.py`, `_untidy`). What's done: the declarations each function made for itself (externs,
  prototypes, its own structs) gathered into the header once, every function judged again (`tidy_declarations`,
  `tidy.py`; a Linux game's 4,697 down to about 2,500, the rest two functions' different guesses at one type). Left:
  those guesses made one (a helper's call), and a project whose segments have headers of their own.
- **Reviewing a ROM project's files**: once tidy, a project's file is reviewed against the game's code by another
  helper (REVIEW A FILE, `app/readable.py`, `_review_job`: struct layouts, float or int, each case's body, names),
  as a match proves only the bytes. A ROM project has no file to tidy, so none to review: its functions' review
  waits on the shared header's tidy above.
- **Struct layouts** read MIPS and x86 loads and stores (`arch/mips_fields.py`, `arch/x86_fields.py`); another
  processor adds its reader as its `Arch.field_accesses`, and structs.py does the rest. Still open on MIPS: the PS2's
  fifth to eighth arguments (t0-t3), and a pointer into the middle of a struct handed to a callee (`&this->pos`). On
  x86: an element of a global array reached as `[index + address]` (every address the code names is a global of its
  own, `D_<address>`, so the array's fields past the first aren't the element's type), edx's __fastcall argument,
  and the sign of a field the code only or's and tests.
- **V.Flash**: a project rebuilds its programs in place (`tools/rebuild.py`: every function at its address, matched
  code linked by name) and checks them against the user's copy; a full relink, where changed code may grow and the
  rest move, needs the game's data delinked too (its pointers found), and a rebuilt disc image (the files are VFFs and
  BOOT.BIN for now). On Windows its compiler (a Linux program) would run through WSL, as PS2's do; a V.Flash project
  builds on Linux only for now.
- **Twins across games** and **restoring a save** work on ROM projects (`app/twins.py`, `app/saves.py`). In project
  mode a project's matched C is its git repository; twins across games pair two projects' target objects
  (`Twins._across_projects`), the same path for every project-mode console (PC proved it; GameCube, Wii and DS use
  that code, but weren't run on two of their games); what's missing is opening a save's best attempts in a new copy
  of the project.

## Linux (32-bit x86) programs (beta)

A console for Linux programs of 2000-2009 (an i386 ELF executable from the user's copy), ROM mode: functions split by
the program's own symbol table, judged by linking the agents' C at its address (arch/x86_link.py), the debug
information's STABS read for source files, prototypes and locals (consoles/linux/debuginfo.py, through the PS2's
reader), Slackware 8.0's GCC 2.95.3 and binutils as the pinned compiler (gcc-2.95.3-linux, on runtime-i386). On a
2001 game: 1,590 functions imported with their 79 source files and its 1,787 types in the shared header (headers the
linker wrote once are put back in each unit, debuginfo.entries), and C judged byte-identical through compile_and_diff.
The demo program (projects/demo-linux: Demo Quest and zlib at -O2 -g, unstripped, STABS) ran each row of the
table's Linux column; split_function, report_boundary, the rebuildable export (each function rebuilt where it lies in
a copy of the program, consoles/linux/export.py), Ghidra's drafts for briefs, autopilot and redraft
(consoles/linux/drafts.py) and rooms work. On the 2001 game, autopilot matched 574 of its 1,590 functions from
Ghidra's drafts before any agent started.

Programs of 2008-2009: Debian 5.0's GCC 4.3.2 and binutils 2.18 with glibc 2.7's headers (gcc-4.3.2-linux, its
distribution's own packages, pinned and checked against Debian's index), picked by the GCC version the program's
.comment names (Debian's, Ubuntu's or GCC's own build of it). GCC 3 and newer write DWARF, not STABS: the DWARF 2+
reader (consoles/ps2/dwarf2.py, on pyelftools) gives the same source files, types, prototypes and locals, following a
function GCC also inlined to the abstract entry that has its name and parameters. Demo Quest built with it
(projects/demo-linux/build.py gcc-4.3.2-linux, -O2 -g) imports with its header from DWARF, every game function
matches from its C (the three that inline the file's earlier functions, with those in the C as the game's file had
them), and the export rebuilds it byte for byte.

C++ programs of that time: Fedora 10's own GCC 4.3.2 (Red Hat's 4.3.2-7, with g++ and libstdc++'s headers:
gcc-4.3.2-redhat-linux, its RPM packages unpacked by the installer, toolchains._rpm_payload) is picked for a program
whose .comment names it. Its functions keep their symbols as names (what the judge links), with the names as written
(`CRandStoryData::CRandStoryData()`, by the project's own c++filt: Linux.demangle) in the list and briefs. The header
from DWARF declares a class's methods for C++ only, so a method is defined as the game's source did; on an 84 MB
2008 C++ program (54,656 functions, 30,398 with DWARF) the header compiles as C and as C++. Left to do:
- Libraries a program has built in, from their own source (app/engine/libraries.py): the project folder's libs/
  holds each as released (libs/lua-5.1.4); Match library sources compiles every source file with the game's
  compiler and sets aside each function it makes byte for byte as library code, and the libraries' headers are in
  every compile. On Demo Quest of 2008, zlib's source set aside 56 of its 57 functions. Left: a whole-file compile
  puts a function's strings beside its file's others, so a function with strings (zlibVersion) isn't taken. Header
  code (the C++ library's and a libs/ library's templates the compiler wrote out in the game's own files) and
  proprietary middleware's own (Scaleform GFx, no source anywhere) are set aside as no one's to write (done: of a
  2008 C++ program's 49,000 open functions, 28,589: 13,286 the C++ library's, 7,629 Scaleform's, 5,925 boost's).
  On a 2008 C++ program: 5,245 functions (Ogre's and boost's code in its files, luabind, Lua, OIS, TinyXML, libogg,
  libvorbis, libtheora, libpng, zlib), each library tried with its own builds (-O0 -march=amdfam10 in its tree, its
  configure's flags in decompdecomp-flags.txt). The x86 judge links -fPIC code's GOT and PLT relocations (GOTPC,
  GOT32, PLT32) against the program's GOT and its dynamic relocations, and a function that starts by finding the GOT
  gets -fPIC (glibc's atexit from libc_nonshared.a matches). Left: the 143 -fPIC functions of that 2008 program's
  libpng, tried with the library's own flags.
- Programs two GCCs built: a 2009 arcade game's own code is Red Hat's GCC 4.3.2's, its prebuilt 3D engine and static
  libraries (libjpeg, libpng, xvid, libmad, liba52) GCC 3.4.4's (gcc-3.4.4-linux: Slackware 10.2's GCC 3.4.4 as
  released, C and C++, binutils 2.15.92 and glibc 2.3.5's headers; libjpeg 181 of 246 functions at -O2 -march=i686,
  23 with 4.3.2). Its .comment has a note per object file in link order, paired with the symbol table's file
  symbols (consoles/linux/objects.py): the GCC that linked the program (its crtbegin.o's) is the project's, and the
  code the other built gets that one's range at import (a project imported before gets them as suggestions). Where
  objects lie: their local symbols, and between two compilers' objects the padding each toolchain's assembler leaves
  (`66 90` and `8d 76 00` from binutils 2.18, `89 f6` from 2.15); what neither says stays the project's compiler's.
  A library's source builds with the compiler of the range its functions are in. The import screen leaves the
  compiler to the program first (it always sent one, so a ROM game's program was never read). Also
  gcc-4.1.0-redhat-linux (Fedora Core 5's) and gcc-3.3.1-linux (Slackware 9.1's): a 2008 C++ program's Scaleform GFx
  is Red Hat's 4.1.0's (141 objects), its arcade board's code 3.3.1's (3); hidden symbols, which ld lists as the
  last object's locals, aren't any object's own (389 of them made that program's objects unreadable). Left: the
  engine's object files without local symbols or a padding mark at either end of a run (that program's three 3.3.1
  files lie between 4.3.2 ones, with none).
- Methods of classes in namespaces and of templates' instances aren't declared (the header is flat: a method defined
  from it would miss the namespace in its symbol); a header with namespaces for C++.
- Debian's GCC 4.3.2 has no g++ yet.
- DWARF for the other consoles that read debug information (a PS2 game built by a later GCC is told its DWARF isn't
  read: consoles/ps2/debuginfo.py UNREAD_SECTIONS), with their processor's register numbers.
- Ghidra's drafts with the program's own types: its STABS read into Ghidra (now the drafts treat a struct global as
  words, and the header's real types don't compile with them: most of the 2001 game's drafts that fail).
- The compiler map, the judge's survey and range checks read MIPS code: an x86 version for programs built by more
  than one GCC.
- The relink's data as typed C: the export's `build.py relink` links a new program from the C, its data written as
  `data/program.s` (every global labelled, every pointer named: to functions, strings, data; the constructor lists),
  pinned where the program has it or moved after the code (`--move`); a 2001 game relinked both ways runs as the
  original does, and with a function made longer. Its source files are C files again (units.py: each file's matched
  functions merged in their order, what they declared for themselves once, the file compiled whole and judged
  against the game's span of it; 76 of a 2001 game's 79), and `make port` builds the same C with the system's GCC
  (a newer GCC's merged constants, `.init_array` and extra imports made what the 2001 linker and runtime take).
  A source file's data is C too (cdata.py, consoles/linux/export_data.py: each global, static and function's static
  with the debug information's type and the program's value, where the file defined it, every value and pointer
  judged against the program's). And a tree whose code and data are all source builds without your copy at all
  (`build.json`'s `standalone`): what isn't C is GNU assembly checked to assemble to its bytes (arch/x86_gas.py:
  hand-written code in src/asm/, a function no C makes yet at its place in its file), a file whose functions stay
  one file each has its variables in a file of their own (src/<file>/data.c), a file of data alone is its C, the
  constants C reads by an address's name are its file's, and the numbers C still writes for a variable's address
  follow it (the linker map: an address, an array's start beside a register, a newer GCC's loop limit one past its
  end and its negated addresses), in every build, with your copy's data or without; no stale address is left in
  either program (a report's checker, run on the 2001 game). The 2001 game builds from a checkout with no copy of it, `make port` too, and runs
  like the original as far as the sandbox lets it. Left: the data laid out exactly as the game's where GCC 2.95's
  constant pool order differs, source files and data for the PC's projects too (its PDB's object files and
  types), `.init_array`'s programs (GCC 4.7 and later) tried, thread-local storage and PIE programs, and C++
  exception tables for code still in assembly.
- Pieces of functions joined to their function (no ROM console has it yet).
- GCC 2.7.2.3 for the same era's other programs (egcs 1.1.2: done, Slackware 7.0's, picked by the program's
  .comment; a 1999 sound server's functions match with it that no C made GCC 2.95.3 build), and C++ (g++ 2.95's
  classes and methods).

## Recently done

- **decompdecomp on a server: `decomp serve` and its TUI.** A machine with no desktop runs the whole app (the
  server, the agents, the autopilot, updates) with no window and no tray icon, in the foreground of a terminal
  (`screen` or `tmux`). In the window's place: a text front end in that terminal (projects, the function map with
  search, the agents at work and the log; read-only in this first version, docs/TUI.md), and the full GUI in your
  own browser, paired once by a one-time link through an SSH tunnel. The app still listens on 127.0.0.1 only; a link
  works once, within 15 minutes, and a session ends with the app. An update restarts it as `decomp serve` again;
  `kill` or the terminal going away stops it as Quit does. `tests/test_tui.py` runs the TUI against the real app, so
  an API change that breaks it fails there. Why: long-running agents belong on a machine that stays up, and
  decompdecomp refused to start without a display. (This fork's pairing through Tailscale, `decomp pair`, stays
  beside it: those browsers stay paired across restarts until they're removed in Settings.)
- **A file whose functions all match is handed out for its data.** Agents claimed functions only, so once a file's
  last function matched it was nobody's job again: a GameCube game's twelve such files, 32 bytes to 264 KB of data
  short, sat unlinked. `claim_function` now gives one agent such a file as a data job (`app/datajobs.py`): the
  least data left first, under forks' default "finish" order (else once no function is left), with `file_status`'s
  comparison in the brief; the agent writes the data with `edit_file`, which says when it matches, and the file is
  linked. `release_function(file, notes)` gives it up with notes for the next agent; three hand-outs and it's left.
  Helpers keep working while jobs are left, and one whose open functions are all held by others starts its session
  for a job instead of waiting. What's left is counted in what an agent writes: initialised bytes, and a zeroed
  global (.bss) as one definition whatever its size (that game's six "big" files were a 20 KiB thread stack, a
  256 KiB buffer and the like, with at most 2 KiB of initialised data). Files with more than 16 KiB left to write
  wait (below). In a room the host holds the jobs and hands its members' agents them as it does its own
  (`/collab/claim`, room protocol 3): their edits are made on the host already, their releases go there, and the
  host's list of jobs comes with its state, so a member's helpers don't stop at "nothing left" while files wait (a
  GameCube room's guests did). Tested in `tests/test_datajobs.py`, `tests/test_collab_connection.py` and, a real host
  and member, `tests/test_fork_rooms.py`; the counts checked on that game's copy (all 12 files are jobs, 149 to
  2,144 bytes to write). A file whose data is already the original's bytes, only named or cut differently (one
  1,632-byte .bss variable in the project's symbols that the C declares as four; one 72-byte string label the
  compiler emits as five literals), is no job: objdiff pairs data by name and never counted it matched, so it's
  linked and the link decides (`datadiff.same_layout`: each section the same bytes, pointers to the same places,
  the original's trailing alignment allowed). Only if that link fails is it a job, the failure in its brief, and an
  agent never gets back a job it released. On that game, 3 of the files its helpers called unfinishable from C.
  Tested in `tests/test_data_layout.py`.

- **A file that certainly won't link says why before a build tries it.** A GameCube game's 8 files at 100% failed
  to link for causes objdiff's scores can't see, each found by hand: the file's own pooled constant declared
  `extern`, a global another file uses made static or given to this file by the split, a data section longer than
  the split's (padding arrays written to fill the layout), an assembled function MWCC dropped because nothing calls
  it (it needs `force_active:` in the project's config). `forks/linkcheck.py` reads them from the file's object next
  to the original's: what certainly fails isn't built (each try is the whole game), the rest is added to a failed
  link's message, and both reach `file_status`, the data job's brief and the helpers' stop. A machine pass that moves
  a constant into a literal or renames a static is judged by `identity.code_differences` (the code byte for byte,
  each relocation pointing at the same name or the same bytes) and by its data getting no further from the
  original's (`ForkEngine.same_object(data_may_change=True)`). Tested in `tests/test_linkcheck.py`.

- **Finished files are tidied before a link.** Once every function in a GameCube or Wii file matches, decompdecomp
  rewrites what it can without changing the object (`forks/cleanup.py`, `ForkEngine.tidy`, a few files before each
  link):
  - The file's own pooled constants declared `extern` become values. All of a file's change at once, because the
    pool follows first use. The pass tries literals, then local variables for the values the compiler folds (0.0,
    1.0), then every constant as a local; each local is then turned back into a literal where that keeps the code.
  - Declarations nothing in the file uses are removed.
  - Placeholder parameters (`arg0`, `farg1`, `param_2`) are named, but only from evidence (`forks/paramnames.py`).
    The sources are:
    - the function's definition, for its prototypes;
    - the headers of the SDK the user gave;
    - the callee a parameter is passed to, unchanged;
    - the one typed local a `void *` parameter is cast into (`droneArg`);
    - no use at all (`unused`, `unused1`).

    Sources that disagree give no name. Nothing is guessed (no `pArg`), and no name is given that already means
    something in the function: a local, a field it reads, a macro. When a definition gets a name, its prototypes in
    files tidied before are tidied again. On a GameCube game's project this names 20,933 of 29,163 placeholder
    parameter uses (most in prototypes, from their definitions, and in SDK code, from the Dolphin SDK's headers).

  Each change is kept only when the unit's code is byte for byte the same with every relocation pointing at the same
  bytes and its data no further from the original's, or, for pruning and naming, when the object is the same. On 10
  of a GameCube game's files, all literals kept the code of none (MWCC reloads an extern after a store, and pools a
  float literal in a double's sum as a double). 7 were tidied: 14 constants became literals and 16 became locals. Tested
  in `tests/test_fork_cleanup.py`, `tests/test_param_names.py` and `tests/test_fork_link.py`. Still to do:
  - names for the locals, and for the fields a parameter block is copied into (its destination's names) or passed
    as (the callee's parameter), both from evidence;
  - `fn_` names in SDK code from the kit's library symbol tables (member order), and names from SDK sample code
    a game copied (the THP player);
  - read-only strings for the files whose original has them in `.rodata`.

- **Data symbols are sized to their objects.** dtk sizes each data symbol by the distance to the next one, so the
  padding after it counted as its own: a 4-byte variable in `.sbss` was 8, and a run of strings was one blob. No C
  could match such a symbol (a GameCube game: 14 symbols fixed by hand, and one file's `.data` at 99.46% until its
  blob was cut at the NULs). `forks/symsizes.py` sizes them from the game itself:
  - a run of string literals, each at the next 4-byte boundary, becomes one symbol per string with its NUL;
  - a variable in small data that the code only loads and stores is as big as the widest access, never more than
    its padding.

  Projects are made with their symbols sized, and older projects are sized before a link
  (`ForkEngine.size_symbols`). A size is kept only if the game still builds byte for byte, no function stops
  matching and no file's data matches less. A file whose C was written to dtk's padded size keeps that size, and
  the symbol isn't tried again. On a GameCube game, the pass agreed with every hand fix it made (31), and it split
  22 more blobs into 150 strings and sized 108 more small variables. Tested in `tests/test_symsizes.py` and
  `tests/test_gc.py`. Still to do:
  - RELs: their symbols are section-relative, and they have no small data;
  - empty strings, which read the same as a zero `double`;
  - sizes taken from a file's compiled object, when its C defines an object shorter than the original's (structs,
    vtables, `.bss` arrays) and only zeros follow.

- **GameCube and Wii files get their data before they link.** A game started from scratch gave its files only their
  code: every constant and global stayed in dtk's auto units (auto_06_..._rodata), so objdiff compared 0 bytes of a
  file's data, every file whose functions matched was linked, and each link failed with its C's data defined twice
  (a GameCube game: 12 tries, all multiply defined or a checksum off). `forks/dtkdata.py` reads which data each file's
  code refers to in the original's objects and gives each file its stretch of every data section in link order (the
  symbols only its code uses mark it; one out of order is a global placed elsewhere; cuts snap to aligned symbols);
  `ForkEngine.give_data` keeps it only if the game still builds byte for byte and no function stops matching. Link
  asks for it first, once per file. On that game's copy: 41 files given 3.1 MB, the DOL still OK; the 12 earlier
  failures now show as data to match. Run on the GameCube demo (`tests/test_gc.py`). A file that still fails the
  checksum says where: `forks/dolcheck.py` names the first symbols at which the built DOL differs from the game's
  (`file_status` shows it; a REL's difference isn't named yet).

- **Each file's data goes to the file whose code uses it.** Data given by the first rule, or before a file was split
  (`split_file` moves code, not data), sat in the file before its owner: a GameCube game's OS strings and tables in a
  game file's `.data`, its literals in two of dtk's auto units that held nothing else. Three causes in
  `forks/dtkdata.py`:
  - symbols were read by name, but dtk names another file's local symbol `name_<address>` in the objects that refer
    to it, and MWCC's local names (`@84`) repeat. Symbols are now known by their address
    (`dtksplits.symbol_rows`, `dtkdata.resolver`);
  - a linked file's part didn't fence the order around it, so a file's part could start before it and end at it;
  - cuts snapped to 8 bytes, but dtk takes any 4-aligned start (it warns and halves the alignment), so a file whose
    first symbol was 4 bytes off got no part at all.

  `ForkEngine.regive_data` works every file's part out again before a link. A file's change is kept only if the game
  still builds byte for byte, no function stops matching and no file matches fewer bytes of its data. A file whose C
  defines data that would move keeps its part, and isn't tried again (`data_refused`). On a GameCube game's splits,
  compared with a hand-fixed copy, the data in a file with none of its owner's code went from 198 symbols to 39.
  The rest are mostly SDK tables only game code reads, like the video modes, which need names to place, and data a
  linked file's C doesn't define yet. Another 224 differ because the hand copy also re-cut the code. Tested in
  `tests/test_dtkdata.py` and `tests/test_gc.py`. Still to do:
  - names as evidence, for data no code of its owner refers to (ADDON 5 §1: SDK names, version strings);
  - two files that share a literal pool are one file (cuts now follow the pools, see below; files already
    made apart still need joining);
  - moving a definition between two files' C when its data moves, for the files that keep their part now.

- **Each file has its data from the start, and data only other data uses goes with that data.** A GameCube or Wii
  project gave its files their data when a file first linked, so until then objdiff compared none of a file's data.
  Now `consoles/gc_wii/scratch.py` gives every new file its part when the project is made (`dtkdata.parts`), kept
  only if the game builds as it did. A symbol no code uses but other data points at (a table's strings) is the file's
  whose data points at it (`dtkdata.data_refs`, from the relocations in the original's data, through tables of
  tables), at creation, in `give_data` and in `regive_data`. On a hand-split copy of a GameCube game (2,322 data symbols
  whose hand owner has code), starting from its files with only their code: 133 went to another file from code alone,
  99 with the pointers (`.rodata`'s 28 strings and `.sdata2`'s 3 all placed). Tested in `tests/test_dtkdata.py` and
  `tests/test_gc.py`. Still to do:
  - a module's (REL's) pointers: its addresses are offsets in its own sections (—);
  - `.sbss`/`.bss` variables no code of their file reads where the linker put them (36 `.sbss` on that game; ADDON 9
    §3, the small-data threshold);
  - the same check for PC, DS and V.Flash projects, whose own delinkers place each file's data (not checked yet).

- **A link sets what the project's config must say for the file.** Two things a file needs from a dtk project's
  config only once it's compiled, both found by hand on a GameCube game (ADDON 5), are now worked out at link
  (`forks/linklayout.py`, `ForkEngine.link`):
  - functions nothing refers to go in config.yml's `force_active:`. The linker strips them from a compiled file, so
    the game is short by their bytes. "Refers to" counts every relocation in every object dtk links
    (`build/<version>/config.json`) and the branches an assembled object resolved itself. On that game's splits it
    picked the same two debugger functions as the hand fix. The GameCube demo's autopilot link failed on main
    (0x20 bytes short) and links with it;
  - a file whose compiled data section ends short of the split's by zeros (the split's trailing padding) gets the
    next file's first symbol aligned in symbols.txt (`align:N`, the smallest that keeps it in place). On that game
    it gives the OS reboot buffer's `align:32`, the original's `ATTRIBUTE_ALIGN(32)`.

  Both are written only for the files that then link, and the commit says why. Padding arrays (`gap_...`) written
  in the C to fill the layout are removed by the tidy pass when the object comes out the same without them. Tested
  in `tests/test_linklayout.py`, `tests/test_fork_link.py` and `tests/test_gc.py`. Still to do:
  - a gap that alignment doesn't explain is another file's data, the split's to fix (ADDON 8 §5);
  - each compiler's own section alignment (ADDON 8 §4: GC/2.7 aligns `.sbss` to 8), and a split that starts
    unaligned giving its first symbol to the file before.

- **Files are cut where the compiler's literal pools say the game's files end.** CodeWarrior pools each file's
  floats, doubles and short strings on their own (`.sdata2`, `.rodata` with `-sdata2 0`), one copy of a value per
  file, in the order of first use. So two functions that load one pooled constant are one file's, with everything
  between them, and two copies of one value are two files' pools. `forks/pools.py` reads this from the original's
  objects as dtk splits them (each symbol's address in the game from dtk's note), counting only loads: a constant
  whose address is taken, that is stored to or that a table points at is a variable. The evidence is used:
  - when a project is made (`consoles/gc_wii/scratch.py`): each code stretch dtk finds is cut where its pools end,
    and into files of at most `dtksplits.FILE_FUNCTIONS` functions, never inside one file's run of shared constants;
  - by `start_files` and, before each link, `divide_files`: a file decompdecomp made is cut the same way, kept only
    if the game still builds byte for byte and every match still matches (`cuts_refused` keeps a refused cut from
    being tried again);
  - by `split_file`: a split between two functions that load the same constant is refused, with where it could go.

  On a hand-split copy of a GameCube game (2,511 functions, 1,011 constants) it found 246 runs of shared constants
  and 660 pairs of copies; the five that disagree with the hand split are all in its collision code. On the
  GameCube demo, whose ELF names its files, every run is in one file and every pair in two (`tests/test_gc.py`,
  `tests/test_pools.py`). Still to do:
  - joining two files decompdecomp already made that share a pool (a dtk join for GameCube and Wii: `join_files`
    is the PC's only; one server project has 15 such pairs);
  - a module's (REL's) pools, read from its own objects: RELs are cut by size only (—);
  - placing functions that load no constant better than at the latest cut with the fewest calls across it.

- **A game's library code gets one file per object of the user's own library archives, named as they name it.** A
  GameCube game's OS, GX, MSL and TRK code sat in a few big files of 10 to 30 objects each; a hand-split copy has
  `dolphin/os/OSAlarm.c`, `MSL_C/printf.c`, `TRK_MINNOW_DOLPHIN/nubinit.c`. `forks/libunits.py` finds each function
  of the game in the archives of the kit the console names (`kits.libraries`, `libraryid.kit_signatures`: relocated
  bytes masked), labels it with the one archive member it is in, and takes a member's run of functions as its file,
  extended over the functions its code found too little of when their names in the game or their opcodes say they are
  the member's next. A member found in two places gets no file, nor a lone function under 64 bytes. The console names
  the file (`Console.library_file`: GameCube `dolphin/<lib>/<Member>.c`, Wii `revolution/...`, CodeWarrior's own
  libraries `MSL_C/`, `Runtime/`, `TRK_MINNOW_DOLPHIN/`; C++ when most of its functions' names are mangled). Used
  when a project is made (`consoles/gc_wii/scratch.py`), by `start_files` and by `divide_files`, between the
  literal pools' cuts. On a hand-split copy of a GameCube game with the Dolphin SDK as the kit, 120 files were found:
  99 the same as the hand copy's, 15 a few functions shorter at one end, none crossing a hand-split boundary, and 68 of
  its 182 library files missed (library builds the kit hasn't, short code). Still to do:
  - renaming a file decompdecomp already made whose first functions are one object (a GameCube and Wii rename
    through dtk);
  - library objects in `.init` (`__start.c`, `__mem.c`) and in modules (RELs: —);
  - other consoles' `library_file` (DS: the Nitro SDK's archives; PS2: the SCE libraries; —);
  - reaching an object's first functions when the game's library build differs from the user's (the pools'
    shared constants did not reach them on that game);
  - CodeWarrior's runtime C++ files: named `.cpp` by their mangled names, where the hand copy kept `.c`.

- **Processor observations under MIPS compile feedback and briefs.** A diff's rows say what differs, not why: a frame
  16 bytes bigger moves every saved register's slot and reads as ten stack rows. The MIPS reader
  (`arch/mips_observations.py`, `Arch.diff_observations`) adds a few lines: the frames' sizes, and when only the frame
  and its slots differ, all by one amount, that a local of that size is missing or extra; registers shifted along a
  chain or swapped; a delay slot filled with another instruction; branches that land elsewhere (only with as many
  instructions on both sides). Project mode reads objdiff's rows in the judge's terms first (registers with their
  dollar, "i" sorted into register and stack differences, branch destinations from the function's start). Advice
  only: the score and the verdict are the judge's. Run on the N64 demo in ROM and project mode.

- **Compiled objects are kept across searches and restarts.** The permuter compiles the same variant again (its
  rewrites undo each other, a new turn starts from the same base) and a room's host compiles every attempt its members
  send again: `compile_cache.py` keeps each object a function's compile built on disk in the data home, keyed by
  everything that decides it (the compiler's pinned manifest and the SHA-256 of every program it runs, the whole
  command line, the prelude, the shared header, the C, the extra header folders' files, the code that writes the
  compiler's input). Objects only, never a verdict: a cached one is linked and judged byte for byte like a fresh one.
  Entries are checksummed and written whole; a damaged one is a miss. Bounded by `DECOMP_OBJECT_CACHE_MB` (default
  512, 0 off), least recently used first. ROM mode on every console whose compiler is pinned; project mode below.

- **A Globals tab.** Data symbols (`D_800A4DFC` → `sDirectKey`) had no list: only functions did. A ROM project's
  Globals tab lists the game's variables, tables and strings from its symbols table, each beside the address
  name it started as, searchable by either name, its address or its value, filterable by named or not and
  sortable. Project mode says why its tab is empty ("Globals in project mode", under Next).

- **More N64 compilers (#198).** Nine pinned community builds beside KMC GCC and IDO 5.3 / 7.1: SN64 GCC 2.7.2
  builds 0001 and 0006 (the original programs, through wibo and a pinned PsyQ-to-ELF converter built on install) and
  the reconstructed 970404, the patched GCC 2.8.1 alone and paired with SN's ASN64 2.56, EGCS 2.91.66 and the original
  EGCS 1.1.2-4, GCC 4.4.0 and IDO 4.1 (in its own IRIX emulator). Six builds nobody may publish (SN64 2.8.1 and 2.7.2
  build 0004, IDO 5.2, 6.0 and 5.3 C++, MIPSpro 7.4.4) are kits: Setup takes your own folder, one card each
  (`kits/n64legacy.py`). Each is a compiler of the N64's like the others (flag search and the permuter go by its
  declared family, agents read the SN64 or GCC-variants guide). Checked on Windows through WSL 2: the free ones
  (GCC 2.8.1, both EGCSes, GCC 4.4.0, the reconstructed SN64) installed, compiled and linked; the proprietary packs
  and the six kits weren't run there (see "N64 compilers on every computer").

- **CodeWarrior's own libraries found in GameCube and Wii games.** Every GameCube and Wii game links CodeWarrior's
  runtime (`__save_gpr`, `__div2i`, the C++ runtime), MSL (its C library and fdlibm's math: `__pformatter`,
  `__two_exp`, `__ieee754_exp`) and most link MetroTRK, the debugger's kernel (`TRKDoWriteMemory`); none of it was in
  the catalog, so agents spent hours on functions no C of the game's makes (3 of 8 functions taken for matches in a
  GameCube game were MSL's and MetroTRK's). A console now has a catalog of its own (`Console.library_catalog`,
  `consoles/gc_wii/libraries.toml`): the names only a library has (from the public decomps' symbol lists, read as
  dtk writes a static function's too, `longlong2str_803B6218`), the names anyone may have (`memcpy`, `strlen`) taken
  only beside its own, fdlibm's high-word constants, and its version from its text ("MetroTRK for GAMECUBE v2.0").
  CodeWarrior links each library whole, so what's between two of its own is its too, as far as an entry's `reach`.
  All three are set aside: they're the compiler's code, never the game's. On a stripped GameCube game of 20,003
  functions: MetroTRK 2.0's 152, MSL's 103 and the runtime's 51, each one run with nothing of the game's inside.
  A dtk project's functions now have their address (the row's, from objdiff) for "between", and Find libraries reads
  a 20,000-function project's objects in 3 seconds instead of eight minutes (relocations found by bisection).

- **The judge reads switch jump tables.** objdiff compares a function's instructions, and the ones that load a jump
  table read the same whatever the table holds, so a switch whose case labels sent cases to the wrong bodies read
  100% (a GameCube function's cases 28 to 30 ran the code of 29, 25 and 26). A project's 100% now also compares
  each table's entries with the original's (forks/jumptables.py), in the per-function diff and in the progress
  report the sync reads; a function whose tables differ says which entries go where. ROM mode always compared
  them, as data the candidate defines. ELF objects only: see "Jump tables in COFF objects".

- **The rebuildable export links objects of mixed MIPS ABIs.** A game's period compilers tag their objects with
  the ABI and register width they used, and GNU ld refused to mix them, so the export's build stopped before
  comparing anything. A link that fails only for that is run again with `--no-warn-mismatch`; every other failure
  still stops it, and the image is still compared with the original byte for byte.

- **Machine drafts for labels m2c finds on a delay slot.** m2c refused a label right after a call's delay slot
  that a branch-likely also targets ("add a nop to the delay slot"), and 48 open functions of an N64 game had no
  draft. The nop it asks for is added and m2c runs again; a draft that failed before is tried once more, ROM and
  project mode alike.

- **MIPS functions splat left as data are found by the calls into them.** When a word in a stretch of text isn't
  an instruction, spimdisasm files the rest of the stretch as `.word`s, every function after the word with it. A
  call from compiled code into such a stretch now says where a function is; where it's plainly one compiled
  function (`Arch.called_code_extent`: one frame given back in each return's delay slot, every way out returning,
  nothing hand-written), its start and end become source-file boundaries and splat splits again (up to 3 times,
  undone if a function found before moves). Explicit data, switch pieces and addresses overlays share are left
  alone. N64, PS1, PS2 and PSP imports alike (rabbitizer's plain MIPS reading: R5900 or Allegrex-only words stop
  it).

- **N64 code a boot stub maps through the TLB is found.** splat filed such a stub and all the compiled code after
  it as one main segment at the boot address, where the code's calls land on nothing: hundreds of functions became
  one, set aside for the stub's COP0 instructions. The code after a stub that writes the TLB and returns becomes a
  segment of its own at the address its calls agree on, when one address made by known code clearly wins; any
  other layout stays as splat made it. A project imported before gets it by a reimport.

- **N64 code found later keeps its long last function whole.** A code segment found outside the main one ended at
  its last return rounded up to 16 bytes; when the search stopped inside a long function, that rounding kept its
  first instructions and its body went to a bin no one saw. The segment is completed to that function's return
  (valid instructions, branches inside, a return popping its frame), and segments found end to end no longer get a
  bin at the same offset. An unchanged function keeps everything said about it through a reimport (why it's set
  aside, its naming), not only its status. A function alone between two code segments (too short a stretch for
  the search to place) becomes a segment of its own when known code calls it at one mapping and the gap is exactly
  that function, from its frame to the return giving it back.

- **A masked `%lo` is read as the relocation it is.** spimdisasm writes the low half of an address 64 KB or more
  past its symbol as `%lo(sym + (0x12340 & 0xFFFF))`, which the ROM target didn't read: the diff showed it as a
  number against the candidate's relocation (a copied 251-instruction function scored 62 for 2 wrong words). It's
  read when a `%hi` before it names the full address and its own bits agree; a target imported before shows the
  pair completed in its diff only.

- **A helper in a section of its own is relocated before it's compared.** The ROM judge compares a region the
  candidate defines with the ROM's bytes, but applied only the pointers in it: a helper the compiler kept in a
  section of its own (C++'s inline functions in `.gnu.linkonce.t.*`, a function with `-ffunction-sections`)
  compared its `jal`, `%hi`/`%lo` and `$gp`-relative fields as the assembler's unrelocated zeros, and a function
  right in every byte that matters stayed one half-word short. Every relocation is applied now, what the helper
  loads or calls is placed where the ROM's words point and compared there (as wide as its widest load).

- **A jump table with no symbol of its own is placed at the ROM's table.** A switch's table at the end of an N64
  overlay has no name, so spimdisasm wrote its `lui`/`lw` as plain numbers and every candidate bringing its own
  table was refused ("refers to .rodata+0x0 where the ROM's code has no address"). The judge reads the address
  from the ROM's two words, only where the candidate has that pair, and still compares the table's bytes there.

- **MIPS targets of only NOPs stay out of the agents' queue.** splat can name a zero-filled stretch as a function;
  such a target is now set aside at import (and by an unchanged reimport while it's still open), in Check again
  with its own reason instead of "runs on into the next function", and in a project's MIPS objects, whose console's
  ABI isn't known (`Arch.padding_reason`). Its bytes and symbol stay for the rebuild; a claim on it is released, and
  one the user gave back to the agents stays theirs.

- **N64 games find their libultra without the user's SDK.** Find libraries compared a game only with the SDK
  archives the user set up, so without an N64 SDK a racing game had 2 of its 152 libultra functions found. The N64
  now ships fingerprints (the twins pass's: masked code and relocation layout, a SHA-1; sizes and names, no code)
  of libultra 2.0I-2.0L as decompals/ultralib rebuilds it from public source, and of n_audio 2.0J-2.0L from the
  SDK's own archives, less what the ultralib table names (`Console.library_prints`, `consoles/n64/signatures.py`
  writes them). What matches is set aside as library code and named as the library names it; a fingerprint two
  functions share is set aside unnamed.

- **The ROM judge reads data past the code.** A ROM project's code segments stop where the next one starts, so a
  candidate's own data after the last of them (jump tables, strings, constants) read as no bytes and its check was
  skipped as for BSS: a racing game's 19 switches matched with wrong case labels. The judge now reads it through
  the image its code segment loads (splat's config: from the segment's start to its BSS), still nothing in BSS;
  and a table GCC reads through an index (`lw $at, %lo(jtbl)($at)`) counts every entry, not the one word loaded.

- **Browse compiler profiles.** Group applied ranges by compiler and arguments, compiler family, or address;
  sort by range count, verification status, compiler name, or address. Expand profiles and the default settings to see function links,
  argument lists and verification details. ROM profiles can be compared with the default, tested as a replacement,
  or tried against saved unmatched C; changing settings rechecks affected matches before publishing.

- **Agents & models controls.** Collapsible sections show installed agent apps, prompt templates, optional tool
  visibility and recorded usage, manual project-scoped MCP connections, and saved API endpoints. Global and
  per-helper prompt and tool choices take effect on new sessions; disabled tool calls are rejected immediately.
- **Portable Windows app.** A release ZIP bundles a relocatable `decompdecomp.exe`, Python and app dependencies. It needs the Microsoft window prerequisites already installed. CI extracts the ZIP to a different path and checks the EXE, server import and isolated startup/Stop.

- **64-bit Windows games (x64).** A 64-bit program (PE32+) imports like a 32-bit one and builds with Visual C++
  2017's 64-bit compiler, the packs' only one: a game built with 2015, 2019 and newer, or 2005 to 2013's 64-bit
  compilers builds with it, and the import says how near that is; a build the pack doesn't have exactly reaches
  your own x64 Visual C++ copy (kits/visualcpp.py) when you've added one, as a 32-bit game reaches your x86 copy. Its
  functions come from the program, not
  Ghidra's guesses: the exception directory (`.pdata`) has the start and end of every function that uses the stack
  (a function's chained parts joined to it, its jump tables in it), and the leaf functions between them are read
  from the code, one after another (on the 64-bit demo Ghidra finds 7 of 18 functions; a test compares the two).
  The funclets of C++ exception handling are set aside exactly, as the functions' own exception data (FuncInfo, or
  `__try`'s scope table) names them. Its relocations are x64's: rip-relative (REL32 to REL32_5), image-relative
  (ADDR32NB: a switch's tables and some arrays, read through `__ImageBase`) and 64-bit addresses; the project's
  objects are AMD64 (functions.json's `"machine": "x64"`), its names undecorated and 9 digits or more
  (`func_140001000`), its rebuild check reads PE32+ and moves a DLL by DIR64 relocations. RTTI is read the 64-bit way
  (RVAs, 8-byte vtable slots) and the struct and class reader follows x64's calling convention (rcx is `this`,
  rdx, r8, r9 the next arguments). Demo Quest built by 2017's 64-bit compiler (`build.py 14.16-x64`) imports with
  every function at its exact extent, all of it matches from its C, and it rebuilds byte for byte; a small real
  64-bit C++ program (exceptions, /GS, /MD, virtual classes) imports with its funclets and import thunks set aside,
  its classes named by RTTI, and its functions match from their C++. The drop zone takes a 64-bit .exe and
  offers its pack.

- **The project's owner chooses which functions helpers take first (#205).** Beside the instructions, a project's
  Agents tab picks Default (the helper's own choice), Smallest first, Largest first, Closest to matching first (the
  near misses), or Not yet tried first (a first pass over every function nobody compiled, then the smallest). The
  server applies it to claims without a function, so a helper's own `strategy` can't override it; a function asked
  for by name still comes, and the release, waiting and model-routing rules stay ahead of it. ROM and project mode
  alike, rooms through their host, and saves and progress folders keep the choice.

- **Named Claude accounts (#45).** Add accounts under Claude Code → Additional accounts in Agents & models, sign in with a separate configuration
  directory, and choose the account when starting helpers. Restarts retain the assignment. Finished sessions keep
  their account identity and recorded usage across projects, including after a helper or account is removed.
  Remaining subscription allowance and automatic account switching are separate work.
- **Libraries a game has built in, found and set aside.** A 1999 PC game's last open functions were RSA's MD5, which
  agents worked on for days: the PC import only knew Visual C++'s runtime. `libid/` finds what a game has built in,
  on every console and in both kinds of project: the program's text says which library and version (zlib's
  "inflate 1.1.3 Copyright"), an algorithm's constants say which functions (MD5's 0xd76aa478..., on MIPS and
  PowerPC as their two halves), and the functions between and beside those are the same library's. The user's own
  signature files are read too, in their signatures folder (`~/Decomp/.decomp/extra_data/signatures`): our format
  (`.json`, a function's bytes with its relocations left out), IDA's FLIRT (`.pat`, `.sig`, read as rizin does) and
  catalog entries (`.toml`); Ghidra's Function ID databases (`.fidb`) are handed to Ghidra's own analysis.
  Agents say what they recognise with `report_library` (two agents: set aside). The project page's "Libraries in
  this game" lists each library with what said so (the libraries it loads from their own files too: a PC game's
  DLLs, a Linux game's .so, `Console.linked_libraries`, with the header inline code compiled into the game, glut.h's
  exit wrappers, taken as theirs), its functions, the header folders of those in `libs/` for every compile (a
  PC project's build too: `config/<version>/library_includes.txt`, `Console.set_library_includes`), where its source is (Get its source fetches
  zlib's, Lua's, libjpeg's, bzip2's into `libs/`), and the copyright notices and source folders the game's text
  names and the library files it loads that the catalog doesn't know, to look up. It runs on Check again, so every project gets it after the
  update. On the user's games: RSA's MD5 set aside on three PC games (4, 4 and 2 functions); zlib 1.1.3, libpng,
  libjpeg 6b and FMOD named on two; zlib 1.2.3, libpng 1.2.40, Lua 5.1.4, libtheora 1.1, libvorbis 1.3.1, TinyXML,
  SDL_mixer and Scaleform on a 2008 Linux program.

- **Visual C++ 4.0, 4.1 and 4.2, and a file's compiler and flags in one try.** A 6.0 game's RSA MD5 was built
  `/Od` by Visual C++ 4.x, which no pack had: agents got it to 45-70% for days. The `msvc4` pack (archaic-msvc's
  msvc400, msvc410, msvc420, cl 10.00.5270, 10.10.6038, 10.20.6166) builds it; with 4.2 and `/Od` the agents' C
  went to 98%, 82% and 81% as it was. A game its linker's version names 4.x builds with its own now, 2.x's stand-in
  is 4.0. `try_compiler` takes flags with the compiler where each file has flags of its own (PC: neither the
  compiler alone nor `/Od` alone matched), and `search_flags` tries `/Od`. The Rich header doesn't rule out a
  Visual C++ before 6.0 where it counts "unmarked objects" (what those compilers built: they stamped nothing).
  Left: Visual C++ 2.0-2.2 (archaic-msvc has them too).
- **A function a matched one calls can lose what follows its end.** report_boundary refused any cut of such a
  function; a call to its start holds after the cut, so only a reference past it refuses one now (a 5-byte jmp
  thunk kept 11 nops and an empty function's `ret`).
- **wine without its 32-bit part says so.** Ubuntu's wine without `wine32:i386` makes a prefix whose syswow64 is
  empty: every 32-bit program, Visual C++'s linker among them, failed to load its ntdll. Preparing wine now says
  what to install, and the LTCG tests skip there.
- **Nintendo's libraries in a DS game, found by your own copies.** Every DS and DSi game links Nintendo's libraries
  prebuilt (NitroSDK and TwlSDK, NitroSystem and TwlSystem, NitroWiFi, DWC, CodeWarrior's runtime), and an import
  put all of them in the queue as `func_02xxxxxx`. Setup takes the user's own copies (the `nitro` kit: any folder
  holding their ARM9 `.a` libraries, several copies and versions at once), and the import matches each library
  function against the game where ds-decomp found a function, relocated fields aside, and names it (OS_Init) and sets
  it aside (consoles/nds/sdklib.py, on xbox/xdklib.py's matcher). A function a few bytes long counts beside library
  code; one whose code several library functions share keeps its `func_` name, its reason naming them all. Laid out
  as a game, NitroSDK 4.2's 814 ARM9 functions were all found, also against every SDK version together (16,611
  libraries, 122,005 distinct functions: read once in 10 minutes, then 3 seconds from the cache; matched in 5,
  looked up by the game's function starts), 633 named outright and 181 short ones whose code other library functions
  share kept as `func_`; a function needs 16 bytes no relocation fills to count on its own, as a getter's few fit
  the game's own getters too; the DS demo imported with its zlib as a stand-in
  library set all 31 of its functions aside (get_crc_table and zlibVersion, the same code, by their `func_` names) and
  still rebuilt byte for byte. Left: projects imported before get
  nothing yet (renaming a function other C calls by name needs its callers renamed too), and the ARM7's program
  isn't decompiled. The XDK's matcher had the same fault the DS one first had: a small function's neighbour that
  was library code didn't count unless it was small and unfound too, so few were found; fixed for both.
- **DS copies with an encrypted secure area.** ds-decomp opens one only with the DS's ARM7 BIOS: the user's own dump
  is a kit (`nds-bios`), given to dsd's extract and rom build, so the rebuild encrypts again and is the copy byte for
  byte.
- **Games built with Visual C++ 2017 (and 2015, 2019 and newer, with it).** The import's block for 2017 and newer is
  gone: 2017's Rich builds lead to the pack's `14.16` (build 27027 is its very own; another 2017 update's builds with
  it, said as the closest). A game of a version the packs don't have builds with the nearest by year, and the import
  says so: 2015's with 2017's (the same toolset's next version), 2019 and newer with 2017's, with a line that their
  compilers' own code can't match until they come, 2012-2013 with 2010 SP1 as before. A 32-bit game never builds
  with or is offered the 64-bit compiler (a compiler's target): not in the import's list of compilers, which refuses one for
  another processor, nor in Settings, try_compiler "all", suggest or the agents' project info. The drop zone offers the
  pack the import will ask for from the server's table, so a new pack needs nothing in its script. Demo Quest built by
  2017 and linked by its own linker under wine (`projects/demo-pc/build.py 14.16`) imports with every function,
  rebuilds byte for byte, and all of it matches from its C but the hand-written `_ftol` (split where `game.c` starts: 2017
  inlines a file's functions into each other). What 2017 showed, fixed for every game: code before the first function
  Ghidra found (a function inlined everywhere, first in `.text`) is a function too; a `catch (...) {}` block (only
  `mov eax, <where to go on>; ret`) is joined to its function; from 2015 on, the int3 after a call that never returns is
  the function's own; 2017's exception handlers that check the function's /GS cookie first are set aside as stubs; a game
  that imports its C runtime from DLLs (vcruntime140, the Universal CRT) builds with /MD, so the runtime's calls go
  through its imports; and a split moves a PC program's functions with their rows (they were added anew, their names
  ending in `'`). A project made before gets the handlers and the catch blocks at its next start (analysis step 7); the
  leading function and the int3 are read from Ghidra's list, so they reach it by Reimport. Which packs run through wine
  is each pack's own (toolchains.toml's `wine`, given to the build as `$DECOMPNET_WINE_PACKS` beside wine itself), not a
  version number, so a 2012-2013 pack can run under either. Visual Studio 2017's release defaults (/GS, /Gy, SSE2,
  thread-safe statics) are what the project's flags give 2017's compiler (a test checks each).

- **Your own compiler on every ROM console.** N64, PS1, PS2, PSP and GBA games can be built with your own copy of
  a compiler they use, a build no pack has (an EE-GCC, a CodeWarrior PS2, an SNC, a PSP GCC, a KMC GCC, an IDO, an
  agbcc): Setup, Compilers & tools, "Your own PS2 compiler" (one per console, in its group), given the folder it's
  in, laid out as the pack's is (`kits/owncompiler.py`). It runs exactly as the pack does (the pack's command, wibo,
  the PS1's maspsx and assembler) from your folder, which is never copied; its compiler id starts with the pack's, so
  each console’s flags treat it as that compiler. Checked on the N64, PS1, PS2 and GBA demos (a copy of each one's
  pack imported, matched and refused wrong C) and, per pack, byte for byte against the pack's own object
  (`tests/test_kits.py`); PSP's packs weren't on the machine it was checked on. GameCube, Wii and DS: see "Your
  own compiler for GameCube, Wii and DS".
- **Helpers' full transcripts.** A helper's card (What it said and did → Full transcript) shows each session it ran,
  kept: its prompt, its words and thinking, every tool call with its arguments and what the tool answered. Two weeks
  and 300,000 entries at most, each cut at 20,000 characters, with keys and tokens taken out.
- **Compare compilers on one function.** The function panel builds its best C with each compiler and flag variant
  (a PC file: every Visual C++ with /Oy-, /O1, /Ob1, /GS) and ranks them; nothing changes unless one matches, and then
  only as try_compiler keeps one.
- **Each helper's work selection.** On its card: the order it takes functions in (now with least tried), functions
  below a match percentage only, at most so many compiles of one function, its own move-on number. Kept by the queue
  and the judge; a helper whose selection has nothing left pauses and says so.
- **The permuter tries a PC near miss's file flags** (search_flags) after its turn, once per best attempt, and its
  limits (biggest function, seconds per turn, turns per function) are settings.
- **Anthropic's API for the API helper.** An Anthropic endpoint (Agents & models) runs Claude models through the
  built-in agent loop on an API key's credits, apart from a Claude Code subscription's helpers: the Messages API
  through the anthropic SDK, its thinking sent back as it came (asked to be dropped, not refused, once a fold changes
  the history), the request cached to its end each step, and its spend priced so the budget stops it.
- **Fixes seen in another fork (RetroReversing's).** The agents page counts every helper (it stopped at 24); a
  project build that hangs stops at its timeout with the compiler under it; helpers resume in the background with
  each project prepared once, outside the manager's lock; a fast sign-in failure is read in full, `invalid_grant` is a
  failed sign-in, and sessions a restart cut short end as interrupted.
- **Answering a suggestion ends its range check.** A dismissed suggestion's check went on sending agents to try its
  compiler on the next function in line (a 2003 PC game's, Visual C++ 6.0 on a 1,096-instruction function): applying
  or dismissing it now stops the check and takes its task out of the line, and checks of suggestions answered before
  end at their next recheck (ROM and PC/DS alike).

- **A file's compiler can be taken back whatever it costs.** Removing a PC or DS file's compiler in Settings was
  refused when a match needed it, with no way past: Settings now says which matches it costs and, if the user goes
  on, switches anyway and reopens them (an agent had put a 2003 game's file on Visual C++ 8.0 for one line 7.0
  couldn't read).

- **A catch block's rethrow Ghidra cut off is joined to its function.** A 2003 game's STL node allocators
  (list<T>::_Buynode) were each cut at the operator delete of their catch(...); the rest takes that call's argument
  off the stack, which no function starts by doing (arch/x86.piece), and analysis 19 joins them: 14 on that game.

- **Visual C++ 2017 for Windows PC, through wine.** The `msvc2015` pack (proprietary, installed after the user
  accepts it, 220 MB): Visual C++ 2017's last toolset (14.16, cl 19.16.27027.1) and the Windows 10 SDK it was used
  with (10.0.17763), from ojdkbuild's copies of the Build Tools, pinned by sha256. The SDK's headers are a toolchain
  of their own (`winsdk-10.0.17763`) that the pack names, so a later pack that uses the same SDK shares one copy
  (each version's folder says where it is: `includes.txt`). An install made from a toolchain's earlier entry (other
  archives, or its files laid out another way) counts as not installed, and Compilers & tools offers to install
  it again from the archives already downloaded; installs made before installs recorded their entry are judged by
  the archives they record. Two compilers, chosen per file in Settings or tried by try_compiler: `MSVC/14.16` (32-bit)
  and `MSVC/14.16-x64` (64-bit, the 32-bit host's program database DLLs beside it, so it runs by itself). wibo can't
  run them (under a patched wibo a hello world exited 99 and `#include <windows.h>` failed without a word), so on
  Linux and macOS they run through wine, which the user installs; the pack says how before downloading (`wine.py`).
  The app keeps its own prefix beside its toolchains and a wine server for it between compiles (0.2 s a compile instead
  of 2.7 s; it leaves ten minutes after the last one, or when the app quits). A build finds wine when a 2017 file builds
  (the app's build steps say where: `Console.build_env`), so a project configured before wine or the pack was
  installed builds one as soon as they are, and no older configure.py is given an argument it doesn't know. The build
  passes every path as `Z:\...`, and wine's output goes through a file: the services the first wine program starts
  outlive it and, given the build's pipe, held the build open for as long as the server ran. The older packs stay on wibo.
- **Runtime functions Ghidra cut in two are found whole.** A 2003 game's sin and cos were cut after their first call
  (where _CIsin calls in), and neither piece is a library function: a function with the one after it is matched too
  (analysis 18), and agents no longer get the 9-byte heads.

- **opencode helpers wait for OpenCode Go's limit as long as it lasts.** Its error says no time, so helpers waited
  15, 30, then 60 minutes; its background service says when each meter (5-hour, weekly, monthly) resets, and the
  helper carries on then (Agent.limit_resets_at). Times in the GUI read as the user's clock does (7:49 PM).

- **PC projects build for the C runtime the game links.** The import reads it from the program's imports (msvcr*.dll:
  /MD; TlsAlloc or FlsAlloc: LIBCMT, /MT) into CL_FLAGS, and analysis 17 does it for existing projects. A 2003 game
  linked LIBCMT, and its STL code (errno through _errno(), the _Lockit locks) never compiled the same without /MT:
  with it, autopilot's STL pass matched 81 more functions. The stream facets' code (num_get's do_get) matches only as
  a game's use makes it, so the probes use the facet instead of `template class`, which autopilot takes out; identical
  instances (do_get for long and unsigned long) each get a name of their own.

- **Autopilot finds the STL's code in PC games.** Between twins and drafts, common containers' explicit
  instantiations (map, set, list, vector, deque, string over int, std::string, pointers) are compiled with the game's
  compiler and each file's flags (consoles/pc/stl.py), and each open function that is one of their instances gets the
  instantiation in its file and its compiled name (name_instance's checks, a file put back when they fail): on a
  copy of a 2003 game 120 functions matched in one pass, in 38 files, the rebuild identical throughout.
- **The STL's code in a PC game matches as compiled (name_instance).** A std::map's erase in a 2003 game was the
  instance <map> compiles, 91 of 91 instructions, but agents could only rebuild the red-black tree by hand (22%):
  the compiler's name for it (?erase@?$_Tree@...) didn't pair with the game's. An agent makes the file compile the
  instance and calls name_instance: the compiled function, and each instance it calls the game has, take their
  names, and tools/names.py pairs a name given whole. At least 136 of that game's functions are such instances.
- **The runtime's helpers are only its own.** On a 2003 PC game the rule taking what only the runtime refers to took
  WinMain (only WinMainCRTStartup calls it) and the game's code from it, and Function ID's matches of the game's
  own initializer stubs (`$E1`) did the same: 1,244 functions set aside, 322 of them the game's. A helper is beside
  the runtime's code now and never what its startup calls, and Function ID's matches under 16 bytes don't count;
  step 16 gives the rest back. An import also says the analysis it did (it said 6, so the app was to redo 7-15).
- **The runtime libraries' own code finds a PC game's runtime.** Every function of the libraries a game's Visual C++
  has (its pack's Lib folder; for 6.0-7.1, which ship none, the user's copy there) matched byte for byte
  (consoles/pc/runtime.py), with Function ID, in analysis step 15: on a 2002 game 167 found against Function ID's 112
  (rand, fopen, sprintf and the C++ library's exception classes among the 66 it missed), 199 of 250 set aside with
  their helpers; on a 2007 game 608 against 558. A function nothing refers to after library code is taken only when
  it's a piece (a table, a tail): puyo.31's rule took a 2007 game's virtual methods with them.
- **Visual C++'s runtime library in PC games is set aside as library code.** Ghidra's Function ID knows it; the
  import threw its names away, and agents spent sessions on it as the game's: on a 2002 game 178 of 250 functions
  (125 matched), on a 2007 game 957 (395 still open). Those it knows, and what only they refer to, go in the project's
  set_aside.json at import and in analysis step 14 (Ghidra runs once more), off the agents' queue and the progress.
- **Export downloads as a .zip.** The app may run on a server reached by browser, where Open folder can't help:
  Export's panel has Download .zip, the source tree (a fork's own, uncommitted work too; a ROM project's export)
  with only what its .gitignore keeps, never the game or what's made from it.
- **Callers of static PC functions are told so; build failures show their errors.** A function calling a helper of
  its file that takes an argument in a register gets a brief line saying to write that helper `static` (a 2002
  game's _setargv, _output, raise and C++ catch code: agents had said link-time code and given up), and edx read
  without ecx counts as such an argument. A build that fails shows its error lines, not the next files' warnings.
- **PC functions Ghidra took for one are cut apart.** Functions only a table of pointers reaches (atexit entries,
  destructors) were one function to Ghidra, and agents voted each cut: seven in one on a 2002 game. After a `ret`
  nothing before it jumps past and padding to 16 bytes, code is a function of its own (analysis step 12, and
  import); on a copy the first of the seven matched at once. 29 such functions on three PC games.
- **A PC function taking an argument in a register may be a static one.** Visual C++ 7.0 on passes a static
  function's arguments in registers of its choosing, link-time code generation or not: a 2002 game's signal lookup,
  set aside as link-time code, matched written `static` with its caller. A function whose callers are all in its own
  source file is told so (196 of a 2007 game's 970), not claimed last. And `split_file` takes a bare new name.
- **Join and boundary proposals add up.** Every sync (after every match) rebuilt a function's details without the
  agents' join and end proposals: on a small PC game three agents of three models proposed the same join, a match
  between each, and it was never tried. They're kept now, and the ones lost before count from the project's feed.
- **/GS on PC games built with Visual C++ 7.0 and 7.1.** Functions making the buffer security cookie can't match
  without it, and agents could only suggest a compiler: the flag search (`search_flags`) tries /GS now, and files
  with no matched code get it from analysis step 11. On a copy of a 2002 game the search matched two at once,
  dividing a file where its matched code needed it without.
- **The int3 after a PC function's last call is its own.** Visual C++ (7.0 and 8.0) ends a function whose last
  instruction is a call that doesn't return with an int3, which the import took for the linker's padding: the function
  was a byte short of what its C compiles to. On three PC games 78 such functions were open and none matched; on a
  small one, four of its eight matched with the C agents had already written once analysis step 10 gave them the byte.
- **A model doesn't get the same function back after giving it back three times.** Ordering released functions last
  wasn't enough once nothing else was left: on a small PC game four helpers of one model gave most of its 114 open
  functions back 10-11 times in two hours. A function a model gave back three times (since the shared header or the
  compiler last changed) is left to other models; a helper whose model gave back all of them waits instead of
  starting sessions that find nothing (counting what other agents hold, too).
- **PC functions with a link-time-generated convention come last.** A game built with /GL /LTCG passes arguments in
  eax, esi, edi or ebx to functions whose callers the linker all saw, which no C declaration of one file does: a third
  of a 2007 PC game's open functions, each of which cost three agents a session before it was set aside. They're
  found by their code (arch/x86.register_args: of a 2008 game's 1,309, agents had set aside 1,251 and matched 2),
  claimed after every other function, and their briefs say why.
- **A kept compiler or flags never commits another file's try.** try_compiler and search_flags write a candidate
  into the shared map while they build; a kept choice committed the whole map, and with it whatever another try had
  in it then, or what one the app was stopped in the middle of had left (a 2007 PC game's file stayed "built with
  Visual C++ 2010"). A kept choice commits only its own entry, and at start what no commit has in a project's config
  is put back.
- **A split of a PC game's .exe source file keeps its functions' rows.** The sync took each folderless source file
  for a program of its own, so a split left every moved function's row behind as "gone", with its attempts and
  notes, beside a new row named past it (_func_0043AC30'). A split moves the row now, and the next sync merges what
  earlier splits left (4 rows of a 2007 PC game, 13 of a 2008 one).
- **PC functions Ghidra didn't know the stack arguments of are named by their `ret`.** Ghidra says 2147483647 when
  it doesn't know, and the import took it for the count: a 2007 PC game had 94 functions named like
  @func_00401180@2147483651. The import reads the function's `ret N` instead, and projects made before get their
  unmatched ones renamed, history kept (analysis 9).
- **A switch's jump table Ghidra made a function of is the switch's.** Agents of two models said a PC game's 23-byte
  "function" was pointers, not code: its switch's table, cut a byte short. It's joined to the function before it,
  every entry relocated, so neither is left that no C makes (analysis 8 on projects made before).
- **API requests a server drops are sent again.** DeepSeek closed about 1 request in 100 without an answer, or
  partway through one, or stayed silent past the timeout; each ended the helper's session and its functions' work.
  The same request goes again after 5, 15 and 30 seconds.
- **ZCode helpers.** Z.ai's agent CLI (zcode-app-cli) runs GLM models through a Z.ai sign-in, its free Start Plan
  too: each session is `zcode -p <prompt>`, as it reads no prompt on stdin, with a settings file of its own that names
  only decompdecomp's MCP server and its own tools taken out of the request; the launcher lists its sign-in's models
  with the efforts each takes.
- **An API endpoint offers the efforts its model takes.** The launcher listed all six of OpenAI's words for every
  endpoint; DeepSeek takes only low, high and max (its /models says so) and accepts the rest without a word. Each
  endpoint's levels are read from its provider's /models when it's saved and at start.
- **Visual C++ 2005's exception stubs set aside.** Under /GS each handler checks the frame's cookie before jumping to
  __CxxFrameHandler3, a shape the stub finder didn't know: with no handler found, a 2007 PC game's 2,860 unwind
  funclets and handlers were open for agents, who can't write C that makes them. Projects get them set aside at start
  (analysis 7).
- **V.Flash literal pools of numbers read as data.** Only pool words holding addresses were marked `$d`, so a
  pool of plain numbers (0x8ec, 0xfffd) showed in objdiff as instructions, an illegal one among them; now every word
  a `ldr rd, [pc, #n]` reads is data, in the game's objects and the compiled ones alike (`names.pool_words`; projects'
  tools refresh when the app starts, a game's 3,118 matches all held).
- **`search_flags` for V.Flash agents, and flags a function comes far closer with.** The table said V.Flash had
  `search_flags`, but its agents never got the tool (only PC listed it in `own_tools`): an agent that saw a file was
  -O0 code built at -O3 could only say so in a note. And a variant was kept only when the C matched with it; now one
  the function's C comes three times closer with, breaking no match, is kept too (its C scored 282 at -O0, 4064 at
  -O3), and the flag survey keeps flags a file's open functions come clearly closer with.
- **The flag survey, and `split_file` on V.Flash.** Agents on a V.Flash game left hundreds of notes about register
  allocation ("tried register asm, c & 0xff, u32...") on functions the permuter had already had its turns on: one
  source file held two of the game's, the first built with -O3, the second with -O1, and `search_flags` refused -O1
  because it broke the first half's matches. Now `search_flags` divides such a file around the function
  (`ForkEngine._divide_apart`, `split_file`'s checks) and tries again on its part, and the flag survey
  (`app/flagsurvey.py`, `ForkEngine.survey_file`) does the same for every file of a project whose files have flags of
  their own, in the background, with no agent's C needed: on that game, the file's four functions matched at -O1 as
  they were, in under a minute. V.Flash projects divide source files in functions.json (`scratch.split_unit`).
- **A file's set-aside functions are written into it as assembly.** A file whose only unmatched functions were set
  aside (hand-written assembly, code no compiler makes, the agents' "no C makes this") could never link: the game
  built from it would lack them. A hand-cleaned copy of a GameCube game linked 38 such files by writing those
  functions as CodeWarrior's asm functions. decompdecomp now writes them itself (`ForkEngine.write_set_aside`, in the
  link chain; the console's `asm_function`, `consoles/gc_wii/asmfn.py`) from dtk's assembly. It declares what they
  use, writes the special registers and condition bits CodeWarrior's assembler names otherwise as numbers, and writes
  a word it encodes otherwise as `opword`. Each function is compared with the original's word for word and
  relocation for relocation (`identity.function_differences`). The file is kept only if every one of its functions
  is 100%. The functions stay set aside, out of the agents' way, and the file's data becomes a data job. On that
  game's assembly, 4,674 of 4,710 functions compiled to the original's words on the first try. The other 36 use
  MWCC's `@stringBase` constants or `$` statics, names C can't spell, and their files are left as they were. Tested
  on the demo's runtime file (`tests/test_gc.py`, `tests/test_asmfn.py`).
- **A file built from two compilers is divided between them.** One source file of a GameCube game held code of two
  CodeWarrior versions; a function matched with the other one only while its file's matched functions broke, and
  `try_compiler` refused it, telling the agent to split the file by hand. Now `try_compiler` divides the file around
  the function itself (`ForkEngine._divide_apart`, as `search_flags` does for flags): after the last matched
  function it breaks before it, and at the first after it. Each cut goes through `split_file`'s checks (the game
  still builds byte for byte, every match holds), and a cut the literal pools forbid moves toward the function. Then
  the compiler is tried again on the function's part, on every console whose files have their own compiler (GameCube,
  Wii, DS, PC). The judge's compiler survey (`app/filecompilers.py`) does the same in the background when it finds
  such a function, with no agent's help. Tested in `tests/test_divide_apart.py` and `tests/test_pc.py`.
- **Data Ghidra took for ARM code is set aside.** No compiler starts a function with a conditional instruction (the
  flags are its caller's): on a V.Flash game 40 open "functions" did, all tables of numbers, each given up by agents
  in turn (`arch/arm.py`, `asm_reason`).

- **PSP.** A UMD image (read in place, also as a CSO) or the game's program, with its title and product code from
  PARAM.SFO. A PRX is placed at 0x08804000 the way the PSP loads it, then split by splat like any MIPS program; its
  import stubs are set aside and get the system functions' names (`sceIoOpen`) from the open-source PSP SDK's NID
  list, 2,491 functions in 91 libraries (on a PSP game with debug symbols it names 268 of its 274 stubs, all as the
  game's own symbols do; a NID it doesn't know keeps `<library>_<NID>`). The disc's other PRX modules come with it,
  each a segment laid out after the main program (that game: 28 modules, 9,508 more functions to decompile, 36,002
  more stubs set aside), their functions matching with CodeWarrior 3.0.1 too. The game's own debug symbols come with
  it: the symbol table and CodeWarrior's DWARF 1 (source files, prototypes, types, also for CodeWarrior PS2 games). Diffs
  read the Allegrex’s VFPU and its own instructions through rabbitizer. Compilers: CodeWarrior for PSP 3.0.1 (11 builds), the
  PSP SDK’s GCC 3.3.3 (1.3.1 and 1.7.1) and SN's pspsnc (known by its code, which moves registers with `or`: the demo built
  with it imports, matches at -O2 -G8 and rebuilds byte for byte). On a PSP game with debug symbols: 2,465 functions,
  2,458 named, CodeWarrior 3.0.1 matching its functions byte for byte. Every row of the table was then tried on the PSP
  demo and that game: autopilot matched 251 of the game's 1,968 open functions from drafts and twins 19 more, and its
  export with those 270 in C rebuilds byte for byte, from a fresh clone too. What that turned up is fixed for every
  console: the permuter now reads autopilot's drafts, get_class reads GCC 3's and SNC's vtables, SNC's C++ names
  match, a save keeps what was set aside, the export keeps switch cases in their function and links branches into
  other functions. Small data is read from each program's code, not its gp value (every module's info has one): that
  game keeps none, and the compiler test's drafts of 60 of its functions match 23 with it off against 12. Its export
  with all 28 modules (47,975 functions, 491 in C) rebuilds byte for byte in two minutes, from a fresh clone in four:
  the assembly between C functions is assembled a run at a time (1,216 objects; one per function kept ld busy for
  over 40 minutes), and 8-byte data as words (GNU as moved a module's doubles).
- **Autopilot on Windows PC.** Autopilot didn't run on PC: its free matches come from drafts that compile, and
  Ghidra's didn't (undefined4, in_ECX, a method's `this` dropped). Now it tries, for each function, exact drafts of the
  tiny shapes Visual C++ makes from a line or two of C, read straight from the code (getters, setters, constants, a
  global object's constructor call, thunks, vtable stores, float static initializers: `consoles/pc/drafts.py`), then
  Ghidra's draft made into C++ that compiles in the project (ghidra.h for its types, `this` for a method, callees
  declared by their calling convention). Each is judged like an agent's attempt. On a Visual C++ 6.0 game of 7,090
  functions, 670 have an exact draft and 524 matched for free (517 exact, 7 from Ghidra's drafts). The same drafts
  are made in the background (`app/drafts.py`, a source file at a time), follow the project's headers (a class that
  declares the function, a global's type), and `redraft` remakes one with an agent's declarations.
- **Windows PC: the frame pointer, per source file.** About half of a Visual C++ 2010 game's functions keep an ebp
  frame (/Oy-), which no C matched under the project's /O2. The import reads each source file's functions and builds
  the files that keep frames with /Oy- (`config/<version>/file_flags.json`, `scratch.frame_flags`); projects made
  before get it when the app starts, but for files with matched code. `search_flags` tries a file's flags (every
  Visual C++ flag that changes code, by version and target: `consoles/pc/clflags.py`; one choice changed at a time
  within a time budget, or the ones an agent names) and keeps what matches, as `try_compiler` keeps a compiler.
- **Windows PC games bring their own DLLs.** Only the .exe was read, but many games keep much of their code in
  DLLs of their own (#12: a 2010 racing game's .exe is small; an engine and its game logic are two DLLs). Given by
  path, a game's folder or its .exe brings the DLLs beside it (two folders down, not in a launcher's or tool's own folder):
  each is a program of the project, its source files in `src/auto/<its name>/`, its functions named from its export
  table (functions.json's "names"), built with the Visual C++ its own Rich header names (the compiler per source file),
  its calls into other programs through its import table. DLLs are relocatable and many prefer 0x10000000: the first
  keeps its address, a later one that would overlap is moved by its base relocations, as Windows moves it (`delink.py`
  does the same at build time), so `func_/D_<address>` stay names no two programs share. `ninja rebuild` and the
  rebuild check put each DLL back together against that DLL, and the import's other steps (thunks by its own import
  table, its debug symbols, classes, Reimport) read each program. Left out, each with why in the import's log: the C
  runtime, Windows' own names (a wrapper's ddraw.dll), middleware, copy protection, ASI plugins, ones the import
  can't start, and ones built a year or more after the program (mods). `consoles/pc/scratch.py` (find_modules),
  `Console.program_in` (a game that is a folder). `ninja relink` links each DLL again after the .exe, from its own
  source files and copy at the project's address, then moves it back to its own (build/<version>/relink/<dll>): /DLL
  (/NOENTRY where it has no entry point), its export tables kept in its data, each RVA a relocation (an exported
  function's to the function), the header's export directory set to them. The demo with a DLL of its own (built with
  Visual C++ 6.0) relinks both with every section byte for byte, the DLL at its own address and its exports as they
  were. Export writes each DLL as source too (source/<its folder>/, at the project's address; tools/assemble.py moves
  what it makes back to the DLL's own): it makes the DLL byte for byte, `ninja relink` takes it from there,
  `ninja relink-source` links it alone, and a clone without the game's files makes the .exe and the DLL from source
  (the demo's DLL built with Visual C++ 6.0, `build.py dll6`).
- **A Windows PC project rebuilds the whole game.** A PC project compiled each function and compared it with the one
  cut out of the user's .exe, but nothing put the program back together: its export was "—". `ninja rebuild`
  (tools/rebuild.py, standard library only) writes the whole .exe again, every function at its address from what
  `src/` compiles to where that is the game's code once its relocations are filled in from the project's symbols
  (a constant of its own, a string or a float, where the game has the same bytes), else from the delinked function,
  and the rest (headers, data, imports, resources) from the user's copy, and compares it byte for byte. It's the
  project's rebuild check too, so "Rebuild the game and compare" and every check of a join or a new analysis test
  the whole program with the matched C in it. On a Visual C++ 6.0 game of 11,846 functions it comes out identical
  with its six matched functions from C (constructors, destructors and exception handling), in under a second, and
  from a fresh clone of the project. Not a linker: the code goes back where the game has it; `ninja relink` (below)
  links a new program.
- **A Windows PC project links its program again with Visual C++'s own linker.** `ninja relink` (tools/relink.py)
  gives Visual C++ 6.0's LINK.EXE (under wibo off Windows; it links later compilers' objects too) the program as
  objects: each source file's functions in the game's order, from its C where that compiles to the game's code (cut
  out of the compiled object, a function at a time, with what it reaches of it) else delinked; the data, every
  global the code names a symbol and every pointer in it a relocation (by the program's base relocations where it has
  them, which also say which of the code's words are addresses: a mask the analysis took for one stays a number);
  the import tables where the game has them, their RVAs relocations; the resources as CVTRES writes them. Four of
  the user's games (Visual C++ 6.0, 7.0, 2005 and 2005 SP1, one incrementally linked, one with a 100 MB .bss) come
  out with every section byte for byte their copy's (the header is the linker's); `--all-c` takes every function
  from its C (a mod: a function other code jumps into the middle of, or whose C needs a name nothing defines, stays
  your copy's, and says so) and `--pad` moves everything, the demo still running to its end.
- **A Windows PC game's program as source.** Export writes it into the project's source/ (kept out of git, as the
  user's copy is): every function as MASM, a line per instruction with its text (capstone's), each relocated word
  `dd OFFSET` what it points at and each call or jump to another function by its name; the data in files of up to
  64 KiB, every global labelled and every pointer named; the resources; the header and what follows the last
  section as they are. tools/assemble.py makes the program from it with Visual C++ 6.0's own MASM (ml.exe 6.15,
  under wibo) and checks it against the SHA-1, and a project without the user's copy makes `orig/` from it before
  anything else: the four games above and the demo come out byte for byte (10,159 files for the largest).
- **A Windows PC game's assembly source, edited, linked again.** `ninja relink-source` (tools/assemble.py --link)
  links the program from source/ with Visual C++ 6.0's LINK.EXE, each file in the section the game has it in, the
  part of a section past its bytes in the file as .bss, the base relocations the linker's: a function made longer
  in its assembly moves everything after it. The four games link back with every section byte for byte their
  copy's; 16 bytes added to a function of the Visual C++ 6.0 one, each of the 15,854 words its base relocations
  name still points where it did, moved; the demo, edited so, runs to its end.
- **A Windows PC project links its C and its assembly source together.** With source/, `ninja relink`
  (tools/relink.py --asm) takes every function that isn't from C from the source, each function a segment of
  its own (ML then writes a relocation for each call and jump between functions, so they can be taken one by
  one), and the data and resources from the source too: C and assembly a person edited, in one program. The four
  games link that way with every section byte for byte their copy's, and with --all-c the very program the
  copy-based relink makes; 16 bytes added in the assembly of the Visual C++ 6.0 one beside its 260 functions
  from C, each of the 15,854 words its base relocations name follows.
- **A Windows PC game's data as C.** Export writes the program's data as C (source/data/, a file per part of up to
  64 KiB, and data.h declaring every global): each global in a section of its own named for its place
  (`#pragma data_seg(".data$00517000")`, const_seg, bss_seg: Visual C++ 6.0 aligns a char[5] to 4 and moves an
  all-zero array to .bss, so only a section per global keeps the game's layout, and the linker puts them in the
  order of their names), a string as a string (several, NULs between them), words of floats as floats, a table
  whose pointers, floats and numbers repeat at one stride as an array of a struct (`struct S_<address>`, a field
  per word: a pointer to a string a `const char *`, other pointers `void *`; a table of strings a
  `const char *[]`), a C++ function's exception table (its FuncInfo) a global of its own, a pointer
  as the address of what it points at (a global, a function by its convention, a place in code, an import's
  slot); the import tables, which hold RVAs C can't write, stay MASM, as does a pointer whose bytes the code names
  one by one. tools/assemble.py compiles it with Visual C++ 6.0's compiler beside its MASM: the four games and the
  demo come out byte for byte, link back from source with every section their copy's, and with --all-c the very
  program the copy-based relink makes; a string of the Visual C++ 6.0 one made 16 bytes longer, each of its
  15,854 relocated words follows. And a global a project's C defines (`D_<address>`) whose bytes are the game's,
  its pointers pointing where the game's do, comes from that C in `ninja relink`, at its place, with or without
  source/ (two of a 2008 game's). In a program without base relocations a word in the middle of text is no longer taken for
  a pointer because its value is an address ("SED\0" of "_PAUSED" is 0x00444553, in a game's code): 125, 143 and
  2,661 of them in three games' strings, which a relink that moved the code would have changed.
- **A Windows game's own debug symbols.** A PC game that shipped its program database (.pdb), its linker's map or
  COFF symbols imported as if it had none. The import reads them now (Visual C++ 6.0's PDB 2.0 and the MSF 7.00 of
  .NET 2002 on, read by decompdecomp itself, no new dependency), using a PDB only with the build whose CodeView
  record names it: its functions and data get the game's names (functions.json's "names", methods as
  `Class::name`), its object files become the project's source files, and from a PDB its types, globals and free
  functions go into include/debug_types.h and each function's brief gets its prototype, parameters and locals. The
  demo built with 6.0's /Zi and /DEBUG imports with all 19 names and its two files, and C written with the game's
  own names and types matches. A .pdb or .map dropped with the game goes with it. No agent time; nothing leaves
  your computer.
- **The right Visual C++ pack at the drop.** A game of 2005-2010 was offered the 6.0-7.1 pack, and its import then
  asked for 2005-2010's: the page reads the program's Rich header (or its linker's version) as the import does.
- **Windows PC: reimport, and twins in and across your games.** Settings' Reimport works on PC projects: the
  program is analysed by Ghidra again and read by the newest rules (`scratch.reanalyse_program`), every function
  going to the source file that held its code, new code to files of its own, each matched function keeping its
  extent whatever the new analysis says there, names and each file's compiler kept, and the whole kept only when
  the code still rebuilds byte for byte. Twins never worked on PC: the targets are COFF objects, which twins read
  as nothing. They're fingerprinted now (`coffobj.py`), with names as C writes them, and code matched in one PC
  project is tried on its identical functions in another, where both files are built by the same Visual C++. A
  Visual C++ 6.0 game has 523 groups of identical functions (8 bytes or more) in itself; it and another PC game of
  the user's (a 2002 game whose program names no compiler) share no function of 32 bytes or more, so across games
  is proven on two hand-made projects only.
- **Windows PC: the compiler map, the judge's survey and range checks, over source files.** A PC game mixes
  Visual C++ versions (a 2010 game's Rich header counts files of 2010 SP1, 6.0, 7.0 and 2008), and each source file
  can have its own, but nothing measured which. `compiler_map` now works where a project's files each have a compiler
  (`app/filecompilers.py`): what the program's Rich header says built it (`Console.program_compilers`), matches by
  compiler, and the survey, which builds each file with agents' C with every compiler the program names
  (`ForkEngine.file_scores`, the file keeping its own): a function that matches with another and not its file's
  confirms it. The map spreads confirmations over neighbouring files (compilermap.build, a file for a function),
  and a run becomes a suggestion; a suggested compiler for a stretch of files, an agent's or the map's, applies only
  after a second file confirms it, walking out from the first and stopping at a file whose matches need its own
  (`rangecheck.evaluate`); refuted on both sides it's a quirk, with a note; a file nobody can tell goes to an agent.
  The Settings answer shows the survey and checks. On the demo, the file holding a function matched with 6.0
  refutes 7.1, built for real, and keeps 6.0; a Visual C++ 6.0 game's header names five 6.0 builds, so its survey
  has nothing else to try. DS has the code path (its files each have a CodeWarrior); where the ROM names no compiler
  the survey tries the project's own versions, nearest first, but a real DS game hasn't been run.
- **Windows PC: function-end reports.** Ghidra sometimes runs a function on into the data after its return, or
  into the next function. `report_boundary` works on PC projects: once three agents of two models give the same
  end (an address, or an offset into the function), the function ends there and the rest becomes a function of its
  own, open to agents when it reads as code and set aside with what agents said when it doesn't
  (`scratch.cut_function`). As a join is, it's kept only when the game's code still rebuilds byte for byte, never
  touches a matched function, and one that doesn't hold is remembered. Cutting off only the padding Visual C++ puts
  in the function's own section is refused. ROM projects still ask the user. API helpers have the tool now too.
- **Windows PC: import thunks named and set aside.** A call to a DLL's function declared without
  `__declspec(dllimport)` goes to a `jmp [__imp__Name]` the linker adds. Ghidra marks those as thunks and the
  import left them out, so their bytes became one function with the code before them, and calls to them read as
  calls into its middle (`_D_0062F7A6`). Each is a function of its own now, named after its import (`_RtlUnwind@16`
  where Ghidra knows the import's arguments), set aside with why, and its import's name is its real name, so a
  caller's brief and draft read `RtlUnwind(...)` and C that declares it either way pairs with it
  (`scratch.name_import_thunks`). Projects made before get it at start, never touching a run a matched function
  calls into. On a Visual C++ 6.0 game: 22 thunks (WinSock, DirectX, Video for Windows, KERNEL32), 21 of them cut
  out of two functions of an older project, whose code still rebuilds byte for byte.
- **Windows PC games of 2005 to 2012 build with their own Visual C++.** A game built with Visual C++ 2005 or later
  imported but built with 7.1, so nothing of it could match. The `msvc2005` pack (proprietary, installed after the
  user accepts it) has 2005, 2005 SP1, 2008, 2008 SP1, 2010 and 2010 SP1, from the decomp community's archives, and
  each runs through the pinned wibo (2010's with the redistributable's `msvcp100.dll` beside it). The import builds a
  game with the build its Rich header names (`RICH_BUILDS`), or the closest of its version and says so, and tells a game
  whose compiler isn't installed which pack to install. The demo builds with each (`build.py 10.0SP1`), imports with
  that build, and agents' C matches. Functions inlined everywhere are found one by one between the int3s these
  compilers pad functions with: the demo built with 2010 had 14 of its 19 functions found, the five in the gaps run
  together. On real games: a 2005 game without a Rich header (its linker says 8.0) builds with 2005 SP1, its 28,777
  functions rebuild byte for byte, and 8 of 9 small functions written by hand matched on the first try; a 2010 SP1
  game builds with 2010 SP1, 27,023 functions, 6,583 exception-handling stubs set aside, and 4 of 8 matched at once
  (the rest: two return types guessed wrong, a function compiled with frame pointers, which `#pragma optimize("y", off)`
  gives, and a C runtime function built for size). That game keeps an ebp frame in about half its functions: if all of it was
  built with /Oy-, a project flag would serve better than a pragma per function.
- **From RetroReversing's fork: deep searches, fair background workers, a Background work page, richer work
  selection.** The permuter only took near misses (6% off, 400 instructions, a few minute-long turns, never a claimed
  function), so a 2000s Linux game's last three functions (one register off, at 722 and 417 instructions) never got
  it; run by hand on a copy for 80 minutes it took one from 270 to 50. A function's page now has Deep search: the
  permuter on that function alone, for up to two hours, beside any agent holding it (a project's try puts the file
  back under the unit's lock; `app/deep.py`), keeping each better score as it goes; tried on that Linux game (ROM
  mode) and a Visual C++ 6.0 game (project mode). The shared workers took work first come, first served: a PC game's
  Ghidra drafts held all four for hours while another game's permuter waited, and its line read as working. They
  take turns between projects and kinds now, drafts never hold them all, Stop drops what a part queued
  (`workers.FairPool`), the permuter's line says what it waits for, and a Background work page lists every part at
  work, the deep searches and jobs, with Stop for each (`app/monitor.py`). An agent's work selection opens in the side
  panel and can be set in the launcher, with three more orders (untried, longest unchecked, no compiling C yet) and
  "only functions this model hasn't tried". Their C-line evidence (which C line made each different instruction)
  wasn't brought: it needs the project's own compile to carry line information (-g), which none of the PC, Linux or
  most ROM projects' builds do, and their own review found agents didn't use it.
- **A Visual C++ 6.0 debug build builds as one.** A 6.0 SP6 game shipped as a debug build: 1,540 functions filled
  their stack with 0xCC (/GZ) after edit-and-continue's 0x40 bytes (/ZI), unoptimised, and the project built every
  file with /O2, so 102 of 2,219 functions matched and agents wrote "only the /GZ debug prologue is missing" on C that
  came out byte for byte with /Od /ZI /GZ. Each file whose functions fill their stack builds with those flags
  (`scratch.set_debug_flags`, at import and as analysis step 22; files with matched code keep theirs; the release
  runtime library linked in stays /O2), and `tools/compile.py` gives each object its own program database, as
  several compiles at once writing one vc60.pdb failed. 7.0 and newer: Next, Newer Windows games.
- **Every Visual C++ service pack, one pack per version.** A game built with Visual C++ 6.0 SP6 (c2 build 9782)
  built with plain 6.0, whose code generation differs between service packs. The packs are now one per version, each
  with its service packs: `msvc5` (5.0, SP1, SP3), `msvc` (6.0, SP3, SP4, SP5, SP5 with the Processor Pack, SP6),
  `msvc7` (7.0, SP1), `msvc71` (7.1, SP1), `msvc8`, `msvc9` and `msvc10`. The Rich header's c2 build picks the service
  pack (`RICH_BUILDS`); a game named only by its linker builds with its version's newest. Each compiles
  through wibo. Before 5.0, and 2012, aren't in yet (2012's only archive is its release candidate).
- **PC projects get the newest build tools.** A PC project kept the `tools/` it was made with, so a newer names.py
  (constructors and destructors paired by their class) or delink.py never reached one. The template's tools have a
  version (`scratch.tools_version`, the manifest's "tools"): a project with another gets them when the app starts
  (`WindowsPC.on_start`, `scratch.write_tools`), keeping its compiler and flags, in one commit and feed line, kept
  only when the rebuild check stays as it was and every matched function still matches (a unit that didn't build
  before doesn't count), and tried once per version, unless they were taken back because the project didn't build
  without them either or objdiff couldn't measure it: then again at the next start. A DS project's tools step
  checks its matches the same way. Agents' sources are never touched. A demo project made by the previous release
  got them with its rebuild identical.
- **Windows PC: `split_file`, and a compiler per source file.** A PC project's source files are runs of about 4 KiB
  of functions, so one can span two of the game's files, or two compilers (a game's Rich header often counts objects
  of Visual C++ 6.0 and 7.1). `split_file` divides one (`WindowsPC.split_source`: a unit of functions.json), kept
  only when the rebuild check stays identical and every match holds; each file can have its own Visual C++
  (`config/<version>/file_compilers.json`, which tools/configure.py reads), switched by `try_compiler` and the
  Settings panel as on the DS. On the demo, a file whose matched function 7.1 compiles otherwise stays with 6.0.
- **Newer PC games get source files of many functions.** From Visual C++ 2005 on, the linker aligns every function
  to 16 bytes with int3, and the import ended a source file at any gap between functions: a 2005 game got 19,028
  source files for its 20,863 functions, and a first build of 20 minutes. A gap that is only the padding the program's
  linker puts before most functions no longer ends a file (`consoles/pc/scratch.py`, `linker_padding`): the 2005 game
  gets 1,286 files, a 2010 one 1,324 (its Rich header counts 855 compiled files), and a Visual C++ 6.0 game, whose
  compiler pads its own functions, keeps its 1,851; the rebuild check stays identical. Projects made before keep
  their files.
- **A PC game's import says what it is and whether it can match.** A newer game said only "expect little to match",
  and a 64-bit one was refused at the drop with "decompdecomp starts PC games from their 32-bit x86 .exe". The import
  reads the program's headers (`consoles/pc/scratch.py`, `describe`): the Visual C++ version and build that compiled
  the game's own code (the Rich header's compilers, the build its linker shares; without a Rich header, the linker's
  version), how many files were built with whole-program optimisation (/GL), 32 or 64-bit, and the DRM or packer
  its sections show (SteamStub, SecuROM, SafeDisc, StarForce, Themida, VMProtect, Enigma, Denuvo, UPX), only named,
  never removed. 64-bit programs, mostly-/GL games and wrapped ones aren't started, each with what it means (games
  built with Visual C++ 2017 and newer were too, until they built with 2017's: see above); a game of a version the
  packs don't have imports with the nearest they do, told what can't match until its compiler comes.
- **C++ classes on Windows PC, by their own names.** A program built with `/GR` keeps each polymorphic class's
  name (`.?AVClassName@@`) next to its vtable, through the RTTI Complete Object Locator. decompdecomp reads it:
  `get_class` lists the classes (templates and nested names written as C++), each with its vtable, virtual functions,
  base classes and the functions that store its vtable (constructors, destructors); `get_function` names the class
  of a virtual function, and Ghidra's draft of a method reads `Class::func_<address>(...)` with `this`. Methods
  written that way match, and a renamed one still does. A 2008-era game: 1,522 classes, 3,517 methods drafted as
  `Class::method`; a 2014 rebuild of a 2004 game: 557 classes, 2,940; a game of about 2000 built without `/GR`:
  only the 34 classes of its MFC library. Their fields, and the classes of code built without `/GR`: next item.
- **Struct layouts and class fields on Windows PC.** x86 has its reader of what each function does with pointers
  (`arch/x86_fields.py`): `this` in ecx, the arguments on the stack (through esp, followed across pushes, calls and
  `__chkstk`, or an ebp frame), the words loaded from them, globals. `guess_struct` and the brief's layout lines
  work on PC projects as on MIPS games (a struct through `this`, arg0-arg3, what a function returns, a global), and
  `get_class` shows each class's fields (offset, type, which functions use them), merged across its methods, with its
  bases' inherited. Classes of code built without RTTI come from the vtables its constructors store, named
  `Class_<vtable address>` until the vtable gets a real name. The demo's entity struct comes out field for field
  (bar one written only as an array element); a C runtime's FILE comes out as FILE is. A game of about 2000 built
  without `/GR`: 458 classes (424 from its code), 4,917 of its 11,696 functions with a layout for an argument; a 2001
  game without RTTI: 38 classes (every vtable its code stores), 2,544 of 4,793; a 2008-era game: 1,980 classes (458
  of code built without RTTI), 15,632 of 20,863; a 2014 rebuild of a 2004 game: 593 classes, 11,664 of 24,784, its
  entity classes' position, matrix and model index where the community's headers have them. Reading a game takes 5
  to 15 seconds, once per change to the program or its functions' extents (a rename reads only the names again).
- **Constructors and destructors on Windows PC.** A Visual C++ game's small exception-using functions are often
  constructors and destructors, and a class's two are at two addresses: named after an address, only one paired, and
  a destructor written so (`func_004D9DD0::~func_004D9DD0`) was refused outright. An agent now writes
  `CFoo::CFoo` for one function and `CFoo::~CFoo` for another; the attempt gives each that real name, and names.py
  pairs `??0CFoo@@...` and `??1CFoo@@...` with the original's symbols, calls from other functions included.
- **Windows PC: exception-handling stubs are out of agents' way.** C++ built with Visual C++'s `/GX` puts the code
  that destroys a function's local objects during an exception, and its handler, in `.text$x`, which the linker puts
  after all of the program's code. Ghidra takes each stub for a function, the smallest in the project, so agents were
  handed them first. The import now sets aside the stubs in the run that ends the code (`scratch.exception_stubs`),
  with why (functions.json's `generated`), and projects made before get it at start. On a 2000s Visual C++ 6.0
  game, 4,677 of 11,877 functions, every one in that run and none in the main body or the C runtime; on a 2000s game
  rebuilt with Visual C++ 2008 tools, where dynamic initializers follow the run, 6,581 of 24,843. Hand-written
  assembly on PC isn't recognised yet (x86 has no `asm_reason`).
- **Pieces of functions joined on Windows PC.** Ghidra starts some functions in the middle of others: a lone
  epilogue after a call it took for one that never returns (`throw`), a catch block or an `__except` filter after
  the function's return. Neither part could match. Code that reads or restores ebx, esi, edi or ebp before saving
  or setting it is joined to the function before it when that one runs on into it, set up the ebp frame it reads,
  or jumps into it with a short jump (`arch/x86.piece`, `consoles/pc/scratch.merge_pieces`): on a PC game of about
  2000, 181 of 11,877 functions. MSVC's exception-handling funclets at the end of the code read their parent's
  frame too, and the first follows a function with a frame of its own: they're set aside first, and no join takes one.
  PC projects have a rebuild check now: the program's code put back together from the delinked functions
  (`scratch.check_code`). It found two older analysis faults, fixed for new imports: functions found in gaps lost
  the zero bytes their last instruction ends with (`ret 8`), and a jump table running into the next one had its
  entries relocated twice. Older projects get what the import learnt when the app starts or on Check again, one
  step at a time (the manifest's `analysis`): the repairs, the stubs set aside, then the pieces joined, never a
  stub; each step that changes code is kept only when the code still rebuilds byte for byte (on that game: 23
  tables, 390 functions, 179 pieces). Agents' `join_functions` works on PC too.
- **Save destinations belong to each project.** Settings restores the project's last successful manual save
  destination when it opens again, in ROM and project mode. A restored ROM project starts with its linked save
  folder selected. Paths stay local, failed saves keep the old choice, and a backup does not move autosave.
- **Saved guides keep your notes.** Saving creates a basic README only when one is missing. Later saves update
  counts and visuals inside hidden comment pairs, preserving the rest of the guide. A local SVG progress card
  shows completion, platform and a function map in ROM and project mode; it contains no game code.
- **V.Flash.** A V.Flash game starts from the user's own copy: its disc image (.iso, .bin/.cue) or the disc's files,
  as a path on the computer (a disc is hundreds of MB). The firmware (FA) and every game module become programs of one
  project, each module's names saying which (`func_GZ1A_1047B800`): Ghidra says where functions start (one run for
  the whole game), decompdecomp follows each function's code for its extent, literal pool and switch tables, finds
  the ones nothing calls, and cuts them into ELF objects as GCC 3.2.3 and binutils 2.14 write them, one section per
  function; GCC 3.2.3 for ARM (pinned on the fork, free) builds `src/`, with flags file by file. On a real game's
  firmware, zlib 1.2.3's 42 functions and 8 C++ constructors and destructors built from their sources match
  byte for byte.
- **Real names on Windows PC.** A PC project names functions and data by address (`func_0041B470`, `D_0066DDA4`),
  and `tools/names.py` pairs them with the original's symbols by that address, so rename_symbol refused them. A real
  name is kept by address in `config/<version>/functions.json` ("names"), and names.py takes it as that address in C
  and C++ (a method's too): the function and its callers still match. The report keeps the original's symbol, so the
  function's row does too, and agents find and call it by its real name.
- **The compiler of each object file, from a PS2 game's symbols.** Games linked by CodeWarrior's linker are often
  GCC's code with CodeWarrior's C library: the three with symbols had GCC's mark on 91-93% of their object files.
  The one that built most of the code is the game's, and SN's GCC is told from Sony's by its own code; the others'
  object files get their ranges at import, and Check again suggests them to older projects through the range check.
- **Polishing reaches every function, then tidies each file.** A floor of 8 instructions and a ceiling of 400 kept
  polishing off a game's smallest and biggest functions for good: every size comes now, the middle first, and a
  function three tries didn't make readable is left. Once a source file's functions are all readable, a helper tidies
  it: types it shares with other files in one header, fields and classes named, the globals it still knows by
  address named (read_data first), dead declarations gone, one naming style (`tidy_done`).
- **Every compiler of the console, then the test of them all** (N64, PS1, PS2). The import offers to install the
  console's missing compilers, and a project page offers it until the first match; the compiler test then tries
  every one. A guess from the program alone can miss: one game's GCC code leaves its return delay slots empty as
  often as CodeWarrior's.
- **PS2 programs splat couldn't read** (#44): one without section headers, one whose DNAS block is marked as
  register info, one whose sections have no names, one with an empty section below its code. All import now.

- **A CodeWarrior version per source file on GameCube and Wii** (#26). A project started from scratch builds a
  source file with its own version when its `Object(...)` names one (`mw_version="GC/1.2.5"` in configure.py, which
  dtk-template reads): `try_compiler` switches a function's file, or tries them `"all"`, and Settings switches a
  file, a range or the whole game, keeping every file whose matches still hold. An agent found a file whose code
  matched only with GC/1.2.5 and GC/1.1 where the project built everything with GC/1.3.2; a file that mixes versions
  is split first (`split_file`), then the new file switches. Public decomp forks still build with their project's
  own compilers.
- **Visible progress while waiting.** Saved projects, room setup, exports, project checks, compiler changes and
  installations show a labelled work bar beside their logs. The bar clears on completion or failure; saved-project
  cancellation clears it too. Each action says when it starts and finishes, or why it stopped. Upload percentages
  still measure bytes transferred.
- **Names in project mode.** rename_symbol renames a function or a global in a project too: in the game's symbols
  (DS: ds-decomp's symbols.txt; GameCube, Wii: dtk's) and in every source and header file, kept only when the game
  still rebuilds byte for byte and every match holds. Polishing's names were local only before (func_0205d0f4,
  data_0222f194 stayed). Windows PC's names come from addresses (`names.py`): it says it can't rename yet.
- **Polishing on every console.** Helpers that make matched code readable (real names, types, a comment) worked on
  ROM projects only: a DS game at 57% had nothing to choose. In project mode a rewrite goes through the project's
  own file and is judged like any compile of a matched function: committed when it and the file's other matches
  still match, else the file is put back. Helpers there keep the function's name and describe types in the project's
  headers (edit_file).
- **Agents join what the rules miss** (project mode). `join_functions(function, with_function, reason)`: once 3
  agents of 2 models say two functions are one the analysis cut, the console joins them (DS: `recover.join_functions`,
  across two source files too), checked as an analysis is (the game rebuilt byte for byte, else taken back), never a
  matched function; a refused join is remembered. Check again only ever joins, so what agents joined stays. A
  console that can't join yet (GameCube/Wii) isn't offered `join_functions`, and a join is refused before any votes
  are recorded, so nothing goes into `joins_refused`.
- **What no C makes is out of agents' way, and progress counts the rest.** On a DS game 159 of 557 open functions
  were pieces of others (ds-decomp's symbols in the middle of functions: a lone epilogue, a register save running on
  into the next symbol, a lone `bx ip`), each given up on by five to seven agents in turn. ARM code that pops pc
  without having pushed, jumps through a register its caller set, uses r4-r11 before saving them or never returns
  is set aside (`arm.piece`), and a
  DS project joins such pieces to the function they belong to (`recover.merge_pieces`, checked by dsd): on that game
  119 joined, 4 functions matched at once with the C agents had written, no match lost, the ROM still identical.
  What shapes can't tell, agents can: `release_function(..., not_c=true)` with the reason, and once 3 agents of 2
  models agree the function is set aside, red in the map, until the user gives it back. Percentages and counts leave
  set-aside code out. **Check again** (About this project) looks at a project with what the running version knows;
  it also runs before helpers start, once after each update.
- **PlayStation (PS1) games from your own copy** (beta): a disc image (BIN, ISO or CHD; SYSTEM.CNF says which
  program it boots) or its PS-X EXE, with the disc's overlays. Functions are built as PSY-Q games were: GCC 2.5.7,
  2.6.0, 2.6.3, 2.7.2 (or its CDK build), 2.8.0, 2.8.1, EGCS 2.91.66 or GCC 2.95.2, then maspsx, which does what
  Sony's assembler ASPSX did, then GNU as; the import tries them on the game’s code. BIOS call stubs and GTE
  code are set aside as assembly. The demo game matches function by function and rebuilds byte for byte; no real
  game is tested from start to end yet. A disc whose boot program is a loader gives the program it loads
  (`exe.loaded_program`), and where splat's guess at the code misses the entry point (a loader that is mostly a
  picture: 1 function found), .text is where the code's returns and frames are (137). Overlays inside an archive file (a
  game's areas, each with its code, one after another) are found too (`overlays.embedded`): on one PS1 game, 77
  overlays in a 68 MB file, 26,483 functions besides the program's 2,398.
- **Nintendo DS games from your own copy again** (beta, #23): a ds-decomp project for the ROM, as in 1.0.2, now with
  all 24 CodeWarrior for DS versions and a version per source file (`config/<version>/arm9/file_compilers.json`, as
  DS decomps keep it). `try_compiler` switches a function's file to another version, or tries them `"all"`, and
  keeps the one it matches with when the file's other matches still hold: a game whose code mixes 1.2 and 2.0
  (1.2's `ldmia {..., lr}; bx lr` epilogue) no longer sticks at 80-95%. Machine drafts are the gap: a ds-decomp
  project keeps no assembly for m2c to read.
- **DS functions only pointers reach.** dsd's analysis follows calls, so callbacks, state tables and everything they
  call stayed outside any function (77% of one game's main program), and functions calling across those gaps never
  reached 100%. `consoles/nds/recover.py` finds them by their starts, adds their calls and pointers, and drops what
  dsd refuses to delink: 1,784 more functions in that game, every match kept. Projects made before it get them once
  when the app starts (`ForkEngine.reanalyse`): kept only when the rebuilt ROM is unchanged, and the project's
  activity says so. dsd also ended `.text` at the last function it found, and the 45 KB of code after it was
  `.rodata` to it, its 19 calls from `.text` unrelocated: `.text` now ends where that code does
  (`recover.extend_text`), with 207 more functions and 13 source files of their own. 2,987 functions in all.
- **A DS game rebuilt byte for byte.** The link stripped what nothing points at, and nothing points at an overlay
  holding only data (the game loads it by number): those came out empty, every overlay after them moved, and the
  rebuild differed in 209 overlays and every pointer to them. It links everything now (`-nodead`), and the header
  gets the copy's secure area checksum (of the area encrypted, which a dump no longer is; dsd left it 0). The game
  that differed rebuilds identical, its 1,784 recovered functions included. Projects made before get their build
  fixed at start (`scratch.write_tools`, kept unless an identical rebuild stops being one).
- **The permuter's real rewrites in forks.** decomp-permuter got no header in a fork, so it refused every
  function ("Syntax error in base.c": `u16` was no type it knew) and only the six simple rewrites ran, in every
  fork and on DS. It now reads what the function's file includes and declares.
- **Model routing.** Each model's share of its claims that matched, in the project, tells the models at work
  apart (on an N64 game free models matched 14-25% of what they claimed, stronger ones 42-77%). A model well behind
  the strongest one at work leaves functions given up on three times to it, and the strongest takes those first;
  near misses already go to the permuter. Nothing changes until two models have 20 claims each.
- **Helpers' effort.** The launcher's Effort, opencode's until now, is every helper's: Claude Code's (`--effort`,
  Low to Max with Extra high), Codex's (`model_reasoning_effort`, Minimal to Extra high) and the API helper's
  (OpenAI's `reasoning_effort`, Minimal to High, for servers whose models reason). A model at another effort is a
  helper of its own (`claude-opus-xhigh-1`), so its matches and spend are counted apart.

- **Agents try before they release, and say what a function waits for.** On a large x86 game agents released
  functions seconds after claiming them, untried (12,565 releases, median 5 s). release_function now answers a
  release before compile_and_diff's move-on rule once with what to do; a release without a compile doesn't count
  against the session; `needs=<function>` records a prerequisite: the function waits (claimed last), the one it
  needs goes first and is handed over, and the match brings the waiting one back first. Notes saying "already
  matched" on a function that doesn't match are marked out of date.
- **Rooms that say what's happening** (1.0.4-alpha). A guest waiting for the host sees "Waiting for the host to let
  you in" over the project, not an empty one and a red "Room offline"; then "Getting the host's work", counting down.
  A new guest starts at the room's newest event instead of replaying its history into the feed and notifications,
  and one that was away catches up a page at a time (the sync started from nothing at every start). Each computer
  has a colour on its agents' names, the same on every screen, and the Agents tab lists what the room's other
  computers' agents are on. A git project's join waits to be let in (with approval on, it failed), and a declined
  or removed guest is told so.
- **Room presence during slow syncs.** A separate heartbeat keeps members online while importing the host's work
  or rebuilding a source project. Sync failures and recovery are logged, and syncing continues automatically
  after a temporary connection failure. Applies to ROM and project rooms on every console.
- **Bring saved ROM progress into a room.** When joining with a game already imported, saved matches the host has
  not matched yet are submitted for the host to verify. Better unfinished attempts are shared when both projects
  use the same compiler settings; functions whose layout or name differs are skipped.
- **A standalone app.** Its own window (GTK and WebKitGTK) and a tray icon, so closing the window doesn't stop
  helper agents; **Quit** ends everything the app started. Only helpers the app starts work on projects: the old
  `decomp mcp` bridge is gone, and the first start removes its registrations from your agents. A development copy is
  a separate app (`~/Decomp-dev`) that never touches the installed one.
- **Helpers that restart by themselves**, with backoff; on a usage limit they wait until it resets. The API helper
  (any model with an API key) is the main helper: the app runs its whole loop.
- **One notification centre** (the bell) for every project, and **Report a problem** on every page.
- **Save and restore** (ROM projects): the work as plain files in `progress/`, every few minutes; **Open a saved
  project** rebuilds it on another computer from your own copy, and judges every function again.
- **Reimport a ROM project** (Settings): replace the split from a newly selected copy, keeping matched C only where
  its target is unchanged, plus notes, settings, saves and the names agents gave (functions are paired by address).
  A matched function the new split doesn't have keeps its C in a note. PC projects reimport too (Ghidra again);
  other project-mode consoles can't yet: their project's own analysis makes the functions (DS's Check again redoes
  what decompdecomp adds to it; GameCube/Wii's doesn't yet: Next).
- **Polish matched code** (ROM projects): helpers give matched functions real names, types and a comment; a change
  counts only when the function still matches. The project shows matched and readable.
- **Shared knowledge**: what agents learn about a game reaches every agent once helpers of two different models
  agree on it.
- **Twins across your games**: code matched in one of your games is tried on the identical functions of the others
  (libraries, the compiler's runtime). No agent time; nothing leaves your computer.
- **A real permuter**: decomp-permuter rewrites near misses on the parse tree, weighted per compiler, on spare
  cores at a low priority. On nine near misses made from the demo ROM's functions it matched all nine, the old
  regex rewrites five. They stay as the fallback, for C decomp-permuter can't parse.
  A user can also start a bounded deep search for one unmatched function. It shares the background worker pool,
  honours the time and variant limits, and records only improvements that pass the normal judge.
- **Better drafts**: m2c drafts every function in the background, from the header declarations its code uses, and
  again when they change; `redraft` runs m2c with an agent's own declarations; methods of known C++ classes are
  drafted as `Class::method`. On GTA San Andreas, 37 of 40 sampled drafts read the header (none did before).
- **Flag search** (`search_flags`, MIPS): each flag of the compiler changed once, up to 12 builds; an agent can
  name the ones to try (`flags=`), from that same list. PC and Xbox games started from scratch: per source file,
  over every Visual C++ flag that changes code, by version and target (`consoles/pc/clflags.py`).
- **PS2 debug symbols** (#3): names and sizes from the symbol table; from STABS the source files as units,
  prototypes, parameters and locals in the brief, every type and global in the header; the same from the DWARF 1
  CodeWarrior writes (.debug, .line), with the line each function starts on. Big headers: the brief
  carries only the declarations the function uses.
- **PS2 kernel calls named**: the stubs (`addiu v1, N; syscall; jr ra`) get the kernel call's name: 154 in GTA San
  Andreas, 129 in Ridge Racer V.
- **Consoles as packages**: one folder per console (`consoles/<id>/`), a template and a conformance test. PS1 and
  GBA were public decomps only after the rewrite; PS1 has its package, and GBA's is back with its header check,
  its demo, its splitter, its judge and its export.
- **macOS app**: a native Cocoa/WKWebView window with the private window user agent,
  native open/save panels, downloads, Edit/Reload/Quit menus and the page's close confirmation. A uv source
  installer creates a Finder app in `~/Applications`. Intel and Apple Silicon CI exercise portable regressions
  and the hidden native window. KMC GCC/binutils require Rosetta on Apple Silicon; unavailable Linux-only
  compilers remain unavailable. PS1 GCC 2.6.3 builds natively from pinned source on Intel and Apple Silicon Macs
  with Xcode Command Line Tools; GCC 2.7.2, 2.7.2 CDK and 2.8.1 use pinned native Apple Silicon builds with maspsx;
  the other PS1 GCCs and EGCS 2.91.66 need Linux, or Windows through WSL 2. The assembler helper uses the app's
  Python rather than Apple's older system Python. Mac workers use per-thread QoS so they don't lower the whole app's
  priority.
- **Linux packages**: a `.deb`, an `.rpm` and an AppImage with their own Python, built for each release.
- **Windows native app**: a WebView2 window, Start menu and desktop shortcuts, and a native tray icon.
  A custom native caption follows the app's theme, with Windows resizing, snapping and drag-to-restore. Scrollbars
  follow the page's theme too. Closing asks whether to keep helpers working. Kernel jobs end helper children after
  a session or an app crash. Tools have pinned Windows builds; Linux-only compilers use WSL 2 with Linux-side tool
  and build caches. Windows CI checks the native and portable code beside the existing Linux checks.
- **Struct layouts from loads and stores** (MIPS: PlayStation 2, N64; x86: Windows PC, Xbox). Every load and store
  through a function's pointer arguments, the pointers loaded from them and globals, made into types along the call
  graph: the brief names each pointer argument's likely fields (offset, width, how many functions agree),
  `guess_struct` writes the struct as C, says where else the type flows and which name matched code already gives it.
  Checked against the structs agents gave matched functions on GTA San Andreas: 95% of the offsets it proposes from
  other functions are right. x86's reader is `arch/x86_fields.py`; PowerPC and ARM need theirs (`Arch.field_accesses`).
- **Range checks** (MIPS ROM projects). An agent's "this range was built by another compiler" is a hypothesis: the
  judge tests the functions next to it (their matches, agents' attempts, the survey, habits), and where nothing
  settles it the nearest neighbour goes to an agent as a task. A range applies once a second function matches only
  with its compiler; refuted neighbours on both sides make it a quirk (dismissed, with a note on the function). The
  applied ranges are checked again the same way, by themselves. On GTA San Andreas's 72 ranges: 12 confirmed, about
  25 resting on one function, about 36 with no function whose C needs their compiler.

- **Compiler map** (MIPS: PlayStation 2, N64): which compiler built each part of the game. Measured on
  GTA San Andreas, compilers' habits only rule compilers out (-G0 code never reads through `$gp`; its CodeWarrior
  code never uses branch-likely), so what rules a compiler in is the judge: the survey builds agents' C for unmatched
  functions with each compiler the project uses, and C that matches with another compiler (and not today's)
  confirms it. Confirmations spread over their neighbours (one object file is one compiler) up to the furthest
  evidence; a run big enough becomes a suggestion, checked against every matched function. The ROM map shows it
  (Compiler view); agents read it with `compiler_map` and in `get_function`.
- **C++ classes from the game's code** (MIPS: PlayStation 2, N64). Constructors store their class's
  vtable into the object; from those stores decompdecomp finds each class, its virtual functions, its base class and
  every field its functions touch (offset, type). Agents read them with `get_class`; `get_function` names the fields
  of `this` a function uses. On GTA San Andreas: 507 classes, and the recovered entity layout (position at +4, matrix
  pointer at +0x14, model index at +0x22) is the one found by hand. Why: functions with virtual calls matched 7% of
  the time against 62% for the rest, because agents guessed the layouts.

## Next

### The SDK's inline functions for every console

`sdk_inline` (kits/inlines.py) takes an inline function whole from the user's own SDK headers, as their compiler
reads them, for what no C writes but the SDK did: a GameCube game's main inlined the Dolphin SDK's OSInitFastCast,
four GQR writes in an asm block, and agents (who may write no assembly) set it aside. It reads a kit's `headers`
with its `defines`; only the Dolphin kit has them so far. Next: the Nitro kit's headers for DS (its inline
functions are C, which agents can write, but its CP15 and IRQ helpers are asm), the XDK's for Xbox (`__asm` in
d3d8's push-buffer inlines), the PS3 SDK's (its `__asm__` intrinsics); and ROM mode, where it would go into the
context header (edit_context) instead of a source file. A public decomp has its own SDK headers in its tree.

### N64 compilers on every computer

IDO 4.1 and the four SGI kits (IDO 5.2, 6.0 and 5.3 C++, MIPSpro 7.4.4) run in an IRIX emulator that is a Linux
x86-64 program: IDO 4.1's pack can't be unpacked on Windows (its archive needs a case-sensitive folder) and the kits'
command has no WSL or macOS way yet, so on Windows and macOS their cards say they aren't available there. The SN64
2.8.1 and build 0004 kits run on Linux and macOS through wibo, but not yet on Windows, where `cc1n64.exe` could run
natively or, like the 0001 and 0006 packs, in WSL 2 (a kit's folder staged there as `wsl.prepare_tools` stages
packs). The ROM-mode features (flag search, compiler ranges, the survey) haven't been run on a game with the new
compilers on Windows: the demo ROM needs ld.lld.

### Your own compiler for GameCube, Wii and DS

Their projects (dtk-template, ds-decomp) take CodeWarrior by version from the community's compilers archive, which
holds every build known, so no game has needed one of its own yet. When one does: the project's build gets a
compilers folder of the user's beside the archive's (dtk-template's configure.py reads one), and the console lists
its versions (`Console.kit_compilers`), as Windows PC does for Visual C++ through `--own`.

### A finished file's big data

A data job (`app/datajobs.py`) is for a file with at most 16 KiB of initialised data left to write (a zeroed global
counts as one definition). More is a table no agent writes through `edit_file`, or not C at all (an embedded
program): such data wants a binary file the source includes, read from the user's copy at build time, the way
community decomps do. No game has needed it yet: a GameCube game's files that looked like it (up to 264 KiB) were
zeroed globals, with at most 2 KiB to write.

### Each file's data on the other project-mode consoles

Only dtk-template projects (GameCube, Wii) give a file its data (`give_data`): a DS project's delinks, a PC or Xbox
project's delinked COFF objects and a V.Flash project's units haven't been checked for files that cover only code
and leave their data to the build's leftovers. Check each on its demo: a file whose functions all match, its data
compared and linked. Then the rest of the GameCube plan: the 200-function files cut at the original files'
boundaries and a failed link that names where a REL differed (the DOL's
differences are named: `forks/dolcheck.py`).

### Set-aside functions written into their files on the other consoles

`write_set_aside` writes a GameCube or Wii file's set-aside functions into it as CodeWarrior's asm functions
(`Console.asm_function`), so the file can link. The other project-mode consoles don't yet: DS (CodeWarrior's ARM
assembler takes asm functions too, from ds-decomp's assembly), PC and Xbox (Visual C++'s `__declspec(naked)` with
`__asm` blocks, from the delinked object's disassembly) and V.Flash. Each needs its assembler's spelling and a check
on its demo. ROM mode doesn't need it: its games link set-aside functions from splat's assembly. GameCube and Wii
functions that use names C can't spell (MWCC's `@stringBase` constants, `$` statics) aren't written yet either: they
need the names their file's C gives those constants.

### GameCube, Wii and DS: the rest of the table (#232)

PC got these first; these are the columns still short. In progress this round: a DS autopilot that says why it has
no drafts, and the DS latest/best attempt switch (PR #254). The rest:

- **Drafts in project mode** (`app/drafts.py`, `app/forkengine.py`). The background drafter starts only for a ROM
  project or a console whose `own_drafts` is set (PC), and `redraft` refuses a project-mode console that isn't PC: a
  GameCube or Wii m2c draft is made once and never follows the headers, and DS has no draft at all, because
  `forks/drafts.py` looks for assembly in the project tree and a ds-decomp project keeps only delinked objects. Make
  the drafter cache and remake m2c drafts when a header changes, let `redraft` pass an agent's declarations to m2c
  (`seeds.generate_from_asm`), and for DS read the unit's target object (`ForkProject.unit(...).target`) or write a
  temporary `.s` for m2c. The DS autopilot's "no drafts" guard is in progress this round.

- **C++ methods as `Class::method` on GameCube, Wii and DS.** The rewrite is `Arch.method_draft`, which only x86 has
  (`arch/x86.py`), and the class reader is MIPS and x86 (`classes.py`); both need the PowerPC/ARM readers in "C++
  classes and struct layouts for PowerPC and ARM" below. Then `_method_draft` (`app/forkengine.py`) and the brief's
  class lines work without a console-specific branch.

- **Check again and Reimport on GameCube/Wii; Reimport on DS** (`Core.recheck`, `Console.on_start`,
  `Console.reimport`). Check again calls the console's `on_start`; GameCube/Wii keep the default no-op, so they only
  set aside code no C makes, and `reimports` is PC's alone. Give `consoles/gc_wii/scratch.py` an analysis step like
  DS's `consoles/nds/recover.py` (dtk's splits and assembly, through `ForkEngine.reanalyse`), then a reimport that
  runs dtk again and pairs functions by address; DS's reimport runs `dsd` and `recover.py` again.

- **Compiler map, survey, range checks and flag search on GameCube, Wii and DS** (`app/filecompilers.py`,
  `app/rangecheck.py`, `ForkEngine.search_flags`). The map and the judge's survey work over source files where
  `Console.file_compiler` is set: a GameCube, Wii or DS program names no compilers, so the survey tries up to six of
  the project's own versions, nearest its own first, and range checks use the same candidates; a public fork's build
  decides alone. Their agents are offered `compiler_map`. `search_flags` is not offered, because `Console.file_flags`
  is `None`: start with per-file flags in dtk's `configure.py` and DS's build config, then `file_flags`/`flag_variants`
  as PC's.

- **Pieces of functions on ROM projects and GameCube/Wii** (`Console.join_functions`, `rom/split.py`,
  `arch/mips.py`, `arch/ppc.py`). DS (`recover.merge_pieces`) and PC (`scratch.merge_pieces`) join what their
  analyzers cut, and their agents are offered `join_functions`; N64, PS1, PS2 and GameCube/Wii have neither a piece
  rule nor a join (GameCube/Wii refuse one before any votes and don't offer the tool), though a saved layout can be
  joined (`rom/split.join_saved_functions`). Add `Arch.piece` for MIPS and PowerPC, then a ROM project join that
  keeps the split's layout and rebuilds; GameCube/Wii join in `consoles/gc_wii/scratch.py` as DS's does.

- **Kernel and SDK library code set aside and named (N64, GameCube, Wii, DS)** (`Console.sets_aside`,
  `consoles/*/scratch.py`, `arch/arm.py`). PC and Xbox set aside the code their compiler and libraries generate; these
  consoles count their SDK's linked-in library code as the game's, and DS's BIOS calls are set aside as assembly
  without their names. Start with known-library signatures or a hash list (`Console.library_candidate`, `kits/` for
  SDKs) and name the DS `svc` numbers as PS2's syscalls are (`consoles/ps2/syscalls.py`).

- **The game's own debug symbols on N64, PS1, GameCube, Wii and DS** (`Console.debug_info`/`debug_of`,
  `consoles/ps2/debuginfo.py`, `consoles/pc/debuginfo.py`). PS2 reads STABS/DWARF 1 and PC its PDB, map and COFF
  symbols; these consoles return nothing. Start with a map or SYM file the user's copy has (the common retail
  formats carry none), then the DWARF a full ELF or development build keeps, and give the function's brief its
  prototype and types through `debug_brief`.

- **Saved best attempts in a new copy (project-mode games)** (`app/saves.py`, `_save_best` and `_judge_saved`). A
  project's save writes each open function's closest attempt, but restoring a save judges the matches and leaves
  `best/` behind. Open those attempts in the new copy too, by function name, and keep them as the functions' best.

### PlayStation 3 from your own copy

ROM mode, as the PS2 and PSP: you give decompdecomp the game's program decrypted (EBOOT.ELF: a SELF is refused, it
never decrypts anything), it splits it (the module descriptor's functions first, then calls and prologues), and the
judge links each candidate at its address and compares what each instruction refers to (`arch/ppc64.py`: TOC slots,
function descriptors, the call-site TOC restore). Its imports are named from their NIDs and its kernel calls from
their numbers (PSL1GHT's lists, MIT), and their stubs set aside. It builds with the free ps3dev GCC (the demo) or your
own SDK's compiler (the `ps3sdk` kit: the game's `.comment` stamp picks the copy). Every feature of the table ran on
its demo (`projects/demo-ps3`), and a decrypted retail game (22,482 functions, SDK 2.5.0) imported whole: its module
descriptor (Sony's 8-byte pairs), its import stubs (all 194 named), its nameless sections and its SDK read as they
are, and its functions matched through the judge with Sony's GCC rebuilt from its GPL source (SDK 2.5.0, the
game's own), a getter of a global among them: that game reached its globals through GCC's minimal TOC (r30), which
the import reads off the code and builds with (`-mminimal-toc`), and its linker didn't narrow any TOC load. What's left:

- **The period compiler without an SDK.** `packaging/ps3-gcc/` rebuilds Sony's `ppu-lv2-gcc` (SDK 1.9.0, 2.5.0, 2.7.0) from
  the GPL parts of its published source; its `toolchains.toml` entries wait for it to be published.
- **Drafts.** m2c has no PPC64 target: a ROM-mode Ghidra draft (as PC's) would give PS3 drafts, autopilot's draft
  phase and `redraft`.
- **The processor's readers.** `arch/ppc64.py` has no field accesses (`guess_struct`), class reader (`get_class`),
  piece rule or compiler map yet; the unstripped program's DWARF types and prototypes aren't read either.
- **Later:** the rebuildable export, PRX modules, SPU programs.

### Xbox: what's next

The original Xbox is a beta PROJECT-mode console: decompdecomp reads your default.xbe (or an .xiso / Redump .iso),
makes it a Windows program at the same addresses, and from there it is the PC path (Ghidra, COFF objects, objdiff,
`ninja rebuild`, which writes your default.xbe back byte for byte). With your own XDK set up in Setup (a kit:
`kits/`), its library code in .text is set aside and a game of an early XDK builds with that XDK's own Visual C++.
On Windows a game of Visual C++ 7.1 needs your XDK: the msvc pack's 7.1 doesn't start there, the XDK's copy does.
Three retail games imported and rebuilt byte for byte (thousands of functions each). All three were built with
link-time code generation (/GL, /LTCG), as most Xbox games were: the import tells it from the program (or the import
dialog says), units build in harness mode (`tools/ltcg.py`: the unit, a driver calling its functions as the game's
call sites do, and stand-ins, linked /LTCG by the compiler's own linker through wine), briefs show each function's
convention, `standins_for` writes a starting harness, and a register-convention function of a retail game matched
through its driver.
Briefs also say when a function is a member function (its `this` in any register) and of which struct, and an
attempt whose function got another convention than the original's says which registers differ. `ninja relink`
links the program again with LINK.EXE and writes the default.xbe of that (the demo's byte for byte, and with its
code moved a page, an XBE whose sections, entry point and kernel thunks say where). What's next is real
games: a whole one rebuilt from C, then the console's status can say recommended.

### Game Boy Advance from your own copy

ROM mode, as 1.0.2 had it: luvdis (MIT) finds the functions, agbcc (pret's GCC 2.95 rebuild) compiles the C, the
ARM/Thumb judge links each candidate at its address and compares the bytes, and the export rebuilds the cartridge.
The console, its header check, its demo, the luvdis splitter, the ARM/Thumb judge, editing and the export are back
(`consoles/gba/`, `projects/demo-gba`): the demo imports, all 123 functions are found after splitting/adding the
merged ones, 107 of the 114 with C match through the engine, and the export rebuilds it byte for byte with 71
functions as C. What's left:

- **Compilers and ranges.** agbcc's release also has `old_agbcc` and `agbcc_arm`, but the console lists only `agbcc`:
  selecting them per file and the compiler map/range checks/suggestions (`try_compiler`, `search_flags`) are MIPS
  only. GBA games built with another of the three need them. The local saved-C compiler comparison works in ROM
  mode on GBA, but project mode does not yet have this comparison panel.
- **Free matches.** ARM/Thumb look-alikes and twins, and the permuter's GBA weights (`agbcc` now maps to GCC's
  weights, but it wasn't run here); twins across games need the per-function Thumb mode too.
- **Code readers.** C++ classes (`get_class`), struct layouts (`guess_struct`, no `Arch.field_accesses` for ARM) and
  the game's own debug symbols aren't GBA readers yet.
- **Pieces.** The analyzer finds pieces (`arch.arm.piece`), but ROM projects have no join tool; `report_boundary` and
  saved-layout joining work at 2-byte boundaries.
- **Tidy** a source file is project mode only; a GBA ROM project's C is the database's.

Only agbcc's free tools are needed; the BIOS, Nintendo's SDK and the cartridge logo never are (the demo's logo is
blank).
- **STL instances found by autopilot.** Compile the common containers with the game's compiler (map, set, list,
  vector, string, deque over int, std::string, pointers) and name the game's functions that are one of their
  instances, the explicit instantiation added to their files, without an agent (name_instance does it one at a time):
  on a 2003 PC game 136 at least, 115 of them open.

### The flag survey for every console

The survey builds each file with its console's other flags, which needs flags a file can have of its own
(`Console.file_flags`): PC and V.Flash projects have them. ROM projects (N64, PS1, PS2, PSP) build with one compiler
per range (the compiler map), where the judge's survey already tries compilers; DS projects choose a CodeWarrior
version per file but not flags, and GameCube/Wii and public decomps build with their project's own build. Each gets
the survey once its files can have flags of their own (`file_flags`, `set_file_flags`, `survey_variants`).

### Newer Windows games (Visual C++ 2012, 2013, 2015 and 2019+; 64-bit)

PC projects build with Visual C++ 6.0 to 2010 and 2017 (phases B and C are done, and 2017's games: Recently done). The
import already tells a newer game apart (its build, /GL, 64-bit, DRM); what's left, one phase at a time. Visual C++ 2017's
compilers are installed (`msvc2015`, Recently done), build 2015's and newer's games (the nearest the packs have), and can
be chosen per file. A game built with a Visual C++ no pack has (2012, 2013, 2019, 2022, or another build of a packed
version) builds with your own copy of it when you have one: the `visualcpp` kit (`kits/`), set up in Setup from your Visual
Studio's VC folder, matched to the game's Rich header by build (2015 and newer through wine); without one it builds
with the nearest pack's compiler, which little of matches until decompdecomp has that version. A new version also joins
a pack (2015's Update 3 is to join `msvc2015`, beside 2017) or comes in one of its own (`msvc2019`...: a `[msvcYYYY]` entry
naming its SDK in `headers`), and goes into `RICH_BUILDS`, so its games build with their own compiler instead of the nearest.

- **What 2005-2010 still lacks.** The newer exception-handling tables (`__CxxFrameHandler3`) need the stub rules
  tested again (a game rebuilt with 2010 tools: 6,583 stubs found; a 2005 game built without C++ exceptions: none).
  2005's RTM isn't in the pack: its Rich header build is SP1's (50727), so SP1 builds both, and a game of 2005-2006
  may need RTM (decomp.me's `msvc8.0`). wibo 1.2.0 doesn't run these compilers' linkers (`lstrcmpiW`, added to wibo
  after it), which only the demo's build needs. On a Windows computer the pack is untested: there the compilers need
  their C runtime (msvcr80, msvcr90 through side-by-side manifests, msvcr100), which wibo has built in.
- **D, 2012-2013, then 2015, then 2019 and newer.** The same, per generation: SSE2 float code by default from 2012,
  and one toolset for 2015's updates (Update 3 brought the new SSA optimizer). Until then 2015's games build with
  2017's 14.16, 2019 and newer's too, 2012-2013's with 2010 SP1. A game linking the C runtime from DLLs builds with
  /MD from 2015 on; older games doing so (msvcrt.dll, msvcr71...) don't yet. /MD is the whole project's, from the
  program: a DLL of the game's built the other way (/MT where the program has /MD, or the reverse) builds as the
  program does, and its calls into the C runtime may not match; the import says which. Giving each program its
  own needs per-file flags that a file keeps through split_file.
- **Files split off before split_file kept their flags.** Until #346 a file split_file made got its source's
  compiler but not its flags, so a file split off one built with /Oy- builds without it, and its open functions
  that keep a frame can't match. New splits get their own (`split_flags`); the files split before stay as they are
  until an analysis step (`WindowsPC.on_start`) gives /Oy- to each file whose functions keep a frame, has no entry
  in `file_flags.json` and no matched code, as step 6 did once.
- **E, whole-program optimisation.** With /GL the linker generates the code for the whole program, so one file's
  object says nothing about the program's bytes. Find out whether some functions can be judged by compiling their
  file with /GL and linking it with /LTCG against stubs; until then a mostly-/GL game isn't started.
- **Visual C++ 2017 on Windows, and /Zi under wine.** On a Windows computer the 2017 pack is untested. Under wine,
  /Zi with /FS fails (C1902: no mspdbsrv), which no project's build uses.
- **F, 64-bit games, what's left** (64-bit games start: Recently done). Each Visual Studio version's own 64-bit
  compiler, with its pack (2017's builds every 64-bit game until then); your own Visual C++ copies (the `visualcpp` kit)
  are now read for both their 32-bit and 64-bit compilers, including an x64-only copy, with distinct ids and
  target-filtered choices (user-supplied Wine compilers get the build environment even without a downloaded pack).
  Visual C++ 2019 and newer write a 64-bit C++ function's exception data in another form (`__CxxFrameHandler4`'s,
  their default), which `funclets_x64` doesn't read yet: such a game's funclets stay functions of their own, which no
  C makes. Autopilot's exact drafts of tiny shapes (`drafts.exact`) read 32-bit code only: a 64-bit game gets Ghidra's
  drafts. PDBs and maps of 64-bit games are read as 32-bit ones are, untested on a real game's. A whole-program
  optimised game's cold parts of functions, which `.pdata` chains to a function elsewhere, stay functions of their
  own.
- **Debug builds of Visual C++ 7.0 and newer.** A game shipped as a debug build builds its files with /Od /ZI /GZ
  (Recently done), but only with 6.0: from 7.0 on the compiler writes debug information through mspdbsrv.exe, which
  wibo doesn't run, so with /Zi, /ZI or /Z7 it makes no object at all, and /RTCs alone gives a different frame than
  /ZI's. Until wibo runs it (or the compile goes through wine), those games' debug files keep /O2 and say why.

### PSP: encrypted programs, ZSO images, imported names
Most retail PSP programs (EBOOT.BIN) are encrypted, and decrypting them takes Sony's keys: decompdecomp doesn't
carry them, so the user imports a decrypted copy (PPSSPP can save one). A pinned, checksummed decrypter installed
from Setup, like a compiler, would let a UMD image import as it is, and its encrypted modules with it (left out
now). Also: a module's own $gp isn't the judge's (one per project: a module that keeps small data where the main
program doesn't gets its own flags, but its $gp-relative data is named from the main program's $gp), its imported
variables (.rodata.sceVstub) aren't named, ZSO images (LZ4) aren't read, SN's pspsnc is tested on the demo only (no
SN-built game was at hand: the readable one is CodeWarrior's, the others encrypted), and the 2.4.1 CodeWarrior some
games were built with isn’t archived (3.0.1 matches small functions; bigger ones unverified).

### PSP drafts: the Allegrex's own instructions
m2c has no Allegrex target: the EE's reads PSP code, and knows `seb`, `seh` and `madd` but not `min`, `max`, `ext` or
`ins`, which PSP GCC emits from plain C. Drafts have `M2C_ERROR(unknown instruction)` there, and those functions
rarely match from autopilot (the guide tells agents what each one is). Rewriting them for m2c before it reads the
code (`min` as `slt` and `movn`, outside delay slots) would give those drafts their arithmetic back.

### Windows distribution

The Windows release MSI bundles Python and the app, creates Start and desktop shortcuts, and updates
through the app. Next: sign the installer and check for WebView2 and WSL during setup.

### Better splits reach existing ROM projects

A ROM project (N64, PS2) is split once, when it's made: a better split (code splat misses, function ends, compiler
ranges) only reaches games added after it. DS projects get theirs at start (`NDS.ANALYSIS`,
`ForkEngine.reanalyse`): versioned, kept only when the rebuild is unchanged, and the project's activity says so.
ROM mode needs the same, with more to carry: a split version in each project, and on start a new split whose
functions take over the old ones' work (matches, attempts, notes, claims) by address, kept only when every matched
function still matches and the export still rebuilds the game byte for byte. Functions the new split cuts or joins
go back to the queue with their old attempts as notes. Each improvement to the split bumps the version.

### How much usage each agent has left

Named Claude accounts can be assigned to helpers, with separate recorded usage (#45). Remaining allowance is
still planned. A window that shows, for each agent you use, what's left of its limits: the 5-hour and weekly limits of Claude Code
and Codex, and a monthly limit or the credit left on an API key where the provider says it. Helpers already wait for a
usage limit to reset; this shows it before they hit it, so you can pick which agents to start.

### Big functions for every model

In a DS game at 58%, functions under 400 instructions were mostly matched, and 25 of the 29 over 400 were open:
40% of the code left, 10 of them never compiled. Agents of free models released them as "too big to transcribe in
one go", and they're right about the medium: a big function's Ghidra draft is 10-25 KB of C, more than one
compile_and_diff a model with a small output limit can send, and its assembly takes most of a small context.

The big ones that matched show the way. A 2,793-instruction switch matched in 2 compiles as 125 lines of C, and a
1,272-instruction one by a free model, in 2 compiles too: their cases are long runs of the same calls with other
numbers, and the agent wrote one-letter macros for them (`#define A(x) func_0206d4f8(x, 1)`). Two of the untried big
functions are in that file, macros defined, and their briefs don't show the match: a matched look-alike's C is shown
only under 3,000 characters.

1. **Briefs for big functions** (no new tool). Over 400 instructions, the brief says how such functions matched
   (macros for the runs of calls that repeat, the file's own macros listed), and shows a matched look-alike's C
   whatever its length, with its macros.
2. **One case at a time.** A `compile_part(function, part, code)` tool: the function's current C stays in its file,
   one part (a switch case, from the target's jump table: ARM's `add pc, pc, r0, lsl #2` and the branches after it;
   or a block between labels) is replaced, the unit is built and judged as always, and the answer is that part's
   rows of the diff. A first compile sends the skeleton (prologue, the switch, empty cases, epilogue). Each call
   carries 100-200 instructions' worth, which any model handles. The judge doesn't change: the function matches
   when objdiff says 100% for all of it.
3. **Several agents on one function, at once.** With parts, a big function can be held in parts: each agent claims
   a part, works on it with compile_part, and its change stays when the function's score gets no worse and no
   other part's rows get worse (the compiler allocates registers over the whole function, so a case can move
   another's; such a change is refused, saying which part moved). Agents see each other's parts land, through the
   file, and notes per part. Briefs give each agent its part's assembly only.

Measure each step on that DS game's 25: how many get tried and how far, against the week before. Step 2 is what
matters most for free models: step 3 adds speed, and contention on one file, so it waits until 2 shows parts can be
worked on alone.

### CodeWarrior's libraries: the seams, and DS

The GameCube and Wii catalog (`consoles/gc_wii/libraries.toml`) leaves open the functions between the end of one
library and the start of the next (20 on a 20,000-function game: MSL's float wrappers before MetroTRK, the runtime's
last before MSL), since nothing says whose they are. Next: the order the archives are linked in (runtime, MSL,
MetroTRK in most games) and each archive's last function's name would close them. DS games link CodeWarrior's MSL
and runtime too; a DS project's are found today by the user's own SDK copy (`kits/`), and a ds-decomp project names
too few functions for the names catalog to help until its import names them.

### Libraries: from their text to their functions

`libid/` names a library its text gives away (zlib, libpng) but only finds the functions of one with constants or
signatures. Next: the functions that refer to a library's strings, and the ones beside them in its object's run,
as its; signatures made from a library's own build (its `.a`/`.lib`, or its source in `libs/` built with the game's
compiler: `match_libraries` does that in ROM projects, and project mode doesn't yet); a shared signature collection
users can add to. The algorithms' constants miss code whose tables were computed beforehand (an RC5 with its key
already expanded holds none of RC5's constants): agents' `report_library` covers those.

### Library decomps built locally

Twins across your games already match library code you matched once. The next step: match library decomps and
libgcc/newlib, built on your computer with the project's compiler (libultra on N64, the PS2 SDK libraries), and try
them as twins. Library sources are fetched only when you ask, never bundled: SDK code is the console maker's
copyright.

### Globals in project mode

The Globals tab lists a ROM project's data symbols from its symbols table. A project-mode game (GameCube, Wii,
Windows PC, Xbox, DS, V.Flash, PS4, public decomps) keeps its data in the project's own files, so its tab says
so and lists nothing yet. It needs a reader for dtk's and ds-decomp's symbols and for the PC project's data,
through the console's connector.

### Names from another build you own

Many games have a second build with symbols: a demo, a prototype, or a port to another platform. C++ symbols say the
class and the parameter types, so carrying them over gives agents real signatures. Pair functions by the text and
constants they use, spread the pairs through the call graph, and let the user approve the names in bulk (as boundary
reports are approved now). Names only: matching is unaffected. It also names the classes `get_class` finds.

### C++ classes and struct layouts for PowerPC and ARM

The class recovery reads MIPS and x86 (Windows PC: RTTI's names, the classes of code built without it, and their
fields: done), and struct layouts read MIPS and x86 loads and stores. Left: GameCube and Wii (CodeWarrior: the vtable
pointer often isn't at offset 0) with a PowerPC reader, and DS with an ARM one, in fork mode: a class reader and the
processor's `Arch.field_accesses` (`arch/ppc.py`, `arch/arm.py`), which `classes.from_facts` and `structs.py` use as
x86's do (`arch/x86_fields.py`). GBA gains the ARM reader too. Until then their agents aren't offered `get_class` or
`guess_struct`.

### Exports that are the game's own source

An export a person builds and mods as if it were the original source tree: plain C, real headers, a plain Makefile,
no decompdecomp machinery; the byte-matching build beside it (`make match`). Started on Linux:
`consoles/linux/export_clean.py` writes what only the matching build's linker script supplied as C, each change kept
only where GCC 2.95 still builds the file's code (both, `#ifdef NON_MATCHING`, where not), and `make` compiles the
tree with the system's gcc and libraries (`make asan`: AddressSanitizer). Left, in this order:

- Reads that depend on where variables sit: a read of rows past a table's end is written as the table it lands in
  (done, under NON_MATCHING: `initMaxAmmo[Difficulty - 1]`); more come from running `make asan` longer.
- One prototype per function: module headers (`player.h`, what the rest of the program reads of player.c) replace
  `common.h`'s declarations and its per-file copies (done), but where two files declare a function differently each
  keeps its own declaration, and a caller's `__asm__` redeclarations stay where the header's prototype changes code.
- Names: an offset into a variable is its field (done, by the game's own types), a constant read from the program's
  data is its literal in a plain build (done); left: a `.set` alias as the name itself where another file's
  declaration blocks it, and an offset into a variable whose type has no layout.
- Floats the game's in the plain build: GCC 2.95 rounded an x87 value only where it stored a float, so the same C
  gave a newer GCC's build other floats (an arcade game's frames some pixels off). `make floatcheck`
  (tools/floatcheck.py) calls each float function of the matching build and the plain one with the same random
  arguments, and the export searches for the C that says what the game's code did (a value kept exact as a long
  double, a float returned with all 80 bits, a literal read as a double), NON_MATCHING, a file built with
  -fexcess-precision=standard where that brings it closer, else GCC's default with `volatile float` where the game
  rounded (done: on that game a lockstep of 45 frames is 0 pixels, QuatMul and the slerp as a hand-made patch had
  them). The check links the game's own other files, so a callee's out-arguments are the game's (stubs only where a
  function won't run with them), and a product GCC 2.95 spilled to a float slot mid-expression is a `(float)` cast
  (done). Left: functions that only crash or loop on the check's random memory, branch coverage reported per
  function, and plain builds other than x87's (SSE: other floats).
- A source file made one file per function joined whole: a table a function copies from a literal the match placed
  (`memcpy(vlist, "", sizeof(vlist))`) is the local array's initializer it was (done: an arcade game's last such file
  is whole).
- Then Windows PC projects, to the same end: a relink with Visual C++'s own LINK.EXE from the delinked objects
  (done: `ninja relink`, tools/relink.py; four games of 1999-2008 relink with every section byte for byte), then
  the program as assembly source (done: Export's source/, MASM that Visual C++ 6.0's assembler makes the user's copy
  from, so a project builds without it), and that source, edited, linked again, with the C (done: `ninja relink`
  with source/, `ninja relink-source` without C), and the data as C (done: Export's source/data/, and a global the
  C defines taken from it; a table of records as an array of a struct of its own, done; the game's DLLs, relinked
  and as source, done; an Xbox game's XBE relinked, done: `ninja relink` writes its default.xbe; reccmp, the LEGO
  Island decompilation's tool, reads the export: its annotations above each function and global, its project files,
  and `ninja reccmp`, the relink with a PDB, done; the relink names each global that differs, done). Left: the fields'
  names and types from the code's reads (structs.py), and an Xbox project's Export as source (Export writes none
  for an Xbox project yet: `Xbox.export_fork`).
- A function no C matches yet as C in the plain build: on its page, "Close enough: use in plain builds" keeps the
  editor's C (compiled and scored first, not a match), and a Linux export's file has it `#ifdef NON_MATCHING` beside
  the function's assembly (done: a 513-function Linux program's last three functions). Left: a function whose file
  isn't one C file yet (its own `.s`: the plain build would need its C beside it), and the other consoles' exports,
  which have no plain build to take it (`Console.plain_build`).

### A modding-ready check for the export

The export rebuilds the game byte for byte; mods need code that can move. Build a second copy with padding inserted
and report every address that is still hard-coded ("93% movable, 41 addresses left"). The matching build stays as
it is. A Windows PC project's `tools/relink.py --pad` moves everything already; what's left there is saying how much
of a program without base relocations is taken on trust (its data's pointers found by their values) and running it
moved on Windows.

### A failed build step counts against its unit in make-built forks too

In a fork built with ninja, a unit whose build fails at a step before its object (objects linked into one, a
generated source) counts as not building: `ninja -t query` says what each failed step goes into. A make-built fork
has no such query, so only the failed target itself is counted, and an edit that breaks such a step there can still
be kept as breaking nothing. Make's own dry run (`make -n -W <file>`) or its database (`make -p`) could say the same.

### Jump tables in COFF objects

A project's judge compares switch jump tables only in ELF objects (GameCube, Wii, DS, V.Flash, PS2 and PSP forks):
a PC or Xbox game's COFF objects give no verdict. Visual C++ keeps a switch's tables in the function's own .text,
after its code, which objdiff shows as part of the function, but whether a table sending cases elsewhere can still
read 100% with relocation targets left uncompared hasn't been checked. A delinked PC unit with a switch, its cases
swapped in the C, would say; if it does read 100%, the same comparison of entries (offsets in the function) reads
COFF's relocations.

### What a project room's member can't ask the host for yet

A member of a project room (GameCube/Wii, PC, DS, V.Flash) sends its agents' edits, splits, joins, renames, compiler
tries and boundary reports to the host, which makes them and commits; the member follows the host's tree. Three
tools are refused on a member instead ("in a room, the host's project decides..."), so its agents can only leave a
note: a file's language (`set_file_language`), a template instance's name (`name_instance`) and a flag search
(`search_flags`). Each wants a `/collab/...` route the host runs on its copy, as `/collab/try_compiler` does.
In ROM and project rooms alike, a compiler range an agent suggests is checked (`app/rangecheck.py`) and kept on the
host, but the range checks' results and the judge's compiler survey aren't shown on a member's screen: the member's
Compilers panel says the host decides, with nothing of what the host found.

### Compiled objects kept in project mode, and for WSL's and the VM's compilers

The object cache (`compile_cache.py`) serves `compiler.compile_source`, which ROM mode uses for every compile. A
project's attempts are built by the project's own build (ninja, make), one unit at a time, so a fork's permuter
still compiles a variant it built before again: its key would be the unit's whole source after the edit and the
unit's command. Compilers run in WSL or the macOS Linux VM, a kit the user brought, and a Linux game's library
headers (folders no manifest pins) compile fresh every time too: fingerprinting their copies would include them.

### Processor observations for PowerPC, x86 and ARM

The observations under compile feedback (`Arch.diff_observations`) read MIPS only. PowerPC's frame (`stwu r1, -N(r1)`
and the saved GPRs above it), x86's (`sub esp, N`, the pushes) and ARM's (`push {...}`, `sub sp, #N`) say the same
things in their own words, and their register chains read alike; ARM has no delay slots. Each needs its reader and
the objdiff spelling of its rows (`Arch.objdiff_rows`).

### A list of open rooms (to investigate)

Asked for by a user: a page where you see the rooms running now and join one. Hosts would still host their own
rooms, as now (the host's decompdecomp is the room, through its tunnel or address); a small directory server would
only list the public rooms whose hosts chose to list them: the game's name and hash, the platform, % matched, members,
and the room's address, dropped when the host stops answering. Joining is unchanged: the guest's own copy of the game
must have the host's SHA-1, and only the work travels.

Before building it, find out:

- **Is it allowed?** What a public directory of rooms means legally for the project, in the places it's used: what
  it may show (titles are trademarks: name only, no box art or screenshots), whether listing a room makes the
  directory responsible for what the room does, and what notice-and-takedown it needs. Check that nothing a listed
  room sends is the game's code or data, for git projects too (forkroom.py: what a joining guest gets of the host's
  tree).
- **Who runs it, and for what cost.** The site is static (GitHub Pages), so the list needs a host of its own; a
  small worker with a heartbeat per room may be enough.
- **Abuse and privacy.** Listing is opt-in per room and off by default; a room on a plain address shows the host's
  IP, so only tunnelled rooms could be listed; room names need limits, and a host or the directory can delist one.

The answer goes here: build it, build part of it, or not, and why.

### `decomp serve`: a TUI that acts, and browsers you can unpair

The TUI only reads. Next, in rough order: a function's source, assembly and diff; actions on functions; steering the
agents; setup and import ([docs/TUI.md](docs/TUI.md#roadmap) has the list). A paired browser stays paired until the
app stops: a list of the paired browsers, with a way to end one, would suit a server several people log in to.

## Later

- **Unpairing one browser under `decomp serve`.** A paired browser's session lasts until the app stops; there's
  no way yet to end one session (a lost laptop) and keep the others.
- **Padding by processor (x86).** Retiring a pure-padding split head (editing.py `_cut`) asks the processor
  (`arch/`) for its own filler: MIPS zero, ARM/Thumb and PPC nops are now recognised and those padding heads
  retired. x86's reader exists (`arch/x86.py` — `0xCC`/`0x90` and the standard multi-byte nops) but isn't wired into
  a split path yet: `_cut` is ROM-only and PC/Xbox are project mode, so x86 padding heads aren't retired.
- **Better look-alikes.** A second measure (edit distance over opcodes) next to today's, and shared runs of
  instructions, which find inlined helpers and macros. Needs PowerPC and x86 opcode readers.
- **Decoders for data formats.** Tools that decode N64 display lists, PS2 GS/VIF packets and GameCube GX command
  lists for agents.
- **The permuter's C, tidied.** A matching variant from decomp-permuter can be hard to read; a polishing helper
  could tidy it, still matching.
- **Polish in the drafts.** Methods of known classes are drafted as `Class::method` in the brief; the polishing pass
  doesn't use them yet.
- **A Flatpak** on the GNOME runtime.
- **macOS signed/notarized** distribution and a menu bar tray icon.
- **macOS CPU and file-size caps** for compiler processes (Linux uses prlimit; macOS has the memory watchdog,
  `limits.CompilerMemoryWatchdog`).
- **Windows memory caps** for compilers and project builds: the Job Object each one already runs in (`limits.attach_job`,
  which stops the whole tree at the time limit) can also cap its memory, as Linux's scopes and macOS's watchdog do.
