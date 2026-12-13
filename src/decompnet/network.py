"""The coordination core under the app's engine (app/engine): who works on what, what counts as a match, and what
everyone has learned.

Every public method here is one agent-facing action. They return plain text because the consumer is an LLM reading
a tool result.
"""

from __future__ import annotations

import collections
import difflib
import hashlib
import json
import math
import re
import secrets
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import agents, scoring
from .arch import advice as arch_advice
from .compiler import compile_source
from .elfobj import FunctionObj, Reloc, extract_function
from .project import compiler_config, compiler_for
from .store import Store

SECONDS_PER_MINUTE = 60
CLAIM_TTL = 30 * 60
# A function an agent just released goes to the back of the queue for this long, for every agent: the next one
# starts on something fresh instead of passing the same function back and forth. Asked for by name, it comes at once.
# For agents of the released one's model family it stays at the back until the shared header or the compiler changes
# (see model_family): only 5.5% of released functions ever matched later, and another try by the same model mostly
# fails the same way.
RELEASE_COOLDOWN = 15 * 60
# A model whose agents gave a function back this often (since the shared header or the compiler last changed) isn't
# handed it again: another model, or the change, may do better. Ordering it last wasn't enough once nothing else was
# left: on a PC game with 114 open functions four helpers of one model gave most of them back 10-11 times in two hours
# (one 9 times with the same "test byte vs dword" note, one 8 times as alignment padding waiting for a second model's
# verdict). Not by name, nor as another's `needs`, either (Network._model_gave_up).
MODEL_GIVE_UPS = 3
# The family of a helper's model, from its name (app/agents.py helper_name: kind-model-n): its agent's, when the
# agent runs one maker's models (agents.FAMILIES: Claude Code Anthropic's, Codex OpenAI's, Antigravity Google's),
# else the model the name says (opencode and API helpers).
MODEL_FAMILIES = {"opus": "claude", "sonnet": "claude", "haiku": "claude", "fable": "claude", "o3": "gpt", "o4": "gpt"}
# When compile_and_diff tells an agent to move on: after this many compiles in a row that didn't beat its best score,
# by the function's size (the first number of instructions it's under). Functions that match mostly do in the first
# few compiles (up to 20 instructions: 43%, 29%, 17%, 11% of the first four compiles matched, October 2026), so small
# ones get few; big ones get more, as long as the score keeps falling.
STALL_BUDGET = ((32, 3), (64, 4), (128, 6), (256, 8))
STALL_BUDGET_BIGGEST = 10
# A near-match (its best score at most NEAR_MATCH_SCORE above 0: a few register or order rows left) gets at least
# NEAR_MATCH_BUDGET compiles. Functions a person matched by hand in under 22 compiles had sat with helpers for 300-440
# attempts at scores 10-15, each helper told to move on after 3-6 compiles and handing over the same dead ends: the
# last rows need several individually neutral edits combined, which a short budget never lets anyone reach. A compile
# that ties the best with a diff not seen at it (attempts.diff_digest) counts as progress there too (_no_better).
NEAR_MATCH_SCORE = 50
NEAR_MATCH_BUDGET = 20
STALL_LOOKBACK = 16  # compiles stall_note reads back without a claim (more when a near-match's budget is bigger)
# The most compiles without a better score one claim gets on a function, as a multiple of its move-on number
# (compile_limit). The move-on number counts them in a row, so one better score now and then started it again, and an
# agent whose own instructions said to keep trying went past it: one spent a 5-hour plan limit on one function
# (n-delic/decompdecomp#286). This one counts them over the whole claim (_no_gain); a compile that beats the claim's
# best doesn't count, so a big function that keeps getting better is never cut off (STALL_BUDGET stops growing at 256
# instructions, and a flat count gave a 2000-instruction function as few compiles as a 300-instruction one). A tie
# at the best with a new diff does count here, so a near-match's widened budget still ends. Past it, compile_and_diff
# refuses and release_function goes through. Who it doesn't hold: LIMIT_EXEMPT (decompdecomp's own workers, "you").
COMPILE_LIMIT = 2
# The game's own code (an SQL condition on `functions`): not what the project sets aside as library code, middleware
# or the C runtime (config/<version>/set_aside.json, objdiff.game_measures; while its scope is the game's own code).
# (meta's set_aside, as store.py's triggers copy it: the counts' index holds it)
GAME_CODE = "aside_mark IS NULL"
# A copy of another function of the game (an SQL condition on `functions`): the same code in another of its programs
# (a V.Flash game's modules each link its engine again: config/<version>/copies.json). It's counted once, as its
# original, and no agent takes it: twins match it when its original matches.
COPY = "copy_mark IS NOT NULL"  # (meta's copy_of, as store.py's triggers copy it: the counts' index holds it)
# Set aside, for any reason (an SQL condition on `functions`): no C makes it (status asm: hand-written assembly, a
# piece of a function, agents' verdict), it isn't the game's own (GAME_CODE), or it's a copy (COPY). Every count
# takes it off the total and off what matched, so a matched library function doesn't count either.
# A function the user marked good enough (Network.mark_good_enough) is out of the agents' way like one set aside,
# but its code is still the game's to match: it stays on the total, unmatched.
SET_ASIDE = f"((status = 'asm' AND enough_mark IS NULL) OR NOT ({GAME_CODE}) OR {COPY})"
# The counts a project's page and the project list show (functions, matched, bytes, set aside), as SQL columns
PROGRESS_COLUMNS = (
    "COUNT(*) AS total, SUM(status='matched' AND NOT {a}) AS matched, SUM(size) AS bytes, "
    "SUM(CASE WHEN status='matched' AND NOT {a} THEN size ELSE 0 END) AS matched_bytes, SUM({a}) AS set_aside, "
    "SUM(CASE WHEN {a} THEN size ELSE 0 END) AS set_aside_bytes").format(a=SET_ASIDE)
# The functions still in the game's build: not one a measure found gone (a piece joined to its function, kept for its
# attempts and notes; ForkEngine.sync marks it), which the map and every count leave out (meta's gone, copied too)
IN_BUILD = "gone_mark IS NULL"
BRIEF_NOTES = 8  # the newest notes on a function its brief shows
TRIED_ROWS = 8  # rows of the brief's "already tried at this best" table (Network.tried_at_best)
TRIED_SCANNED = 400  # the newest attempts at the best that table reads
REPEATS_KEPT = 4096  # compile results kept in memory for repeat_of
# events after which earlier compile results don't stand for a repeat (bump_generation): a header, a source file, a
# name, the compiler, the project's files changed
GENERATION_EVENTS = frozenset({"context", "source", "rename", "compiler", "split", "files", "sync", "link", "import",
                               "fork", "collab"})
NOTE_CHARS = 4000  # a note longer than this is cut: notes are for findings, not code dumps
NOTES_FOUND = 20  # search_notes' answer at most
# The agent that released a function doesn't get it back automatically for this long, or until its run ends (the
# app writes a 'freed' event when one of its helpers stops). It used to be kept off every function it ever
# released: helper identities are reused by name across runs (claude-haiku-1..8), so on a demo fork four Haiku helpers
# found "nothing left to claim" among exactly the ten functions their names gave up on in earlier runs, while a new
# Opus helper claimed at once. After that the function still comes to it last.
SELF_RELEASE_WINDOW = RELEASE_COOLDOWN
MACHINE_AGENTS = ("autopilot", "permuter", "deep-permuter")  # decompdecomp's own workers: their claims never mean "given up on"
# ("deep-permuter": the Deep permuter's, #244, before it and Deep search became one (app/deep.py, which takes no
# claim at all); kept so its records still read as the app's own)
# Who the claim's compile limit (COMPILE_LIMIT) doesn't hold: decompdecomp's own workers, and "you", the person trying
# a function by hand in the GUI (its Try button claims the function too). The limit stops an agent spending a plan's
# tokens (n-delic/decompdecomp#286); a person isn't, and the GUI showed its refusal as a bare "It didn't compile:"
# telling them to call a tool they don't have.
LIMIT_EXEMPT = ("you", *MACHINE_AGENTS)
MACHINE_AGENT_IDS = f"SELECT id FROM agents WHERE name IN ({', '.join('?' * len(MACHINE_AGENTS))})"
# "No C makes this" (release_function's not_c): on a DS game five to seven agents in turn took each piece of another
# function, found it couldn't be C and gave it back, saying so in a note that changed nothing. Once this many agents,
# of this many models (one model's blind spot isn't proof), say so, it's set aside: no one is handed it again, and
# the user can give it back (reopen).
NOT_C_AGENTS, NOT_C_MODELS = 3, 2
SEEN_EVERY = 5  # seconds between writes of an agent's last_seen (online means seen in the last 30)
LAST_DIFF_PAGE = 400  # rows of a diff last_diff shows at once (Network.last_diff)
# The same verdict in agents' notes, from before release_function took one (Network.not_c_from_notes): words that say
# no C at all makes the code. Not a note about compiler flags: "flag-blocked" code may match with other flags.
# On every project of a user (October 2026) no function later matched had three agents' notes saying so.
NOT_C_NOTE = re.compile(
    r"\bany\s+(standalone\s+|plain\s+|valid\s+)?C\b[^.;:]{0,40}?\b(can|could|will|would)\s*(not|n't)\s*"
    r"(produce|emit|express|generate|make|reproduce|compile to|match)"
    r"|\bno\s+(standalone\s+|plain\s+|valid\s+)?C\b[^.;:]{0,40}?\b((can|could|will|would)\s+)?"
    r"(produces?|emits?|express(es)?|generates?|makes?|reproduces?|compiles? to|match(es)?)\b"
    r"|not\s+(expressible|producible|writable|writeable|reproducible|representable|reachable)\s+(in|as|from|with)\s+"
    r"(plain\s+|standalone\s+)?C\b|not\s+C-(expressible|producible|writable|reproducible)"
    r"|cannot\s+be\s+(written|expressed|produced|reproduced|represented)\s+(in|as|from)\s+(plain\s+|standalone\s+)?C\b"
    r"|hand-?written\s+(\w+\s+){0,2}(asm|assembly)|(not|isn't)\s+a\s+(real|standalone|callable)\s+function"
    r"|unmatchable\s+(standalone|in\s+C|from\s+C|as\s+C)", re.I)
# (a CPU's condition flags are no compiler's: "reuses the flags of the cmp" is why some code is hand-written)
FLAG_NOTE = re.compile(r"flag-blocked|\b(compiler|compiler's|project|project's|build|game's|its own|other|different|"
                       r"right|wrong|these|those|default)\s+flags\b|flags?\s+(search|blocked)|-O[0-3s]\b|-framepointer|"
                       r"-mips\d|try_compiler|search_flags|compiler range", re.I)
# Routing between models (claim_row): on an N64 game free models matched 14-25% of the functions they claimed and
# spent 17-31 compiles a match, stronger ones 42-77% and 3-6, and every model was handed the functions the others
# gave up on. A model well behind the strongest one at work leaves functions given up on ESCALATE_AFTER times to it;
# the strongest takes those first. A model's share: its matches over its claims in the project, pulled towards the
# game's overall share while it has made few.
ESCALATE_AFTER = 3
WEAK_SHARE = 0.6  # of the strongest model's share: below it, a model is the weaker one
ROUTE_PRIOR = 10  # claims' worth of the overall share
ROUTE_ACTIVE_SECONDS = 3600  # the models at work: claimed something this recently
ROUTE_MIN_CLAIMS = 20  # claims a model has made in the project before it's judged
# Twins first (see app/twins.py): a function whose code the game has more than once (boost: how many more times)
# and isn't too big or given up on, best value per instruction first; its twins (boost -1) last, as they match for
# free once it does.
TWIN_MAX_INSNS = 400  # a bigger function waits its turn by size, twins or not: one match of it takes long
TWIN_MAX_ABANDONS = 2  # agents gave it back this often: it's hard, twins or not
# value per instruction: the copies a match brings, over the size; SQL divides integers, so it's scaled up, and a few
# instructions are added so a two-instruction twin doesn't beat a real function with many copies
TWIN_VALUE_SCALE, TWIN_SIZE_FLOOR = 64, 16
# The value orders only the twins that come first: one given up on waits by size like any other function. Counted for
# every twin, it put twins given up on ahead of every untried function: overnight on a game, eight agents passed 41
# two-instruction twins no C compiles to around, each one back after every RELEASE_COOLDOWN (1,025 turns, no match).
# the functions an agent's model gave back MODEL_GIVE_UPS times since the last change (Network._given_up_args)
_GIVEN_UP = ("SELECT detail FROM events WHERE project_id=:pid AND kind='release' AND created_at > :changed "
             "AND agent_id IN (SELECT value FROM json_each(:same)) GROUP BY detail HAVING COUNT(*) >= :give_ups")
_TWIN_FIRST = f"(f.boost > 0 AND f.n_insns <= {TWIN_MAX_INSNS} AND f.abandons < {TWIN_MAX_ABANDONS})"
_TWINS = (f"{_TWIN_FIRST} DESC, "
          f"CASE WHEN {_TWIN_FIRST} THEN (f.boost + 1) * {TWIN_VALUE_SCALE} / (f.n_insns + {TWIN_SIZE_FLOOR}) ELSE 0 "
          f"END DESC, f.boost < 0, ")
# Where in the game a function is says much about its chances: on GTA San Andreas small functions matched 19-28% of
# the time in most of the game and 87% in one part of it; on Mario Kart 64 one part 19%, the rest 71-85% (October
# 2026). Mostly another compiler or flags built the bad parts. So among functions of about the same size, the one
# from the part where matches happen comes first (its share of tried functions matched, pulled towards the game's
# overall share while little there is tried), and a part that keeps failing comes after everything else: more
# agents won't fix a wrong compiler, the compiler map and range checks will.
REGION_BYTES = 0x40000  # one part of the game: 256 KB of code
REGION_PRIOR = 8  # tries' worth of the game's overall share, so a part judged on two functions isn't judged yet
FAILING_SHARE, FAILING_TRIED = 0.15, 20
SIZE_STEP = 64  # instructions: functions within one step are "about the same size"
FINISH_SIZE_STEP = 32  # the same for "finish", in finer steps: there the file closest to done decides within one
_REGION = (f"(SELECT vram / {REGION_BYTES} AS region, SUM(status = 'matched') AS won, "
           f"SUM(status = 'matched' OR attempts > 0) AS tried FROM functions WHERE project_id = :pid "
           f"AND status != 'asm' AND vram IS NOT NULL GROUP BY region)")
_SHARE = f"((COALESCE(r.won, 0) + {REGION_PRIOR} * :overall) / (COALESCE(r.tried, 0) + {REGION_PRIOR}))"
_FAILING = f"(COALESCE(r.tried, 0) >= {FAILING_TRIED} AND {_SHARE} < {FAILING_SHARE})"
# Prerequisites (release_function's `needs`, the waits table): a function an agent found needs another one first
# (a callee whose convention or body it depends on, a helper the original inlines) waits, claimed after everything
# else, until that one matches; the one it waits for is claimed first meanwhile; once it matches, the waiting one
# comes first, once (its row goes when it's claimed).
# (two functions waiting for each other don't wait: each one's convention came from the other, a caller and its
# callee in one file, and they match together in one batch compile, so the queue mustn't hold both back for good)
WAITING = ("SELECT w.function_id FROM waits w JOIN functions n ON n.id=w.needs_id WHERE n.status != 'matched' "
           "AND NOT EXISTS (SELECT 1 FROM waits w2 WHERE w2.function_id=w.needs_id AND w2.needs_id=w.function_id)")
READY = "SELECT w.function_id FROM waits w JOIN functions n ON n.id=w.needs_id WHERE n.status = 'matched'"
WANTED = "SELECT w.needs_id FROM waits w JOIN functions b ON b.id=w.function_id WHERE b.status = 'open'"
# (a failing part waits even for its twins: they'd fail the same way)
_EASIEST = (f"{_FAILING}, " + _TWINS + f"f.abandons > 0, (f.n_insns + {SIZE_STEP - 1}) / {SIZE_STEP} ASC, "
            f"{_SHARE} DESC, f.n_insns ASC")
STRATEGIES = {
    "easiest": _EASIEST,
    # what nobody gave up on, small first; among functions of about the same size, the files closest to done (a
    # file is linked into the game once all of it matches). Leftovers agents released again and again come last,
    # or a crowd of agents spends its time passing the hardest functions around.
    "finish": f"{_FAILING}, " + _TWINS + f"f.abandons ASC, (f.n_insns + {FINISH_SIZE_STEP - 1}) / {FINISH_SIZE_STEP} ASC, "
                       "(SELECT COUNT(*) FROM functions g WHERE "
                       "g.project_id=f.project_id AND g.unit=f.unit AND g.status='open') ASC, f.n_insns ASC",
    # near-misses, the ones given up on least first (else every agent resumes the same stuck one)
    "closest": "f.best_score IS NULL, f.abandons ASC, CAST(f.best_score AS REAL) / (f.n_insns * 100) ASC",
    # the opposite: the lowest scores for their size first, those nobody has compiled after them, the ones given up on
    # least first among equals (a helper set below 99% to leave a Linux game's near misses to the others)
    "furthest": "f.best_score IS NULL, CAST(f.best_score AS REAL) / (f.n_insns * 100) DESC, f.abandons ASC",
    "hardest": "f.n_insns DESC",
    "random": "RANDOM()",
    # the functions agents have tried least, small first: a helper set to sweep what nobody has looked at
    "least_tried": "f.attempts ASC, f.abandons ASC, f.n_insns ASC",
    # functions nobody has compiled C for yet first (small first), then the rest
    "untried": "f.attempts > 0, f.abandons > 0, f.n_insns ASC",
    # the longest since anyone compiled C for it first, never first of all: a sweep that comes back round to each
    "oldest_checked": "(SELECT MAX(a.created_at) FROM attempts a WHERE a.function_id=f.id) IS NOT NULL, "
                      "(SELECT MAX(a.created_at) FROM attempts a WHERE a.function_id=f.id) ASC, f.n_insns ASC",
    # only functions no C has compiled for yet (never tried, or every try a compile error): a first pass over a
    # game, which stops when there are none (the filter is _SELECTED's :uncompiled)
    "no_compiling_c": "f.attempts ASC, f.n_insns ASC",
}
# What a project's owner can choose for the order helpers take functions in (its config's "claim_order"): each names
# the strategy it uses and the sentence agents read. Absent (""): the agent's own strategy, as before.
CLAIM_ORDERS = {
    "easiest": "smallest functions first",
    "hardest": "largest functions first",
    "closest": "functions closest to matching first",
    "untried": "functions nobody has tried yet first, then the smallest",
}

# the strategies that are filters too: the helper takes only what they name, and pauses when there's none left
FILTERING = {"no_compiling_c"}
# what an agent's name says of its effort ("claude-opus-high-1"): the same model whatever it was asked to think
EFFORT_WORDS = ("minimal", "low", "medium", "high", "xhigh", "max", "ultra")
# A helper's work selection (Settings of the helper, on its card): the order it takes functions in (a STRATEGIES
# name), functions below a match percentage only, at most so many compiles of one function, its own move-on number
# in place of the size's (STALL_BUDGET), and functions of so many instructions only (min_insns..max_insns: a strong
# model on the big ones while a cheap one takes the small; a GameCube game's 8 Haiku agents all worked the small end
# autopilot was matching too, and nobody the 4,400 of over 256 bytes). The user's choice, kept by the queue and the
# judge, not left to the prompt.
SELECTION_RANGES = {"match_below": (0, 100), "max_tries": (1, 10000), "stall_compiles": (1, 1000),
                    "min_insns": (1, 1000000), "max_insns": (1, 1000000)}
# yes-or-no parts of a selection: model_untried takes only functions no agent of its model has tried (any attempt,
# compile errors too; its effort aside: model_key), so a new model sweeps what it hasn't seen, beside the others
SELECTION_SWITCHES = ("model_untried",)


def model_key(agent_name: str) -> str:
    """The model an agent's name says, without its number and effort: claude-mythos-5-1-low-1 is claude-mythos-5-1,
    as claude-mythos-5-1-high-2 is."""
    base, _, last = model_of(agent_name.lower()).rpartition("-")
    return base if base and last in EFFORT_WORDS else model_of(agent_name.lower())


def write_renamed(db, rewritten: dict[int, str], judged: dict[int, str], swap) -> None:
    """A rename's matched sources, written: each the C it judged, renamed, unless the function's C changed while the
    rename was judged (a helper's make_readable of it, sent alongside): then that C, renamed. Writing the C read
    minutes before left a Linux game's function defining its old name under its new one, which nothing matched."""
    for fid, src in rewritten.items():
        row = db.execute("SELECT matched_source FROM functions WHERE id=?", (fid,)).fetchone()
        if row is not None and row["matched_source"] is not None and row["matched_source"] != judged.get(fid):
            src = swap(row["matched_source"])
        db.execute("UPDATE functions SET matched_source=?, best_source=? WHERE id=?", (src, src, fid))


class NetworkError(Exception):
    """An error meant to be shown to the agent as-is."""


class AmbiguousOverlayRead(NetworkError):
    """A function reads bytes at an address several ROM overlays load at, and its own ROM offset doesn't say which:
    the judge can't verify it (#230). Its own class so a check that changes no bytes can tell it from a break."""



def _no_better(scores: list[int | None], digests: list[str | None] | None = None) -> int:
    """How many of the last compiles in a row (oldest first in `scores`) didn't beat the best before them. With
    `digests` (each compile's diff_digest), a compile that ties the best with a diff not seen at that best counts as
    progress too: another set of differing rows at the same score is a new place to stand, and near-matches are
    finished by combining such individually neutral edits (NEAR_MATCH_BUDGET)."""
    best, since, seen = None, 0, set()
    for i, s in enumerate(scores):
        digest = digests[i] if digests is not None and i < len(digests) else None
        if s is not None and (best is None or s < best):
            best, since, seen = s, 0, {digest} if digest else set()
        elif s is not None and s == best and digest and digest not in seen:
            seen.add(digest)
            since = 0
        else:
            since += 1
    return since


def _no_gain(scores: list[int | None]) -> int:
    """How many compiles (oldest first in `scores`) didn't beat the best before them, in a row or not: the count
    compile_limit caps. A compile that doesn't build counts; the first one with a score doesn't."""
    best, n = None, 0
    for s in scores:
        if s is not None and (best is None or s < best):
            best = s
        else:
            n += 1
    return n


def diff_digest(rows) -> str | None:
    """A short digest of a compile's differing rows (marker and candidate text: ROM mode's scoring rows and objdiff's
    have the same shape), so two compiles at one score can be told apart: the same digest is the same diff."""
    bad = [(m, c) for m, _t, c in rows or () if m and m.strip()]
    if not bad:
        return None
    return hashlib.sha1(repr(bad).encode()).hexdigest()[:16]


# A note that says the function matches (written while a function that later stopped matching counted as matched,
# its best score 0): agents read it over the brief's real score and stopped
_SAYS_MATCHED = re.compile(r"already\s+(?:at\s+)?100\s*%|already\s+match(?:es|ed)\b|\b(?:is|was|now)\s+(?:100\s*%|"
                           r"matched\b|a\s+match\b)|100(?:\.0+)?\s*%\s*(?:match|identical)|\bscore\s+0(?![\d.])|✅\s*MATCH|"
                           r"byte[- ]identical|"
                           # "Matched 100% with plain C", "Matches 100% via compile_and_diff", "Compiles to 100% every
                           # time ... don't spend compiles on it": on an Xbox game a judge that misread units' objects
                           # gave score 0, and these sent later agents away from functions at 83-98%
                           r"\b(?:match(?:es|ed)?|compiles?\s+to)\s+(?:at\s+)?100\s*%", re.I)
_NEGATED = re.compile(r"\b(?:not|n't|never|no|without)\b[^.;]{0,24}$", re.I)


def says_matched(text: str) -> bool:
    """Whether a note (or a release's reason) says the function matches already."""
    return any(not _NEGATED.search(text[max(0, m.start() - 40):m.start()]) for m in _SAYS_MATCHED.finditer(text))


# A note that says little more than "already matches": on a function that doesn't, the brief leaves it out. Agents
# released 12 big open functions of a DS game, untried, on such notes ("Already 100% match on claim, no work needed"
# from a false 100% objdiff gave before #59), each one's note the next agent's reason.
ONLY_SAYS_MATCHED = 200


def stale_note(text: str, status: str) -> str:
    """A note as a brief shows it: one saying the function matches, on a function that doesn't, is marked out of
    date (the note itself stays as it was), so the brief's score is the number agents go by."""
    if status == "matched" or not says_matched(text):
        return text
    return ("[out of date: written when the function counted as matched; it doesn't match now, so go by the brief's "
            "current state] " + text)


# Notes about the setup rather than the function: a build that broke, an agent that stopped or couldn't sign in.
# In one project they took the brief's few note slots (108 "didn't build", 211 "Released because its agent
# stopped", one brief showing the same "didn't build" note twice) while the function's own findings fell off.
_INFRA_NOTE = re.compile(
    r"Released because its agent stopped|didn't build before this change|has to build again|"
    r"FAILED: build\.ninja|rebuilding 'build\.ninja'|subcommand failed|/bin/sh: \d+: \S+: not found|"
    r"nothing can compile|OAuth|Failed to authenticate|not logged in|session limit|usage limit|hit your \w* ?limit",
    re.I)
# A note saying the function can't get closer: true when it was written, until someone beats it (31 of 296 such
# notes in one project: "plain C plateaus here" at 68.3% on a function another agent took to 95.1%). "Floor" too, not
# C's floor(): a Linux program's function at score 1 kept "Floor is 851 for every source shape" in its brief.
_CEILING = re.compile(r"plateau|ceiling|not reachable|unreachable|can'?t (?:get|reach|go|be matched|match)|cannot|"
                      r"impossible|dead[- ]end|capped|stuck at|won'?t match|best possible|no way to|maxed|"
                      r"\bfloor\b(?!\s*\()", re.I)
_PERCENT = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d+)?)\s*%")
# "score 851", "it still scores 851", "best is now 701", "the floor is 851"
_SCORE = re.compile(r"\b(?:scores?|best|floor)\s*(?:(?:is|was|now|of|at|stays|=|:)\s*)*(\d+)\b(?!\s*%)", re.I)


def _superseded(text: str, best_score: int | None, best_percent: float | None) -> bool:
    """Whether an older note describes less than the function's best now: it says it can't get closer, or every
    score or match percentage it gives is worse than the best."""
    if _CEILING.search(text):
        return True
    pcts = [float(p) for p in _PERCENT.findall(text)]
    if best_percent is not None and pcts and max(pcts) < best_percent - 0.05:
        return True
    scores = [int(s) for s in _SCORE.findall(text)]
    return best_score is not None and bool(scores) and min(scores) > best_score


def _best_text(score: int, fn, percent: bool) -> str:
    """A best score as a brief gives it: its percentage too where the brief gives percentages (a project's)."""
    if percent and fn["n_insns"]:
        return f"{scoring.percent_text(max(0.0, 100.0 * (1 - score / (fn['n_insns'] * 100))))} (score {score})"
    return str(score)


def brief_notes(rows, fn, best_at: float | None = None, best_text: str = "", show: int | None = None,
                when: bool = True) -> list[str]:
    """A function's notes as its brief lists them (rows newest first: text, created_at, name, and best_then, the
    best score when it was written, which a note gives when the best has been beaten since). Notes about the
    setup (_INFRA_NOTE) are left out, with a line saying how many; a note given word for word more than once is
    shown once; an older note that said it can't get closer, or described less than the best now (`best_text`,
    reached at `best_at`), is marked superseded and goes after the others, and so does a longer one saying a function
    that doesn't match matches (stale_note): on an Xbox game three of a function's six note slots held such notes
    while the finding that got it to 92% came after them. At most `show` (BRIEF_NOTES)."""
    show = BRIEF_NOTES if show is None else show
    best_score = fn["best_score"] if fn["status"] != "matched" else None
    best_percent = None
    if best_score is not None and fn["n_insns"]:
        best_percent = max(0.0, 100.0 * (1 - best_score / (fn["n_insns"] * 100)))
    infra, wrong, seen, fresh, stale = 0, 0, {}, [], []
    for n in rows:
        text = (n["text"] or "").strip()
        if _INFRA_NOTE.search(text):
            infra += 1
            continue
        if fn["status"] != "matched" and len(text) < ONLY_SAYS_MATCHED and says_matched(text):
            wrong += 1
            continue
        key = " ".join(text.split())
        if key in seen:
            seen[key][1] += 1
            continue
        item = [n, 1, False]
        seen[key] = item
        if fn["status"] != "matched" and says_matched(text):
            stale.append(item)  # stale_note marks it below
        elif (best_at is not None and best_score is not None and (n["created_at"] or 0) < best_at
                and _superseded(text, best_score, best_percent)):
            item[2] = True
            stale.append(item)
        else:
            fresh.append(item)
    lines = []
    for n, count, old in (fresh + stale)[:show]:
        text = stale_note((n["text"] or "").strip(), fn["status"])
        # the best when it was written, when it's been beaten since: a note's claims are about that best, and some
        # say what can't be done in words no pattern catches ("the bundled egcs is a different build", "release
        # now"), which agents took over the brief's own score of 1 for hours
        then = n["best_then"] if "best_then" in n.keys() else None
        then_text = (_best_text(then, fn, "%" in best_text)
                     if then is not None and best_score is not None and then > best_score else "")
        if old:
            was = f"written when the best was {then_text}; " if then_text else ""
            text = f"(superseded: {was}best is now {best_text or fn['best_score']}) {text}"
        elif then_text:
            text = f"(written when the best was {then_text}) {text}"
        if count > 1:
            text += f" [noted {count} times]"
        who = f"{n['name']}, {_ago(n['created_at'])}" if when else f"{n['name']}"
        lines.append(f"- ({who}) {text}")
    if infra:
        lines.append(f"- ({infra} note{'s' * (infra != 1)} about builds that broke or agents that stopped left out: "
                     "they say nothing about this function)")
    if wrong:
        lines.append(f"- ({wrong} note{'s' * (wrong != 1)} saying it already matches left out: it doesn't match, "
                     "and only a compile shows how close it is)")
    return lines


@dataclass
class Agent:
    id: int
    name: str
    owner: str | None
    trusted: bool = False


def model_of(name: str) -> str:
    """An agent's model: its name less its number (claude-sonnet-5-5-1: claude-sonnet-5-5), and less the room member
    whose agent it is (alex.claude-sonnet-5-5-1, collab.Room.agent_for). With the member's name, one model on the
    host's computer and a member's counted as two, and two of its agents set a function aside as no C makes it."""
    name = re.sub(r"^[A-Za-z0-9_-]{1,24}\.(?=[A-Za-z])", "", name)  # (a member's name has no dot; a model's version,
    # m3.1 or 5.5, has a digit after its dot)
    return re.sub(r"-+\d+$", "", name)  # (some names have two dashes: opencode-minimax-m3.1-flash-free--1)


def set_aside(fn) -> dict:
    """Why a set-aside function is (SET_ASIDE: no C makes it, or it isn't the game's own code), for its page:
    {"set_aside": the reason, "not_c": whether agents agreed no C makes it}, or nothing."""
    meta = json.loads(fn["meta"] or "{}")
    if meta.get("copy_of") and fn["status"] != "asm":
        return {"set_aside": f"a copy of {meta['copy_of']}, the same code in another of the game's programs: counted "
                             "once, there, and it matches when that one does", "not_c": False}
    if fn["status"] != "asm" and not meta.get("set_aside"):
        return {}
    why = meta.get("asm_code") or (f"the same code as {meta['asm_twin']}, a matched assembly function"
                                   if meta.get("asm_twin") else "hand-written assembly")
    return {"set_aside": why, "not_c": "not_c" in meta, "good_enough": "good_enough" in meta}

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def model_family(agent_name: str) -> str:
    """Who made an agent's model ("claude-opus-1": claude, "opencode-deepseek-v4.1-flash-2": deepseek); an agent
    whose name says no model is a family of its own."""
    kind, _, rest = agent_name.lower().partition("-")
    if kind in agents.FAMILIES:
        return agents.FAMILIES[kind]
    word = re.match(r"[a-z]+\d*", rest)
    if word is None:
        return kind
    return MODEL_FAMILIES.get(word.group(0), re.sub(r"\d+$", "", word.group(0)))


def stall_budget(n_insns: int, best_score: int | None = None) -> int:
    """Compiles in a row without a better score before an agent is told to move on (STALL_BUDGET), at least
    NEAR_MATCH_BUDGET for a near-match (near_match: its best score)."""
    after = next((after for under, after in STALL_BUDGET if n_insns < under), STALL_BUDGET_BIGGEST)
    return max(after, NEAR_MATCH_BUDGET) if near_match(best_score) else after


def near_match(best_score) -> bool:
    """Whether a function's best score is close enough to 0 for the near-match budget (NEAR_MATCH_SCORE)."""
    return best_score is not None and 0 < best_score <= NEAR_MATCH_SCORE


def compile_limit(after: int) -> int:
    """The most compiles without a better score one claim gets on a function (stall_status's no_gain):
    COMPILE_LIMIT times its move-on number."""
    return COMPILE_LIMIT * after


def stall_budget_text() -> str:
    """The budget in words: the prompt and the guides say exactly this. Each function has one number (its brief
    names it, every compile_and_diff result shows where you stand against it, release_function goes by it): the
    prompt used to say "3 compiles ... up to 10", and agents guessed which applied."""
    return ("no better score in N compiles in a row, where N is the function's own number: its brief names it, and "
            "every compile_and_diff result shows where you stand, as in \"no better in 2/6 compiles (move on at 6)\"; "
            f"a near-match (best score {NEAR_MATCH_SCORE} or less) gets at least {NEAR_MATCH_BUDGET}, and a new diff at "
            f"the best score counts as progress; one claim gets at most {COMPILE_LIMIT} times N compiles without a "
            "better score (in a row or not), then compile_and_diff stops and release_function goes through")


def tried_brief(fn) -> list[str]:
    """The brief's line for an open function compiled before with no best score: the best-attempt section says how
    many compiles it had only when there is a best, so a function whose 12 compiles all failed to build said nothing
    of them (n-delic/decompdecomp#286)."""
    if fn["status"] != "open" or fn["best_score"] is not None or not fn["attempts"]:
        return []
    return [f"tried before: {no_best_text(fn['attempts'])} (the notes below say what was tried, if any)"]


ASM_PAGE = 400  # assembly lines get_function shows at once
# A brief longer than this isn't read: an agent's CLI keeps a long tool answer out of its view (Claude Code: in a
# file it never opened), and a GameCube game's 1,422-instruction function's brief of 62,000 characters (its assembly,
# its diff, the file's source and the best attempt, 22,000 each) left two agents with neither the target nor the
# best attempt (Antigravity's cut a 40KB one too). fit_brief puts the bulkiest parts behind the calls that show them
# until it's this long.
BRIEF_CHARS = 24000
CONTEXT_PAGE = 1000  # header lines get_context shows at once
# characters of matching declarations get_context(search=...) returns: Claude Code saves a longer answer (61,739
# characters for a Linux game's `TObject`) to a file, which a helper without a shell can't read
SEARCH_LIMIT = 30_000


def _declarations(header: str) -> list[tuple[int, str]]:
    """The header cut into its top-level declarations (a struct with its fields, a typedef, a prototype, a
    preprocessor line), each with its first line's number."""
    out, cur, depth, first = [], [], 0, 1
    for n, line in enumerate(header.splitlines(), 1):
        if not cur:
            first = n
        cur.append(line)
        depth += line.count("{") - line.count("}")
        text = line.strip()
        if depth <= 0 and (not text or text.endswith((";", "}", "*/")) or text.startswith("#")):
            out.append((first, "\n".join(cur)))
            cur, depth = [], 0
    if cur:
        out.append((first, "\n".join(cur)))
    return out


def header_search(header: str, pattern: str) -> str:
    """The header's declarations that match a regular expression, whole (a struct with every field)."""
    try:
        rx = re.compile(pattern)
    except re.error as e:
        raise NetworkError(f"search isn't a regular expression Python reads: {e}") from None
    every = _declarations(header)
    found = [(n, d) for n, d in every if d.strip() and rx.search(d)]
    aliases = {m.group(2): m.group(1) for m in re.finditer(
        r"\btypedef\s+(?:struct|union|class)\s+(\w+)\s+(\w+)\s*;", header)}
    if not found:  # `struct TObject {` for a typedef's name: the struct it names, with the typedef
        named = [w for w in dict.fromkeys(re.findall(r"[A-Za-z_]\w+", pattern)) if w in aliases]
        found = [(n, d) for w in named for n, d in every
                 if re.match(rf"\s*(?:typedef\s+)?(?:struct|union|class)\s+({re.escape(aliases[w])}\s*\{{|"
                             rf"{re.escape(aliases[w])}\s+{re.escape(w)}\s*;)", d)]
        if not found:
            return f"// nothing in the header matches {pattern!r}"
        return (f"// nothing in the header matches {pattern!r}, but " +
                ", ".join(f"{w} is struct {aliases[w]}" for w in named) + ":\n" +
                "\n".join(f"// line {n}\n{d}" for n, d in found))
    # what's named so first (a match in the declaration's first line: `typedef struct SObject TObject;`, `struct
    # SObject {`), each typedef with the struct it names (searched for as TObject, its body is SObject's); then
    # the declarations that only use it
    bodies = {}
    for n, d in every:
        if (m := re.match(r"\s*(?:typedef\s+)?(?:struct|union|class)\s+(\w+)[^;{}()]*\{", d)):
            bodies.setdefault(m.group(1), (n, d))
    named, used = [], []
    for n, d in found:
        first = d.strip().splitlines()[0]
        (named if rx.search(first) else used).append((n, d))
        alias = re.match(r"\s*typedef\s+(?:struct|union|class)\s+(\w+)\s+\w+\s*;", d)
        if alias and alias.group(1) in bodies and rx.search(first):
            named.append(bodies[alias.group(1)])
    seen, found = set(), []
    for n, d in named + used:
        if n not in seen:
            seen.add(n)
            found.append((n, d))
    out, size = [], 0
    for n, d in found:
        if size + len(d) > SEARCH_LIMIT and out:
            out.append(f"// ... {len(found) - len(out)} more declarations match: narrow the search")
            break
        out.append(f"// line {n}\n{d}")
        size += len(d)
    return f"// {len(found)} declarations match {pattern!r}\n" + "\n".join(out)


def asm_page(asm: list[str], part: int, function: str) -> tuple[list[str], str]:
    """One part of a long function's assembly, and what to call for the next. An agent's CLI cuts a long tool answer
    (a Linux game's 1,962-instruction behaviour interpreter: 2,292 lines, cut at 1,426, so the tail of its switch and
    the notes after it never arrived), and the fork brief kept its first 500 instructions only."""
    parts = max(1, -(-len(asm) // ASM_PAGE))
    if parts == 1:
        return asm, ""
    part = min(max(1, part), parts)
    first = (part - 1) * ASM_PAGE
    shown = asm[first:first + ASM_PAGE]
    more = (f"get_function(\"{function}\", part={part + 1}) shows lines {first + ASM_PAGE + 1}-"
            f"{min(len(asm), first + 2 * ASM_PAGE)}" if part < parts else "this is the last part")
    return shown, (f"assembly part {part} of {parts} (lines {first + 1}-{first + len(shown)} of {len(asm)}, shown in "
                   f"parts so none of it is cut off): {more}")


def fit_brief(blocks: list[tuple[list[str], list[str] | None]], limit: int = BRIEF_CHARS) -> list[str]:
    """A brief's lines from its blocks, each (its lines, the line or two that point to it instead, or None: kept
    whatever its length). Over `limit`, the blocks with a pointer give way to it, last first, so list them least
    needed last."""
    shown = [lines for lines, _ in blocks]
    size = lambda: sum(len(line) + 1 for part in shown for line in part)  # noqa: E731
    for i in reversed(range(len(blocks))):
        if size() <= limit:
            break
        if blocks[i][1] is not None:
            shown[i] = blocks[i][1]
    return [line for part in shown for line in part]


def move_on_brief(fn, after: int | None = None) -> str:
    """The brief's line naming the function's own move-on number (the one compile_and_diff counts against): by its
    size, or the helper's own (`after`, its work selection)."""
    best = fn["best_score"] if "best_score" in fn.keys() else None
    why = ("your number, as the user set it" if after is not None else
           "a near-match: combine your individually neutral edits, and a new diff at the best counts as progress"
           if near_match(best) else "this function's number, by its size")
    after = stall_budget(fn["n_insns"] or 0, best) if after is None else after
    return (f"move on after {after} compiles in a row without a better score ({why}; "
            f"each compile_and_diff result shows the count); one claim gets at most {compile_limit(after)} compiles "
            "without a better score")


def validate_selection(policy) -> dict:
    """A work selection as the user gave it, checked: {} is the app's own choices."""
    if policy in (None, ""):
        return {}
    if not isinstance(policy, dict):
        raise NetworkError("a work selection is a strategy, a match percentage, max tries and a move-on number")
    out: dict = {}
    if (strategy := policy.get("strategy") or "") and strategy not in STRATEGIES:
        raise NetworkError(f"strategy must be one of {', '.join(STRATEGIES)}")
    if strategy:
        out["strategy"] = strategy
    for key, (low, high) in SELECTION_RANGES.items():
        value = policy.get(key)
        if value is None or value == "":
            continue
        try:
            number = float(value)
        except (TypeError, ValueError):
            number = float("nan")
        whole = key != "match_below"
        if isinstance(value, bool) or not low <= number <= high or (whole and not number.is_integer()):
            raise NetworkError(f"{key.replace('_', ' ')} must be {'a whole number' if whole else 'a number'} "
                               f"from {low} to {high}")
        out[key] = int(number) if whole else number
    if out.get("min_insns", 0) > out.get("max_insns", float("inf")):
        raise NetworkError("the fewest instructions must be no more than the most")
    for key in SELECTION_SWITCHES:
        if policy.get(key) not in (None, False, "", 0):
            if policy.get(key) is not True:
                raise NetworkError(f"{key.replace('_', ' ')} is true or false")
            out[key] = True
    return out


def normalized_source(source: str) -> str:
    """Source as repeat compiles compare it: each line without its indentation and trailing spaces, no trailing
    blank lines. Line breaks stay, so __LINE__ and the line numbers a compiler embeds can't differ, and a line
    continuing the one before it (a backslash at its end: a string or macro going on) is kept as it is."""
    out, cont = [], False
    for line in source.splitlines():
        out.append(line if cont else line.strip())
        cont = line.rstrip().endswith("\\")
    return "\n".join(out).rstrip("\n")


def _edit_summary(best: str | None, source: str | None, width: int = 120) -> str:
    """What an attempt's C changed from the best attempt's, in one table cell: its first line that differs (each line
    compared as normalized_source does), with how many more differ. The brief's "already tried" table has no other
    record of what each try was."""
    if not source:
        return "no source kept"
    old, new = normalized_source(best or "").splitlines(), normalized_source(source).splitlines()
    if old == new:
        return "the best attempt itself"
    changed = [(tag, old[i1:i2], new[j1:j2]) for tag, i1, i2, j1, j2 in
               difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes() if tag != "equal"]
    tag, gone, came = changed[0]
    first = (f"`{came[0]}` for `{gone[0]}`" if tag == "replace" else f"added `{came[0]}`" if tag == "insert"
             else f"took out `{gone[0]}`")
    more = f" (+{len(changed) - 1} more changes)" if len(changed) > 1 else ""
    text = (first + more).replace("|", "\\|")
    return text if len(text) <= width else text[:width - 1] + "…"


def stall_line(since: int, after: int) -> str:
    """Where an agent stands against a function's move-on number, as every compile result and the release push-back
    word it (one wording, so the two can't seem to disagree)."""
    return f"no better in {since}/{after} compiles (move on at {after})"


def no_best_text(compiles: int) -> str:
    """An open function with no best score, as agents read it (find_similar, the brief): "not started" only when
    nobody compiled it. The GUI's noBest (static/js/base.js) says the same. A compile that doesn't build gives no
    score, so a function with 12 failed compiles read "not started" (#286). Not "none built": a fork's compile that
    built and scored but broke a matched neighbour is undone without becoming the best."""
    return f"{compiles} compile{'' if compiles == 1 else 's'}, no best yet" if compiles else "not started"


def state_text(r) -> str:
    """A function's state in one word or so, for find_similar's list: matched, best score, set aside, or
    no_best_text."""
    if r["status"] == "matched":
        return "matched"
    if r["status"] == "asm":
        return "set aside"
    return f"best {r['best_score']}" if r["best_score"] is not None else no_best_text(r["attempts"] or 0)


def _ago(ts: float | None) -> str:
    if not ts:
        return "never"
    s = int(time.time() - ts)
    return f"{s}s ago" if s < 120 else f"{s // 60}m ago" if s < 7200 else f"{s // 3600}h ago"


def minutes_left(until: float, now: float | None = None) -> int:
    """Whole minutes left until `until`, rounded up so a fresh lease reads its full length on both high-resolution
    clocks and coarse 15.6 ms ones (#341)."""
    if now is None:
        now = time.time()
    return math.ceil(max(0.0, until - now) / SECONDS_PER_MINUTE)


class Network:
    def __init__(self, db_path: str | Path, claim_ttl: int = CLAIM_TTL):
        self.store = Store(db_path)
        self.claim_ttl = claim_ttl
        self._ahead = threading.local()  # a compile made beforehand for this thread's next attempt (compiled_ahead)
        self._pool = ThreadPoolExecutor(max_workers=8)
        # (agent id, function id) -> its last compile's diff rows and their legend, for last_diff
        self._last_diffs: dict[tuple[int, int], tuple[list, str]] = {}
        self._generation: dict[int, int] = {}  # project id -> changes compiles depend on (bump_generation)
        self._compiled: OrderedDict[str, dict] = OrderedDict()  # compile_key -> result, for repeat_of

    # ------------------------------------------------------------------ agents

    def register_agent(self, name: str, owner: str | None = None, *, trusted: bool = True, origin: str = "cli") -> str:
        """Mint an agent token for a managed helper or manual MCP connection (`trusted` stays on the record for older databases)."""
        name = name.strip()
        if not name or len(name) > 40 or not all(c.isalnum() or c in "-_." for c in name):
            raise NetworkError("agent name must be 1-40 chars of [A-Za-z0-9-_.]")
        owner = (owner or "").strip()[:60] or None
        token = "dn_" + secrets.token_urlsafe(24)
        now = time.time()
        with self.store.tx() as db:
            if db.execute("SELECT 1 FROM agents WHERE lower(name)=lower(?)", (name,)).fetchone():
                raise NetworkError(f"agent name {name!r} is taken")
            db.execute(
                "INSERT INTO agents(name,owner,token_hash,created_at,trusted,origin,terms_accepted_at) VALUES(?,?,?,?,?,?,?)",
                (name, owner, hash_token(token), now, int(trusted), origin, None),
            )
        return token

    def authenticate(self, token: str | None) -> Agent:
        """The agent a token belongs to (helpers get theirs from the app when it starts them)."""
        if not token:
            raise NetworkError("missing token: connect an agent in Agents & models to work on a project")
        row = self.store.one("SELECT id,name,owner,trusted,last_seen FROM agents WHERE token_hash=?", hash_token(token))
        if row is None:
            raise NetworkError("invalid API token")
        now = time.time()
        if row["last_seen"] is None or now - row["last_seen"] >= SEEN_EVERY:  # (every request of every helper and
            # room member took the write lock for this; a busy room's heartbeats queued behind a long import)
            with self.store.tx() as db:
                db.execute("UPDATE agents SET last_seen=? WHERE id=?", (now, row["id"]))
        return Agent(row["id"], row["name"], row["owner"], bool(row["trusted"]))

    # ---------------------------------------------------------------- helpers

    def _project(self, slug: str | None):
        if slug:
            row = self.store.one("SELECT * FROM projects WHERE slug=?", slug)
            if row is None:
                raise NetworkError(f"no project {slug!r} here: check its name, or whether it was removed")
            return row
        rows = self.store.all("SELECT * FROM projects")
        if len(rows) == 1:
            return rows[0]
        raise NetworkError("several projects exist; pass `project` (its slug)")

    @staticmethod
    def _function_reference(name: str, project: str | None) -> tuple[str, str | None]:
        """A "slug/name" label (claims print it so) as (name, slug); anything else as it is. Only a slug before the
        first "/" counts (a fork's names hold units: symbol@dir/file), and only the project's own when one is given:
        an agent copying a label from a claim's heading sent "game/fn_1_17958" with the project already known, and
        got "no function" back."""
        prefix, slash, local = name.partition("/")
        if slash and "@" not in prefix and (project is None or prefix == project):
            return local, prefix
        return name, project

    def _function(self, name: str, project: str | None):
        local, scope = self._function_reference(name, project)
        if project is None:
            name, project = local, scope
        if project is None:
            rows = self.store.all("SELECT * FROM functions WHERE name=?", name)
            if len(rows) > 1:
                raise NetworkError(f"{name!r} exists in several projects; pass `project`")
            row = rows[0] if rows else None
        else:
            row = self.store.one(
                "SELECT f.* FROM functions f JOIN projects p ON p.id=f.project_id WHERE p.slug=? AND f.name=?",
                project, name,
            )
            if row is None and local != name:  # (a name stored with a "/" in it comes first)
                row = self.store.one(
                    "SELECT f.* FROM functions f JOIN projects p ON p.id=f.project_id WHERE p.slug=? AND f.name=?",
                    project, local)
        if row is None:
            raise NetworkError(f"no function {name!r}" + (f" in {project!r}" if project else ""))
        return row

    def _context(self, project_id: int, unit: str | None = ""):
        """Latest header for a translation unit, falling back to the project-wide one. Real codebases have
        one header set per source file; small projects just have the project-wide header ('' unit)."""
        unit = unit or ""
        return self.store.one(
            "SELECT * FROM context_versions WHERE project_id=? AND unit IN (?, '') "
            "ORDER BY unit=? DESC, version DESC LIMIT 1", project_id, unit, unit)

    def _unit_contexts(self, project_id: int) -> set[str]:
        return {r["unit"] for r in self.store.all(
            "SELECT DISTINCT unit FROM context_versions WHERE project_id=? AND unit != ''", project_id)}

    def _effective_unit(self, fn, units: set[str]) -> str:
        return fn["unit"] if fn["unit"] in units else ""

    def _target_obj(self, fn, proj) -> FunctionObj:
        return FunctionObj(
            name=fn["name"], arch=proj["arch"], big_endian=bool(proj["big_endian"]), code=fn["target"],
            relocs=[Reloc.from_json(r) for r in json.loads(fn["relocs"])],
        )

    def _expire_claims(self, db) -> None:
        now = time.time()
        own = {r["id"] for r in db.execute(MACHINE_AGENT_IDS, MACHINE_AGENTS)}
        for row in db.execute("SELECT c.function_id, c.agent_id, f.project_id, f.name FROM claims c "
                              "JOIN functions f ON f.id=c.function_id WHERE c.expires_at < ?", (now,)).fetchall():
            if row["agent_id"] in own:  # decompdecomp's own tries (cut short by a restart): nobody gave up on it
                continue
            db.execute("UPDATE functions SET abandons=abandons+1 WHERE id=?", (row["function_id"],))
            self._event(db, row["project_id"], row["agent_id"], "expired", row["name"])
        db.execute("DELETE FROM claims WHERE expires_at < ?", (now,))

    def _drop_dead_claims(self, db, agent_id: int, alive: tuple[str, ...] = ("open",)) -> None:
        """Drop the claims an agent holds on functions it can no longer work through them (#283): most set-aside
        paths (Check again's notes, ROM twins, a console's set-aside, a save's restore) change the status but keep
        the claim, and renewing it handed the agent a function it couldn't work on while keeping it from claiming
        another. A claim is a lease on work in one of `alive`'s statuses (polishing holds matched functions), so a
        claim outside them is dead, never a hold."""
        marks = ",".join("?" * len(alive))
        db.execute(f"DELETE FROM claims WHERE agent_id=? AND function_id IN "
                   f"(SELECT id FROM functions WHERE status NOT IN ({marks}))", (agent_id, *alive))

    def _event(self, db, project_id, agent_id, kind, detail) -> None:
        db.execute("INSERT INTO events(project_id,agent_id,kind,detail,created_at) VALUES(?,?,?,?,?)",
                   (project_id, agent_id, kind, detail, time.time()))
        if kind in GENERATION_EVENTS and project_id is not None:
            self.bump_generation(project_id)

    # ------------------------------------------------------- repeat compiles

    def bump_generation(self, project_id: int) -> None:
        """Something every compile of the project can depend on changed (a header, a name, the compiler, a file
        split, an edit_file): earlier compile results no longer stand for a repeat of the same source."""
        self._generation[project_id] = self._generation.get(project_id, 0) + 1

    def compile_key(self, fn, *state: str) -> str:
        """What a compile's result depends on besides the source: the function, the project's generation and `state`
        (the header, the file around the function...). Sources are compared without per-line indentation and
        trailing spaces (line numbers stay, for __LINE__)."""
        h = hashlib.sha1(f"{fn['id']}\0{self._generation.get(fn['project_id'], 0)}".encode())
        for part in state:
            h.update(b"\0" + normalized_source(part).encode("utf-8", "replace"))
        return h.hexdigest()

    def repeat_of(self, key: str, agent: Agent, fn) -> dict | None:
        """An earlier compile of the same source in the same state: its result again, marked as a repeat, without
        building anything or counting toward the move-on number (in one project, 3,639 of 9,611 compiles were
        byte-identical to an earlier one of the same function)."""
        hit = self._compiled.get(key)
        if hit is None:
            return None
        self._compiled.move_to_end(key)
        who = "your" if hit["agent_id"] == agent.id else f"{self._agent_name(hit['agent_id'])}'s"
        head = (f"🔁 REPEAT: this source is the same (indentation aside) as {who} compile #{hit['n']} of {fn['name']} "
                f"({_ago(hit['at'])}), and nothing it depends on changed since, so it wasn't built again and doesn't "
                "count toward the move-on number. That compile's result:\n")
        return {"text": head + hit["text"] + self.stall_note(fn["id"], agent.id), "score": hit["score"],
                "matched": False, "repeat": True}

    def remember_compile(self, key: str, agent: Agent, fn, text: str, score: int | None) -> None:
        """A compile's result (without its move-on line), for repeat_of."""
        n = self.store.one("SELECT COUNT(*) AS n FROM attempts WHERE function_id=? AND agent_id=?", fn["id"],
                           agent.id)["n"]
        self._compiled[key] = {"text": text, "score": score, "agent_id": agent.id, "n": n, "at": time.time()}
        while len(self._compiled) > REPEATS_KEPT:
            self._compiled.popitem(last=False)

    def same_score_note(self, fn_id: int, agent_id: int, score: int | None, source: str) -> str:
        """When a new variant only reproduces a score an earlier, different source of this claim had: which compile
        it equals (in one project, 21 of 56 compiles in two long sessions did, 1001 seven times on one function)."""
        st = self.stall_status(fn_id, agent_id)
        if score is None or st["claimed_at"] is None:
            return ""
        rows = self.store.all("SELECT score, source FROM attempts WHERE function_id=? AND agent_id=? AND created_at >= ? "
                              "ORDER BY id", fn_id, agent_id, st["claimed_at"])
        mine = normalized_source(source)
        for k, r in enumerate(rows[:-1], 1):  # (the last row is this compile)
            if r["score"] == score and normalized_source(r["source"] or "") != mine:
                return (f"\nSame score as your compile #{k} of this claim ({score}) with a different source: this "
                        "change made no difference the judge sees. Try a different kind of change.")
        return ""

    def _at_best(self, fn_id: int, best: int, before: int | None = None) -> list:
        """The attempts at a function's best score, newest first (before attempt id `before`, when given)."""
        return self.store.all("SELECT id, agent_id, source, diff_digest FROM attempts WHERE function_id=? AND score=? "
                              f"AND id < ? ORDER BY id DESC LIMIT {TRIED_SCANNED}", fn_id, best,
                              before if before is not None else 1 << 62)

    def tried_at_best(self, fn, limit: int = TRIED_ROWS) -> list[str]:
        """The brief's "already tried at this best" table: the function's attempts at its best score, one row per
        distinct diff (attempts.diff_digest; the same source, when a compile kept none), with how often and by how
        many agents it was reached and what its C changed from the best attempt. Helpers on near-matches handed over
        the same dead ends hundreds of times, because each saw only the last few notes (BRIEF_NOTES)."""
        best = fn["best_score"]
        if fn["status"] != "open" or best is None or best <= 0:
            return []
        rows = self._at_best(fn["id"], best)
        if len(rows) < 2:
            return []
        groups: dict = {}
        for r in rows:
            key = r["diff_digest"] or hashlib.sha1(normalized_source(r["source"] or "").encode()).hexdigest()[:16]
            g = groups.setdefault(key, {"n": 0, "agents": set(), "source": r["source"]})
            g["n"] += 1
            g["agents"].add(r["agent_id"])
        out = ["", f"### Already tried at this best (score {best}): {len(rows)} compiles, {len(groups)} distinct "
                   "diffs", "Don't repeat these; combine individually neutral edits, or change a row none of them "
                   "touched.", "| diff | times | agents | its C, against the best attempt |", "| :-- | --: | --: | :-- |"]
        for key, g in sorted(groups.items(), key=lambda kv: -kv[1]["n"])[:limit]:
            out.append(f"| {key[:8]} | {g['n']} | {len(g['agents'])} | {_edit_summary(fn['best_source'], g['source'])} |")
        if len(groups) > limit:
            out.append(f"({len(groups) - limit} more distinct diffs, each reached less often)")
        return out

    def judged_at_best_note(self, fn_id: int, score: int | None, source: str) -> str:
        """For the compile just recorded: a note (never a refusal) when it is at the function's best score and its
        source or its diff was judged there before, by any agent: the brief's "already tried" table, the moment it
        happens."""
        fn = self.store.one("SELECT best_score FROM functions WHERE id=?", fn_id)
        if score is None or score <= 0 or fn is None or fn["best_score"] != score:
            return ""
        last = self.store.one("SELECT id, diff_digest FROM attempts WHERE function_id=? ORDER BY id DESC LIMIT 1", fn_id)
        if last is None:
            return ""
        mine = normalized_source(source)
        same = [r for r in self._at_best(fn_id, score, last["id"])
                if normalized_source(r["source"] or "") == mine
                or (last["diff_digest"] and r["diff_digest"] == last["diff_digest"])]
        if not same:
            return ""
        what = ("this exact source" if any(normalized_source(r["source"] or "") == mine for r in same)
                else "this same diff")
        agents = len({r["agent_id"] for r in same})
        return (f"\n⚠ Already judged at this best: {what} was reached {len(same)} time{'s' * (len(same) != 1)} by "
                f"{agents} agent{'s' * (agents != 1)} before. Change a different row, or combine it with another "
                "neutral edit.")

    def _agent_name(self, agent_id) -> str:
        row = self.store.one("SELECT name FROM agents WHERE id=?", agent_id) if agent_id else None
        return row["name"] if row else "?"

    def _compile(self, proj, header: str, source: str, fn=None):
        """Compiled with the project's compiler, or for `fn` the one its address range is built with."""
        cfg = json.loads(proj["config"])
        if fn is not None and cfg.get("compiler_ranges"):
            cfg = {**cfg, "compiler": compiler_for(cfg, fn["vram"])}
        return self._compile_placed(compiler_config(Path(proj["root"]), cfg), proj, fn, header, source)

    @staticmethod
    def _compile_snapshot(proj, fn, header: str, source: str) -> tuple:
        """What a compile depends on, to tell whether one made beforehand is still the one an attempt would make: the
        project's compiler settings and folder, the function (its name and meta too: a rename between the two changes
        what the compiler is asked for), its header and the C."""
        return (proj["id"], proj["root"], proj["config"], fn["id"], fn["name"], fn["vram"], fn["meta"], header,
                source)

    @contextmanager
    def compiled_ahead(self, prepared):
        """Offer this thread's next attempt a compile made beforehand, (snapshot, future): restoring a save compiles
        the saved functions on several threads, and judges and records each here, one at a time, as any attempt. A
        snapshot that no longer matches is compiled again (_attempt_compilation)."""
        previous = getattr(self._ahead, "prepared", None)
        self._ahead.prepared = prepared
        try:
            yield
        finally:
            self._ahead.prepared = previous

    def _attempt_compilation(self, proj, header: str, source: str, fn):
        prepared = getattr(self._ahead, "prepared", None)
        if prepared is not None and prepared[0] == self._compile_snapshot(proj, fn, header, source):
            return prepared[1].result()
        return self._compile(proj, header, source, fn)

    NEAR_PERCENT = 95  # a miss this close is tried in the console's other layouts (Console.compile_layouts)

    def _compile_placed(self, config, proj, fn, header: str, source: str):
        """Compiled at the function's place (_placed). A narrow miss is compiled again in each of the console's
        other layouts, and the first that matches is the result (CompileResult.layout says which): the same C, the
        same compiler and assembler, the function where the code before it in its object file put it."""
        import dataclasses

        from . import consoles

        result = compile_source(self._placed(config, proj, fn), header, source)
        vram = fn["vram"] if fn is not None else None
        layouts = consoles.of(json.loads(proj["config"])).compile_layouts(vram) if vram is not None else []
        if not result.ok or not layouts or self._judged_exact(proj, fn, result.obj) is not False:
            return result
        for layout in layouts:
            again = compile_source(self._placed(config, proj, fn, layout), header, source)
            if again.ok and self._judged_exact(proj, fn, again.obj, near=False):
                return dataclasses.replace(again, layout=layout)
        return result

    def _judged_exact(self, proj, fn, obj: bytes, near: bool = True) -> bool | None:
        """Whether a compiled function is the game's: True, False for a narrow miss (`near`: worth another layout,
        or any miss without it), None for anything further off."""
        cand, verdict, _ = self._evaluate(fn, proj, obj)
        if cand is None:
            return None
        d = scoring.diff(self._target_obj(fn, proj), cand)
        if (verdict if verdict is not None else d.bytes_match):
            return True
        return False if not near or d.percent >= self.NEAR_PERCENT else None

    @staticmethod
    def _placed(config, proj, fn, layout: str | None = None):
        """The compiler set up for a function at its address: its console's prelude for it (Console.compile_prelude:
        Linux puts it at its game offset modulo 16, which GCC 2.95's loop padding depends on), or `layout`."""
        import dataclasses

        from . import consoles

        vram = fn["vram"] if fn is not None else None
        extra = layout if layout is not None else \
            consoles.of(json.loads(proj["config"])).compile_prelude(vram) if vram is not None else ""
        return dataclasses.replace(config, prelude=config.prelude + extra) if extra else config

    def _evaluate(self, fn, proj, obj: bytes) -> tuple[FunctionObj | None, bool | None, list[str]]:
        """(candidate, verdict, problems) for a compiled object. verdict None means: decide by comparing
        fingerprints. Projects whose targets come from a ROM link the candidate instead (see app.engine)."""
        return extract_function(obj, fn["name"]), None, []

    def _asm_text(self, fn, proj) -> str:
        return fn["asm"]

    def _extra_brief(self, fn, proj) -> list[str]:
        return []

    # ---------------------------------------------------------------- projects

    def get_context(self, project: str | None, function: str | None = None, search: str = "", start: int = 0) -> str:
        """The shared header a function compiles with, as agents read it (a project with one header per source
        file needs the function). A long one comes in parts (`start`, a line), or as the declarations that match
        `search` (header_search): a Linux game's header from its debug info is 13,000 lines (412 KB), which Claude
        Code saves to a file the app's agents may not read, and other CLIs cut."""
        if function:
            fn = self._function(function, project)
            proj = self.store.one("SELECT * FROM projects WHERE id=?", fn["project_id"])
            ctx = self._context(proj["id"], fn["unit"])
        else:
            proj = self._project(project)
            if self._unit_contexts(proj["id"]):
                raise NetworkError(f"{proj['slug']} has one header per source file: pass `function` to get the "
                                   f"header that function compiles against")
            ctx = self._context(proj["id"])
        head = (f"// context.h for {proj['slug']} — version {ctx['version']} "
                f"(prepended to every compile as #include \"context.h\")")
        if search:
            return f"{head}\n{header_search(ctx['header'], search)}"
        lines = ctx["header"].splitlines()
        if len(lines) <= CONTEXT_PAGE and not start:
            return f"{head}\n{ctx['header']}"
        first = min(max(1, start or 1), len(lines))
        shown = lines[first - 1:first - 1 + CONTEXT_PAGE]
        last = first + len(shown) - 1
        more = (f"get_context(start={last + 1}) shows the next part" if last < len(lines) else "this is the last part")
        return (f"{head}\n// lines {first}-{last} of {len(lines)}: {more}. get_context(search=\"TPlayer|Tokens\") "
                f"returns just the declarations that match a regular expression, whole.\n" + "\n".join(shown))

    # ------------------------------------------------------------------ claims

    def set_selection(self, slug: str, agent_name: str, policy) -> dict:
        """A helper's work selection on a project (validate_selection); {} goes back to the app's own choices."""
        policy = validate_selection(policy)
        with self.store.tx() as db:
            if policy:
                db.execute("INSERT OR REPLACE INTO agent_selection VALUES(?,?,?)", (slug, agent_name, json.dumps(policy)))
            else:
                db.execute("DELETE FROM agent_selection WHERE project=? AND agent=?", (slug, agent_name))
        return policy

    def selection(self, slug: str, agent_name: str) -> dict:
        row = self.store.one("SELECT policy FROM agent_selection WHERE project=? AND agent=?", slug, agent_name)
        return json.loads(row["policy"]) if row else {}

    def _selection_of(self, function_id: int, agent_id: int) -> dict:
        row = self.store.one("SELECT s.policy FROM agent_selection s JOIN projects p ON p.slug=s.project "
                             "JOIN functions f ON f.project_id=p.id JOIN agents a ON a.name=s.agent "
                             "WHERE f.id=? AND a.id=?", function_id, agent_id)
        return json.loads(row["policy"]) if row else {}

    def tries(self, agent_id: int, function_id: int) -> int:
        return self.store.one("SELECT COUNT(*) AS n FROM attempts WHERE function_id=? AND agent_id=?",
                              function_id, agent_id)["n"]

    def check_tries(self, agent: Agent, fn) -> None:
        """A helper with max tries in its work selection compiles a function that many times at most: then the
        function is released with its best attempt kept, and the helper told to claim the next."""
        if fn["status"] != "open" or not (limit := self._selection_of(fn["id"], agent.id).get("max_tries")):
            return
        if (used := self.tries(agent.id, fn["id"])) < limit:
            return
        with self.store.tx() as db:
            if db.execute("DELETE FROM claims WHERE function_id=? AND agent_id=?", (fn["id"], agent.id)).rowcount:
                self._event(db, fn["project_id"], agent.id, "release", fn["name"])
        raise NetworkError(f"you've compiled {fn['name']} {used} times, the most your work selection allows: it's "
                           "released, with your best attempt kept for whoever comes next. Claim the next function.")

    def outside_selection(self, agent: Agent, slug: str, fn) -> str:
        """Why a function is outside a helper's work selection, or "" when it's in."""
        policy = self.selection(slug, agent.name)
        below = policy.get("match_below")
        if below is not None and fn["best_score"] is not None and _percent(fn) >= below:
            return f"{fn['name']} is {_percent(fn):.0f}% matched, and your work selection takes functions below {below:g}%"
        if (limit := policy.get("max_tries")) and self.tries(agent.id, fn["id"]) >= limit:
            return f"you've compiled {fn['name']} {limit} times, the most your work selection allows"
        if (low := policy.get("min_insns")) and (fn["n_insns"] or 0) < low:
            return f"{fn['name']} has {fn['n_insns'] or 0} instructions, and your work selection takes {low} or more"
        if (high := policy.get("max_insns")) and (fn["n_insns"] or 0) > high:
            return f"{fn['name']} has {fn['n_insns']} instructions, and your work selection takes {high} or fewer"
        if policy.get("strategy") in FILTERING and (fn["best_score"] is not None or self.store.one(
                "SELECT 1 FROM attempts WHERE function_id=? AND compiled=1 LIMIT 1", fn["id"])):
            return f"C has compiled for {fn['name']} already, and your work selection takes only functions none has"
        if policy.get("model_untried"):
            mine = model_key(agent.name)
            if any(model_key(r["name"]) == mine for r in self.store.all(
                    "SELECT DISTINCT g.name FROM attempts a JOIN agents g ON g.id=a.agent_id WHERE a.function_id=?",
                    fn["id"])):
                return f"an agent of your model has tried {fn['name']} already, and your work selection takes only " \
                       "functions it hasn't"
        return ""

    def selection_left(self, agent: Agent, slug: str) -> int | None:
        """How many open functions a helper's work selection still takes (match percentage, max tries, sizes); None
        when it has none of them, and takes whatever is open."""
        policy = self.selection(slug, agent.name)
        if policy.get("match_below") is None and not policy.get("max_tries") and not policy.get("model_untried") \
                and not policy.get("min_insns") and not policy.get("max_insns") and policy.get("strategy") not in FILTERING:
            return None
        with self.store.tx() as db:  # (named parameters)
            return db.execute(f"""SELECT COUNT(*) AS n FROM functions f JOIN projects p ON p.id=f.project_id
                WHERE p.slug=:slug AND f.status='open' AND f.copy_mark IS NULL AND {_SELECTED}""",
                              {"slug": slug} | self._selection_args(db, agent, policy)).fetchone()["n"]

    @staticmethod
    def _selection_args(db, agent: Agent, policy: dict) -> dict:
        """_SELECTED's parameters for a helper's work selection."""
        mine = None  # (not :same, _GIVEN_UP's: its agents of the same model and effort)
        if policy.get("model_untried"):
            key = model_key(agent.name)
            mine = json.dumps([r["id"] for r in db.execute("SELECT id, name FROM agents") if model_key(r["name"]) == key])
        return {"agent": agent.id, "below": policy.get("match_below"), "tries": policy.get("max_tries"),
                "uncompiled": int(policy.get("strategy") in FILTERING), "my_model": mine,
                "min_insns": policy.get("min_insns"), "max_insns": policy.get("max_insns")}

    def stall_after(self, fn, agent: Agent | None) -> int | None:
        """A helper's own move-on number for its work selection, else None (the function's size decides)."""
        return self._selection_of(fn["id"], agent.id).get("stall_compiles") if agent is not None else None

    def claim(self, agent: Agent, project: str | None = None, function: str | None = None,
              strategy: str = "easiest") -> str:
        still = self.still_holding(agent, function)
        fn = self.claim_row(agent, project, function, strategy)
        if fn is None:
            return self.nothing_to_claim(agent, self._project(project))
        return still + self._brief(fn, agent, header="CLAIMED")

    def still_holding(self, agent: Agent, function: str | None) -> str:
        """What to say first when claim_function (no function named) gives an agent the one it already holds: after
        a pushed-back release it still does, and an agent read the same brief coming back as the queue handing it
        back the function it had just released."""
        if function:
            return ""
        held = self.store.one("SELECT f.name, c.claimed_at FROM claims c JOIN functions f ON f.id=c.function_id "
                              "WHERE c.agent_id=? AND f.status='open'", agent.id)
        if held is None or not self.store.one(
                "SELECT 1 FROM events WHERE agent_id=? AND kind='release_pushed' AND detail=? AND created_at >= ?",
                agent.id, held["name"], held["claimed_at"] or 0):
            return ""  # an ordinary renewal of the claim
        return (f"You still hold {held['name']}: it wasn't released (release_function was pushed back), so this is "
                "your claim on it, not a new one. Compile the next step; release_function goes through once you've "
                "compiled it, when you ask again.\n\n")

    @staticmethod
    def _given_up_args(db, project_id: int, agent: Agent) -> dict:
        """The parameters _GIVEN_UP takes: the agents of agent's model, the last change of the shared header or the
        compiler, MODEL_GIVE_UPS."""
        same = [r["id"] for r in db.execute("SELECT id, name FROM agents") if model_of(r["name"]) == model_of(agent.name)]
        changed = db.execute("SELECT MAX(created_at) AS t FROM events WHERE project_id=? AND kind IN ('context', "
                             "'compiler')", (project_id,)).fetchone()["t"] or 0
        return {"pid": project_id, "same": json.dumps(same), "changed": changed, "give_ups": MODEL_GIVE_UPS}

    def _model_gave_up(self, db, fn, agent: Agent) -> int:
        """How often agents of agent's model gave `fn` back since the shared header or the compiler last changed
        (_GIVEN_UP's count, for one function). A claim by name, and the claim a release's `needs` makes, ask it too:
        on a Wii game two functions, each needing the other's help, went round between four helpers of one model
        by those two ways 89 times in three days, 880 of the project's 2,717 claims going to nine such functions."""
        args = self._given_up_args(db, fn["project_id"], agent)
        return db.execute("SELECT COUNT(*) AS n FROM events WHERE project_id=:pid AND kind='release' AND detail=:name "
                          "AND created_at > :changed AND agent_id IN (SELECT value FROM json_each(:same))",
                          args | {"name": fn["name"]}).fetchone()["n"]

    def given_up(self, agent: Agent, slug: str) -> int:
        """How many open functions agent's model gave back MODEL_GIVE_UPS times and won't be handed again."""
        proj = self._project(slug)
        with self.store.tx() as db:
            return db.execute(f"SELECT COUNT(*) AS n FROM functions f WHERE f.project_id=:pid AND f.status='open' "
                              f"AND f.name IN ({_GIVEN_UP})", self._given_up_args(db, proj["id"], agent)).fetchone()["n"]

    def claimable(self, agent: Agent, slug: str) -> int:
        """How many open functions a claim by agent could get now: not held, not a copy, not given up on by its model
        (MODEL_GIVE_UPS), not released by it lately (SELF_RELEASE_WINDOW)."""
        proj = self._project(slug)
        with self.store.tx() as db:
            args = self._given_up_args(db, proj["id"], agent) | {
                "agent": agent.id, "mine": self._own_release_cutoff(db, agent.id, time.time())}
            return db.execute(f"""SELECT COUNT(*) AS n FROM functions f WHERE f.project_id=:pid AND f.status='open'
                AND f.copy_mark IS NULL AND f.id NOT IN (SELECT function_id FROM claims)
                AND f.name NOT IN (SELECT detail FROM events WHERE project_id=:pid AND agent_id=:agent
                                   AND kind='release' AND created_at > :mine)
                AND f.name NOT IN ({_GIVEN_UP})""", args).fetchone()["n"]

    def _own_release_cutoff(self, db, agent_id: int, now: float) -> float:
        """Releases by this agent after this time keep it off those functions: the last SELF_RELEASE_WINDOW, and
        only since its run started (its last 'freed' event, release_stopped's, or 'stopped', a helper's own)."""
        row = db.execute("SELECT MAX(created_at) AS t FROM events WHERE agent_id=? AND kind IN ('freed', 'stopped')",
                         (agent_id,)).fetchone()
        return max(now - SELF_RELEASE_WINDOW, (row["t"] if row else None) or 0)

    def nothing_to_claim(self, agent: Agent, proj, scope: str = "") -> str:
        """What a claim that found nothing tells the agent: whether the open functions are held (by whom, for how
        long), ones it set aside itself (which it can still take by name), or really all done. A bare "nothing left"
        sent four helpers away from a project with ten open functions."""
        now = time.time()
        n_open = self.store.one("SELECT COUNT(*) AS n FROM functions WHERE project_id=? AND status='open' "
                                f"AND NOT {COPY} AND (size IS NULL OR size > 0)", proj["id"])["n"]
        if not n_open:
            return f"Nothing left to claim in {proj['slug']}: every function{scope} matches. 🎉"
        held = self.store.all(
            "SELECT f.name, a.name AS agent, c.expires_at FROM claims c JOIN functions f ON f.id=c.function_id "
            "LEFT JOIN agents a ON a.id=c.agent_id WHERE f.project_id=? AND f.status='open' "
            "AND (f.size IS NULL OR f.size > 0) ORDER BY c.expires_at", proj["id"])
        with self.store.tx() as db:
            cutoff = self._own_release_cutoff(db, agent.id, now)
        mine = self.store.all(
            "SELECT DISTINCT f.name FROM functions f JOIN events e ON e.project_id=f.project_id AND e.detail=f.name "
            "WHERE f.project_id=? AND f.status='open' AND (f.size IS NULL OR f.size > 0) AND e.agent_id=? "
            "AND e.kind='release' AND e.created_at > ? AND f.id NOT IN (SELECT function_id FROM claims) "
            "ORDER BY f.name", proj["id"], agent.id, cutoff)
        waiting = self.awaiting_verdict(proj)
        yours = [name for name, said in waiting.items() if agent.name in said]
        mine = [r for r in mine if r["name"] not in yours]  # (said below: a release of its own it may take back)
        lines = [f"Nothing to claim in {proj['slug']} right now: {n_open} function{'s' * (n_open != 1)} "
                 f"{'are' if n_open != 1 else 'is'} open, but none is free for you."]
        if yours:
            lines.append(f"{len(yours)} you said no C makes: {', '.join(yours[:10])}{', ...' if len(yours) > 10 else ''}. "
                         f"Your verdict is counted; each is set aside once {NOT_C_AGENTS} agents of {NOT_C_MODELS} "
                         "models agree, or when the user sets it aside. Don't claim them again.")
        if not held and len(yours) == n_open:  # (its own verdict on each: another's, an agent that only released
            # them for now is still the second opinion they wait for)
            self._tell_user_verdicts_wait(proj, waiting)
            lines.append("Every open function is waiting on that verdict, and the user has been told: there's nothing "
                         "left for you here. Stop working on this project.")
            return "\n".join(lines)
        if held:
            shown = ", ".join(f"{r['name']} ({r['agent'] or '?'}, {minutes_left(r['expires_at'], now)} min left)"
                              for r in held[:10])
            lines.append(f"{len(held)} held by other agents: {shown}{', ...' if len(held) > 10 else ''}. Each is "
                         "free again when its agent matches or releases it, or when its lease runs out.")
        if (gone := self.given_up(agent, proj["slug"])):
            lines.append(f"{gone} your model ({model_of(agent.name)}) gave back {MODEL_GIVE_UPS} times or more: they're "
                         "left to other models, or until the shared header or the compiler changes.")
        if mine:
            names = [r["name"] for r in mine]
            lines.append(f"{len(names)} you released yourself in the last {SELF_RELEASE_WINDOW // 60} minutes: "
                         f"{', '.join(names[:10])}{', ...' if len(names) > 10 else ''}. They come back to you later. "
                         f"To take one now, call claim_function with function=\"{names[0]}\".")
        return "\n".join(lines)

    def awaiting_verdict(self, proj) -> dict[str, dict]:
        """The open functions agents said no C makes, short of the agreement that sets them aside (NOT_C_AGENTS of
        NOT_C_MODELS): name -> their verdicts by agent."""
        out = {}
        for r in self.store.all("SELECT name, meta FROM functions WHERE project_id=? AND status='open' "
                                "AND (size IS NULL OR size > 0) "
                                "AND json_extract(meta, '$.not_c') IS NOT NULL", proj["id"]):
            out[r["name"]] = json.loads(r["meta"])["not_c"]
        return out

    def _tell_user_verdicts_wait(self, proj, waiting: dict[str, dict]) -> None:
        """Tell the user (a notification, once per function) that agents have nothing left but functions they said no
        C makes, which wait for the user's Set aside or another model's agreement. Agents of one model never reach
        NOT_C_MODELS, and two such agents claimed an x86 demo's last function, a hand-written float-to-int helper, a
        dozen times between them, each time writing the same note."""
        with self.store.tx() as db:
            for name, said in waiting.items():
                if db.execute("SELECT 1 FROM events WHERE project_id=? AND kind='not_c' AND detail LIKE ?",
                              (proj["id"], f"{name}: waiting for you%")).fetchone():
                    continue
                models = sorted({v.get("model", "?") for v in said.values()})
                self._event(db, proj["id"], None, "not_c",
                            f"{name}: waiting for you. {len(said)} agent{'s' * (len(said) != 1)} "
                            f"({', '.join(models)}) found no C makes it and nothing else is left: set it aside in its "
                            f"panel, or let an agent of another model look")

    def claim_row(self, agent: Agent, project: str | None = None, function: str | None = None,
                  strategy: str = "easiest"):
        """Claim (or renew) a function and return its row, or None when nothing is left."""
        proj = self._project(project) if (project or not function) else None
        if not function:  # the owner's order wins over the agent's, but a function asked for by name still comes
            order = json.loads(proj["config"]).get("claim_order") or ""
            strategy = order if order in CLAIM_ORDERS else strategy
        if strategy not in STRATEGIES:
            raise NetworkError(f"strategy must be one of {', '.join(STRATEGIES)}")
        now = time.time()
        with self.store.tx() as db:  # its own transaction: a claim by name of the set-aside function still drops it
            self._drop_dead_claims(db, agent.id)  # #283: a function set aside while it held it isn't a hold
        with self.store.tx() as db:
            self._expire_claims(db)
            held = db.execute("SELECT f.* FROM claims c JOIN functions f ON f.id=c.function_id WHERE c.agent_id=?",
                              (agent.id,)).fetchone()
            if held is not None and held["size"] is not None and held["size"] <= 0:
                # #297: a claim from before the fix on a function a split gave no bytes must not keep the agent
                # stuck on it; let it go and choose another below (or say so when it asks for this one by name).
                db.execute("DELETE FROM claims WHERE function_id=?", (held["id"],))
                held = None
            if held is not None:
                if function and held["id"] != self._function(function, proj["slug"] if proj else None)["id"]:
                    want = self._function(function, proj["slug"] if proj else None)["name"]
                    raise NetworkError(f"you already hold {held['name']}; match it or release_function it first (if "
                                       f"{held['name']} needs {want} done first, release_function with "
                                       f"needs=\"{want}\": that records it and hands you {want})")
                fn = held
                db.execute("UPDATE claims SET expires_at=? WHERE function_id=?", (now + self.claim_ttl, fn["id"]))
            elif function:
                fn = self._function(function, proj["slug"] if proj else None)
                if fn["status"] == "matched":
                    raise NetworkError(f"{fn['name']} is already matched; use get_function to read its source")
                if fn["status"] == "asm":
                    raise NetworkError(f"{fn['name']} is set aside ({set_aside(fn)['set_aside']}): claim another")
                if fn["size"] is not None and fn["size"] <= 0:
                    # #297: nothing to compile or judge. An old split created these; never hand one to an agent.
                    raise NetworkError(f"{fn['name']} has no bytes to decompile (its size is 0): the split gave it "
                                       "no code. Claim another function; the project owner can set it aside or "
                                       "reimport the game.")
                if (original := json.loads(fn["meta"] or "{}").get("copy_of")):
                    raise NetworkError(f"{fn['name']} is a copy of {original} (the same code in another of the game's "
                                       f"programs): claim {original}, and this one matches when it does")
                slug = proj["slug"] if proj else db.execute("SELECT slug FROM projects WHERE id=?",
                                                            (fn["project_id"],)).fetchone()["slug"]
                if (why := self.outside_selection(agent, slug, fn)):
                    raise NetworkError(f"{why}: claim another")
                if (n := self._model_gave_up(db, fn, agent)) >= MODEL_GIVE_UPS:
                    raise NetworkError(
                        f"{fn['name']} was given back {n} times by {model_of(agent.name)} agents since the shared "
                        "header or the compiler last changed, so it isn't handed to this model again: another model, "
                        "or that change, may do better. claim_function with no function takes the next one")
                other = db.execute("SELECT agent_id, expires_at FROM claims WHERE function_id=?", (fn["id"],)).fetchone()
                if other is not None:
                    raise NetworkError(f"{fn['name']} is claimed by {self._agent_name(other['agent_id'])} "
                                       f"for another {minutes_left(other['expires_at'], now)} min")
                db.execute("INSERT INTO claims VALUES(?,?,?,?)", (fn["id"], agent.id, now, now + self.claim_ttl))
                self._event(db, fn["project_id"], agent.id, "claim", fn["name"])
            else:
                policy = self.selection(proj["slug"], agent.name)
                strategy = policy.get("strategy") or strategy
                route = self._route(db, proj["id"], agent, now)
                family = model_family(agent.name)
                kin = [r["id"] for r in db.execute("SELECT id, name FROM agents") if model_family(r["name"]) == family]
                tried = db.execute("SELECT SUM(status = 'matched') AS won, SUM(status = 'matched' OR attempts > 0) "
                                   "AS tried FROM functions WHERE project_id=? AND status != 'asm'", (proj["id"],)).fetchone()
                overall = (tried["won"] or 0) / tried["tried"] if tried["tried"] else 0.5
                # not what this agent released lately (see SELF_RELEASE_WINDOW), nor what it said no C makes (its
                # verdict is counted: the same agent again only says it again); what it released before that last
                # functions waiting for another to match come last (WAITING), then those taking an argument in a register
                # no C declaration passes one in (Console.register_args); the ones they wait for, and those whose
                # wait is over, first (after what the release rules put back, before model routing's escalations)
                query = (
                    f"""SELECT f.* FROM functions f LEFT JOIN {_REGION} r ON r.region = f.vram / {REGION_BYTES}
                        WHERE f.project_id=:pid AND f.status='open' AND (f.size IS NULL OR f.size > 0)
                        AND (:weak = 0 OR f.abandons < :escalate)
                        AND f.copy_mark IS NULL AND {_SELECTED}
                        AND f.id NOT IN (SELECT function_id FROM claims)
                        AND f.name NOT IN (SELECT detail FROM events WHERE project_id=:pid AND agent_id=:agent
                                           AND kind='release' AND created_at > :mine)
                        AND json_extract(f.meta, '$.not_c.' || json_quote(:name)) IS NULL
                        AND f.name NOT IN ({_GIVEN_UP})
                        ORDER BY f.id IN ({WAITING}),
                                 json_extract(f.meta, '$.register_arg') IS NOT NULL,
                                 f.name IN (SELECT detail FROM events WHERE project_id=:pid AND agent_id=:agent
                                            AND kind='release'),
                                 f.name IN (SELECT detail FROM events WHERE project_id=:pid AND kind='release'
                                            AND agent_id IN (SELECT value FROM json_each(:kin))
                                            AND created_at > :changed),
                                 f.name IN (SELECT detail FROM events WHERE project_id=:pid AND kind='release'
                                            AND created_at > :cooled),
                                 f.id IN ({READY}) DESC, f.id IN ({WANTED}) DESC,
                                 f.id IN (SELECT value FROM json_each(:machine_pending)),
                                 :strong AND f.abandons >= :escalate DESC, {STRATEGIES[strategy]} LIMIT 1""")
                escalate = self._escalation(db, proj["id"]) if route else ESCALATE_AFTER
                args = {"pid": proj["id"], "agent": agent.id, "name": agent.name, "kin": json.dumps(kin),
                        "cooled": now - RELEASE_COOLDOWN,
                        "overall": overall, "escalate": escalate, "weak": route == "weak", "strong": route == "strong",
                        "mine": self._own_release_cutoff(db, agent.id, now),
                        "machine_pending": json.dumps(self._machine_pending(proj, agent, policy))} \
                    | self._selection_args(db, agent, policy) | self._given_up_args(db, proj["id"], agent)
                fn = db.execute(query, args).fetchone()
                if fn is None and route == "weak":  # only what stronger models are for is left: better tried than idle
                    fn = db.execute(query, args | {"weak": False}).fetchone()
                if fn is None:
                    return None
                db.execute("INSERT INTO claims VALUES(?,?,?,?)", (fn["id"], agent.id, now, now + self.claim_ttl))
                self._event(db, fn["project_id"], agent.id, "claim", fn["name"])
            # a wait that's over has had its turn at the front once it's claimed
            db.execute("DELETE FROM waits WHERE function_id=? AND needs_id IN (SELECT id FROM functions "
                       "WHERE status='matched')", (fn["id"],))
        return fn

    def _machine_pending(self, proj, agent: Agent, policy: dict) -> list[int]:
        """The functions autopilot still means to draft while it runs in this project: a helper's automatic claim
        takes them last (after the release rules and the waits, before the order), so helpers don't spend compiles on
        what a free machine draft may match in a minute, and autopilot doesn't find them held. The project's
        `machine_first: false` turns that off, and so does a helper's own order (set_selection's strategy); a claim
        by name is never affected. Ported from RetroReversing ea54b2b06 (its claim part)."""
        if agent.name in MACHINE_AGENTS or policy.get("strategy") or json.loads(proj["config"]).get("machine_first") \
                is False:
            return []
        state = getattr(self, "autopilots", {}).get(proj["slug"])
        if not state or state.get("state") != "running":
            return []
        return sorted((state.get("_pending") or set()).copy())  # (copied first: autopilot's workers take from it)

    @staticmethod
    def _escalation(db, project_id: int) -> int:
        """How many give-ups make an open function the strongest model's (model routing): ESCALATE_AFTER, until every
        open function has had that many; then more than the median open function has, so a weak model keeps the
        less tried half. On an Xbox game whose 1,146 open functions had all been given up on 5 or more times, the
        weak model fell back to the whole queue: 3,183 claims and $138 for 10 matches in a night, while the strong
        model matched 27 of its 138."""
        given_up = sorted(r[0] for r in db.execute("SELECT abandons FROM functions WHERE project_id=? AND "
                                                   "status='open' AND (size IS NULL OR size > 0)", (project_id,)))
        if not given_up or given_up[0] < ESCALATE_AFTER:
            return ESCALATE_AFTER
        return given_up[(len(given_up) - 1) // 2] + 1

    def _route(self, db, project_id: int, agent: Agent, now: float) -> str | None:
        """"weak" for a model at work in the project well behind the strongest one at work, "strong" for that one
        while a weak one works too (see ESCALATE_AFTER), None otherwise: no routing until both are told apart by
        ROUTE_MIN_CLAIMS claims each."""
        names = {r["id"]: r["name"] for r in db.execute("SELECT id, name FROM agents")}
        claims, won, busy = collections.Counter(), collections.Counter(), {model_of(agent.name)}
        for r in db.execute("SELECT agent_id, COUNT(*) AS n, MAX(created_at) AS last FROM events WHERE project_id=? "
                            "AND kind='claim' GROUP BY agent_id", (project_id,)):
            if names.get(r["agent_id"], MACHINE_AGENTS[0]) not in MACHINE_AGENTS:
                claims[model_of(names[r["agent_id"]])] += r["n"]
                if r["last"] > now - ROUTE_ACTIVE_SECONDS:
                    busy.add(model_of(names[r["agent_id"]]))
        for r in db.execute("SELECT matched_agent_id AS id, COUNT(*) AS n FROM functions WHERE project_id=? "
                            "AND status='matched' GROUP BY matched_agent_id", (project_id,)):
            if names.get(r["id"], MACHINE_AGENTS[0]) not in MACHINE_AGENTS:
                won[model_of(names[r["id"]])] += r["n"]
        overall = sum(won.values()) / sum(claims.values()) if sum(claims.values()) else 0.5
        share = {m: (won[m] + ROUTE_PRIOR * overall) / (claims[m] + ROUTE_PRIOR) for m in busy
                 if claims[m] >= ROUTE_MIN_CLAIMS}
        mine = model_of(agent.name)
        if mine not in share or len(share) < 2:
            return None
        best = max(share.values())
        if share[mine] < WEAK_SHARE * best:
            return "weak"
        weak = any(s < WEAK_SHARE * best for s in share.values())
        return "strong" if share[mine] == best and weak else None

    def release(self, agent: Agent, function: str, notes: str, project: str | None = None, not_c: bool = False) -> str:
        """An agent gives a function back: its claim ends, its notes stay for the next agent, and the function
        counts one more give-up (the claim order puts those later). `not_c`: the agent found no C makes its code
        (NOT_C_AGENTS)."""
        fn = self._function(function, project)
        if not_c and not notes.strip():
            raise NetworkError("say in notes why no C makes it: the next agents and the user read it")
        with self.store.tx() as db:
            row = db.execute("SELECT agent_id FROM claims WHERE function_id=?", (fn["id"],)).fetchone()
            if row is None or row["agent_id"] != agent.id:
                raise NetworkError(f"you don't hold a claim on {fn['name']}")
            db.execute("DELETE FROM claims WHERE function_id=?", (fn["id"],))
            db.execute("UPDATE functions SET abandons=abandons+1 WHERE id=?", (fn["id"],))
            if notes.strip():
                db.execute("INSERT INTO notes(project_id,function_id,agent_id,text,created_at) VALUES(?,?,?,?,?)",
                           (fn["project_id"], fn["id"], agent.id, notes.strip(), time.time()))
            self._event(db, fn["project_id"], agent.id, "release", fn["name"])
            said = self._not_c(db, fn, agent, notes.strip()) if not_c else ""
        return (f"Released {fn['name']}. Your best attempt and notes are saved so the next agent starts "
                f"where you left off.{said} Call claim_function for a new one.")

    def _not_c(self, db, fn, agent: Agent, why: str) -> str:
        """An agent's verdict that no C makes fn's code; with NOT_C_AGENTS agents of NOT_C_MODELS models agreeing, fn
        is set aside (status asm). Returns what to tell the agent."""
        meta = json.loads(db.execute("SELECT meta FROM functions WHERE id=?", (fn["id"],)).fetchone()["meta"] or "{}")
        said = meta.setdefault("not_c", {})
        said[agent.name] = {"model": model_of(agent.name), "why": why[:NOTE_CHARS], "t": time.time()}
        models = sorted({v["model"] for v in said.values()})
        if len(said) < NOT_C_AGENTS or len(models) < NOT_C_MODELS:
            db.execute("UPDATE functions SET meta=? WHERE id=?", (json.dumps(meta), fn["id"]))
            return (f" Your verdict that no C makes it is counted ({len(said)} of {NOT_C_AGENTS} agents, "
                    f"{len(models)} of {NOT_C_MODELS} models): it's set aside once enough agree.")
        meta["asm_code"] = f"{len(said)} agents ({', '.join(models)}) found no C makes it: {why}"
        db.execute("UPDATE functions SET status='asm', meta=? WHERE id=? AND status='open'", (json.dumps(meta), fn["id"]))
        self._event(db, fn["project_id"], agent.id, "not_c",
                    f"{fn['name']}: set aside, {len(said)} agents of {len(models)} models found no C makes it")
        return f" With yours, {len(said)} agents of {len(models)} models agree no C makes it: it's set aside now."

    def not_c_from_notes(self, slug: str) -> int:
        """Open functions agents' notes agree no C makes (NOT_C_NOTE: NOT_C_AGENTS agents of NOT_C_MODELS models) set
        aside as the verdict would: a project whose agents said so before release_function took a verdict (a DS game:
        26 functions, each confirmed by six agents in turn) gets them out of the way when it's checked again. Never a
        function the user gave back. Returns how many."""
        pid = self._project(slug)["id"]
        said: dict[int, dict] = collections.defaultdict(dict)
        # notes from before pieces were joined to a function were about a piece, not about it (decompdecomp's note
        # on a join says so): they don't count
        joined = {r["function_id"]: r["t"] for r in self.store.all(
            "SELECT n.function_id, MAX(n.created_at) AS t FROM notes n JOIN agents a ON a.id=n.agent_id WHERE "
            "n.project_id=? AND a.name='decompdecomp' AND n.text LIKE '%joined%' GROUP BY n.function_id", pid)}
        for r in self.store.all("SELECT n.function_id, n.text, n.created_at, a.name FROM notes n JOIN agents a "
                                "ON a.id=n.agent_id JOIN functions f ON f.id=n.function_id WHERE f.project_id=? AND "
                                "f.status='open' AND (f.meta IS NULL OR f.meta NOT LIKE '%\"reopened\"%') ORDER BY n.id",
                                pid):
            if r["name"] in ("you", "decompdecomp", *MACHINE_AGENTS) or r["created_at"] <= joined.get(r["function_id"], float("-inf")) \
                    or not NOT_C_NOTE.search(r["text"]) or FLAG_NOTE.search(r["text"]):
                continue
            said[r["function_id"]][r["name"]] = {"model": model_of(r["name"]), "why": r["text"][:NOTE_CHARS],
                                                 "t": r["created_at"], "from": "note"}
        n = 0
        with self.store.tx() as db:
            for fid, verdicts in said.items():
                models = sorted({v["model"] for v in verdicts.values()})
                if len(verdicts) < NOT_C_AGENTS or len(models) < NOT_C_MODELS:
                    continue
                meta = json.loads(db.execute("SELECT meta FROM functions WHERE id=?", (fid,)).fetchone()["meta"] or "{}")
                why = max(verdicts.values(), key=lambda v: v["t"])["why"].split("\n")[0][:300]
                meta["not_c"] = {**meta.get("not_c", {}), **verdicts}
                meta["asm_code"] = f"{len(verdicts)} agents ({', '.join(models)}) said in their notes that no C makes it: {why}"
                db.execute("UPDATE functions SET status='asm', meta=? WHERE id=? AND status='open'", (json.dumps(meta), fid))
                name = db.execute("SELECT name FROM functions WHERE id=?", (fid,)).fetchone()["name"]
                self._event(db, pid, None, "not_c", f"{name}: set aside, {len(verdicts)} agents of {len(models)} models "
                                                    "said in their notes that no C makes it")
                n += 1
        return n

    def set_aside_by_you(self, function: str, project: str | None = None, why: str = "") -> None:
        """The user sets a function aside: no C makes it (hand-written assembly, a piece of another function). Their
        word needs no agents agreeing (theirs is the project); "Give it back to the agents" undoes it. Never
        "matched": only the judge says that."""
        fn = self._function(function, project)
        if fn["status"] != "open":
            raise NetworkError(f"{fn['name']} isn't open (it's {fn['status']}): only an open function can be set aside")
        why = why.strip() or "no C makes it"
        meta = {k: v for k, v in json.loads(fn["meta"] or "{}").items() if k != "reopened"}
        meta["not_c"] = {**meta.get("not_c", {}), "you": {"model": "you", "why": why[:NOTE_CHARS], "t": time.time()}}
        meta["asm_code"] = f"you set it aside: {why}"
        with self.store.tx() as db:
            db.execute("DELETE FROM claims WHERE function_id=?", (fn["id"],))
            db.execute("UPDATE functions SET status='asm', meta=? WHERE id=? AND status='open'", (json.dumps(meta), fn["id"]))
            self._event(db, fn["project_id"], None, "not_c", f"{fn['name']}: set aside by you ({why[:120]})")

    def joined(self, function: str, project: str | None = None) -> None:
        """Pieces were joined to `function`: what set it aside (its shape, agents' verdicts) was about a piece of it,
        so it's open again, and the shape rules and notes written after the join (not_c_from_notes) decide anew. On a
        DS game an 8-byte piece agents agreed no C makes took seven more pieces, became a 276-byte function, and
        stayed set aside. Library code stays where the project put it (#52's set_aside)."""
        try:
            fn = self._function(function, project)
        except NetworkError:
            return
        meta = json.loads(fn["meta"] or "{}")
        if fn["status"] != "asm" or meta.get("set_aside"):
            return
        meta = {k: v for k, v in meta.items() if k not in ("asm_code", "asm_twin", "not_c")}
        with self.store.tx() as db:
            db.execute("UPDATE functions SET status='open', meta=? WHERE id=? AND status='asm'", (json.dumps(meta), fn["id"]))
            self._event(db, fn["project_id"], None, "reopen", f"{fn['name']}: open again (pieces were joined to it)")

    def mark_good_enough(self, function: str, project: str | None = None) -> None:
        """The user marks an open function good enough: its best C is close, and what's left isn't worth agents' time
        (a GameCube game's dozens of functions at 99% and more, a register or two apart after a dozen agents each).
        Agents, autopilot, the permuter and drafts leave it alone like one set aside; it isn't a match, and its code
        stays on the total, unmatched. Its best C stays where it is (a project's file holds it); "Give it back to the
        agents" undoes it."""
        fn = self._function(function, project)
        if fn["status"] != "open":
            raise NetworkError(f"{fn['name']} isn't open (it's {fn['status']}): only an open function can be marked")
        if fn["best_score"] is None or not fn["best_source"]:
            raise NetworkError(f"{fn['name']} has no attempt yet: there's no C to call good enough")
        pct = _percent(fn)
        meta = {k: v for k, v in json.loads(fn["meta"] or "{}").items() if k != "reopened"}
        meta["good_enough"] = {"score": fn["best_score"], "t": time.time()}
        meta["asm_code"] = f"good enough: you marked its best C ({pct:.1f}%) as close enough, so agents leave it alone"
        with self.store.tx() as db:
            db.execute("DELETE FROM claims WHERE function_id=?", (fn["id"],))
            db.execute("UPDATE functions SET status='asm', meta=? WHERE id=? AND status='open'", (json.dumps(meta), fn["id"]))
            self._event(db, fn["project_id"], None, "not_c", f"{fn['name']}: good enough at {pct:.1f}% (you marked it)")

    def reopen(self, function: str, project: str | None = None) -> None:
        """The user gives a set-aside function back to the agents (they think C makes it after all): the agents'
        verdicts on it are forgotten, and no check sets it aside again. A good-enough one too."""
        fn = self._function(function, project)
        meta = {k: v for k, v in json.loads(fn["meta"] or "{}").items()
                if k not in ("not_c", "asm_code", "asm_twin", "good_enough")}
        with self.store.tx() as db:
            db.execute("UPDATE functions SET status='open', meta=? WHERE id=? AND status='asm'",
                       (json.dumps({**meta, "reopened": True}), fn["id"]))
            self._event(db, fn["project_id"], None, "reopen", f"{fn['name']}: open again (you gave it back to the agents)")

    def set_plain(self, function: str, project: str | None = None, source: str | None = None, why: str = "",
                  clear: bool = False) -> dict:
        """The user's C for a function no C matches yet, close enough to say what it does: a build of the export with
        NON_MATCHING (the plain build, a port's) compiles it in the function's place, and the matching build keeps
        the game's code (units.plain_or_asm). Three functions of a 513-function Linux program stayed a few
        instructions off after hours of agents, and a port had only their assembly. `source`: the C (else the best
        attempt's), compiled and scored like an attempt, so it's C the game's compiler takes and the score says how
        close; it isn't a match and changes nothing the agents do (they may still match it). `clear`: none again.
        Returns {"score", "max"} (nothing when cleared)."""
        fn = self._function(function, project)
        meta = json.loads(fn["meta"] or "{}")
        if clear:
            meta.pop("plain", None)
            with self.store.tx() as db:
                db.execute("UPDATE functions SET meta=? WHERE id=?", (json.dumps(meta), fn["id"]))
                self._event(db, fn["project_id"], None, "plain", f"{fn['name']}: plain builds use its assembly again")
            return {}
        if fn["status"] == "matched":
            raise NetworkError(f"{fn['name']} is matched: its matching C is what every build uses")
        source = source if source and source.strip() else fn["best_source"]
        if not source:
            raise NetworkError(f"{fn['name']} has no C yet: write it in the editor first")
        proj = self.store.one("SELECT * FROM projects WHERE id=?", fn["project_id"])
        ctx = self._context(proj["id"], fn["unit"])
        result = self._compile(proj, ctx["header"], source, fn)
        if not result.ok:
            raise NetworkError(f"that C doesn't compile with the game's compiler: {result.log.strip()[-600:]}")
        cand, verdict, _ = self._evaluate(fn, proj, result.obj)
        if cand is None:
            raise NetworkError(f"that C compiles, but defines no function named `{fn['name']}`")
        d = scoring.diff(self._target_obj(fn, proj), cand)
        if d.bytes_match or verdict:
            raise NetworkError(f"that C matches {fn['name']}: press Try, and it's saved as the match")
        meta["plain"] = {"source": source, "score": d.score, "max": d.max_score, "why": why.strip()[:NOTE_CHARS],
                         "t": time.time()}
        with self.store.tx() as db:
            db.execute("UPDATE functions SET meta=? WHERE id=?", (json.dumps(meta), fn["id"]))
            self._event(db, fn["project_id"], None, "plain",
                        f"{fn['name']}: plain builds use your C for it (score {d.score}, not a match)")
        return {"score": d.score, "max": d.max_score}

    def release_stopped(self, agent_ids, why: str) -> list[str]:
        """The claims of agents whose process is gone, released at once with a note (`why`), instead of holding their
        functions until CLAIM_TTL runs out: after an update or a restart of the app, every open function looked held
        by helpers that had died with it. Not counted as giving up. Each function freed gets a 'freed' event (one
        without a function when the agent held none), which ends the agent's run: what it released before no longer
        keeps it off those functions (SELF_RELEASE_WINDOW). Returns the functions released."""
        freed = []
        with self.store.tx() as db:
            for aid in agent_ids:
                rows = db.execute("SELECT f.id, f.project_id, f.name, c.agent_id FROM claims c JOIN functions f "
                                  "ON f.id=c.function_id WHERE c.agent_id=?", (aid,)).fetchall()
                freed += self._free_claims(db, rows, why)
                if not rows:
                    self._event(db, None, aid, "freed", "")
        return freed

    def _free_claims(self, db, rows, why: str) -> list[str]:
        """Release these claims (rows of function id, project_id, name, agent_id) of agents that stopped, each with
        its note and 'freed' event (release_stopped); the names freed."""
        now = time.time()
        own = {r["id"] for r in db.execute(MACHINE_AGENT_IDS, MACHINE_AGENTS)}
        for r in rows:
            db.execute("DELETE FROM claims WHERE function_id=? AND agent_id=?", (r["id"], r["agent_id"]))
            if r["agent_id"] not in own:  # decompdecomp's own tries leave no notes
                db.execute("INSERT INTO notes(project_id,function_id,agent_id,text,created_at) VALUES(?,?,?,?,?)",
                           (r["project_id"], r["id"], r["agent_id"], f"Released because its agent stopped ({why}); "
                            "its attempts are kept.", now))
            self._event(db, r["project_id"], r["agent_id"], "freed", r["name"])
        return [r["name"] for r in rows]

    def release_local_claims(self, why: str) -> list[str]:
        """When the app starts: none of its own helpers (origin 'local') is running yet, so whatever they hold is left
        over from the last run. Agents that run elsewhere (a room's members, an agent using the MCP server) may still
        be working: theirs keep the CLAIM_TTL rule; so do the user's own claims and decompdecomp's workers'.
        Set-based, and only for the helpers that need it: helper names pile up over the months, and release_stopped
        wrote a 'freed' event for every one of them on every launch. A helper gets one only when it still holds
        something, or released something in the last SELF_RELEASE_WINDOW with no 'freed' or 'stopped' event after
        it (all that event changes: _own_release_cutoff). Ported from RetroReversing 1f4be9014."""
        ids = json.dumps([r["id"] for r in self.store.all(
            "SELECT id FROM agents WHERE origin='local' AND name NOT IN "
            f"({', '.join('?' * (1 + len(MACHINE_AGENTS)))})", "you", *MACHINE_AGENTS)])
        with self.store.tx() as db:
            rows = db.execute("SELECT f.id, f.project_id, f.name, c.agent_id FROM claims c JOIN functions f "
                              "ON f.id=c.function_id WHERE c.agent_id IN (SELECT value FROM json_each(?)) "
                              "ORDER BY c.agent_id, f.id", (ids,)).fetchall()
            freed = self._free_claims(db, rows, why)
            reset = {r["agent_id"] for r in rows}
            for r in db.execute("SELECT DISTINCT e.agent_id FROM events e WHERE e.created_at > ? AND e.kind='release' "
                                "AND e.agent_id IN (SELECT value FROM json_each(?)) AND NOT EXISTS (SELECT 1 FROM "
                                "events b WHERE b.agent_id=e.agent_id AND b.kind IN ('freed', 'stopped') "
                                "AND b.created_at >= e.created_at)",
                                (time.time() - SELF_RELEASE_WINDOW, ids)).fetchall():
                if r["agent_id"] not in reset:
                    self._event(db, None, r["agent_id"], "freed", "")
        return freed

    def get_function(self, function: str, project: str | None = None, agent: Agent | None = None,
                     part: int = 1, show: str = "") -> str:
        """`show`: "asm" (its assembly, `part` by part) or "best" (its best attempt) alone, the parts a long brief
        points to (fit_brief); else the brief, or a later `part` of the assembly."""
        fn = self._function(function, project)
        if show not in ("", "asm", "best"):
            raise NetworkError('show is "asm" (its assembly) or "best" (its best attempt), or left out for the whole')
        if show == "best":
            if not fn["best_source"]:
                return f"{fn['name']} has no attempt yet."
            return "\n".join([f"## {fn['name']}: best attempt so far (score {fn['best_score']})", "```c",
                              fn["best_source"].strip(), "```"])
        if part > 1 or show == "asm":
            return self._asm_part(fn, max(1, part))
        return self._brief(fn, agent, header="VIEW")

    def _asm_part(self, fn, part: int) -> str:
        """get_function's later parts of a long function's assembly (asm_page)."""
        proj = self.store.one("SELECT * FROM projects WHERE id=?", fn["project_id"])
        shown, said = asm_page(scoring.compact_asm(self._asm_text(fn, proj)).splitlines(), part, fn["name"])
        return "\n".join([f"## {fn['name']}: {said or 'its whole assembly'}", "```asm", *shown, "```"])

    def _refresh_best(self, fn):
        """An open function's best C as it compiles with today's shared header: written for an older one, where it no
        longer compiles because it declares itself what the header declares now (tidy moved those in, or a helper's
        edit_context added them), without its own copies, judged again: its best C and score from then on. On a 2001
        Linux program 18 of 35 near misses' best C stopped at "conflicting types for `S_Text_Info'", and each agent
        that claimed one began from C that didn't compile. Returns the function's row as it is now."""
        from . import tidy

        if fn["status"] != "open" or not fn["best_source"]:
            return fn
        try:
            proj = self.store.one("SELECT * FROM projects WHERE id=?", fn["project_id"])
            ctx = self._context(proj["id"], fn["unit"])
            then = self.store.one("SELECT context_version FROM attempts WHERE function_id=? AND source=? "
                                  "ORDER BY id DESC LIMIT 1", fn["id"], fn["best_source"])
            if ctx is None or then is None or then["context_version"] == ctx["version"]:
                return fn
            if self._compile(proj, ctx["header"], fn["best_source"], fn).ok:
                return fn
            declared = {name for item in tidy.items(ctx["header"]) for name in item.names}
            source = fn["best_source"]
            for item in sorted(tidy.items(source), key=lambda i: -i.start):
                if item.names and set(item.names) <= declared:
                    source = source[:item.start] + source[item.end:]
            if source == fn["best_source"]:
                return fn
            result = self._compile(proj, ctx["header"], source, fn)
            if not result.ok:
                return fn
            cand, verdict, _ = self._evaluate(fn, proj, result.obj)
            if cand is None:
                return fn
            d = scoring.diff(self._target_obj(fn, proj), cand)
            # (one that matches now is the agent's first compile to record, as a match is: the score stays till then)
            score = fn["best_score"] if (verdict if verdict is not None else d.bytes_match) else max(1, d.score)
        except Exception:  # (a project mode's function, a compiler gone: the brief as it was)
            return fn
        with self.store.tx() as db:
            db.execute("UPDATE functions SET best_source=?, best_score=? WHERE id=? AND best_source=? AND "
                       "status='open'", (source, score, fn["id"], fn["best_source"]))
        return self.store.one("SELECT * FROM functions WHERE id=?", fn["id"])

    def _brief(self, fn, agent: Agent | None, header: str) -> str:
        if header == "CLAIMED":
            fn = self._refresh_best(fn)
        proj = self.store.one("SELECT * FROM projects WHERE id=?", fn["project_id"])
        ctx = self._context(proj["id"], fn["unit"])
        claim = self.store.one("SELECT * FROM claims WHERE function_id=?", fn["id"])
        lines = [f"## {header}: {proj['slug']}/{fn['name']}",
                 f"size {fn['size']} bytes, {fn['n_insns']} instructions, arch {proj['arch']}, "
                 f"context.h v{ctx['version']} ({len(ctx['header'].splitlines())} lines)"]
        if (demangled := json.loads(fn["meta"] or "{}").get("demangled")):  # (C++: the symbol is what the judge links)
            lines.append(f"C++ name: {demangled} (its symbol {fn['name']}: write it as C++, `Class::method`, "
                         "and the judge compiles it as C++)")
            if demangled.startswith(("std::", "boost::", "__gnu_cxx::")):  # (a template of a library, in a namespace)
                lines.append("a library template's function: start the C with `#pragma decompdecomp no_context`, "
                             "include its real headers (<map>, <boost/...>), declare the game's types it's made with "
                             "in their namespaces, and instantiate it (`template class std::...<...>;`): the guide's "
                             "C++ section says how")
        cfg = json.loads(proj["config"])
        own = compiler_for(cfg, fn["vram"])
        if own is not cfg.get("compiler"):  # a range built by another compiler than the rest of the game
            lines.append(f"compiled with {own['toolchain']} {' '.join(own['flags'])}: this address range's compiler, "
                         f"not the project's")
        if claim:
            who = "you" if agent and claim["agent_id"] == agent.id else self._agent_name(claim["agent_id"])
            lines.append(f"claimed by {who}, lease expires in {minutes_left(claim['expires_at'])} min "
                         f"(each compile_and_diff renews it)")
        if fn["status"] != "matched":
            lines.append(move_on_brief(fn, self.stall_after(fn, agent)))
            lines += tried_brief(fn)
            lines += self.tried_at_best(fn)
        if fn["status"] == "matched":
            lines += [f"MATCHED by {self._agent_name(fn['matched_agent_id'])} {_ago(fn['matched_at'])}:",
                      "```c", fn["matched_source"].strip(), "```"]
        shown, said = asm_page(scoring.compact_asm(self._asm_text(fn, proj)).splitlines(), 1, fn["name"])
        asm = ["", "### Target assembly", *([said] if said else []), "```asm", *shown, "```"]
        if said:  # long: the notes and the best attempt come first, so a cut answer loses only assembly
            lines.append(said)
        else:
            lines += asm
        lines += self._extra_brief(fn, proj)
        best: list[str] = []
        if fn["status"] != "matched":
            if fn["best_source"]:
                best = ["", f"### Best attempt so far: score {fn['best_score']} by "
                            f"{self._agent_name(fn['best_agent_id'])} ({fn['attempts']} attempts total) — "
                            f"start from this", "```c", fn["best_source"].strip(), "```"]
                lines += ["<best>"]
                # this agent's last compile of it, while the app keeps its diff (last_diff): what it showed beyond
                # its rows, as compile_and_diff said it
                if agent is not None and (kept := self._last_diffs.get((agent.id, fn["id"]))):
                    best += arch_advice.diff_lines(proj["arch"], kept[0], heading="Processor observations on your "
                                                   "last compile of it (clues for your next change, not a verdict):")
            elif fn["seed"]:
                maker = "Ghidra" if "by Ghidra" in fn["seed"][:80] else "m2c"
                lines += ["", f"### Machine draft ({maker}): its control flow and arithmetic are usually right, its "
                              "types and names usually wrong. Start from it and fix those", "```c", fn["seed"].strip(),
                          "```"]
        notes = self.notes_for_brief(fn)
        if notes:
            lines += ["", "### Notes from previous agents on this function", *notes]
        lines += self.dependency_brief(fn)
        if fn["unit"] and fn["unit"] in self._unit_contexts(proj["id"]):
            lines.insert(2, f"source unit {fn['unit']}: call get_context with function=\"{fn['name']}\" for its header")
        tail = ["", self._next_step(proj, ctx)] if header == "CLAIMED" else []
        at = lines.index("<best>") if "<best>" in lines else len(lines)
        asm_pointer = ["", f"### Target assembly: get_function(\"{fn['name']}\", show=\"asm\") shows it, "
                           f"{ASM_PAGE} lines at a time (left out here: this brief would be too long to read)"]
        best_pointer = ["", f"### Best attempt so far: score {fn['best_score']}, {len(fn['best_source'] or '')} "
                            f"characters: get_function(\"{fn['name']}\", show=\"best\") shows it — start from it"]
        # (a long function's assembly last, the first to give way; then the best attempt, behind its own call)
        blocks = [(lines[:at], None), (best, best_pointer), (lines[at + 1:], None),
                  *([(asm, asm_pointer)] if said else []), (tail, None)]
        return "\n".join(fit_brief(blocks, BRIEF_CHARS))

    def notes_for_brief(self, fn, best_text: str = "", show: int | None = None, when: bool = True) -> list[str]:
        """A function's notes for its brief (brief_notes), with when its best score was first reached."""
        rows = self.store.all("SELECT n.text, n.created_at, a.name, (SELECT MIN(t.score) FROM attempts t WHERE "
                              "t.function_id=n.function_id AND t.score IS NOT NULL AND t.created_at<=n.created_at) "
                              "AS best_then FROM notes n LEFT JOIN agents a ON a.id=n.agent_id "
                              f"WHERE n.function_id=? ORDER BY n.id DESC LIMIT {BRIEF_NOTES * 8}", fn["id"])
        best_at = None
        if fn["status"] != "matched" and fn["best_score"] is not None:
            row = self.store.one("SELECT MIN(created_at) AS t FROM attempts WHERE function_id=? AND score=?",
                                 fn["id"], fn["best_score"])
            best_at = row["t"] if row else None
        return brief_notes(rows, fn, best_at, best_text, show, when)

    def _next_step(self, proj, ctx) -> str:
        """The brief's last line for the agent that claimed the function."""
        return ("Next: read context.h with get_context, write C for this function, and iterate with "
                "compile_and_diff until score is 0. Submit only the function body (plus any helper "
                "declarations); context.h is included automatically.")

    # --------------------------------------------------------- compile & diff

    def compile_and_diff(self, agent: Agent, function: str, source: str, project: str | None = None) -> str:
        return self.attempt(agent, function, source, project)["text"]

    def attempt(self, agent: Agent, function: str, source: str, project: str | None = None) -> dict:
        """Compile, score and record one attempt. Returns {"text", "score", "matched"} (score None: didn't compile)."""
        fn = self._function(function, project)
        proj = self.store.one("SELECT * FROM projects WHERE id=?", fn["project_id"])
        now = time.time()

        self.check_tries(agent, fn)
        # Claim bookkeeping first: you can't score (or get credit) on someone else's function.
        with self.store.tx() as db:
            self._expire_claims(db)
            claim = db.execute("SELECT agent_id FROM claims WHERE function_id=?", (fn["id"],)).fetchone()
            scratch = fn["status"] == "matched"
            if not scratch:
                if claim is None:
                    # #283: a claim left on a set-aside function isn't a hold (a polishing claim on a matched one is)
                    self._drop_dead_claims(db, agent.id, ("open", "matched"))
                    held = db.execute("SELECT 1 FROM claims WHERE agent_id=?", (agent.id,)).fetchone()
                    if held:
                        raise NetworkError("you hold another claim; release it before working on a different function")
                    db.execute("INSERT INTO claims VALUES(?,?,?,?)", (fn["id"], agent.id, now, now + self.claim_ttl))
                    self._event(db, fn["project_id"], agent.id, "claim", fn["name"])
                elif claim["agent_id"] != agent.id:
                    raise NetworkError(f"{fn['name']} is claimed by {self._agent_name(claim['agent_id'])}")
                else:
                    db.execute("UPDATE claims SET expires_at=? WHERE function_id=?", (now + self.claim_ttl, fn["id"]))

        ctx = self._context(proj["id"], fn["unit"])
        key = self.compile_key(fn, ctx["header"], str(ctx["version"]), proj["config"] or "", source)
        if not scratch and (again := self.repeat_of(key, agent, fn)) is not None:
            return again
        result = self._attempt_compilation(proj, ctx["header"], source, fn)

        if not result.ok:
            self._record(fn, agent, None, source, ctx["version"])
            text = f"❌ COMPILE ERROR (context v{ctx['version']})\n{result.log.strip()}"
            self.remember_compile(key, agent, fn, text, None)
            # it counts against the move-on number and the claim's compile limit, so it says where it stands too
            # (#286); repeat_of adds it to the remembered text the same way
            return {"text": text + self.stall_note(fn["id"], agent.id), "score": None, "matched": False}

        cand, verdict, problems = self._evaluate(fn, proj, result.obj)
        if cand is None:
            self._record(fn, agent, None, source, ctx["version"])
            text = (f"❌ Compiled, but the object has no function named `{fn['name']}`. "
                    f"Define it with exactly that name (non-static).")
            self.remember_compile(key, agent, fn, text, None)
            return {"text": text + self.stall_note(fn["id"], agent.id), "score": None, "matched": False}
        d = scoring.diff(self._target_obj(fn, proj), cand)
        if verdict is not None:
            d = scoring.DiffResult(0 if verdict else max(1, d.score), d.max_score, d.rows, verdict)
        matched_now = d.bytes_match and not scratch
        last = self.store.one("SELECT score FROM attempts WHERE function_id=? AND agent_id=? AND score IS NOT NULL "
                              "ORDER BY id DESC LIMIT 1", fn["id"], agent.id)
        self._record(fn, agent, d.score, source, ctx["version"], matched=matched_now, mismatch_rows=d.rows)
        self.keep_diff(agent.id, fn["id"], d.rows)

        if scratch:
            head = f"(scratch — {fn['name']} was already matched) score {d.score}"
        elif d.bytes_match:
            return {"text": f"✅ MATCH! {fn['name']} is byte-identical to the target ({fn['n_insns']} instructions). "
                            f"Credited to {agent.name}; your claim is released. Call claim_function for the next one."
                            f"{self.dependents_note(fn['id'])}",
                    "score": 0, "matched": True}
        else:
            best = self.store.one("SELECT best_score FROM functions WHERE id=?", fn["id"])["best_score"]
            head = (f"score {d.score} ({scoring.percent_text(d.percent)} match) — best so far {best}. "
                    f"Target {len([r for r in d.rows if r[1]])} insns, yours {len([r for r in d.rows if r[2]])}.")
            head += self._what_changed(d, last["score"] if last else None)
            if d.rows and all(m == " " for m, _, _ in d.rows):
                head += ("\nNOT A MATCH YET: every instruction reads the same, but the bytes differ"
                         + (" because of the linking notes at the end: fix those." if problems else
                            ": an encoding the listing doesn't show (branch form, an immediate, a relocation)."))
        warn = f"\ncompiler output:\n{result.log.strip()}" if result.log.strip() else ""
        if problems:
            warn += "\nwhen linking your code at the function's address:\n" + "\n".join(f"- {p}" for p in problems)
        # what the rows show beyond themselves (the frame's size, registers moved along a chain): the processor's
        # reader, advice only (arch/advice.py)
        observed = "\n".join(arch_advice.diff_lines(proj["arch"], d.rows))
        text = f"{head}\n{d.render()}{observed}{warn}"
        if not scratch:
            self.remember_compile(key, agent, fn, text, d.score)
            text += self.same_score_note(fn["id"], agent.id, d.score, source)
            text += self.judged_at_best_note(fn["id"], d.score, source)
        return {"text": text + self.stall_note(fn["id"], agent.id) + self.locals_note(fn, agent.id, source),
                "score": d.score, "matched": False}

    @staticmethod
    def _what_changed(d: scoring.DiffResult, last: int | None) -> str:
        """What the agent's last change did, and where the first difference is now: one small change per compile
        works best, and an agent that sees which way the score moved knows whether to keep or undo it."""
        said = ""
        if last is not None:
            said = ("\nYour last change: no effect on the score." if d.score == last else
                    f"\nYour last change made it better ({last} → {d.score}): keep it." if d.score < last else
                    f"\nYour last change made it worse ({last} → {d.score}): undo it, or it fixed one thing and broke another.")
        same, total, row = scoring.first_mismatch(d.rows)
        if row is not None:
            mark, target, yours = row
            said += (f"\nThe first {same} of {total} target instructions match; the first difference "
                     f"({scoring.MARKERS.get(mark, mark)}): target `{target or '-'}`, yours `{yours or '-'}`.")
        return said

    def keep_diff(self, agent_id: int, function_id: int, rows: list, legend: str = scoring.LEGEND) -> None:
        """A compile's diff rows, kept for last_diff (memory only: the next compile replaces them)."""
        self._last_diffs[(agent_id, function_id)] = (list(rows), legend)

    def last_diff(self, agent: Agent, function: str, project: str | None = None, context: int = 2,
                  start: int = 0) -> str:
        """The full diff of this agent's last compile of a function, every differing row: compile_and_diff shows the
        first 60 rows and cut the rest (27 to 181 rows in one project), and the only way to see them was another
        compile. Costs no compile. A page of LAST_DIFF_PAGE rows at a time, from row `start`: a 2,182-instruction
        function's diff was 3,441 rows in one answer, more than an API helper keeps of a conversation, so the agent
        saw it cut and could never work on the function."""
        fn = self._function(function, project)
        kept = self._last_diffs.get((agent.id, fn["id"]))
        if kept is None:
            raise NetworkError(f"no compile of {fn['name']} by you since the app started: compile_and_diff first")
        rows, legend = kept
        context = max(0, min(int(context or 0), 10))
        start = max(0, min(int(start or 0), max(0, len(rows) - 1)))
        page = rows[start:start + LAST_DIFF_PAGE]
        end = start + len(page)
        where = f"rows {start}-{end - 1} of {len(rows)}" if len(rows) > LAST_DIFF_PAGE else f"{len(rows)} rows"
        more = (f"\n(more: last_diff(function=\"{fn['name']}\", start={end}) shows rows {end} on)"
                if end < len(rows) else "")
        return (f"Full diff of your last compile of {fn['name']} ({where}; not a new compile):\n"
                + scoring.render_rows(page, context, max_rows=len(page) * (2 * context + 2) + 10, run=len(page) + 1,
                                      legend=legend, more_hint=False) + more)

    def stall_status(self, function_id: int, agent_id: int) -> dict:
        """Where an agent stands against a function's move-on number: one count for compile_and_diff's results,
        the brief and release_function. The compiles of its current claim (with no claim, its last
        STALL_LOOKBACK). Compile results once counted the agent's last compiles across claims while release_function
        counted the claim's and said "no better in 8 compiles in a row" whatever the count was: in one project a
        release was refused with the last 4 of 7 no better, then let through after exactly one more compile, so
        agents spent a compile to get past the check (446 push-backs, 36 of them improved after it)."""
        row = self.store.one("SELECT n_insns, best_score FROM functions WHERE id=?", function_id)
        after = (self._selection_of(function_id, agent_id).get("stall_compiles")
                 or stall_budget((row["n_insns"] if row else 0) or 0, row["best_score"] if row else None))
        claim = self.store.one("SELECT claimed_at FROM claims WHERE function_id=? AND agent_id=?", function_id, agent_id)
        if claim is not None:
            start = claim["claimed_at"] or 0
            rows = self.store.all("SELECT score, diff_digest FROM attempts WHERE function_id=? AND agent_id=? "
                                  "AND created_at >= ? ORDER BY id", function_id, agent_id, start)
        else:
            start = None
            rows = self.store.all(f"SELECT score, diff_digest FROM attempts WHERE function_id=? AND agent_id=? "
                                  f"ORDER BY id DESC LIMIT {max(STALL_LOOKBACK, after + 1)}", function_id, agent_id)
            rows = list(reversed(rows))
        scores = [r["score"] for r in rows]
        return {"claimed_at": start, "compiles": len(scores),
                "no_better": _no_better(scores, [r["diff_digest"] for r in rows]), "no_gain": _no_gain(scores),
                "after": after, "best": min((s for s in scores if s is not None), default=None)}

    def stall_note(self, function_id: int, agent_id: int) -> str:
        """Every compile result's last line: where the agent stands against the function's move-on number and, once
        it's reached, the nudge to release: functions that match mostly do in the first few tries, and the agent's
        time is better spent on the next one. Big functions get longer (a quarter of Mario Party 6's agent matches
        over 64 instructions took more than 4 compiles, and those functions hold most of the code left):
        STALL_BUDGET. release_function lets a release through exactly when this says to move on."""
        st = self.stall_status(function_id, agent_id)
        if not st["compiles"]:
            return ""
        since, after = st["no_better"], st["after"]
        limited = st["claimed_at"] is not None and self._agent_name(agent_id) not in LIMIT_EXEMPT
        left = compile_limit(after) - st["no_gain"] if limited else None
        if left is not None and left <= 0:
            return (f"\n\n⏭ Move on: that was the last compile without a better score this claim gets "
                    f"({compile_limit(after)}, {COMPILE_LIMIT} times the move-on number). release_function with notes "
                    "(what you tried, what's left) now; then claim the next one.")
        limit = (f"\nCompiles without a better score left on this claim: {left} (then compile_and_diff stops and "
                 "release_function goes through; a better score doesn't use one up)."
                 if left is not None and left <= after else "")
        if since < after:
            return f"\n\nMove-on count: {stall_line(since, after)}.{limit}"
        combine = (" Before releasing a near-match, try your individually neutral edits together in one compile."
                   if near_match(st["best"]) else "")
        return (f"\n\n⏭ Move on: {stall_line(since, after)}. release_function with notes (what you tried, what's "
                "left) goes through now; then claim the next one: functions that match mostly do in the first few "
                f"tries, and this one keeps your best attempt for whoever comes next.{combine}{limit}")

    def locals_note(self, fn, agent_id: int, source: str) -> str:
        """Once an agent is past its move-on count: the locals the game's debug information gives the function that
        its C doesn't declare, and those it declares that the game's function doesn't have. On a 2001 Linux program
        three functions were left as "a different build of the compiler" by every agent, each one's C a variable
        off: extern globals that were the function's own statics, a function pointer it read through left out,
        a tool's temporaries kept in. A name changes nothing in the code (functions match with others); a variable
        too many or too few, or one of another kind, does."""
        from . import units

        st = self.stall_status(fn["id"], agent_id)
        if not st["compiles"] or st["no_better"] < st["after"]:
            return ""
        try:
            listed = (json.loads(fn["meta"] or "{}").get("debug") or {}).get("locals") or []
        except (ValueError, TypeError, IndexError, KeyError):
            return ""
        game = units.debug_local_names(listed)
        mine = units.declared_locals(source, fn["name"]) if game else None
        if not game or mine is None:
            return ""
        missing, extra = sorted(game - mine), sorted(mine - game)
        if not missing and not extra:
            return ""
        said = [f"\n\nLocals: the game's debug information gives {fn['name']} {len(game)} "
                f"({', '.join(sorted(game)[:16])}{', ...' if len(game) > 16 else ''}); your C declares {len(mine)}."]
        if missing:
            said.append(f" Not declared in yours: {', '.join(missing[:12])} (its own static, a function pointer, a "
                        "block's own variable: the brief's locals say which and where).")
        if extra:
            said.append(f" Only in yours: {', '.join(extra[:12])}.")
        said.append(" Each variable is a register or a stack slot to GCC: before taking the rest for the compiler's, "
                    "declare the game's and drop what it doesn't have (a name of your own for one of them is fine).")
        return "".join(said)

    def claim_progress(self, agent: Agent, fn) -> dict | None:
        """This agent's claim on `fn` as release_function judges it: stall_status, the same count compile_and_diff
        shows. None: no claim."""
        st = self.stall_status(fn["id"], agent.id)
        return None if st["claimed_at"] is None else st

    # ---------------------------------------------------------- prerequisites

    def wait_for(self, agent: Agent, fn, needs) -> None:
        """Record that `fn` needs `needs` done first (see WAITING)."""
        with self.store.tx() as db:
            db.execute("INSERT OR REPLACE INTO waits(function_id, needs_id, agent_id, created_at) VALUES(?,?,?,?)",
                       (fn["id"], needs["id"], agent.id, time.time()))
            self._event(db, fn["project_id"], agent.id, "waits", f"{fn['name']} -> {needs['name']}")

    def dependency_brief(self, fn) -> list[str]:
        """For a brief: what this function waits for, and what waits for it."""
        out = []
        row = self.store.one("SELECT n.name, n.status, a.name AS agent FROM waits w JOIN functions n ON n.id=w.needs_id "
                             "LEFT JOIN agents a ON a.id=w.agent_id WHERE w.function_id=?", fn["id"])
        if row is not None and fn["status"] != "matched":
            if row["status"] == "matched":
                out += ["", f"### {row['name']} matches now: {row['agent'] or 'an agent'} found this function needs it "
                            f"first (a callee or an inlined helper): read its code (get_function) and use it here."]
            elif self.store.one("SELECT 1 FROM waits WHERE function_id=(SELECT id FROM functions WHERE name=? AND "
                                "project_id=?) AND needs_id=?", row["name"], fn["project_id"], fn["id"]):
                out += ["", f"### Needs {row['name']}, which needs this one: they depend on each other (a caller and its "
                            "callee, each one's convention coming from the other), so work on them together: "
                            f"compile_and_diff(function=\"{fn['name']}, {row['name']}\", source=both definitions)."]
            else:
                out += ["", f"### Waits for {row['name']}: {row['agent'] or 'an agent'} found this function needs it "
                            f"first (a callee or an inlined helper), so it's claimed after everything else until "
                            f"{row['name']} matches. Work on it if you can; else release_function with "
                            f"needs=\"{row['name']}\"."]
        waiting = self.store.all("SELECT b.name FROM waits w JOIN functions b ON b.id=w.function_id WHERE w.needs_id=? "
                                 "AND b.status='open' ORDER BY b.name LIMIT 8", fn["id"])
        if waiting and fn["status"] != "matched":
            out += ["", f"### Waited for by {', '.join(r['name'] for r in waiting)}: they need this one first, so "
                        "matching it unblocks them."]
        return out

    def dependents_note(self, function_id: int) -> str:
        """For a match: the functions that were waiting for it."""
        rows = self.store.all("SELECT b.name FROM waits w JOIN functions b ON b.id=w.function_id WHERE w.needs_id=? "
                              "AND b.status='open' ORDER BY b.name LIMIT 6", function_id)
        if not rows:
            return ""
        return (f"\nWaiting for this one: {', '.join(r['name'] for r in rows)}. They come first in the queue now; "
                f"claim_function(function=\"{rows[0]['name']}\") takes one next.")

    def _own_source(self, fn, source: str) -> str:
        """A match's C as the function's own: without the definitions it carried of the program's other functions
        (units.only_own), where that still matches; else as it was. The judge compares only the function judged, and
        an agent's C for one function of a Linux program's file defined three more of it: saves, briefs and the
        export had them twice, one never judged ("undefined reference to `sin'" in the export's build)."""
        from . import units

        names = {r["name"] for r in self.store.all("SELECT name FROM functions WHERE project_id=?", fn["project_id"])}
        trimmed = units.only_own(source, fn["name"], names)
        if trimmed == source:
            return source
        try:
            proj = self.store.one("SELECT * FROM projects WHERE id=?", fn["project_id"])
            result = self._compile(proj, self._context(proj["id"], fn["unit"])["header"], trimmed, fn)
            if result.ok and self._judged_exact(proj, fn, result.obj, near=False):
                return trimmed
        except Exception:  # (a project mode's function, a compiler gone: keep what matched)
            pass
        return source

    def _record(self, fn, agent: Agent, score: int | None, source: str, ctx_version: int, matched: bool = False,
                compiled: bool | None = None, via: str = "agent", best: bool = True, mismatch_rows=()):
        """An attempt. `best`: False for one whose code can't stay in the source (it breaks matched neighbours), so
        it never becomes the best that briefs offer and a release puts back. `mismatch_rows`: its diff's rows, kept
        as a digest (diff_digest) so two compiles at one score can be told apart (the move-on count, the brief's
        "already tried at this best")."""
        now = time.time()
        compiled = score is not None if compiled is None else compiled
        kept = self._own_source(fn, source) if matched else source  # (the attempt is as it was sent)
        digest = diff_digest(mismatch_rows) if score else None
        with self.store.tx() as db:
            db.execute("INSERT INTO attempts(function_id,agent_id,score,compiled,context_version,source,created_at,via,"
                       "diff_digest) VALUES(?,?,?,?,?,?,?,?,?)",
                       (fn["id"], agent.id, score, compiled, ctx_version, source, now, via, digest))
            db.execute("UPDATE functions SET attempts=attempts+1,last_checked=? WHERE id=?", (now, fn["id"]))
            if score is not None and best:
                db.execute("UPDATE functions SET best_score=?, best_source=?, best_agent_id=?, "
                           "last_improved=CASE WHEN ? < COALESCE(n_insns,0)*100 THEN ? ELSE last_improved END "
                           "WHERE id=? AND status='open' AND (best_score IS NULL OR best_score > ?)",
                           (score, source, agent.id, score, now, fn["id"], score))
            if matched:
                db.execute("UPDATE functions SET status='matched', matched_source=?, matched_agent_id=?, "
                           "matched_at=?, best_score=0, best_source=? WHERE id=?",
                           (kept, agent.id, now, kept, fn["id"]))
                db.execute("DELETE FROM claims WHERE function_id=?", (fn["id"],))
                self._event(db, fn["project_id"], agent.id, "match", fn["name"])
        if matched:
            self.on_match(self.store.one("SELECT * FROM projects WHERE id=?", fn["project_id"]), fn["id"], agent)

    def on_match(self, proj, function_id: int, agent: Agent | None = None) -> None:
        """A function just matched (subclasses try its code on its twins)."""

    # -------------------------------------------------------- shared context

    def edit_context(self, agent: Agent, project: str | None, old: str, new: str, message: str,
                     function: str | None = None) -> str:
        """Exact-string edit of a header. Accepted only if every already-matched function compiled against
        that header still matches with the new one — that's the project's test suite."""
        if function:
            fn = self._function(function, project)
            proj = self.store.one("SELECT * FROM projects WHERE id=?", fn["project_id"])
            unit = self._effective_unit(fn, self._unit_contexts(proj["id"]))
        else:
            proj = self._project(project)
            if self._unit_contexts(proj["id"]):
                raise NetworkError(f"{proj['slug']} has one header per source file: pass `function` to edit the "
                                   f"header that function compiles against")
            unit = ""
        if not message.strip():
            raise NetworkError("give a short commit message explaining the change")
        from .compiler import added_asm

        if (why := added_asm(old, new)):
            raise NetworkError(f"not in the header either: {why}. Where the compiler ships its system's headers "
                               "(a Linux game's glibc), include the one the game used in the function's C")
        for _ in range(3):
            ctx = self._context(proj["id"], unit)
            header = ctx["header"]
            if old:
                from .textedit import replace_once

                new_header = replace_once(header, old, new, "the header")
            else:
                new_header = header.rstrip("\n") + "\n\n" + new.strip("\n") + "\n"
            members = self._matched_using(proj, unit)
            broken = self.regression_test(proj, new_header, only=members)
            if broken:
                listing = "\n".join(f"- {name}: {why}" for name, why in broken[:10])
                return (f"❌ REJECTED: the edit breaks {len(broken)} already-matched function(s), so the header "
                        f"stays at v{ctx['version']}.\n{listing}")
            with self.store.tx() as db:
                if self._latest_version(db, proj["id"], unit) != ctx["version"]:
                    continue  # someone else committed meanwhile: re-apply on top and re-test
                version = self._next_version(db, proj["id"])
                db.execute("INSERT INTO context_versions(project_id,version,header,agent_id,message,created_at,unit) "
                           "VALUES(?,?,?,?,?,?,?)", (proj["id"], version, new_header, agent.id, message.strip(), time.time(), unit))
                self._event(db, proj["id"], agent.id, "context", f"v{version}{f' ({unit})' if unit else ''}: {message.strip()}")
            return f"✅ header is now v{version} (all {len(members)} matched functions that use it still match)."
        raise NetworkError("the header is being edited heavily right now; re-read it and retry")

    def rename_symbol(self, agent: Agent, project: str | None, old: str, new: str, message: str = "") -> str:
        """Project-wide refactor: rename an identifier (field, type, global, function param...) in every
        header *and* in every matched source / best attempt, then regression-test the result.
        The rename is textual (whole words), so it is meant for unique names like `unk_1C` or `func_80012345`."""
        proj = self._project(project)
        ident = re.compile(r"^[A-Za-z_]\w*$")
        if not (ident.match(old) and ident.match(new)):
            raise NetworkError("old and new must be C identifiers")
        word = re.compile(rf"\b{re.escape(old)}\b")
        for _ in range(3):
            units = self._unit_contexts(proj["id"])
            current = {u: self._context(proj["id"], u) for u in ({""} | units)}
            changed = {u: word.sub(new, c["header"]) for u, c in current.items() if word.search(c["header"])}
            if not changed:
                raise NetworkError(f"`{old}` does not occur in any header")
            matched = self.store.all("SELECT * FROM functions WHERE project_id=? AND status='matched'", proj["id"])
            rewritten = {r["id"]: word.sub(new, r["matched_source"]) for r in matched}
            header_for = lambda fn: changed.get(self._effective_unit(fn, units), current[self._effective_unit(fn, units)]["header"])  # noqa: B023  called within this pass of the loop
            affected = self._rename_affected(matched, rewritten, [new], [c["header"] for c in current.values()])
            broken = self.regression_test(proj, None, sources=rewritten, only=matched if affected is None else affected,
                                          header_for=header_for)
            if broken:
                listing = "\n".join(f"- {name}: {why}" for name, why in broken[:10])
                return f"❌ REJECTED: renaming breaks {len(broken)} matched function(s).\n{listing}"
            msg = message.strip() or f"rename {old} -> {new}"
            with self.store.tx() as db:
                n_matched = db.execute("SELECT COUNT(*) AS n FROM functions WHERE project_id=? AND status='matched'",
                                       (proj["id"],)).fetchone()["n"]
                if n_matched != len(matched) or any(self._latest_version(db, proj["id"], u) != current[u]["version"]
                                                    for u in changed):
                    continue
                for u, header in changed.items():
                    version = self._next_version(db, proj["id"])
                    db.execute("INSERT INTO context_versions(project_id,version,header,agent_id,message,created_at,unit) "
                               "VALUES(?,?,?,?,?,?,?)", (proj["id"], version, header, agent.id, msg, time.time(), u))
                write_renamed(db, rewritten, {r["id"]: r["matched_source"] for r in matched},
                              lambda text: word.sub(new, text))  # noqa: B023  called within this pass of the loop
                for r in db.execute("SELECT id, best_source FROM functions WHERE project_id=? AND status='open' "
                                    "AND best_source IS NOT NULL", (proj["id"],)).fetchall():
                    db.execute("UPDATE functions SET best_source=? WHERE id=?", (word.sub(new, r["best_source"]), r["id"]))
                self._event(db, proj["id"], agent.id, "context", f"{msg} ({len(changed)} header(s))")
            return (f"✅ renamed `{old}` -> `{new}` in {len(changed)} header(s) and in {len(rewritten)} matched "
                    f"sources; all still match.")
        raise NetworkError("headers are being edited heavily right now; retry")

    @staticmethod
    def _rename_affected(matched: list, rewritten: dict[int, str], new_names: list[str], headers: list[str]) -> list | None:
        """The matched functions a rename can change: those whose source it rewrites (or that spell a new name
        already). A name doesn't change code and a rename keeps every type's layout, so a function whose source is
        untouched still matches; building every matched function again per rename took a project with thousands of
        them past the tools' timeout, and renames stopped landing. None (check every one) when a new name is in a
        header already: there it could redefine an identifier a function uses without spelling the old name."""
        new_word = re.compile(r"\b(" + "|".join(re.escape(n) for n in new_names) + r")\b")
        if any(new_word.search(h or "") for h in headers):
            return None
        return [r for r in matched if rewritten.get(r["id"], r["matched_source"]) != r["matched_source"]
                or new_word.search(r["matched_source"] or "")]

    def _latest_version(self, db, project_id: int, unit: str) -> int | None:
        row = db.execute("SELECT MAX(version) AS v FROM context_versions WHERE project_id=? AND unit=?",
                         (project_id, unit)).fetchone()
        return row["v"]

    def _next_version(self, db, project_id: int) -> int:
        return (db.execute("SELECT MAX(version) AS v FROM context_versions WHERE project_id=?",
                           (project_id,)).fetchone()["v"] or 0) + 1

    def _matched_using(self, proj, unit: str) -> list:
        units = self._unit_contexts(proj["id"])
        return [f for f in self.store.all("SELECT * FROM functions WHERE project_id=? AND status='matched'", proj["id"])
                if self._effective_unit(f, units) == unit]

    def regression_test(self, proj, header: str | None, sources: dict[int, str] | None = None,
                        only: list | None = None, header_for=None) -> list[tuple[str, str]]:
        """Every matched function (or `only`) built again with a changed header or sources: (name, why) of each
        that no longer matches, so a header edit that breaks matches is refused."""
        matched = only if only is not None else self.store.all(
            "SELECT * FROM functions WHERE project_id=? AND status='matched'", proj["id"])

        def check(fn) -> tuple[str, str] | None:
            res = self._compile(proj, header_for(fn) if header_for else header,
                                (sources or {}).get(fn["id"], fn["matched_source"]), fn)
            if not res.ok:
                return fn["name"], "no longer compiles: " + res.log.strip().splitlines()[0][:200] if res.log.strip() else "compile failed"
            try:
                cand, verdict, _ = self._evaluate(fn, proj, res.obj)
                if verdict is None and cand is not None:
                    want = self._target_obj(fn, proj).fingerprint()
                    verdict = cand.fingerprint() == want
            except AmbiguousOverlayRead:
                # a function that reads bytes several overlays load at can't be verified at all: the edit isn't what
                # broke it, and refusing for it refused every rename on a game whose overlays overlap
                return None
            if cand is None or not verdict:
                return fn["name"], "compiles but no longer matches"
            return None

        if not matched:  # nothing to protect, but the header must at least parse
            if header is None:
                return []
            res = self._compile(proj, header, "")
            return [] if res.ok else [("<header>", res.log.strip()[:300])]
        return [b for b in self._pool.map(check, matched) if b]

    # ------------------------------------------------------------------ notes

    def add_note(self, agent: Agent, project: str | None, text: str, function: str | None = None) -> str:
        """A note for the agents after this one, on a function or on the whole project."""
        proj = self._project(project)
        fn = self._function(function, proj["slug"]) if function else None
        if not text.strip():
            raise NetworkError("empty note")
        with self.store.tx() as db:
            db.execute("INSERT INTO notes(project_id,function_id,agent_id,text,created_at) VALUES(?,?,?,?,?)",
                       (proj["id"], fn["id"] if fn else None, agent.id, text.strip()[:NOTE_CHARS], time.time()))
        return "Noted. Other agents will see it" + (f" when they open {fn['name']}." if fn else " in their briefings.")

    def search_notes(self, project: str | None, query: str) -> str:
        """Notes on the project that contain `query`, newest first."""
        proj = self._project(project)
        rows = self.store.all(
            "SELECT n.text, n.created_at, a.name AS agent, f.name AS fn FROM notes n "
            "LEFT JOIN agents a ON a.id=n.agent_id LEFT JOIN functions f ON f.id=n.function_id "
            f"WHERE n.project_id=? AND n.text LIKE ? ORDER BY n.id DESC LIMIT {NOTES_FOUND}", proj["id"], f"%{query}%")
        if not rows:
            return f"No notes matching {query!r}."
        return "\n".join(f"- [{r['fn'] or 'project'}] ({r['agent']}, {_ago(r['created_at'])}) {r['text']}" for r in rows)

    # ------------------------------------------------------------- the project as a whole

    def remove_project(self, slug: str) -> int:
        """Delete a project and everything recorded for it. Returns how many functions it had."""
        proj = self._project(slug)
        with self.store.tx() as db:
            ids = [r["id"] for r in db.execute("SELECT id FROM functions WHERE project_id=?", (proj["id"],))]
            # compiler_tests too: function ids are reused, so a later project would show this one's comparison
            for table in ("claims", "attempts", "compiler_tests"):
                db.executemany(f"DELETE FROM {table} WHERE function_id=?", [(i,) for i in ids])
            for table in ("notes", "events", "context_versions", "functions", "symbols", "twin_misses"):
                db.execute(f"DELETE FROM {table} WHERE project_id=?", (proj["id"],))
            db.execute("DELETE FROM projects WHERE id=?", (proj["id"],))
        if progress := getattr(self, "progress", None):
            progress.forget(slug, proj["id"])
        return len(ids)


def _percent(fn) -> float:
    """How much of a function its best attempt matches, as the GUI shows it (100 - score per instruction)."""
    return max(0.0, 100.0 * (1.0 - (fn["best_score"] or 0) / max(1, (fn["n_insns"] or 0) * 100)))


# the functions a helper's work selection takes (:below, :tries, :agent, :min_insns, :max_insns; NULL: no such rule):
# one never compiled yet counts as 0% matched
_SELECTED = """(:below IS NULL OR f.best_score IS NULL OR
                MAX(0.0, 100.0 * (1.0 - CAST(f.best_score AS REAL) / MAX(1, f.n_insns * 100))) < :below)
               AND (:tries IS NULL OR (SELECT COUNT(*) FROM attempts a WHERE a.function_id=f.id
                                       AND a.agent_id=:agent) < :tries)
               AND (:uncompiled = 0 OR (f.best_score IS NULL AND NOT EXISTS (
                    SELECT 1 FROM attempts a WHERE a.function_id=f.id AND a.compiled=1)))
               AND (:my_model IS NULL OR NOT EXISTS (SELECT 1 FROM attempts a WHERE a.function_id=f.id
                                                     AND a.agent_id IN (SELECT value FROM json_each(:my_model))))
               AND (:min_insns IS NULL OR COALESCE(f.n_insns, 0) >= :min_insns)
               AND (:max_insns IS NULL OR COALESCE(f.n_insns, 0) <= :max_insns)"""
