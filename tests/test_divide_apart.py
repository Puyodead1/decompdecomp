"""A file built from two compilers is divided between them (ForkEngine._divide_apart, which try_compiler and
search_flags use): a GameCube game's unit mixed two CodeWarrior versions, a function matched with the other one only
when its file's matched functions broke, and agents were told to split the file by hand."""

from types import SimpleNamespace

from decompnet.app.forkengine import ForkEngine
from decompnet.network import NetworkError

ORDER = ["f0", "f1", "f2", "f3", "f4", "f5", "f6"]


class _Engine:
    """What _divide_apart reads of the engine: the file's functions in order, and split_file (which refuses a cut
    inside one pooled constant's users, as forks/pools.py has it)."""

    def __init__(self, pooled: set[str]):
        self.pooled, self.cuts = pooled, []
        self.fp = SimpleNamespace(diff=lambda unit, _: SimpleNamespace(order=ORDER))

    def get(self, slug):
        return None, self.fp, {}

    @staticmethod
    def _meta(fn):
        return {"symbol": fn["name"]}

    def split_file(self, agent, slug, path, at):
        if at in self.pooled:
            raise NetworkError(f"not split: f1 and {at} load the same pooled constant (0x80400000)")
        self.cuts.append(at)
        return f"✅ {path} is divided at {at}"


def _divide(engine, fn, broken):
    return ForkEngine._divide_apart(engine, None, "game", {"name": fn}, SimpleNamespace(source="src/a.c"), broken)


def test_the_function_gets_a_file_apart_from_the_matches_its_compiler_breaks():
    e = _Engine(set())
    said = _divide(e, "f3", ["f1", "f5"])
    assert said.count("✅") == 2 and e.cuts == ["f5", "f2"]  # (the later cut first)
    e = _Engine(set())
    assert _divide(e, "f3", ["f0"]).startswith("✅") and e.cuts == ["f1"]


def test_a_cut_the_pools_forbid_moves_toward_the_function():
    e = _Engine({"f1", "f2"})  # (f0's constant is f1's and f2's too: no cut there)
    assert _divide(e, "f3", ["f0"]).startswith("✅") and e.cuts == ["f3"]
    e = _Engine({"f5", "f4"})
    assert not _divide(e, "f3", ["f5"]).startswith("✅") and e.cuts == []  # (nowhere between them)
    e = _Engine({"f1", "f2", "f3"})
    said = _divide(e, "f3", ["f0"])
    assert not said.startswith("✅") and "pooled constant" in said and e.cuts == []
