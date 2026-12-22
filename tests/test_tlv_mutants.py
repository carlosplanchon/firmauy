# Copyright 2026 Carlos Andrés Planchón Prestes
# Licensed under the Apache License, Version 2.0

"""Card readers broken on purpose, to check that test_tlv_contracts.py notices. Off by default.

Tests that pass do not say what they would catch. More than once a broken reader passed the whole
contract file: an _fci_file_size that answered 0 for a missing size, a transmit_collect that
refused a response of exactly the limit, a parse_bio that got tag 08 wrong. So the broken readers
are kept here, each one an edit to the source of a real one, and each has to fail the contract
file on its own, with the number of examples of a normal run and with every one of the SEEDS.

It runs the contract file some three hundred times, about a minute, so it is not part of the
normal suite. CI runs it in the `sweep` job, on every pull request and every push to main. To run
it here, or a single mutant with -k and its name:

    FIRMAUY_MUTANTS=1 uv run pytest tests/test_tlv_mutants.py -v

A seed repeats its examples only with the same versions of Hypothesis and Python. uv.lock fixes the
first, and under other versions the examples differ.

What does run with the normal suite is a check that every edit still finds its place. A change to
a reader that leaves a mutant behind shows up there.

A mutant that survives is a clause that no test holds. Add the case that tells it apart to the
contract file, and keep the mutant here. If its edit breaks nothing the contract says, either the
contract has to say more or the edit is not a mutant.
"""

import importlib.util
import inspect
import os
from pathlib import Path
from typing import NamedTuple, Optional

import hypothesis
import pytest
from hypothesis import Phase, settings

from firmauy import card_reader, native_card

CONTRACTS = Path(__file__).with_name("test_tlv_contracts.py")
SEEDS = (1, 2, 3, 4, 5)

# The module each reader is defined in.
READERS = {
    "ber_length": card_reader,
    "_tlv_value": card_reader,
    "parse_bio": card_reader,
    "_fci_file_size": card_reader,
    "_der_total_length": native_card,
    "transmit_collect": card_reader,
}


class Mutant(NamedTuple):
    """A reader with a piece of its source replaced. ``edits`` holds ``(old, new)`` pairs, and each
    ``old`` occurs exactly once in the reader."""

    name: str
    reader: str
    edits: tuple


def _mutants_of(reader: str, **mutants) -> list:
    """The mutants of one reader, each given as ``name=(old, new)`` or as a list of such pairs."""
    return [Mutant(name, reader, tuple(edits) if isinstance(edits, list) else (edits,))
            for name, edits in mutants.items()]


# One edit each, because two at once can hide one behind the other: the tests catch the first, and
# the second looks tested. That is how the limit of transmit_collect's first answer went untested.
# The few that do make two are kept next to others that make each change alone.
MUTANTS = [
    *_mutants_of(
        "ber_length",
        ber_accepts_indefinite=("n in (0, 0x7F)", "n == 0x7F"),
        ber_accepts_ff=("n in (0, 0x7F)", "n == 0"),
        ber_accepts_cut_long_form=(" or len(b) < i + 1 + n:", ":"),
        ber_long_exact_fit_refused=("len(b) < i + 1 + n", "len(b) <= i + 1 + n"),
        ber_long_one_byte_short_taken=("len(b) < i + 1 + n", "len(b) < i + n"),
        ber_short_form_takes_80=("first < 0x80", "first <= 0x80"),
        ber_start_off_by_one=('"big"), i + 1 + n', '"big"), i + n'),
        ber_index_zero_refused=("0 <= i < len(b)", "0 < i < len(b)"),
        ber_index_minus_one_read=("0 <= i < len(b)", "-1 <= i < len(b)"),
        ber_index_at_end_read=("0 <= i < len(b)", "0 <= i <= len(b)"),
        # How it was before it had a contract.
        ber_accepts_ff_and_negative_index=[("not 0 <= i < len(b)", "i >= len(b)"),
                                           ("n in (0, 0x7F)", "n == 0")],
    ),
    *_mutants_of(
        "_tlv_value",
        tlv_ignores_tag=(" or b[0] != tag0 or b[1] != tag1", ""),
        tlv_ignores_first_tag_byte=(" or b[0] != tag0", ""),
        tlv_ignores_second_tag_byte=(" or b[1] != tag1", ""),
        tlv_needs_four_bytes=("len(b) < 3", "len(b) < 4"),
        tlv_malformed_length_as_empty=("if decoded is None:\n        return None",
                                       'if decoded is None:\n        return b""'),
        tlv_takes_value_cut_short=("if start + length > len(b):", "if False:"),
        tlv_one_byte_short_taken=("start + length > len(b)", "start + length > len(b) + 1"),
        tlv_refuses_exact_fit=("start + length > len(b)", "start + length >= len(b)"),
        tlv_value_one_short=("b[start:start + length]", "b[start:start + length - 1]"),
    ),
    *_mutants_of(
        "parse_bio",
        bio_reads_past_non_1f=("if data[i] != 0x1F:", "if False:"),
        bio_reads_at_two_left=("i + 2 < len(data)", "i + 2 <= len(data)"),
        bio_emits_cut_value=("if i + 3 + length > len(data):\n            break",
                             "if i + 3 + length > len(data):\n            length = len(data) - i - 3"),
        bio_one_byte_short_taken=("i + 3 + length > len(data)", "i + 3 + length > len(data) + 1"),
        bio_exact_fit_refused=("i + 3 + length > len(data)", "i + 3 + length >= len(data)"),
        bio_emits_empty=("if length > 0:", "if length >= 0:"),
        bio_stops_at_empty_value=("        i += 3 + length",
                                  "        if length == 0:\n            break\n        i += 3 + length"),
        bio_first_value_wins=("if length > 0:", "if length > 0 and tag not in fields:"),
        bio_tag_08_as_text=("if tag == 0x08:", "if False:"),
    ),
    *_mutants_of(
        "_fci_file_size",
        fci_returns_zero=("raise RuntimeError(", "return 0\n    raise RuntimeError("),
        fci_takes_empty_size=("length >= 1", "length >= 0"),
        fci_one_byte_size_refused=("length >= 1", "length > 1"),
        fci_takes_size_cut_short=("if start + length > len(body):",
                                  "if start + length > len(body) and tag not in (0x80, 0x81):"),
        fci_exact_fit_refused=("start + length > len(body)", "start + length >= len(body)"),
        fci_skips_malformed_sub_tlv=("if decoded is None:\n            break",
                                     "if decoded is None:\n            i += 2\n            continue"),
        fci_ignores_template=('if b[:1] == b"\\x6f":', "if False:"),
        fci_crashes_on_unreadable_template=("if decoded is not None:", "if True:"),
        fci_walks_past_template=("b[start:start + length]", "b[start:]"),
        fci_template_one_short=("b[start:start + length]", "b[start:start + length - 1]"),
        fci_template_one_long=("b[start:start + length]", "b[start:start + length + 1]"),
        fci_refuses_template_claiming_more=(
            "b[start:start + length]",
            'b[start:start + length] if start + length <= len(b) else b""'),
    ),
    *_mutants_of(
        "_der_total_length",
        der_accepts_any_first_byte=(" or buf[0] != 0x30", ""),
        der_two_bytes_refused=("len(buf) < 2", "len(buf) < 3"),
        der_malformed_length_as_whole=("if decoded is None:",
                                       "if decoded is None:\n        return len(buf)"),
        der_cuts_silently=("if start + length > len(buf):",
                           "if start + length > len(buf):\n        return len(buf)"),
        der_one_byte_short_taken=("start + length > len(buf)", "start + length > len(buf) + 1"),
        der_exact_fit_refused=("start + length > len(buf)", "start + length >= len(buf)"),
    ),
    # transmit_collect checks its limit twice, once for the first answer and once inside the loop.
    # The line break and the indentation before each tell them apart.
    *_mutants_of(
        "transmit_collect",
        collect_first_answer_unchecked=("\n    if len(buf) > _MAX_RESPONSE_BYTES:", "\n    if False:"),
        collect_first_limit_ge=("\n    if len(buf) > _MAX", "\n    if len(buf) >= _MAX"),
        collect_first_limit_plus_one=("\n    if len(buf) > _MAX", "\n    if len(buf) > 1 + _MAX"),
        collect_no_limit=("\n        if len(buf) > _MAX_RESPONSE_BYTES:", "\n        if False:"),
        collect_chain_limit_ge=("\n        if len(buf) > _MAX", "\n        if len(buf) >= _MAX"),
        collect_chain_limit_plus_one=("\n        if len(buf) > _MAX",
                                      "\n        if len(buf) > 1 + _MAX"),
        # Both limits at once. The chain's tests caught it, and the first answer's went unnoticed.
        collect_limit_off_by_one=[("\n    if len(buf) > _MAX", "\n    if len(buf) >= _MAX"),
                                  ("\n        if len(buf) > _MAX", "\n        if len(buf) >= _MAX")],
        collect_cuts_the_apdu_at_5=("list(apdu)", "list(apdu)[:5]"),
        collect_cuts_the_apdu_at_260=("list(apdu)", "list(apdu)[:260]"),
        collect_wrong_le=("0x00, sw2]", "0x00, 0x00]"),
        # GET RESPONSE always has class 00. So does every APDU firmauy sends today, and only a test
        # that sends another class tells this one apart.
        collect_copies_the_class=("[0x00, 0xC0", "[apdu[0], 0xC0"),
        collect_tolerates_empty_chunk=("if not data and sw1 == 0x61:", "if False:"),
        collect_returns_on_empty_chunk=(
            "if not data and sw1 == 0x61:",
            "if not data and sw1 == 0x61:\n            return buf, sw1, sw2"),
        collect_refuses_empty_last_answer=("if not data and sw1 == 0x61:", "if not data:"),
    ),
]


def _refuse(*_args):
    raise RuntimeError("refused")


# Each reader's own way of saying no, whatever it is given. They satisfy every clause that says
# what never happens, and only a test that hands them something valid tells them apart.
REFUSE_EVERYTHING = {
    "ber_length": lambda b, i: None,
    "_tlv_value": lambda data, tag0, tag1: None,
    "parse_bio": lambda data: {},
    "_fci_file_size": _refuse,
    "_der_total_length": _refuse,
    "transmit_collect": _refuse,
}


def _mutated(mutant: Mutant):
    """The reader with its edits made, as a function that sees the same module globals."""
    module = READERS[mutant.reader]
    source = inspect.getsource(getattr(module, mutant.reader))
    for old, new in mutant.edits:
        assert source.count(old) == 1, (
            f"{mutant.name}: {old!r} is {source.count(old)} times in {mutant.reader}, not once. "
            "If the reader changed, change the mutant so that it breaks the same thing")
        source = source.replace(old, new)
    namespace = {}
    exec(compile(source, f"<{mutant.name}>", "exec"), vars(module), namespace)
    return namespace[mutant.reader]


def _put_in_place(monkeypatch, reader: str, function) -> None:
    """Replace the reader in every module that holds it, since native_card imports some by name."""
    original = getattr(READERS[reader], reader)
    for module in (card_reader, native_card):
        if getattr(module, reader, None) is original:
            monkeypatch.setattr(module, reader, function)


# The examples of a normal run, and no search for a smaller one after a failure: all that matters
# here is whether there is one.
_ONLY_FIND = settings(settings.get_profile("shallow"), phases=[Phase.explicit, Phase.generate])


def _first_failure(reader: str, seed: int) -> Optional[str]:
    """Run the contract file on the readers as they are now, as ``--hypothesis-seed`` does, and
    name the first test that fails, or None when they all pass.

    The file is loaded anew each time, so that it imports the reader that is in place and nothing
    set on its tests outlives the run. The tests of ``reader`` go first, being the likely ones, and
    among them those that draw no examples, being the quick ones."""
    spec = importlib.util.spec_from_file_location("tlv_contracts_copy", CONTRACTS)
    contracts = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(contracts)
    tests = {name: test for name, test in vars(contracts).items() if name.startswith("test_")}
    draws = {name: hypothesis.is_hypothesis_test(test) for name, test in tests.items()}
    for name in sorted(tests, key=lambda name: (reader.strip("_") not in name, draws[name])):
        test = tests[name]
        if draws[name]:
            test = hypothesis.seed(seed)(_ONLY_FIND(test))
        try:
            test()
        except (Exception, pytest.fail.Exception):
            return name
    return None


def _when_asked(cases) -> list:
    """The cases with FIRMAUY_MUTANTS set, and otherwise a single one that is skipped, so that the
    normal suite reports one skipped test and not one per case."""
    if os.environ.get("FIRMAUY_MUTANTS"):
        return list(cases)
    return [pytest.param(None, id="off", marks=pytest.mark.skip(
        reason="breaks each card reader on purpose, about a minute: set FIRMAUY_MUTANTS=1 to run it"))]


def test_every_mutant_finds_its_place_in_its_reader():
    """The part that runs with the normal suite: each edit is found once, compiles, and brings in
    no name the reader does not use. A misspelt one would raise NameError on any input, and count
    as caught without having tested anything."""
    assert len({mutant.name for mutant in MUTANTS}) == len(MUTANTS), "two mutants share a name"
    for mutant in MUTANTS:
        reader = getattr(READERS[mutant.reader], mutant.reader)
        strange = set(_mutated(mutant).__code__.co_names) - set(reader.__code__.co_names)
        assert not strange, f"{mutant.name} uses {strange}, which {mutant.reader} does not"


@pytest.mark.parametrize("seed", _when_asked(SEEDS))
def test_the_readers_as_they_are_pass_the_contracts(seed):
    """Without this, a contract file that always fails would catch every mutant."""
    assert _first_failure("", seed) is None


@pytest.mark.parametrize("mutant", _when_asked(MUTANTS), ids=lambda mutant: mutant.name)
def test_the_contracts_catch_the_mutant(monkeypatch, mutant):
    _put_in_place(monkeypatch, mutant.reader, _mutated(mutant))

    survived = [seed for seed in SEEDS if _first_failure(mutant.reader, seed) is None]
    assert not survived, f"{mutant.name} passes the whole contract file with seeds {survived}"


@pytest.mark.parametrize("reader", _when_asked(REFUSE_EVERYTHING))
def test_the_contracts_catch_a_reader_that_refuses_everything(monkeypatch, reader):
    _put_in_place(monkeypatch, reader, REFUSE_EVERYTHING[reader])

    survived = [seed for seed in SEEDS if _first_failure(reader, seed) is None]
    assert not survived, f"refusing everything passes the contracts with seeds {survived}"
