"""Checks the proofs in TransmitCollect.lean, and that their model does what the Python code does.

The proofs only speak of the model. Here the model and `transmit_collect` have the same
conversations with the same card, and have to send the same APDUs and end in the same way. With a
limit of up to 3 bytes those cover every sequence of answer sizes that a conversation can have. With
the real limit they are the responses around it, and every value of SW1 and of SW2. All of these
start with the same READ BINARY. The rest start with an APDU of every length that a short one can
have, and end in every way there is.

It needs the version of Lean that `lean-toolchain` names, so it is not part of the test suite.
README.md says how to run it."""

import itertools
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from firmauy import card_reader

_MODEL = Path(__file__).with_name("TransmitCollect.lean")
_READ_BINARY = [0x00, 0xB0, 0x00, 0x00, 0x00]
_LIMIT = card_reader._MAX_RESPONSE_BYTES


def _lean(*args, text):
    if shutil.which("lean") is None:
        pytest.fail("Lean is not installed. formal/README.md says how to get it.", pytrace=False)
    return subprocess.run(
        ["lean", *args], input=text, cwd=_MODEL.parent, capture_output=True, encoding="utf-8"
    )


def test_lean_accepts_every_proof_with_no_axiom_but_its_own():
    source = _MODEL.read_text(encoding="utf-8")
    theorems = re.findall(r"^theorem (\S+)", source, re.MULTILINE)
    questions = "\n".join(f"#print axioms TransmitCollect.{name}" for name in theorems)

    run = _lean("-DwarningAsError=true", "--stdin", text=f"{source}\n{questions}\n")

    assert run.returncode == 0, run.stdout
    answers = re.findall(r"^'TransmitCollect\.(\S+)' (?:does not depend|depends)", run.stdout, re.M)
    assert answers == theorems
    axioms = re.findall(r"depends on axioms: \[([^\]]*)\]", run.stdout)
    used = {name for names in axioms for name in re.split(r",\s*", names)}
    assert used <= {"propext", "Classical.choice", "Quot.sound"}


class _ScriptedCard:
    """`scripted` in the model. It gives these answers in order, and after the last one it announces
    more forever, one byte at a time."""

    def __init__(self, answers):
        self.answers = answers
        self.sent = []

    def transmit(self, apdu):
        assert len(self.sent) < _LIMIT + 2, "asked for more than the limit allows"
        self.sent.append(apdu)
        if len(self.sent) <= len(self.answers):
            return self.answers[len(self.sent) - 1]
        return [0x00], 0x61, 0x01


def _answers(sizes, last_status):
    """Answers of these sizes, all but the last one announcing more. Every byte differs from those
    near it and every SW2 from the one before it, so that a mix-up shows."""
    byte = itertools.count(1)
    chunks = [[next(byte) % 256 for _ in range(size)] for size in sizes]
    announced = [(chunk, 0x61, 1 + k % 255) for k, chunk in enumerate(chunks[:-1])]
    return [*announced, (chunks[-1], *last_status)]


def _every_conversation(limit):
    """Every sequence of sizes, with up to one byte past the limit in an answer, once ending there
    and once with more announced. A longer one would be over before its last answer, since every
    answer after the first has to bring something."""
    for length in range(1, limit + 3):
        for sizes in itertools.product(range(limit + 2), repeat=length):
            yield _answers(sizes, (0x90, 0x00))
            yield _answers(sizes, (0x61, 0x07))


def _every_status_word():
    """Each SW1 in the first answer and in a later one, with and without data, and each SW2 as the
    number of bytes to ask for next."""
    for sw1, sw2 in itertools.product(range(256), (0x00, 0x61, 0xFF)):
        yield [([1], sw1, sw2), ([2], 0x90, 0x00)]
        yield [([1], 0x61, 0x05), ([2], sw1, sw2), ([3], 0x90, 0x00)]
        yield [([1], 0x61, 0x05), ([], sw1, sw2), ([3], 0x90, 0x00)]
    for sw2 in range(256):
        yield [([1], 0x61, sw2), ([2], 0x90, 0x00)]


def _around_the_limit(limit):
    """Responses one byte short of the limit, of exactly the limit and one byte longer, split in
    chunks of one size after a first answer of another, with and without an empty last one."""
    firsts = (0, 1, 256, limit - 1, limit, limit + 1)
    for first, chunk, total in itertools.product(firsts, (255, 256), (limit - 1, limit, limit + 1)):
        if first > total:
            continue
        full, rest = divmod(total - first, chunk)
        sizes = [first, *[chunk] * full, *[rest] * (rest > 0)]
        yield _answers(sizes, (0x90, 0x00))
        yield _answers([*sizes, 0], (0x62, 0x82))
    # The longest there are, a byte at a time after an empty first answer. One ends on the limit,
    # with an empty last answer, and the other goes past it.
    yield _answers([0, *[1] * limit, 0], (0x90, 0x00))
    yield _answers([0, *[1] * (limit + 1)], (0x90, 0x00))


def _every_ending():
    """With a limit of 3 bytes, a response that comes back, one too long in its first answer, one
    that gets too long later, and one that stops bringing data."""
    yield _answers([1, 1, 1], (0x90, 0x00))
    yield _answers([4], (0x90, 0x00))
    yield _answers([1, 1, 2], (0x90, 0x00))
    yield _answers([1, 1, 0], (0x61, 0x07))


def _every_first_apdu():
    """One of every length that a short APDU can have, from 4 bytes, a header alone, to 261, which
    is a header, Lc, 255 bytes of data and Le. Each of the first five bytes takes every value. With
    the same APDU in every conversation, a reader that cut any other to its length would pass."""
    for length in range(4, 262):
        yield [(length + k) % 256 for k in range(length)]


def _group(limit, conversations, first_apdus=(_READ_BINARY,)):
    return limit, list(itertools.product(first_apdus, conversations))


_CASES = {
    **{f"limit of {limit}": _group(limit, _every_conversation(limit)) for limit in range(4)},
    "status words": _group(_LIMIT, _every_status_word()),
    "around the real limit": _group(_LIMIT, _around_the_limit(_LIMIT)),
    "first APDUs": _group(3, _every_ending(), _every_first_apdu()),
}


def _bytes(data):
    return ",".join(map(str, data))


def _as_text(limit, apdu, answers):
    script = [_bytes([*data, sw1, sw2]) for data, sw1, sw2 in answers]
    return " ".join([str(limit), _bytes(apdu), *script])


@pytest.fixture(scope="module")
def model():
    """What the model does in each case, as the lines that its `main` writes."""
    cases = [_as_text(limit, *case) for limit, group in _CASES.values() for case in group]
    run = _lean("--run", _MODEL.name, text="\n".join(cases))
    assert run.returncode == 0, run.stdout + run.stderr
    lines = run.stdout.splitlines()
    assert len(lines) == len(cases)
    left = iter(lines)
    return {name: list(itertools.islice(left, len(group))) for name, (_, group) in _CASES.items()}


@pytest.mark.parametrize("name", _CASES)
def test_the_model_does_what_the_code_does(name, model, monkeypatch):
    limit, cases = _CASES[name]
    monkeypatch.setattr(card_reader, "_MAX_RESPONSE_BYTES", limit)
    for (apdu, answers), expected in zip(cases, model[name], strict=True):
        card = _ScriptedCard(answers)
        try:
            data, sw1, sw2 = card_reader.transmit_collect(card, apdu)
            outcome = _bytes([*data, sw1, sw2])
        except RuntimeError as error:
            outcome = "noData" if "no data" in str(error) else "tooLong"
        assert " ".join([outcome, *map(_bytes, card.sent)]) == expected, (apdu, answers)
