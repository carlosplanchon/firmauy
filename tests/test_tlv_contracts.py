# Copyright 2026 Carlos Andrés Planchón Prestes
# Licensed under the Apache License, Version 2.0

"""The contracts of the readers that parse what a card sends, each clause held by a test.

ber_length, _tlv_value, parse_bio, _fci_file_size and transmit_collect in card_reader, and
_der_total_length in native_card, read bytes that came from outside, and each docstring states
what the function promises on any such input: when it hands a value back, which value, when it
refuses, and that it ends. A model of these functions in a proof
assistant is worth exactly as much as the statements it proves, so the statements come first,
held here against the code as it runs.

Three kinds of clause, and all three are needed. Safety says what never happens: no position
outside the buffer, no loop without end, no exception on byte values. A reader that refuses
everything satisfies every safety clause. So each reader also has a functional clause, a round
trip: write a value the way the format says, read it back, get the same value. A reader that
refuses everything fails that one, and so does one that reads the wrong bytes. But a round trip
only hands a reader data written the way the format says, so a reader that never refuses passes
it too, and the safety clauses with it. So each refusal the contract promises has a test of its
own, which hands the reader exactly the data it has to refuse: an FCI with no size in it, a length
that cannot be read, a value cut short, a response past the limit. Where a clause turns on a
length or an index, both sides of the boundary are written out, what just fits and what is one
off, since random data lands there only by chance.

test_tlv_mutants.py checks that these tests notice. It breaks the readers on purpose, and each
broken one has to fail here.

No card and no PC/SC: the functions are pure, or take a connection that is faked here.
"""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from firmauy.card_reader import (
    _MAX_RESPONSE_BYTES,
    _fci_file_size,
    _tlv_value,
    ber_length,
    parse_bio,
    transmit_collect,
)
from firmauy.native_card import _der_total_length


def _length_fields(length: int):
    """Every length field ber_length has to read as ``length``: the short form when it fits, and
    the long form in as many bytes as the length needs or more, up to the 126 that FE announces."""
    fewest = max(1, (length.bit_length() + 7) // 8)
    long_form = st.integers(fewest, 126).map(
        lambda n: bytes([0x80 | n]) + length.to_bytes(n, "big"))
    if length < 0x80:
        return st.one_of(st.just(bytes([length])), long_form)
    return long_form


_LENGTHS = st.one_of(st.integers(0, 0xFFFF), st.integers(0, 256 ** 126 - 1))

# Length fields ber_length refuses, as they would end a buffer: the indefinite form 80 and the
# reserved FF with any bytes after them, and a long form cut short by the end.
_UNREADABLE_LENGTHS = st.one_of(
    st.tuples(st.sampled_from([0x80, 0xFF]), st.binary(max_size=20)).map(
        lambda t: bytes([t[0]]) + t[1]),
    st.integers(1, 126).flatmap(
        lambda n: st.binary(max_size=n - 1).map(lambda rest: bytes([0x80 | n]) + rest)),
)


# --- ber_length -------------------------------------------------------------------

@given(length=_LENGTHS, prefix=st.binary(max_size=8), suffix=st.binary(max_size=8),
       data=st.data())
def test_ber_length_reads_back_every_length_written_in_any_form_it_accepts(
        length, prefix, suffix, data):
    field = data.draw(_length_fields(length))
    buf = prefix + field + suffix

    assert ber_length(buf, len(prefix)) == (length, len(prefix) + len(field))


def test_ber_length_answers_each_first_byte_as_x690_says():
    """All 256 first bytes, each followed by every amount of data from none to more than any long
    form needs. The rule is X.690's: 00..7F is the length itself, 80 is the indefinite form, FF
    is reserved, and 81..FE announce that many length bytes, which have to be there."""
    tail = bytes(range(1, 128))
    for first in range(256):
        for available in range(len(tail) + 1):
            buf = bytes([0x30, first]) + tail[:available]
            got = ber_length(buf, 1)
            n = first & 0x7F
            if first < 0x80:
                assert got == (first, 2), f"{first:02X}"
            elif first in (0x80, 0xFF) or available < n:
                assert got is None, f"{first:02X} with {available} bytes after it"
            else:
                want = (int.from_bytes(tail[:n], "big"), 2 + n)
                assert got == want, f"{first:02X} with {available} bytes after it"


@given(buf=st.binary(max_size=300), i=st.integers(-400, 400))
def test_ber_length_never_points_outside_the_buffer(buf, i):
    """Any bytes and any index, negative ones included: Python reads b[-1] from the end, and a
    model in a proof assistant with natural-number indices would never see that case at all."""
    got = ber_length(buf, i)

    assert got is None or (got[0] >= 0 and 0 <= i < got[1] <= len(buf))


def test_ber_length_reads_at_the_first_and_last_index_and_refuses_the_ones_just_outside():
    """-1 and the length of the buffer are the nearest indexes outside it. For Python b[-1] is the
    last byte, so a check one too loose there reads a length where there is none."""
    for buf in (b"\x05", b"\x05\x81\x05"):
        assert ber_length(buf, 0) == (5, 1)
        assert ber_length(buf, len(buf) - 1) == (5, len(buf))
        assert ber_length(buf, -1) is None
        assert ber_length(buf, len(buf)) is None
    assert ber_length(b"", -1) is None and ber_length(b"", 0) is None


# --- _tlv_value -------------------------------------------------------------------

@given(tag0=st.integers(0, 255), tag1=st.integers(0, 255), value=st.binary(max_size=300),
       after=st.binary(max_size=20), data=st.data())
def test_tlv_value_reads_back_the_value_it_was_given(tag0, tag1, value, after, data):
    tlv = bytes([tag0, tag1]) + data.draw(_length_fields(len(value))) + value + after

    assert _tlv_value(tlv, tag0, tag1) == value
    assert _tlv_value(list(tlv), tag0, tag1) == value, "a card hands back a list of ints"


@given(buf=st.binary(max_size=300), tag0=st.integers(0, 255), tag1=st.integers(0, 255))
def test_tlv_value_hands_back_only_the_declared_bytes_inside_the_buffer(buf, tag0, tag1):
    got = _tlv_value(buf, tag0, tag1)
    if got is None:
        return
    length, start = ber_length(buf, 2)

    assert buf[:2] == bytes([tag0, tag1])
    assert len(got) == length and start + length <= len(buf)
    assert got == buf[start:start + length]


@given(value=st.binary(min_size=1, max_size=300), cut=st.integers(1, 300), data=st.data())
def test_tlv_value_refuses_a_value_cut_short_and_a_foreign_tag(value, cut, data):
    tlv = b"\x5f\x2e" + data.draw(_length_fields(len(value))) + value

    assert _tlv_value(tlv[:len(tlv) - min(cut, len(value))], 0x5F, 0x2E) is None
    assert _tlv_value(tlv, 0x5F, 0x2F) is None
    assert _tlv_value(tlv, 0x7F, 0x2E) is None


def test_tlv_value_takes_a_value_that_just_fits_and_refuses_one_a_byte_short():
    assert _tlv_value(b"\x5f\x2e\x02AB", 0x5F, 0x2E) == b"AB"
    assert _tlv_value(b"\x5f\x2e\x02A", 0x5F, 0x2E) is None
    assert _tlv_value(b"\x5f\x2e\x00", 0x5F, 0x2E) == b"", "three bytes hold an empty value"


@given(tag0=st.integers(0, 255), tag1=st.integers(0, 255), field=_UNREADABLE_LENGTHS)
def test_tlv_value_refuses_a_length_it_cannot_read(tag0, tag1, field):
    """None, and not an empty value, which a TLV can hold: callers fall back to the raw data only
    on None, as parse_mrz does."""
    assert _tlv_value(bytes([tag0, tag1]) + field, tag0, tag1) is None


# --- parse_bio --------------------------------------------------------------------

_BIO_VALUES = st.one_of(
    st.binary(max_size=255),
    st.text(max_size=60).map(lambda text: text.encode("utf-8")).filter(lambda v: len(v) <= 255),
)


# Tag 08 often: it alone comes back another way, and a tag drawn from all 256 is almost never it.
_BIO_TAGS = st.one_of(st.just(0x08), st.integers(0, 255))


def _shown(tag: int, value: bytes) -> str:
    """How the docstring says a value comes back: tag 08 as hex digits, the rest as UTF-8 text or
    as hex when it is not UTF-8."""
    if tag == 0x08:
        return value.hex()
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return value.hex()


@st.composite
def _bio_ends(draw):
    """What may follow the last field without being one: nothing, fewer than three bytes, such as a
    1F and a tag with no length after them, a field that does not start with 1F but is whole
    otherwise, so that only the 1F tells it apart, or a field whose value is cut short, by one byte
    or more."""
    kind = draw(st.sampled_from(["nothing", "short", "not 1F", "cut short"]))
    if kind == "nothing":
        return []
    if kind == "short":
        return list(draw(st.one_of(st.binary(min_size=1, max_size=2),
                                   st.integers(0, 255).map(lambda tag: bytes([0x1F, tag])))))
    if kind == "not 1F":
        value = draw(st.binary(min_size=1, max_size=10))
        return [draw(st.integers(0, 255).filter(lambda b: b != 0x1F)), draw(st.integers(0, 255)),
                len(value)] + list(value)
    length = draw(st.integers(1, 255))
    return [0x1F, draw(st.integers(0, 255)), length] + list(
        draw(st.one_of(st.binary(min_size=length - 1, max_size=length - 1),
                       st.binary(max_size=length - 1))))


@given(fields=st.lists(st.tuples(_BIO_TAGS, _BIO_VALUES), max_size=8), end=_bio_ends())
def test_parse_bio_reads_back_the_fields_it_was_given(fields, end):
    data, want = [], {}
    for tag, value in fields:
        data += [0x1F, tag, len(value)] + list(value)
        if value:
            want[tag] = _shown(tag, value)

    assert parse_bio(data + end) == want


@given(data=st.binary(max_size=600))
def test_parse_bio_always_returns_text_for_any_bytes(data):
    got = parse_bio(list(data))

    assert isinstance(got, dict) and all(isinstance(v, str) for v in got.values())


def test_parse_bio_takes_a_value_that_just_fits_and_stops_at_one_a_byte_short():
    assert parse_bio([0x1F, 0x01, 0x02, 0x41, 0x42]) == {0x01: "AB"}
    assert parse_bio([0x1F, 0x01, 0x02, 0x41]) == {}


def test_parse_bio_reads_the_issue_date_as_digits():
    """Tag 08 is packed BCD, two digits to a byte."""
    assert parse_bio([0x1F, 0x08, 0x04, 0x15, 0x06, 0x20, 0x19]) == {0x08: "15062019"}


def test_parse_bio_stops_at_a_field_header_cut_short():
    """1F and a tag with no length after them, at the end of the data: the one place where reading
    a length would go past the end. It stops there and keeps the fields before it."""
    assert parse_bio([0x1F, 0x01, 0x01, 0x41, 0x1F, 0x02]) == {0x01: "A"}
    assert parse_bio([0x1F, 0x02]) == {}


# --- _fci_file_size ---------------------------------------------------------------

# 6F is left out: data that starts with it is taken for the FCI template, by contract.
_OTHER_TAGS = st.integers(0, 255).filter(lambda t: t not in (0x6F, 0x80, 0x81))


@st.composite
def _sub_tlv(draw, tags, values):
    value = draw(values)
    return bytes([draw(tags)]) + draw(_length_fields(len(value))) + value


# Sub-TLVs with no size among them: other tags, a value that looks like a size tag, and empty 80
# and 81, which do not count.
_NO_SIZE_SUB_TLVS = st.lists(st.one_of(
    _sub_tlv(_OTHER_TAGS, st.binary(max_size=40)),
    _sub_tlv(_OTHER_TAGS, st.just(b"\x81\x02\xff\xff")),
    _sub_tlv(st.sampled_from([0x80, 0x81]), st.just(b"")),
), max_size=4)


@given(size=st.integers(0, 2 ** 32 - 1), data=st.data())
def test_fci_file_size_reads_back_the_size_it_was_given(size, data):
    """The size behind any sub-TLVs that come first, including empty 80 and 81, which do not
    count, and behind values that themselves look like a size tag. With and without the 6F
    template around them, and with a template that claims more bytes than follow it, which is
    read as far as the bytes go."""
    before = data.draw(_NO_SIZE_SUB_TLVS)
    width = data.draw(st.integers(max(1, (size.bit_length() + 7) // 8), 6))
    size_tlv = (bytes([data.draw(st.sampled_from([0x80, 0x81]))])
                + data.draw(_length_fields(width)) + size.to_bytes(width, "big"))
    body = b"".join(before) + size_tlv + data.draw(st.binary(max_size=20))
    if data.draw(st.booleans()):
        claimed = len(body) + data.draw(st.one_of(st.just(0), st.integers(1, 300)))
        body = b"\x6f" + data.draw(_length_fields(claimed)) + body

    assert _fci_file_size(list(body)) == size


@given(data=st.data())
def test_fci_file_size_refuses_an_fci_with_no_size_in_it(data):
    """Sub-TLVs of every other kind, and perhaps a last byte too few to start another, with and
    without the template. The walk reaches the end without a size, and says so rather than answer
    with a size the card never gave."""
    body = b"".join(data.draw(_NO_SIZE_SUB_TLVS)) + data.draw(st.binary(max_size=1))
    if data.draw(st.booleans()):
        body = b"\x6f" + data.draw(_length_fields(len(body))) + body

    with pytest.raises(RuntimeError, match="not found"):
        _fci_file_size(list(body))


def test_fci_file_size_tells_a_missing_size_from_a_size_of_zero():
    """0 is a size a file can have, so it cannot also mean that there is none."""
    with pytest.raises(RuntimeError, match="not found"):
        _fci_file_size([0x6F, 0x00])
    assert _fci_file_size([0x6F, 0x03, 0x81, 0x01, 0x00]) == 0


def test_fci_file_size_takes_a_size_that_just_fits_and_refuses_one_a_byte_short():
    """Short because the data ends, and short because the template does, with the byte it lacks
    right after the template."""
    assert _fci_file_size([0x81, 0x02, 0x01, 0x00]) == 256
    assert _fci_file_size([0x6F, 0x04, 0x81, 0x02, 0x01, 0x00]) == 256
    for short in ([0x81, 0x02, 0x01], [0x6F, 0x03, 0x81, 0x02, 0x01, 0x00]):
        with pytest.raises(RuntimeError, match="not found"):
            _fci_file_size(short)


@given(data=st.data())
def test_fci_file_size_stops_at_a_sub_tlv_it_cannot_read(data):
    """A length ber_length refuses, or one that runs past the end, ends the walk, and a size
    behind it is not read. Nor is a size whose own value runs past the end."""
    before = b"".join(data.draw(st.lists(_sub_tlv(_OTHER_TAGS, st.binary(max_size=20)),
                                         max_size=3)))
    size_tlv = bytes([data.draw(st.sampled_from([0x80, 0x81])), 0x01,
                      data.draw(st.integers(1, 255))])
    tag = data.draw(st.one_of(st.sampled_from([0x80, 0x81]), _OTHER_TAGS))
    if data.draw(st.booleans()):
        bad = bytes([tag]) + data.draw(st.sampled_from([b"\x80", b"\xff"]))
    else:
        past_the_end = len(size_tlv) + data.draw(st.integers(1, 300))
        bad = bytes([tag]) + data.draw(_length_fields(past_the_end))
    body = before + bad + size_tlv
    if data.draw(st.booleans()):
        body = b"\x6f" + data.draw(_length_fields(len(body))) + body

    with pytest.raises(RuntimeError, match="not found"):
        _fci_file_size(list(body))


@given(field=st.one_of(st.just(b""), _UNREADABLE_LENGTHS))
def test_fci_file_size_refuses_a_template_whose_length_it_cannot_read(field):
    """6F with no length after it, or with one ber_length refuses, is not a template to unwrap. It
    is walked as it is, and the walk stops at that same length."""
    with pytest.raises(RuntimeError, match="not found"):
        _fci_file_size(list(b"\x6f" + field))


@given(data=st.data())
def test_fci_file_size_reads_only_as_far_as_the_template_goes(data):
    """Data that starts with 6F and a readable length is the template, and the walk ends where the
    template does. A size after it is not part of the FCI, nor is one the template's end cuts
    short, even when the bytes it lacks follow the template."""
    inside = b"".join(data.draw(_NO_SIZE_SUB_TLVS))
    size_tlv = bytes([data.draw(st.sampled_from([0x80, 0x81])), 0x01,
                      data.draw(st.integers(0, 255))])
    in_template = data.draw(st.integers(0, len(size_tlv) - 1))
    fci = b"\x6f" + data.draw(_length_fields(len(inside) + in_template)) + inside + size_tlv

    with pytest.raises(RuntimeError, match="not found"):
        _fci_file_size(list(fci))


@given(data=st.binary(max_size=300))
def test_fci_file_size_returns_a_size_or_refuses_for_any_bytes(data):
    try:
        got = _fci_file_size(list(data))
    except RuntimeError:
        return
    assert isinstance(got, int) and got >= 0


# --- _der_total_length ------------------------------------------------------------

@given(body=st.binary(max_size=600), padding=st.binary(max_size=40), data=st.data())
def test_der_total_length_reads_back_the_length_of_the_sequence_it_was_given(body, padding, data):
    """Whatever follows the SEQUENCE is left out, such as the padding a certificate file carries
    past the certificate."""
    header = b"\x30" + data.draw(_length_fields(len(body)))

    assert _der_total_length(header + body + padding, "EF") == len(header) + len(body)


def test_der_total_length_takes_a_sequence_that_just_fits_and_refuses_one_a_byte_short():
    assert _der_total_length(b"\x30\x00", "EF") == 2, "two bytes hold an empty one"
    assert _der_total_length(b"\x30\x02AB", "EF") == 4
    with pytest.raises(RuntimeError):
        _der_total_length(b"\x30\x02A", "EF")


# A whole TLV under any tag but SEQUENCE: only the first byte tells it apart from one.
_WHOLE_TLV_NOT_A_SEQUENCE = st.tuples(
    st.integers(0, 255).filter(lambda tag: tag != 0x30), st.binary(max_size=300),
).flatmap(lambda t: _length_fields(len(t[1])).map(lambda field: bytes([t[0]]) + field + t[1]))

# A SEQUENCE missing its last byte or few: only its length tells it apart from a whole one.
_SEQUENCE_CUT_SHORT = st.tuples(st.binary(max_size=300), st.integers(1, 3)).flatmap(
    lambda t: _length_fields(len(t[0]) + t[1]).map(lambda field: b"\x30" + field + t[0]))


@given(buf=st.one_of(st.binary(max_size=300), st.binary(max_size=300).map(lambda b: b"\x30" + b),
                     _UNREADABLE_LENGTHS.map(lambda field: b"\x30" + field),
                     _WHOLE_TLV_NOT_A_SEQUENCE, _SEQUENCE_CUT_SHORT))
def test_der_total_length_returns_the_total_only_when_the_whole_sequence_is_there(buf):
    """Any bytes, whole TLVs under another tag and sequences a few bytes short among them. The
    total when they start with a SEQUENCE whose length ber_length reads and whose content is all
    there, and a refusal otherwise. Until it checked the last of these, it returned a total past
    the end of the buffer, and a slice then cut the certificate short without a word."""
    decoded = ber_length(buf, 1) if buf[:1] == b"\x30" else None
    total = None if decoded is None else decoded[0] + decoded[1]
    if total is not None and total <= len(buf):
        assert _der_total_length(buf, "EF") == total
    else:
        with pytest.raises(RuntimeError):
            _der_total_length(buf, "EF")


# --- transmit_collect -------------------------------------------------------------

_APDU = [0x00, 0xB0, 0x00, 0x00, 0xF8]
_GET_RESPONSE = [0x00, 0xC0, 0x00, 0x00]

# Any short APDU, from the four bytes of a header alone to the longest there is. About half of them
# are the longest, since a reader that cuts the APDU passes with every one shorter than the cut.
_SHORT_APDUS = st.one_of(
    st.binary(min_size=4, max_size=261), st.binary(min_size=261, max_size=261)).map(list)


class _ScriptedCard:
    """Answers from a script of ``(data, sw1, sw2)`` and keeps every APDU it was sent. Past the
    end of the script it says "one more byte" forever, the worst a card can do."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.sent = []

    def transmit(self, apdu):
        self.sent.append(list(apdu))
        assert len(self.sent) <= _MAX_RESPONSE_BYTES + 10, "transmit_collect would not stop"
        if self.answers:
            return self.answers.pop(0)
        return [0xAA], 0x61, 0x01


@given(apdu=_SHORT_APDUS, response=st.binary(max_size=_MAX_RESPONSE_BYTES), data=st.data())
def test_transmit_collect_reads_back_a_response_however_the_card_splits_it(apdu, response, data):
    """The last answer may bring a status word and no data, as an error does, and that status word
    is the one the caller has to see."""
    first = data.draw(st.integers(0, len(response)))
    cuts = sorted(data.draw(st.sets(st.integers(first + 1, max(first + 1, len(response) - 1)),
                                    max_size=20))) if len(response) - first >= 2 else []
    bounds = [first] + [c for c in cuts if c < len(response)] + [len(response)]
    chunks = [response[:first]] + [response[a:b] for a, b in zip(bounds, bounds[1:]) if b > a]
    if data.draw(st.booleans()):
        chunks.append(b"")
    sw1 = data.draw(st.integers(0, 255).filter(lambda b: b != 0x61))
    sw2 = data.draw(st.integers(0, 255))
    announced = [data.draw(st.integers(0, 255)) for _ in chunks[1:]]
    answers = [(list(chunk), 0x61, more) for chunk, more in zip(chunks, announced)]
    answers.append((list(chunks[-1]), sw1, sw2))
    card = _ScriptedCard(answers)

    assert transmit_collect(card, apdu) == (list(response), sw1, sw2)
    assert card.sent == [apdu] + [_GET_RESPONSE + [more] for more in announced]
    assert not card.answers, "it stopped before the card's last answer"


@given(extra=st.integers(1, 600), data=st.data())
def test_transmit_collect_refuses_a_response_past_the_limit_however_the_card_splits_it(
        extra, data):
    """The other side of the test above, whole in the first answer or spread over the chain.
    Until the first answer was checked too, a response past the limit came back when it came in
    one piece, and was refused when it came in two."""
    length = _MAX_RESPONSE_BYTES + extra
    first = data.draw(st.one_of(st.just(length), st.integers(0, length)))
    rest = length - first
    cuts = sorted(data.draw(st.sets(st.integers(1, rest - 1), max_size=20))) if rest >= 2 else []
    sizes = [b - a for a, b in zip([0] + cuts, cuts + [rest])] if rest else []
    sw1 = data.draw(st.integers(0, 255).filter(lambda b: b != 0x61))
    statuses = [0x61] * len(sizes) + [sw1]
    card = _ScriptedCard([([0xAA] * n, status, 0x00)
                          for n, status in zip([first] + sizes, statuses)])

    with pytest.raises(RuntimeError, match="exceeded"):
        transmit_collect(card, _APDU)


def test_transmit_collect_takes_the_limit_whole_and_not_a_byte_more_in_one_answer_or_in_two():
    """The first answer and the chain after it have a limit check each, and the tests around this
    one reach either boundary only by chance. One byte too many in the first answer is refused
    before any GET RESPONSE."""
    whole = [0xAA] * _MAX_RESPONSE_BYTES
    card = _ScriptedCard([(whole, 0x90, 0x00)])
    assert transmit_collect(card, _APDU) == (whole, 0x90, 0x00)
    assert card.sent == [_APDU]
    card = _ScriptedCard([(whole[1:], 0x61, 0x01), ([0xAA], 0x90, 0x00)])
    assert transmit_collect(card, _APDU) == (whole, 0x90, 0x00)

    card = _ScriptedCard([(whole + [0xAA], 0x61, 0x00)])
    with pytest.raises(RuntimeError, match="exceeded"):
        transmit_collect(card, _APDU)
    assert card.sent == [_APDU]
    card = _ScriptedCard([(whole, 0x61, 0x01), ([0xAA], 0x90, 0x00)])
    with pytest.raises(RuntimeError, match="exceeded"):
        transmit_collect(card, _APDU)


@given(first=st.integers(0, _MAX_RESPONSE_BYTES + 1000), step=st.integers(1, 300))
def test_transmit_collect_stops_after_exactly_as_many_get_responses_as_the_limit_allows(
        first, step):
    """A chain that never ends, ``step`` bytes at a time after a first answer of ``first``. The
    count is exact, so the bound in the docstring is reached and not merely respected: the first
    GET RESPONSE that takes the response past the limit is the last one sent, and a first answer
    already past it is refused before any."""
    card = _ScriptedCard([([0xAA] * first, 0x61, 0x00)] + [([0xAA] * step, 0x61, 0x00)] * 5000)

    with pytest.raises(RuntimeError, match="exceeded"):
        transmit_collect(card, _APDU)
    get_responses = len(card.sent) - 1
    assert get_responses == max(0, (_MAX_RESPONSE_BYTES - first) // step + 1)
    assert get_responses <= _MAX_RESPONSE_BYTES + 1


@given(first=st.binary(max_size=300),
       chunks=st.lists(st.binary(min_size=1, max_size=50), max_size=10), data=st.data())
def test_transmit_collect_refuses_a_get_response_that_brings_nothing_while_more_is_announced(
        first, chunks, data):
    """Wherever in the chain it comes. Ending there would hand back a response the card says is
    not complete, and asking again could go on forever."""
    answers = [(list(chunk), 0x61, data.draw(st.integers(0, 255))) for chunk in [first, *chunks]]
    answers.append(([], 0x61, data.draw(st.integers(0, 255))))
    card = _ScriptedCard(answers)

    with pytest.raises(RuntimeError, match="no data"):
        transmit_collect(card, _APDU)
    assert len(card.sent) == len(answers), "it went on past the empty answer"


@given(script=st.lists(st.tuples(st.integers(0, 40), st.integers(0, 255), st.integers(0, 255)),
                       max_size=30))
def test_transmit_collect_ends_whatever_the_card_answers(script):
    """Any sequence of answers, then "one more byte" forever: it returns or refuses, and never
    sends more GET RESPONSE commands than the limit allows."""
    card = _ScriptedCard([([0xAA] * n, sw1, sw2) for n, sw1, sw2 in script])

    try:
        transmit_collect(card, _APDU)
    except RuntimeError:
        pass
    assert len(card.sent) - 1 <= _MAX_RESPONSE_BYTES + 1
