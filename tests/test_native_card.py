"""Unit tests for the native (PKCS#11-free) cédula signing path.

These drive a fake pyscard connection (a stub ``transmit`` recording APDUs and returning scripted
status words, like ``tests/test_card_reader.py``) -- no card, no PC/SC, no PKCS#11. They pin the exact
APDU byte sequences against ``docs/card-protocol.md``, the pre-computed-digest PSO:HASH form, the
pyHanko ``Signer`` adapter, the PIN-safety guards, and that ``--native`` routes the CLI to the native
backend without ever touching PKCS#11."""

import asyncio
import hashlib
import itertools

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from firmauy import native_card
from firmauy.card_reader import _MAX_RESPONSE_BYTES
from firmauy.errors import CertificateError, PinFormatError, PinLastTryError, PinLockedError
from firmauy.native_card import _ALGO_HASH, check_pin_status, sign_message, verify_pin

# APDU headers from docs/card-protocol.md.
MSE_SET_DST = [0x00, 0x22, 0x41, 0xB6, 0x06, 0x80, 0x01, 0x42, 0x84, 0x01, 0x01]
PSO_HASH_HEADER = [0x00, 0x2A, 0x90, 0xA0]
PSO_CDS = [0x00, 0x2A, 0x9E, 0x9A, 0x00]
_SIG = bytes(range(256))   # a recognizable fake 256-byte RSA-2048 signature


# ── test double ────────────────────────────────────────────────────────────────

class FakeConn:
    """A pyscard-like connection: records every transmitted APDU and answers by INS/P1-P2.

    ``pin_status`` is the (sw1, sw2) returned by the status-probe VERIFY (empty body); ``verify_sw``
    the answer to a real VERIFY; ``hash_sw`` the answer to PSO:HASH (default 61 20, the card's
    success form). The 256-byte signature is delivered via GET RESPONSE, as on the real card;
    ``get_responses`` overrides it with scripted (data, sw1, sw2) answers consumed in order, to
    exercise chained 61 xx delivery."""

    def __init__(self, *, pin_status=(0x90, 0x00), verify_sw=(0x90, 0x00),
                 hash_sw=(0x61, 0x20), signature=_SIG, get_responses=None):
        self.log = []
        self._pin_status = pin_status
        self._verify_sw = verify_sw
        self._hash_sw = hash_sw
        self._signature = signature
        self._get_responses = list(get_responses) if get_responses else None

    def transmit(self, apdu):
        apdu = list(apdu)
        self.log.append(apdu)
        ins, p1, p2 = apdu[1], apdu[2], apdu[3]
        if ins == 0x20:                                   # VERIFY
            return ([], *(self._pin_status if len(apdu) == 4 else self._verify_sw))
        if ins == 0x22:                                   # MSE:SET DST
            return ([], 0x90, 0x00)
        if ins == 0x2A and (p1, p2) == (0x90, 0xA0):      # PSO:HASH
            return ([], *self._hash_sw)
        if ins == 0x2A and (p1, p2) == (0x9E, 0x9A):      # PSO:CDS
            return ([], 0x61, 0x00)                        # 256 bytes available -> GET RESPONSE
        if ins == 0xC0:                                   # GET RESPONSE
            if self._get_responses is not None:
                data, sw1, sw2 = self._get_responses.pop(0)
                return (list(data), sw1, sw2)
            return (list(self._signature), 0x90, 0x00)
        raise AssertionError(f"unexpected APDU: {bytes(apdu).hex()}")

    def disconnect(self):
        self.log.append("disconnect")

    def getReader(self):
        # pyscard CardConnection API: the resolved reader name (shown in the identity block).
        return "Fake Reader 00"


def _make_cert(not_before=None, not_after=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "UY"),
        x509.NameAttribute(NameOID.COMMON_NAME, "PEREZ JUAN"),
    ])
    import datetime
    return (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer)
        .public_key(key.public_key()).serial_number(0x1A)
        .not_valid_before(not_before or datetime.datetime(2020, 1, 1))
        .not_valid_after(not_after or datetime.datetime(2030, 1, 1))
        .sign(key, hashes.SHA256())
    )


# ── sign_message APDU sequence ───────────────────────────────────────────────

def _pso_hash_apdu(msg, algo=0x42):
    digest = hashlib.new(_ALGO_HASH[algo], msg).digest()
    do = [0x90, len(digest)] + list(digest)              # tag 0x90 + pre-computed digest
    return PSO_HASH_HEADER + [len(do)] + do


def test_sign_message_apdu_sequence():
    conn = FakeConn()
    msg = b"CMS SignedAttributes bytes to be signed"
    sig = sign_message(conn, msg)
    assert sig == _SIG
    # Exact command order: MSE:SET DST -> PSO:HASH -> PSO:CDS -> GET RESPONSE.
    assert conn.log[0] == MSE_SET_DST
    assert conn.log[1] == _pso_hash_apdu(msg)
    assert conn.log[1][5:7] == [0x90, 0x20]              # tag 0x90 + 32-byte SHA-256 digest
    assert conn.log[2] == PSO_CDS
    assert conn.log[3] == [0x00, 0xC0, 0x00, 0x00, 0x00]


def test_sign_message_sends_sha256_of_message():
    # The card is handed the SHA-256 of the message, not the raw message.
    conn = FakeConn()
    sign_message(conn, b"hello world")
    digest = hashlib.sha256(b"hello world").digest()
    assert conn.log[1] == PSO_HASH_HEADER + [0x22, 0x90, 0x20] + list(digest)


def test_sign_message_hash_apdu_is_single_short_apdu_any_size():
    # The digest is always 32 bytes, so PSO:HASH is one short APDU regardless of payload size.
    conn = FakeConn()
    sign_message(conn, bytes(50_000))
    pso_hash = conn.log[1]
    assert pso_hash[4] == 0x22 and len(pso_hash) == 5 + 0x22   # Lc = 34 = 2 (90 20) + 32-byte digest


def test_sign_message_rejects_hash_error():
    conn = FakeConn(hash_sw=(0x6A, 0x80))                 # the empty-DO rejection code
    with pytest.raises(RuntimeError, match="PSO:HASH"):
        sign_message(conn, b"data")


def test_sign_message_accepts_61_on_hash():
    # 61 20 after PSO:HASH is success, not an error (quirk #5): no exception, signature returned.
    conn = FakeConn(hash_sw=(0x61, 0x20))
    assert sign_message(conn, b"data") == _SIG


def test_sign_message_collects_chained_get_response():
    # A T=0 reader may deliver the 256-byte signature in chained 61 xx chunks; they must be
    # accumulated (not overwritten), with one GET RESPONSE per announcement.
    conn = FakeConn(get_responses=[(_SIG[:128], 0x61, 0x80), (_SIG[128:], 0x90, 0x00)])
    assert sign_message(conn, b"data") == _SIG
    get_responses = [a for a in conn.log if a[1] == 0xC0]
    assert get_responses == [[0x00, 0xC0, 0x00, 0x00, 0x00], [0x00, 0xC0, 0x00, 0x00, 0x80]]


def test_sign_message_gives_up_on_a_signature_that_never_ends():
    # A card or reader that answers every GET RESPONSE with 61 xx would hold the signing step for
    # ever. transmit_collect cuts the chain at its limit, 16 times the 256 bytes of a signature.
    rounds = _MAX_RESPONSE_BYTES // 256 + 1
    conn = FakeConn(get_responses=[(bytes(256), 0x61, 0x00)] * rounds)
    with pytest.raises(RuntimeError, match="GET RESPONSE chain exceeded"):
        sign_message(conn, b"data")
    assert len([a for a in conn.log if a[1] == 0xC0]) == rounds


def test_sign_message_rejects_empty_signature():
    # Success status but no signature bytes must be a hard error, not b"" embedded in the output.
    conn = FakeConn(signature=b"")
    with pytest.raises(RuntimeError, match="empty signature"):
        sign_message(conn, b"data")


def test_sign_message_validates_expected_length():
    # A truncated card response must fail loudly when the caller states the modulus size.
    assert sign_message(FakeConn(), b"data", expected_len=256) == _SIG
    with pytest.raises(RuntimeError, match="100 signature bytes, expected 256"):
        sign_message(FakeConn(signature=_SIG[:100]), b"data", expected_len=256)


# ── PIN safety ────────────────────────────────────────────────────────────────

def test_verify_pin_blocked_aborts():
    from firmauy.errors import PinLockedError

    conn = FakeConn(pin_status=(0x69, 0x83))
    with pytest.raises(PinLockedError, match="blocked"):  # a RuntimeError subclass, typed for the API
        verify_pin(conn, "1234")
    assert all(len(a) == 4 for a in conn.log)            # only the status probe; no VERIFY attempt


@pytest.mark.parametrize("tries", [1, 0])
def test_verify_pin_one_try_left_aborts(tries):
    conn = FakeConn(pin_status=(0x63, 0xC0 | tries))
    with pytest.raises(PinLastTryError, match="try left") as exc:
        verify_pin(conn, "1234")
    assert type(exc.value) is PinLastTryError
    assert conn.log == [[0x00, 0x20, 0x00, 0x11]]        # probed, then refused to spend the last try


@pytest.mark.parametrize("pin", ["١٢٣٤", "123", "123456789"])
def test_verify_pin_refuses_a_malformed_pin_as_a_format_error(pin):
    """Its own checks, behind the one every signature goes through first, and the same class:
    a caller should not have to know which layer said no to know what to tell the person."""
    conn = FakeConn(pin_status=(0x63, 0xC3))
    with pytest.raises(PinFormatError) as exc:
        verify_pin(conn, pin)
    assert type(exc.value) is PinFormatError
    assert conn.log == [[0x00, 0x20, 0x00, 0x11]]        # the probe only: nothing reached VERIFY


def test_verify_pin_already_verified_is_noop():
    conn = FakeConn(pin_status=(0x90, 0x00))
    verify_pin(conn, "1234")
    assert conn.log == [[0x00, 0x20, 0x00, 0x11]]        # session already authenticated; no VERIFY


def test_verify_pin_sends_padded_pin():
    conn = FakeConn(pin_status=(0x63, 0xC3))             # 3 tries left -> proceed
    verify_pin(conn, "1234")
    body = list(b"1234") + [0x00] * 8                    # zero-padded to the stored length of 12
    assert conn.log[-1] == [0x00, 0x20, 0x00, 0x11, 0x0C] + body


def test_verify_pin_wrong_reports_tries():
    from firmauy.errors import IncorrectPinError

    conn = FakeConn(pin_status=(0x63, 0xC3), verify_sw=(0x63, 0xC2))
    with pytest.raises(IncorrectPinError, match="2 tries left") as ei:
        verify_pin(conn, "1234")
    assert ei.value.attempts_remaining == 2              # structured, so a GUI can show the count


def test_verify_pin_unknown_probe_status_fails_closed():
    # A card whose status probe answers something unmodeled (e.g. 67 00 on another applet
    # generation) must abort WITHOUT sending the PIN: the retry counter is unknown, so a real
    # VERIFY could silently spend the last try.
    conn = FakeConn(pin_status=(0x67, 0x00))
    with pytest.raises(RuntimeError, match="status probe"):
        verify_pin(conn, "1234")
    assert conn.log == [[0x00, 0x20, 0x00, 0x11]]        # only the probe; no PIN ever transmitted


@pytest.mark.parametrize("sw2", [0x00, 0x03, 0x0A, 0x8F], ids=lambda sw2: f"63{sw2:02X}")
def test_verify_pin_a_63_answer_that_is_not_63_cx_fails_closed(sw2):
    """Only 63 Cx carries a retry counter. Any other 63 xx used to be read by its low nibble: 63 03
    passed as three tries left and the PIN went out, and 63 00 was refused as a last try, a count
    the card never gave. Nothing here models either answer, and both are now refused like any
    other unmodeled one."""
    conn = FakeConn(pin_status=(0x63, sw2))
    with pytest.raises(RuntimeError, match="status probe"):
        verify_pin(conn, "1234")
    assert conn.log == [[0x00, 0x20, 0x00, 0x11]]        # only the probe: the PIN never went out


def test_the_pin_goes_out_only_after_a_63_cx_counter_of_two_or_more():
    """Every status word the probe can get back, all 65,536, against the rule the guard exists
    for: the PIN is transmitted only when the probe reported 63 Cx with x at least 2.

    Small enough to walk, so this is the whole space and not a sample. Walking it is how the case
    above was found: 224 answers let the PIN out, and 210 of them were not 63 Cx."""
    for sw1, sw2 in itertools.product(range(256), repeat=2):
        conn = FakeConn(pin_status=(sw1, sw2))
        try:
            verify_pin(conn, "1234")
        except (PinLockedError, PinLastTryError, RuntimeError):
            pass                                          # refused, as most answers must be
        # The probe is 4 bytes. Anything longer is a VERIFY carrying the PIN.
        sent = any(len(apdu) > 4 for apdu in conn.log)
        allowed = sw1 == 0x63 and (sw2 & 0xF0) == 0xC0 and (sw2 & 0x0F) >= 2
        assert sent == allowed, f"probe answered {sw1:02X} {sw2:02X}"


PIN_PROBE = [0x00, 0x20, 0x00, 0x11]      # the status-only VERIFY: consumes no try


def test_check_pin_status_returns_the_tries_left():
    conn = FakeConn(pin_status=(0x63, 0xC3))
    assert check_pin_status(conn) == 3
    assert conn.log == [PIN_PROBE]


def _native_session(monkeypatch, conn, **kwargs):
    from firmauy import signing

    monkeypatch.setattr(signing, "open_reader", lambda reader=None: conn)
    monkeypatch.setattr(signing, "select_applet", lambda c: None)
    monkeypatch.setattr(native_card, "read_signing_certificate", lambda c: _make_cert())
    return signing._signing_session(native=True, reader=None, pkcs11_lib=None, token_label=None,
                                    cert_id=None, **kwargs)


@pytest.mark.parametrize("pin_status, error, match", [
    ((0x69, 0x83), PinLockedError, "blocked"),
    ((0x63, 0xC1), PinLastTryError, "try left"),
    ((0x67, 0x00), RuntimeError, "status probe"),
], ids=["blocked", "last-try", "unknown-counter"])
def test_native_session_refuses_the_pin_state_before_asking(
        monkeypatch, pin_status, error, match):
    # verify_pin found these too, but after pin_provider had run: a GUI opened its PIN dialog and
    # then refused whatever was typed in it.
    conn = FakeConn(pin_status=pin_status)
    asked = []

    with pytest.raises(error, match=match) as exc:
        with _native_session(monkeypatch, conn, pin_provider=lambda: asked.append(1) or "1234"):
            pass

    assert type(exc.value) is error
    assert asked == []
    assert [a for a in conn.log if a != "disconnect"] == [PIN_PROBE]    # no PIN ever sent
    assert "disconnect" in conn.log


def test_native_session_asks_once_and_probes_again_before_sending_the_pin(monkeypatch):
    conn = FakeConn(pin_status=(0x63, 0xC3))
    asked = []

    with _native_session(monkeypatch, conn, pin_provider=lambda: asked.append(1) or "1234"):
        pass

    assert asked == [1]
    apdus = [a for a in conn.log if a != "disconnect"]
    assert apdus[:2] == [PIN_PROBE, PIN_PROBE]      # before asking, and right before sending
    assert apdus[2][:5] == PIN_PROBE + [0x0C]       # then the PIN itself


def test_cli_native_refuses_the_last_try_before_reading_the_pin(monkeypatch, tmp_path):
    import json

    from typer.testing import CliRunner

    from firmauy import cli, signing
    from firmauy.cli import app

    conn = FakeConn(pin_status=(0x63, 0xC1))
    monkeypatch.setattr(signing, "open_reader", lambda reader=None: conn)
    monkeypatch.setattr(signing, "select_applet", lambda c: None)
    monkeypatch.setattr(native_card, "read_signing_certificate", lambda c: _make_cert())

    def _no_pin(*a, **k):
        raise AssertionError("the PIN must not be read when the card is on its last try")
    monkeypatch.setattr(cli, "get_pin", _no_pin)

    src = tmp_path / "data.bin"
    src.write_bytes(b"payload")
    r = CliRunner().invoke(app, ["sign-any", str(src), str(tmp_path / "data.bin.p7s"),
                                 "--native", "--json"])

    assert r.exit_code == 1
    assert json.loads(r.stdout)["error_code"] == "pin_error"
    assert [a for a in conn.log if a != "disconnect"] == [PIN_PROBE]


# ── certificate + pyHanko adapter ───────────────────────────────────────────────

def test_read_signing_certificate(monkeypatch):
    cert = _make_cert()
    monkeypatch.setattr(native_card, "read_file", lambda conn, fid: list(cert.public_bytes(Encoding.DER)))
    got = native_card.read_signing_certificate(FakeConn())
    assert got.serial_number == 0x1A
    assert got.subject == cert.subject


@pytest.mark.parametrize("padding", [b"\x00" * 16, b"\xff" * 16])
def test_read_signing_certificate_tolerates_ef_padding(monkeypatch, padding):
    # read_file returns the EF's full allocated size (FCI tag 81); a personalization that pads
    # B001 past the DER must not break parsing (load_der rejects any trailing byte).
    cert = _make_cert()
    padded = cert.public_bytes(Encoding.DER) + padding
    monkeypatch.setattr(native_card, "read_file", lambda conn, fid: list(padded))
    got = native_card.read_signing_certificate(FakeConn())
    assert got.serial_number == 0x1A


def test_read_signing_certificate_rejects_non_der_content(monkeypatch):
    monkeypatch.setattr(native_card, "read_file", lambda conn, fid: list(b"\x00garbage"))
    with pytest.raises(CertificateError, match="DER SEQUENCE"):
        native_card.read_signing_certificate(FakeConn())


@pytest.mark.parametrize("keep", [4, 100, -1], ids=["header-only", "100-bytes", "one-byte-short"])
def test_read_signing_certificate_refuses_a_certificate_cut_short(monkeypatch, keep):
    """read_file hands back as many bytes as the card declares for the file. A card that declares
    fewer than the certificate it holds leaves a buffer that ends early, and slicing it to the
    length the certificate declares used to cut it short without a word, so the failure surfaced
    one step later as a parse error from cryptography."""
    der = _make_cert().public_bytes(Encoding.DER)
    monkeypatch.setattr(native_card, "read_file", lambda conn, fid: list(der[:keep]))
    with pytest.raises(CertificateError, match=f"holds {len(der[:keep])} bytes, fewer than"):
        native_card.read_signing_certificate(FakeConn())


def test_read_signing_certificate_refuses_a_sequence_that_is_not_a_certificate(monkeypatch):
    """The length holds up and the content is still not a certificate: cryptography's ValueError
    comes out as the same CertificateError, with its text kept as the detail."""
    monkeypatch.setattr(native_card, "read_file", lambda conn, fid: list(b"\x30\x03\x02\x01\x00"))
    with pytest.raises(CertificateError, match="cannot be read") as caught:
        native_card.read_signing_certificate(FakeConn())
    assert isinstance(caught.value.__cause__, ValueError)


def test_a_card_failing_while_the_certificate_is_read_is_not_a_certificate_error(monkeypatch):
    """Only what the bytes say is about the certificate. Losing the card halfway through reading
    them is not, and has to keep reaching the caller as the card error it is."""
    def card_gone(conn, fid):
        raise RuntimeError("READ BINARY @248 failed (SW=6F00).")

    monkeypatch.setattr(native_card, "read_file", card_gone)
    with pytest.raises(RuntimeError, match="READ BINARY"):
        native_card.read_signing_certificate(FakeConn())


def test_native_signer_sign_and_dry_run():
    conn = FakeConn()
    signer = native_card.make_native_signer(conn, _make_cert())
    # dry_run never touches the card (used by pyHanko to size the placeholder).
    dry = asyncio.run(signer.async_sign_raw(b"anything", "sha256", dry_run=True))
    assert dry == b"\x00" * 256
    assert conn.log == []
    # A real sign runs the full APDU flow and returns the card's signature.
    real = asyncio.run(signer.async_sign_raw(b"to-be-signed", "sha256"))
    assert real == _SIG
    assert conn.log[0] == MSE_SET_DST


def test_native_signer_rejects_unknown_digest():
    signer = native_card.make_native_signer(FakeConn(), _make_cert())
    with pytest.raises(RuntimeError, match="unsupported digest"):
        asyncio.run(signer.async_sign_raw(b"x", "md5"))


def test_native_signer_rejects_truncated_signature():
    # The adapter passes the modulus size as expected_len, so a short card response never
    # reaches pyHanko as a "signature".
    signer = native_card.make_native_signer(FakeConn(signature=_SIG[:100]), _make_cert())
    with pytest.raises(RuntimeError, match="expected 256"):
        asyncio.run(signer.async_sign_raw(b"x", "sha256"))


# ── CLI dispatch: --native must not touch PKCS#11 ───────────────────────────────

def test_cli_native_routes_to_native_backend(monkeypatch, tmp_path):
    from typer.testing import CliRunner
    from firmauy import cli, signing
    from firmauy.cli import app

    conn = FakeConn()
    cert = _make_cert()
    recorded = {}

    # Native backend seams: reader open, applet select, cert read and PIN verify are all stubbed.
    monkeypatch.setattr(signing, "open_reader", lambda reader=None: conn)
    monkeypatch.setattr(signing, "select_applet", lambda c: None)
    monkeypatch.setattr(native_card, "read_signing_certificate", lambda c: cert)
    monkeypatch.setattr(native_card, "verify_pin", lambda c, pin: recorded.setdefault("pin", pin))
    monkeypatch.setattr(native_card, "make_native_signer", lambda c, ct: object())
    monkeypatch.setattr(cli, "get_pin", lambda *a, **k: "1234")
    # Record that the CMS worker got the native signer, without doing real CMS signing.
    monkeypatch.setattr(cli, "_sign_one_cms", lambda **k: recorded.setdefault("signed", True))
    # Any PKCS#11 access is a bug in native mode.
    def _boom(*a, **k):
        raise AssertionError("PKCS#11 must not be used with --native")
    monkeypatch.setattr(signing, "load_pkcs11_lib", _boom)

    src = tmp_path / "data.bin"
    src.write_bytes(b"payload")
    out = tmp_path / "data.bin.p7s"
    r = CliRunner().invoke(app, ["sign-any", str(src), str(out), "--native"])

    assert r.exit_code == 0, r.output
    assert recorded == {"pin": "1234", "signed": True}
    assert "Reader:" in r.output                          # native identity block, not "Token:"
    assert "Fake Reader 00" in r.output                   # the resolved device name, not a placeholder
    assert "pcscd" in r.output                            # the backend pre-flight note still fires
    assert "disconnect" in conn.log                       # connection closed on exit


def test_cli_native_rejects_expired_certificate(monkeypatch, tmp_path):
    # Same validity guard the PKCS#11 path gets from select_certificate: an expired card
    # certificate aborts the native session BEFORE the PIN is ever requested.
    import datetime
    from typer.testing import CliRunner
    from firmauy import cli, signing
    from firmauy.cli import app

    conn = FakeConn()
    expired = _make_cert(not_after=datetime.datetime(2021, 1, 1))

    monkeypatch.setattr(signing, "open_reader", lambda reader=None: conn)
    monkeypatch.setattr(signing, "select_applet", lambda c: None)
    monkeypatch.setattr(native_card, "read_signing_certificate", lambda c: expired)

    def _no_pin(*a, **k):
        raise AssertionError("the PIN must not be requested for an expired certificate")
    monkeypatch.setattr(cli, "get_pin", _no_pin)

    src = tmp_path / "data.bin"
    src.write_bytes(b"payload")
    r = CliRunner().invoke(app, ["sign-any", str(src), str(tmp_path / "data.bin.p7s"), "--native"])

    assert r.exit_code != 0
    assert "expired" in r.output
    assert "disconnect" in conn.log                       # connection still closed on the way out


def test_cli_native_rejects_cert_id(monkeypatch, tmp_path):
    # --cert-id pins the signing identity by PKCS#11 object ID, which native mode cannot honor:
    # combining them is a hard error BEFORE any reader or PIN access, not an ignorable warning.
    from typer.testing import CliRunner
    from firmauy import cli, signing
    from firmauy.cli import app

    def _boom(*a, **k):
        raise AssertionError("neither the reader nor the PIN may be touched when --cert-id is rejected")
    monkeypatch.setattr(signing, "open_reader", _boom)
    monkeypatch.setattr(cli, "get_pin", _boom)

    src = tmp_path / "data.bin"
    src.write_bytes(b"payload")
    r = CliRunner().invoke(
        app, ["sign-any", str(src), str(tmp_path / "data.bin.p7s"), "--native", "--cert-id", "ab01"])

    assert r.exit_code != 0
    assert "--cert-id" in r.output and "--native" in r.output
