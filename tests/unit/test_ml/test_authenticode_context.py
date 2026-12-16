"""Authenticode context must be measured, not inferred.

A verified digest says the signature matches the file. It does not say the
certificate chain is trusted today, that a timestamp was validated, or that the
certificate is currently valid. Those are separate facts and must not be
fabricated: a missing evaluation is reported as ``not_evaluated``, never as a
pass.
"""

from __future__ import annotations

import pytest
from signify.exceptions import AuthenticodeInvalidDigestError

from malguard.analyzers.pe import raw_record


class _Cert:
    def __init__(self, subject: str, issuer: str, serial: int) -> None:
        self.subject = subject
        self.issuer = issuer
        self.serial_number = serial


class _Signer:
    issuer = "CN=Test Issuer"
    serial_number = 7
    program_name = "Test Program"

    def __init__(self, countersigner=None) -> None:
        self.countersigner = countersigner


class _Countersigner:
    signing_time = None


class _SignedData:
    def __init__(self, certificates, signer_infos) -> None:
        self.certificates = certificates
        self.signer_infos = signer_infos


class _SignedPE:
    def __init__(self, _handle) -> None:
        self._countersigned = True
        self._verify_error = None

    def iter_signed_datas(self):
        certs = [_Cert("CN=Test Signer, O=Example", "CN=Test Issuer", 7)]
        signer = _Signer(_Countersigner() if self._countersigned else None)
        return [_SignedData(certs, [signer])]

    def verify(self):
        if self._verify_error is not None:
            raise self._verify_error
        return True


@pytest.fixture
def signed_pe(monkeypatch):
    def factory(*, countersigned=True, verify_error=None):
        class Patched(_SignedPE):
            def __init__(self, handle):
                super().__init__(handle)
                self._countersigned = countersigned
                self._verify_error = verify_error

        monkeypatch.setattr(raw_record, "SignedPEFile", Patched)
        return raw_record._authenticode(
            raw_record.Path("sample.exe"), 1_700_000_000, data=b"synthetic"
        )

    return factory


def test_valid_signature_reports_verified_digest_and_publisher(signed_pe) -> None:
    record = signed_pe()
    assert record["signature_integrity"] == "valid"
    assert record["signature_verified"] is True
    assert record["verified_publisher"] == "Test Signer"
    assert record["chain_validation"] == "not_evaluated"
    assert record["timestamp_present"] is True
    assert record["timestamp_verification"] == "not_evaluated"
    assert record["certificate_validity"] == "not_evaluated"


def test_invalid_digest_never_exposes_a_verified_publisher(signed_pe) -> None:
    record = signed_pe(verify_error=AuthenticodeInvalidDigestError())
    assert record["signature_integrity"] == "invalid"
    assert record["signature_verified"] is False
    assert record["verified_publisher"] is None
    assert record["signer_name"] == "Test Signer"


def test_absence_of_a_countersignature_is_reported_as_absent(signed_pe) -> None:
    record = signed_pe(countersigned=False)
    assert record["timestamp_present"] is False
    assert record["timestamp_verification"] == "not_evaluated"
