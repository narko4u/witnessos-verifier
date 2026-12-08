"""Interoperability with real, live timestamp authorities.

The published verifier used to refuse a TimeStampResp whose BER encoding did not
re-encode byte for byte, then fall back to parsing it as a bare CMS token and
throw an asn1crypto error that named neither the authority nor the reason. Two
mainstream authorities were therefore unusable: Sectigo and Apple. IdenTrust was
fine, which is why the gap went unnoticed.

The fixtures are real responses captured on 2026-12-08 from:

  sectigo.tsr    https://timestamp.sectigo.com      digest sha256(b"interop-probe-v1")
  apple.tsr      http://timestamp.apple.com/ts01    digest sha256(b"containment-probe")
  identrust.tsr  http://timestamp.identrust.com     digest sha256(b"containment-probe")

They are committed unchanged. Nothing here talks to the network.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from witnessos_verifier.timestamp import load_timestamp_token, verify_timestamp
from witnessos_verifier.trust_policy import TrustLevel, TrustPolicy

FIXTURES = Path(__file__).parent.parent / "fixtures" / "tsa-interop"

DIGESTS = {
    "sectigo": hashlib.sha256(b"interop-probe-v1").digest(),
    "apple": hashlib.sha256(b"containment-probe").digest(),
    "identrust": hashlib.sha256(b"containment-probe").digest(),
}

URLS = {
    "sectigo": "https://timestamp.sectigo.com",
    "apple": "http://timestamp.apple.com/ts01",
    "identrust": "http://timestamp.identrust.com",
}


def raw(name: str) -> bytes:
    return (FIXTURES / f"{name}.tsr").read_bytes()


@pytest.mark.parametrize("name", sorted(DIGESTS))
def test_every_authority_is_accepted_past_the_der_gate(name):
    token, reencoded = load_timestamp_token(raw(name))
    assert token["content_type"].native == "signed_data"
    assert isinstance(reencoded, bool)


def test_the_ber_authorities_are_flagged_and_identrust_is_not():
    _, sectigo_reencoded = load_timestamp_token(raw("sectigo"))
    _, apple_reencoded = load_timestamp_token(raw("apple"))
    _, identrust_reencoded = load_timestamp_token(raw("identrust"))
    assert sectigo_reencoded is True, "Sectigo emits BER; the flag should say so"
    assert apple_reencoded is True, "Apple emits BER; the flag should say so"
    assert identrust_reencoded is False, "IdenTrust is canonical DER"


def test_sectigo_response_used_to_fail_and_now_reports_the_real_reason():
    # The old code path raised 'Non-canonical DER timestamp response' and then a
    # parse error. The load must now succeed outright.
    token, _ = load_timestamp_token(raw("sectigo"))
    assert token["content_type"].native == "signed_data"


def _root_pem_from_token(name: str, dest: Path) -> Path:
    """Write the self-signed root that the token itself carries.

    This is a fixture convenience, not a trust decision: a token that ships its
    own root proves the verification path, not the authority's identity.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    token, _ = load_timestamp_token(raw(name))
    for choice in token["content"]["certificates"]:
        if choice.name != "certificate":
            continue
        cert = x509.load_der_x509_certificate(choice.chosen.dump())
        if cert.subject == cert.issuer:
            dest.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            return dest
    raise AssertionError(f"{name} token carries no self-signed root")


def test_apple_parses_but_is_refused_for_using_sha1(tmp_path):
    """Apple's TSA still signs with SHA-1, so policy refuses it. That is correct.

    The point of the test is that the refusal now names the real reason instead
    of dying in the DER parser. An operator who wants Apple has to widen the
    allowed hash set themselves, and should not.
    """
    root = _root_pem_from_token("apple", tmp_path / "apple-root.pem")
    policy = TrustPolicy(
        level=TrustLevel.STANDARD,
        allowed_tsa_urls={URLS["apple"]},
        trusted_roots=[root],
    )
    result = verify_timestamp(
        FIXTURES / "apple.tsr",
        DIGESTS["apple"],
        policy,
        URLS["apple"],
    )
    assert result.valid is False
    assert result.der_reencoded is True
    joined = " ".join(result.errors).lower()
    assert "sha1" in joined, result.errors


def test_sectigo_verifies_end_to_end_with_an_operator_root():
    policy = TrustPolicy(
        level=TrustLevel.STANDARD,
        allowed_tsa_urls={URLS["sectigo"]},
        trusted_roots=[FIXTURES / "sectigo-root.pem"],
    )
    result = verify_timestamp(
        FIXTURES / "sectigo.tsr",
        DIGESTS["sectigo"],
        policy,
        URLS["sectigo"],
    )
    assert result.errors == [], result.errors
    assert result.valid is True
    assert result.imprint_matches is True
    assert result.der_reencoded is True


def test_identrust_verifies_end_to_end_with_an_operator_root():
    policy = TrustPolicy(
        level=TrustLevel.STANDARD,
        allowed_tsa_urls={URLS["identrust"]},
        trusted_roots=[FIXTURES / "identrust-root.pem"],
    )
    result = verify_timestamp(
        FIXTURES / "identrust.tsr",
        DIGESTS["identrust"],
        policy,
        URLS["identrust"],
    )
    assert result.errors == [], result.errors
    assert result.valid is True
    assert result.der_reencoded is False


def test_a_wrong_imprint_is_still_refused_on_a_ber_authority(tmp_path):
    root = _root_pem_from_token("apple", tmp_path / "apple-root.pem")
    policy = TrustPolicy(
        level=TrustLevel.STANDARD,
        allowed_tsa_urls={URLS["apple"]},
        trusted_roots=[root],
    )
    result = verify_timestamp(
        FIXTURES / "apple.tsr",
        hashlib.sha256(b"something else").digest(),
        policy,
        URLS["apple"],
    )
    assert result.valid is False
    assert any("imprint" in error.lower() for error in result.errors)


def test_garbage_is_named_as_garbage_not_as_a_cms_error():
    with pytest.raises(ValueError) as excinfo:
        load_timestamp_token(b"\x00\x01\x02not a timestamp")
    message = str(excinfo.value)
    assert "TimeStampResp" in message
    assert "asn1crypto" not in message.lower()
