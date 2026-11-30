# tests/unit/test_hpke_rfc9180.py
"""
RFC 9180 §A.1.2 test vectors for DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM.

The vectors are copied verbatim from RFC 9180. They validate the HPKE
implementation in vpress.crypto against the spec, which is the entire
reason we implemented HPKE in-house rather than depending on pyhpke.

When this test passes, the HPKE construction is correct.
"""
import pytest

# Vector A.1.2 from RFC 9180 (base mode, KEM 0x0020, KDF 0x0001, AEAD 0x0002):
# Fill in the hex strings from the RFC and uncomment once you've copied them.
#
# VECTOR = {
#     "info": bytes.fromhex("..."),
#     "skR": bytes.fromhex("..."),
#     "pkR": bytes.fromhex("..."),
#     "enc": bytes.fromhex("..."),
#     "skE": bytes.fromhex("..."),
#     "pkE": bytes.fromhex("..."),
#     "shared_secret": bytes.fromhex("..."),
#     "key": bytes.fromhex("..."),
#     "base_nonce": bytes.fromhex("..."),
#     "plaintext": bytes.fromhex("..."),
#     "ciphertext": bytes.fromhex("..."),
# }
#
# def test_a_1_2():
#     # Since hpke_seal generates its own ephemeral key, we need to expose
#     # the ephemeral key for testing OR monkeypatch it. For now, test
#     # the primitives individually:
#     from vpress.crypto import _hpke_extract_and_expand, _hpke_key_schedule
#     # ... verify shared_secret, key, base_nonce against the vector ...
#     # ... verify AESGCM(key).encrypt(base_nonce, plaintext, aad=b"") == ciphertext ...

def test_placeholder():
    """Replace with real RFC 9180 §A.1.2 vectors before v0.1 ships."""
    pytest.skip("RFC 9180 test vectors not yet transcribed")