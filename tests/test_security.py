import time

from app.security import (
    compute_request_signature,
    hash_with_pepper,
    sign_session_token,
    verify_request_signature,
    verify_session_token,
)


def test_keyed_hash_is_stable_and_changes_with_pepper():
    assert hash_with_pepper("license-key", "pepper-a") == hash_with_pepper("license-key", "pepper-a")
    assert hash_with_pepper("license-key", "pepper-a") != hash_with_pepper("license-key", "pepper-b")


def test_keyed_hash_rejects_empty_pepper():
    try:
        hash_with_pepper("license-key", "")
    except ValueError as exc:
        assert "must not be empty" in str(exc)
    else:
        raise AssertionError("An empty pepper must be rejected.")


def test_signed_session_token_round_trip_and_expiry():
    token = sign_session_token({"sub": "user-1", "exp": time.time() + 60}, "test-secret")
    assert verify_session_token(token, "test-secret") is not None
    assert verify_session_token(token, "wrong-secret") is None
    expired = sign_session_token({"sub": "user-1", "exp": time.time() - 1}, "test-secret")
    assert verify_session_token(expired, "test-secret") is None


def test_request_signature_checks_body_timestamp_and_nonce():
    secret = "test-hmac-secret"
    timestamp = str(int(time.time()))
    nonce = "nonce-12345678"
    body = b'{"license_key":"example"}'
    signature = compute_request_signature(secret, timestamp, nonce, body)
    assert verify_request_signature(secret, timestamp, nonce, signature, body, 60) == (True, "ok")
    assert verify_request_signature(secret, timestamp, nonce, signature, body + b" ", 60)[0] is False
    assert verify_request_signature(secret, str(int(time.time()) - 120), nonce, signature, body, 60)[0] is False
