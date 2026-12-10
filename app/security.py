from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Any


def generate_license_key() -> str:
    """Generate a high-entropy human-readable license key."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4)]
    return "LIC-" + "-".join(groups)


def generate_id(prefix: str, num_bytes: int = 8) -> str:
    return f"{prefix}_{secrets.token_hex(num_bytes)}"


def hash_with_pepper(value: str, pepper: str) -> str:
    """Compute keyed HMAC-SHA256 digest so raw keys/HWIDs are never stored."""
    if not pepper:
        raise ValueError("Cryptographic pepper/secret must not be empty.")
    return hmac.new(pepper.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def sign_session_token(payload: dict[str, Any], secret: str) -> str:
    if not secret:
        raise ValueError("SESSION_SIGNING_SECRET must not be empty.")
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body_b64 = _b64u_encode(body)
    sig = hmac.new(secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{body_b64}.{_b64u_encode(sig)}"


def verify_session_token(token: str, secret: str) -> dict[str, Any] | None:
    if not secret or "." not in token:
        return None
    try:
        body_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256).digest()
        provided_sig = _b64u_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        payload = json.loads(_b64u_decode(body_b64).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or time.time() >= exp:
            return None
        return payload
    except Exception:
        return None


def compute_request_signature(secret: str, timestamp: str, nonce: str, raw_body: bytes) -> str:
    """Compute HMAC-SHA256 over '<timestamp>.<nonce>.<raw_body>'."""
    msg = f"{timestamp}.{nonce}.".encode("utf-8") + raw_body
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_request_signature(
    secret: str,
    timestamp_str: str | None,
    nonce: str | None,
    signature: str | None,
    raw_body: bytes,
    window_seconds: int,
) -> tuple[bool, str]:
    if not secret:
        return False, "Server HMAC secret is not configured."
    if not timestamp_str or not nonce or not signature:
        return False, "Missing authentication signature headers."
    if len(nonce) < 8 or len(nonce) > 128:
        return False, "Invalid nonce length."
    try:
        ts = int(timestamp_str)
    except ValueError:
        return False, "Invalid timestamp header."

    now = int(time.time())
    if abs(now - ts) > window_seconds:
        return False, "Request timestamp outside replay window."

    expected = compute_request_signature(secret, timestamp_str, nonce, raw_body)
    if not hmac.compare_digest(expected, signature.lower()):
        return False, "Invalid request signature."
    return True, "ok"


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by client identifier."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                return False
            q.append(now)
            return True


def mask_license_id(license_id: str | None) -> str:
    """Mask license ID while keeping prefix and trailing 4 chars for correlation."""
    if not license_id:
        return "unknown"
    if len(license_id) <= 8:
        return license_id[:2] + "****"
    return f"{license_id[:6]}...{license_id[-4:]}"


def _parse_trusted_networks(trusted_proxies_csv: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in trusted_proxies_csv.split(","):
        cleaned = raw.strip()
        if not cleaned:
            continue
        try:
            nets.append(ipaddress.ip_network(cleaned, strict=False))
        except ValueError:
            continue
    return nets


def resolve_client_ip(
    remote_host: str | None,
    x_forwarded_for: str | None,
    x_real_ip: str | None,
    trusted_proxies_csv: str,
) -> str:
    """Resolve client IP from trusted request context, ignoring spoofed headers from untrusted peers."""
    if not remote_host:
        return "unknown"
    try:
        peer_ip = ipaddress.ip_address(remote_host.strip())
    except ValueError:
        return remote_host.strip()

    trusted_nets = _parse_trusted_networks(trusted_proxies_csv)
    is_trusted_peer = any(peer_ip in net for net in trusted_nets)
    if not is_trusted_peer:
        return str(peer_ip)

    if x_forwarded_for:
        parts = [p.strip() for p in x_forwarded_for.split(",") if p.strip()]
        for candidate in reversed(parts):
            try:
                cand_ip = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if not any(cand_ip in net for net in trusted_nets):
                return str(cand_ip)
        if parts:
            try:
                return str(ipaddress.ip_address(parts[0]))
            except ValueError:
                pass

    if x_real_ip:
        try:
            return str(ipaddress.ip_address(x_real_ip.strip()))
        except ValueError:
            pass

    return str(peer_ip)
