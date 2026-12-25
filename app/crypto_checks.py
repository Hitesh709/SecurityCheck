from __future__ import annotations

import re
from pathlib import PurePath

from app.models import CheckResult, CheckStatus, Severity

_LIMIT = 200_000
_EXT = {".py", ".js", ".ts", ".go", ".java", ".rb", ".php", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"}
_RULES = {
    "CRYPTO-165": ("Obsolete or weak cryptographic hash", Severity.HIGH, "Use modern password hashing or SHA-256/SHA-3 for non-password integrity use."),
    "CRYPTO-166": ("Weak or obsolete cipher algorithm", Severity.CRITICAL, "Use authenticated encryption such as AES-GCM or ChaCha20-Poly1305."),
    "CRYPTO-167": ("TLS certificate verification may be disabled", Severity.CRITICAL, "Keep certificate and hostname verification enabled; fix trust-chain errors instead of bypassing them."),
    "CRYPTO-168": ("Obsolete TLS protocol version may be enabled", Severity.HIGH, "Disable SSL and TLS 1.0/1.1; use current TLS versions and secure defaults."),
    "CRYPTO-169": ("Cryptographic key length may be too short", Severity.HIGH, "Use approved key sizes and modern curves; validate key length and algorithm policy."),
    "CRYPTO-170": ("Cryptographic randomness may be predictable", Severity.CRITICAL, "Use the platform cryptographic random generator for keys, tokens, salts, and nonces."),
    "CRYPTO-171": ("Static or repeated nonce/IV pattern", Severity.CRITICAL, "Generate unique nonces/IVs per encryption under the algorithm's requirements and never reuse them with a key."),
    "CRYPTO-172": ("Unsafe cryptographic mode or unauthenticated encryption", Severity.HIGH, "Prefer authenticated encryption and verify authentication tags before processing plaintext."),
}
_PATTERNS = {
    "CRYPTO-165": r"(md5|sha1|sha_1)\s*\(",
    "CRYPTO-166": r"(des\(|3des|triple.?des|rc4|blowfish|ecb\s*mode)",
    "CRYPTO-167": r"(verify\s*=\s*false|CERT_NONE|rejectUnauthorized\s*:\s*false|check_hostname\s*=\s*false)",
    "CRYPTO-168": r"(tlsv1(\.|\s|$)|tls_?1[._]0|tls_?1[._]1|ssl_?v[23])",
    "CRYPTO-169": r"(key_size\s*=\s*(128|64|32)|rsa.{0,20}(1024|512)|bits\s*=\s*(512|1024))",
    "CRYPTO-170": r"(math\.random\(|random\.random\(|rand\(\).{0,30}(key|token|nonce|secret))",
    "CRYPTO-171": r"(nonce|iv)\s*[:=]\s*['\"]?(0{4,}|static|constant)",
    "CRYPTO-172": r"(mode\s*=\s*['\"]?ECB|encrypt_without_auth|unauthenticated_encryption|padding\s*=\s*none)",
}
def analyze_crypto_config(filename: str, content: str) -> list[CheckResult]:
    if len(content) > _LIMIT:
        raise ValueError(f"Crypto input exceeds the {_LIMIT}-character analysis limit.")
    if PurePath(filename).suffix.lower() not in _EXT:
        raise ValueError("Unsupported file type for crypto analysis.")
    if not content.strip():
        raise ValueError("Crypto input must not be empty.")
    lines = content.splitlines()
    out = []
    for cid, pattern in _PATTERNS.items():
        hits = [i for i, line in enumerate(lines, 1) if not line.lstrip().startswith(("#", "//", ";")) and re.search(pattern, line, re.I)]
        _, severity, fix = _RULES[cid]
        out.append(CheckResult(check_id=cid, status=CheckStatus.FAIL if hits else CheckStatus.PASS, severity=severity, evidence=f"Potential indicator on line(s): {', '.join(map(str, hits[:20]))}." if hits else "No matching risky pattern found; this does not prove cryptography is secure.", remediation=fix, confidence=0.6 if hits else 0.3))
    return out
