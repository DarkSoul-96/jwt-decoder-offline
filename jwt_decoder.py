#!/usr/bin/env python3
"""Decode a JWT locally: header, claims, expiry and safety warnings.

Offline by design. This tool only *reads* the token's structure — it never
verifies the signature and never sends the token anywhere. A decoded token
is not a trusted token: anyone can forge the payload you see here.
"""

import argparse
import base64
import hashlib
import json
import sys
import time
from datetime import datetime, timezone

# Claims with a standard meaning (RFC 7519), explained in plain words.
CLAIM_MEANINGS = {
    "iss": ("Issuer — who created the token", "المُصدِر — مين عمل التوكن"),
    "sub": ("Subject — who the token is about", "الموضوع — التوكن ده عن مين"),
    "aud": ("Audience — who the token is meant for", "الجمهور — التوكن موجّه لمين"),
    "exp": ("Expiration time", "وقت الانتهاء"),
    "iat": ("Issued at", "وقت الإصدار"),
    "nbf": ("Not valid before", "غير صالح قبل"),
    "jti": ("JWT ID — unique token identifier", "معرّف التوكن الفريد"),
}

TIME_CLAIMS = ("exp", "iat", "nbf")
SENSITIVE_KEYS = ("password", "passwd", "secret", "api_key", "apikey",
                  "private_key", "credit_card", "card_number", "ssn")
LONG_LIFETIME_SECONDS = 30 * 24 * 3600  # 30 days


class JWTError(ValueError):
    """Raised when the input is not a structurally valid JWT."""


def _b64url_decode(segment, part_name):
    if not segment:
        raise JWTError(f"empty {part_name} segment")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise JWTError(f"{part_name} is not valid base64url") from exc
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JWTError(f"{part_name} is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise JWTError(f"{part_name} JSON must be an object")
    return value


def decode_jwt(token):
    """Split and decode a JWT. Returns header, payload and signature info.

    The signature is never returned in full — only its length and a short
    fingerprint — so reports can be shared without leaking the token.
    """
    token = token.strip()
    # Tolerate a pasted "Authorization: Bearer <token>" line.
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTError(
            f"a JWT has 3 dot-separated parts, this has {len(parts)}")
    header = _b64url_decode(parts[0], "header")
    payload = _b64url_decode(parts[1], "payload")
    signature = parts[2]
    fingerprint = ""
    if signature:
        fingerprint = hashlib.sha256(
            signature.encode("ascii", "ignore")).hexdigest()[:8]
    return {
        "header": header,
        "payload": payload,
        "signature_length": len(signature),
        "signature_fingerprint": fingerprint,
    }


def _as_timestamp(value):
    """Return value as a float timestamp, or None if it is not numeric."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def analyze(decoded, now=None):
    """Check expiry and common safety problems. Returns a report dict."""
    now = time.time() if now is None else now
    header, payload = decoded["header"], decoded["payload"]
    warnings = []

    alg = header.get("alg")
    if alg is None:
        warnings.append("header has no 'alg' — the signing algorithm is unstated")
    elif isinstance(alg, str) and alg.lower() == "none":
        warnings.append("alg is 'none' — this token is UNSIGNED; anyone can forge it")
    elif isinstance(alg, str) and alg.upper().startswith("HS"):
        warnings.append(
            f"alg is {alg} (shared secret) — if the secret leaks, anyone can forge tokens")

    if decoded["signature_length"] == 0 and str(alg).lower() != "none":
        warnings.append("signature segment is empty but alg claims the token is signed")

    exp = _as_timestamp(payload.get("exp"))
    iat = _as_timestamp(payload.get("iat"))
    nbf = _as_timestamp(payload.get("nbf"))

    expired = None
    if "exp" not in payload:
        warnings.append("no 'exp' claim — this token never expires")
    elif exp is None:
        warnings.append("'exp' is not a numeric timestamp")
    else:
        expired = now >= exp

    not_yet_valid = bool(nbf is not None and now < nbf)
    if not_yet_valid:
        warnings.append("token is not valid yet ('nbf' is in the future)")

    if exp is not None and iat is not None and exp - iat > LONG_LIFETIME_SECONDS:
        days = (exp - iat) / 86400
        warnings.append(f"very long lifetime: {days:.0f} days between 'iat' and 'exp'")

    for key in payload:
        if key.lower() in SENSITIVE_KEYS:
            warnings.append(
                f"payload contains '{key}' — JWT payloads are readable by anyone, "
                "never store secrets in them")

    return {
        "expired": expired,
        "not_yet_valid": not_yet_valid,
        "seconds_until_expiry": None if exp is None else exp - now,
        "warnings": warnings,
    }


def _format_time(ts):
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return f"timestamp {ts}"


def _human_duration(seconds):
    seconds = abs(int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60}s"
    if seconds < 86400:
        return f"{seconds // 3600}h {(seconds % 3600) // 60}m"
    return f"{seconds // 86400}d {(seconds % 86400) // 3600}h"


LABELS = {
    "en": {
        "header": "Header", "payload": "Payload (claims)",
        "signature": "Signature", "status": "Status", "warnings": "Warnings",
        "expired": "EXPIRED", "valid_now": "not expired (signature NOT verified)",
        "no_expiry": "no expiry claim", "not_yet": "NOT YET VALID",
        "expires_in": "expires in", "expired_ago": "expired",
        "ago": "ago", "chars": "chars", "fingerprint": "fingerprint",
        "empty": "empty", "none": "none",
    },
    "ar": {
        "header": "الترويسة (Header)", "payload": "المحتوى (Claims)",
        "signature": "التوقيع (Signature)", "status": "الحالة",
        "warnings": "تحذيرات", "expired": "منتهي الصلاحية",
        "valid_now": "مش منتهي (والتوقيع غير مُتحقق منه)",
        "no_expiry": "مفيش وقت انتهاء", "not_yet": "لسه مش صالح",
        "expires_in": "ينتهي بعد", "expired_ago": "انتهى من",
        "ago": "", "chars": "حرف", "fingerprint": "بصمة",
        "empty": "فاضي", "none": "مفيش",
    },
}


def render(decoded, report, lang="en"):
    labels = LABELS[lang]
    lines = [f"== {labels['header']} =="]
    for key, value in decoded["header"].items():
        lines.append(f"  {key}: {json.dumps(value, ensure_ascii=False)}")
    lines.append(f"== {labels['payload']} ==")
    for key, value in decoded["payload"].items():
        meaning = CLAIM_MEANINGS.get(key)
        note = ""
        if meaning:
            note = f"  # {meaning[0] if lang == 'en' else meaning[1]}"
        ts = _as_timestamp(value) if key in TIME_CLAIMS else None
        shown = _format_time(ts) if ts is not None else json.dumps(
            value, ensure_ascii=False)
        lines.append(f"  {key}: {shown}{note}")

    if decoded["signature_length"]:
        sig = (f"{decoded['signature_length']} {labels['chars']}, "
               f"{labels['fingerprint']} {decoded['signature_fingerprint']}")
    else:
        sig = labels["empty"]
    lines.append(f"== {labels['signature']} ==\n  {sig}")

    if report["not_yet_valid"]:
        status = labels["not_yet"]
    elif report["expired"] is None:
        status = labels["no_expiry"]
    elif report["expired"]:
        status = (f"{labels['expired']} ({labels['expired_ago']} "
                  f"{_human_duration(report['seconds_until_expiry'])}"
                  f"{' ' + labels['ago'] if labels['ago'] else ''})")
    else:
        status = (f"{labels['valid_now']} — {labels['expires_in']} "
                  f"{_human_duration(report['seconds_until_expiry'])}")
    lines.append(f"== {labels['status']} ==\n  {status}")

    lines.append(f"== {labels['warnings']} ==")
    if report["warnings"]:
        lines.extend(f"  ! {w}" for w in report["warnings"])
    else:
        lines.append(f"  {labels['none']}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Decode a JWT locally — header, claims, expiry and "
                    "warnings. Offline; the signature is never verified.")
    parser.add_argument("token", nargs="?",
                        help="the JWT, or '-' to read it from stdin")
    parser.add_argument("--file", help="read the token from a file")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    parser.add_argument("--lang", choices=("en", "ar"), default="en",
                        help="label language (default: en)")
    parser.add_argument("--at", type=float, metavar="TIMESTAMP",
                        help="judge expiry at this Unix timestamp "
                             "instead of now (useful for tests/logs)")
    args = parser.parse_args(argv)

    if args.file:
        with open(args.file, encoding="utf-8") as handle:
            token = handle.read()
    elif args.token == "-" or args.token is None:
        if sys.stdin.isatty():
            parser.error("give a token, --file, or pipe one via stdin")
        token = sys.stdin.read()
    else:
        token = args.token

    try:
        decoded = decode_jwt(token)
    except JWTError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = analyze(decoded, now=args.at)
    if args.json:
        print(json.dumps({**decoded, **report}, ensure_ascii=False, indent=2))
    else:
        print(render(decoded, report, lang=args.lang))

    if report["expired"] or report["not_yet_valid"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
