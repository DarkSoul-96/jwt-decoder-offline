import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from jwt_decoder import JWTError, analyze, decode_jwt, main, render


def make_token(header, payload, signature="fakesignature"):
    def enc(obj):
        raw = json.dumps(obj).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return f"{enc(header)}.{enc(payload)}.{signature}"


NOW = 1_800_000_000  # fixed point in time for deterministic tests


class DecodeTests(unittest.TestCase):
    def test_decodes_header_and_payload(self):
        token = make_token({"alg": "RS256", "typ": "JWT"},
                           {"sub": "123", "name": "Mohamed"})
        decoded = decode_jwt(token)
        self.assertEqual(decoded["header"]["alg"], "RS256")
        self.assertEqual(decoded["payload"]["name"], "Mohamed")

    def test_signature_is_masked_not_returned(self):
        token = make_token({"alg": "RS256"}, {"sub": "1"},
                           signature="supersecretsignaturevalue")
        decoded = decode_jwt(token)
        self.assertNotIn("supersecretsignaturevalue", json.dumps(decoded))
        self.assertEqual(decoded["signature_length"], 25)
        self.assertEqual(len(decoded["signature_fingerprint"]), 8)

    def test_bearer_prefix_is_tolerated(self):
        token = make_token({"alg": "RS256"}, {"sub": "1"})
        decoded = decode_jwt(f"Bearer {token}")
        self.assertEqual(decoded["payload"]["sub"], "1")

    def test_wrong_part_count_rejected(self):
        with self.assertRaises(JWTError):
            decode_jwt("only.two")

    def test_non_json_payload_rejected(self):
        bad = base64.urlsafe_b64encode(b"not json").rstrip(b"=").decode()
        good = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
        with self.assertRaises(JWTError):
            decode_jwt(f"{good}.{bad}.sig")

    def test_non_object_payload_rejected(self):
        token = make_token({"alg": "RS256"}, ["not", "an", "object"])
        with self.assertRaises(JWTError):
            decode_jwt(token)

    def test_unicode_payload(self):
        token = make_token({"alg": "RS256"}, {"name": "محمد"})
        self.assertEqual(decode_jwt(token)["payload"]["name"], "محمد")


class AnalyzeTests(unittest.TestCase):
    def analyze_token(self, header, payload, signature="sig"):
        return analyze(decode_jwt(make_token(header, payload, signature)),
                       now=NOW)

    def test_expired_token(self):
        report = self.analyze_token({"alg": "RS256"}, {"exp": NOW - 60})
        self.assertTrue(report["expired"])
        self.assertEqual(report["seconds_until_expiry"], -60)

    def test_valid_token(self):
        report = self.analyze_token({"alg": "RS256"}, {"exp": NOW + 3600})
        self.assertFalse(report["expired"])
        self.assertEqual(report["warnings"], [])

    def test_missing_exp_warns(self):
        report = self.analyze_token({"alg": "RS256"}, {"sub": "1"})
        self.assertIsNone(report["expired"])
        self.assertTrue(any("never expires" in w for w in report["warnings"]))

    def test_alg_none_warns_unsigned(self):
        report = self.analyze_token({"alg": "none"}, {"exp": NOW + 60},
                                    signature="")
        self.assertTrue(any("UNSIGNED" in w for w in report["warnings"]))

    def test_hs256_shared_secret_warns(self):
        report = self.analyze_token({"alg": "HS256"}, {"exp": NOW + 60})
        self.assertTrue(any("shared secret" in w for w in report["warnings"]))

    def test_not_yet_valid(self):
        report = self.analyze_token(
            {"alg": "RS256"}, {"exp": NOW + 7200, "nbf": NOW + 3600})
        self.assertTrue(report["not_yet_valid"])

    def test_long_lifetime_warns(self):
        report = self.analyze_token(
            {"alg": "RS256"}, {"iat": NOW, "exp": NOW + 90 * 86400})
        self.assertTrue(any("long lifetime" in w for w in report["warnings"]))

    def test_sensitive_key_in_payload_warns(self):
        report = self.analyze_token(
            {"alg": "RS256"}, {"exp": NOW + 60, "password": "hunter2"})
        self.assertTrue(any("password" in w for w in report["warnings"]))

    def test_empty_signature_with_alg_warns(self):
        report = self.analyze_token({"alg": "RS256"}, {"exp": NOW + 60},
                                    signature="")
        self.assertTrue(any("empty" in w for w in report["warnings"]))


class CliTests(unittest.TestCase):
    def test_exit_code_zero_for_valid(self):
        token = make_token({"alg": "RS256"}, {"exp": NOW + 3600})
        self.assertEqual(main(["--at", str(NOW), token]), 0)

    def test_exit_code_one_for_expired(self):
        token = make_token({"alg": "RS256"}, {"exp": NOW - 3600})
        self.assertEqual(main(["--at", str(NOW), token]), 1)

    def test_exit_code_two_for_malformed(self):
        self.assertEqual(main(["not-a-jwt"]), 2)

    def test_render_arabic_labels(self):
        decoded = decode_jwt(make_token({"alg": "RS256"}, {"exp": NOW + 60}))
        text = render(decoded, analyze(decoded, now=NOW), lang="ar")
        self.assertIn("الحالة", text)


if __name__ == "__main__":
    unittest.main()
