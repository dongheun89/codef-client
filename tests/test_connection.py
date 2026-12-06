"""Token issuance, endpoint and credential validation for codef_client."""

import base64
import http.client
import io
import json
import unittest
import urllib.error

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from codef_client import (
    API_HOSTS,
    DEMO_HOST,
    PRODUCTION_HOST,
    TOKEN_URL,
    CodefError,
    ErrorCode,
    NoRedirect,
    api_host,
    issue_token,
    validate_credential,
    validate_public_key,
)
from codef_client.connection import RESPONSE_LIMIT

PUBLIC_KEY = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key()
PUBLIC_B64 = base64.b64encode(
    PUBLIC_KEY.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
).decode()


class Response(io.BytesIO):
    status = 200


class Opener:
    """Stand-in for urllib's opener that records the request it received."""

    def __init__(self, result=None):
        self.result = result
        self.calls = []

    def open(self, request, timeout=None):
        self.calls.append((request, timeout))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    @property
    def request(self):
        return self.calls[-1][0]


def token_response(**fields):
    return Response(
        json.dumps(dict(access_token="fixture-access-token", **fields)).encode()
    )


class EnvironmentTests(unittest.TestCase):
    def test_only_two_fixed_https_hosts_are_addressable(self):
        self.assertEqual(api_host(), DEMO_HOST)
        self.assertEqual(api_host("demo"), "https://development.codef.io")
        self.assertEqual(api_host("production"), "https://api.codef.io")
        self.assertEqual(API_HOSTS, {"demo": DEMO_HOST, "production": PRODUCTION_HOST})
        for bad in ("https://evil.example", "prod", "sandbox", ""):
            with self.assertRaises(ValueError):
                api_host(bad)

    def test_redirects_are_refused(self):
        self.assertIsNone(
            NoRedirect().redirect_request(None, None, 302, "", {}, "https://x.invalid")
        )


class TokenTests(unittest.TestCase):
    def test_fixed_host_basic_auth_and_token_is_returned_for_memory_use(self):
        opener = Opener(token_response(token_type="Bearer"))
        token = issue_token("fixture-id", "fixture-secret", opener=opener, timeout=10)
        self.assertEqual(token, "fixture-access-token")
        request = opener.request
        self.assertEqual(request.full_url, TOKEN_URL)
        self.assertTrue(TOKEN_URL.startswith("https://"))
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(
            request.get_header("Authorization"),
            "Basic " + base64.b64encode(b"fixture-id:fixture-secret").decode(),
        )
        self.assertEqual(request.data, b"grant_type=client_credentials&scope=read")
        self.assertEqual(opener.calls[0][1], 10)

    def test_credentials_are_validated_before_any_request(self):
        opener = Opener(token_response())
        for client_id, client_secret, code in (
            ("", "fixture-secret", ErrorCode.CREDENTIAL_EMPTY),
            (" ", "fixture-secret", ErrorCode.CREDENTIAL_EMPTY),
            ("fixture:id", "fixture-secret", ErrorCode.CREDENTIAL_INVALID),
            ("fixture-id", "value\nheader", ErrorCode.CREDENTIAL_INVALID),
            ("fixture-id", "PRIVATE SPACE", ErrorCode.CREDENTIAL_INVALID),
            ("fixture-id", "\ud55c\uae00", ErrorCode.CREDENTIAL_INVALID),
        ):
            with self.assertRaises(CodefError) as error:
                issue_token(client_id, client_secret, opener=opener)
            self.assertEqual(error.exception.code, code)
            self.assertNotIn("fixture-secret", str(error.exception))
            self.assertNotIn("PRIVATE", str(error.exception))
        self.assertEqual(opener.calls, [])

    def test_provider_errors_bad_json_and_unbounded_responses_are_not_echoed(self):
        cases = [
            (
                urllib.error.HTTPError(
                    TOKEN_URL,
                    401,
                    "PRIVATE_PROVIDER_MESSAGE",
                    {},
                    io.BytesIO(b"PRIVATE_BODY"),
                ),
                ErrorCode.INVALID_CREDENTIALS,
            ),
            (
                urllib.error.HTTPError(
                    TOKEN_URL, 429, "PRIVATE", {}, io.BytesIO(b"PRIVATE")
                ),
                ErrorCode.HTTP_RATE_LIMITED,
            ),
            (
                urllib.error.HTTPError(
                    TOKEN_URL, 500, "PRIVATE", {}, io.BytesIO(b"PRIVATE")
                ),
                ErrorCode.HTTP_ERROR,
            ),
            (urllib.error.URLError("PRIVATE_TLS_MESSAGE"), ErrorCode.NETWORK_ERROR),
            (
                http.client.IncompleteRead(b"PRIVATE_BODY", 1),
                ErrorCode.NETWORK_ERROR,
            ),
            (Response(b'{"error":"PRIVATE_BODY"}'), ErrorCode.INVALID_RESPONSE),
            (Response(b"PRIVATE_NON_JSON"), ErrorCode.INVALID_RESPONSE),
            (Response(b"x" * (RESPONSE_LIMIT + 1)), ErrorCode.INVALID_RESPONSE),
            (Response(b'{"access_token":"a b"}'), ErrorCode.INVALID_RESPONSE),
            (
                Response(b'{"access_token":"token","token_type":"Other"}'),
                ErrorCode.INVALID_RESPONSE,
            ),
            (Response(b'["PRIVATE"]'), ErrorCode.INVALID_RESPONSE),
        ]
        for item, code in cases:
            with self.assertRaises(CodefError) as error:
                issue_token("fixture-id", "fixture-secret", opener=Opener(item))
            self.assertEqual(error.exception.code, code)
            self.assertNotIn("PRIVATE", str(error.exception))


class CredentialTests(unittest.TestCase):
    def test_field_names_are_reported_but_values_are_not(self):
        self.assertEqual(
            validate_credential("client_id", "  fixture-id  "), "fixture-id"
        )
        for field in ("client_id", "client_secret"):
            with self.assertRaises(CodefError) as error:
                validate_credential(field, "PRIVATE_VALUE WITH SPACE")
            self.assertIn(field, str(error.exception))
            self.assertNotIn("PRIVATE", str(error.exception))
        with self.assertRaises(ValueError):
            validate_credential("password", "fixture")

    def test_public_key_accepts_der_and_pem_variants(self):
        number = (PUBLIC_KEY.public_numbers().n >> 512) | 1
        short_key = rsa.RSAPublicNumbers(65537, number).public_key()
        self.assertEqual(short_key.key_size, 512)
        for key in (short_key, PUBLIC_KEY):
            der = base64.b64encode(
                key.public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            ).decode()
            pem = key.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.PKCS1
            ).decode()
            for value in (der, pem):
                self.assertEqual(validate_public_key(value), value.strip())
                self.assertEqual(validate_public_key(" " + value + "\n"), value.strip())

    def test_public_key_rejects_anything_that_is_not_an_rsa_key(self):
        pem_ed25519 = (
            "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n"
            "-----END PUBLIC KEY-----"
        )
        for value in ("", "   ", "bad", "PRIVATE", pem_ed25519, None, 42, "x" * 20000):
            with self.assertRaises(CodefError) as error:
                validate_public_key(value)
            self.assertEqual(error.exception.code, ErrorCode.INVALID_PUBLIC_KEY)
            self.assertNotIn("PRIVATE", str(error.exception))
            self.assertNotIn("x" * 100, str(error.exception))
