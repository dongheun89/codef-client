"""CODEF transport: endpoints, credential checks and OAuth token issuance.

Only two fixed HTTPS hosts are addressable, so a configuration mistake cannot
send credentials or tokens anywhere else, and redirects are refused so the
``Authorization`` header never follows a ``Location``. Tokens are returned to
the caller for in-memory use; nothing is written to disk.
"""

from __future__ import annotations

import base64
import http.client
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .errors import CodefError, ErrorCode

DEMO_HOST = "https://development.codef.io"
PRODUCTION_HOST = "https://api.codef.io"
API_HOSTS = {"demo": DEMO_HOST, "production": PRODUCTION_HOST}
TOKEN_URL = "https://oauth.codef.io/oauth/token"

RESPONSE_LIMIT = 32768
DEFAULT_TIMEOUT = 10.0

CREDENTIAL_FIELDS = ("client_id", "client_secret")


def api_host(environment: str = "demo") -> str:
    """The API host for ``environment`` (``"demo"`` or ``"production"``).

    An unknown value raises :class:`ValueError` before any request is made,
    rather than being passed through.
    """
    if environment not in API_HOSTS:
        choices = ", ".join(sorted(API_HOSTS))
        raise ValueError(f"environment must be one of {choices}, not {environment!r}")
    return API_HOSTS[environment]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so credentials and tokens only ever reach the fixed host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def build_opener() -> urllib.request.OpenerDirector:
    """An opener with a default TLS context and redirects disabled."""
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), NoRedirect()
    )


def validate_credential(field: str, value: object) -> str:
    """Validate one CODEF credential, naming the field but never echoing its value."""
    if field not in CREDENTIAL_FIELDS:
        raise ValueError(f"unknown credential field {field!r}")
    if not isinstance(value, str) or not value.strip():
        raise CodefError(ErrorCode.CREDENTIAL_EMPTY, params={"field": field})
    value = value.strip()
    if (
        len(value) > 512
        or not value.isascii()
        or not value.isprintable()
        or any(character.isspace() for character in value)
        or (field == "client_id" and ":" in value)
    ):
        raise CodefError(ErrorCode.CREDENTIAL_INVALID, params={"field": field})
    return value


def validate_public_key(public: object) -> str:
    """Return the given RSA public key (PEM or base64 DER) after checking it parses.

    The issuer's key is only validated, never generated: the caller must pass
    the key CODEF supplies for the application.
    """
    if not isinstance(public, str) or not 1 <= len(public.strip()) <= 16384:
        raise CodefError(ErrorCode.INVALID_PUBLIC_KEY)
    public = public.strip()
    try:
        if public.startswith(
            ("-----BEGIN PUBLIC KEY-----", "-----BEGIN RSA PUBLIC KEY-----")
        ):
            key = serialization.load_pem_public_key(public.encode("ascii"))
        else:
            key = serialization.load_der_public_key(
                base64.b64decode("".join(public.split()), validate=True)
            )
        if not isinstance(key, rsa.RSAPublicKey) or not 512 <= key.key_size <= 8192:
            raise ValueError()
    except (ValueError, TypeError, UnicodeError, UnsupportedAlgorithm):
        raise CodefError(ErrorCode.INVALID_PUBLIC_KEY) from None
    return public


def issue_token(
    client_id: str,
    client_secret: str,
    *,
    environment: str = "demo",
    timeout: float = DEFAULT_TIMEOUT,
    opener: urllib.request.OpenerDirector | None = None,
) -> str:
    """Exchange a CODEF client ID and secret for an access token.

    The token is returned for in-memory use. Incorrect credentials raise
    :class:`~codef_client.CodefError` with
    :attr:`~codef_client.CodefError.code` set to ``invalid_credentials``.
    """
    client_id = validate_credential("client_id", client_id)
    client_secret = validate_credential("client_secret", client_secret)
    api_host(environment)
    authorization = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode(
        "ascii"
    )
    body = urllib.parse.urlencode(
        {"grant_type": "client_credentials", "scope": "read"}
    ).encode()
    request = urllib.request.Request(
        TOKEN_URL,
        data=body,
        method="POST",
        headers={
            "Authorization": "Basic " + authorization,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
    )
    opener = opener or build_opener()
    try:
        with opener.open(request, timeout=timeout) as response:
            if response.status != 200:
                raise CodefError(ErrorCode.HTTP_ERROR)
            content = response.read(RESPONSE_LIMIT + 1)
        if len(content) > RESPONSE_LIMIT:
            raise ValueError()
        value = json.loads(content)
        token = value.get("access_token") if isinstance(value, dict) else None
        if (
            not isinstance(token, str)
            or not 1 <= len(token) <= 8192
            or not token.isascii()
            or not token.isprintable()
            or any(character.isspace() for character in token)
        ):
            raise ValueError()
        token_type = value.get("token_type", "Bearer")
        if not isinstance(token_type, str) or token_type.lower() != "bearer":
            raise ValueError()
        return token
    except urllib.error.HTTPError as error:
        status = error.code
        error.close()
        if status in (400, 401, 403):
            raise CodefError(ErrorCode.INVALID_CREDENTIALS) from None
        if status == 429:
            raise CodefError(ErrorCode.HTTP_RATE_LIMITED) from None
        raise CodefError(ErrorCode.HTTP_ERROR) from None
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException):
        raise CodefError(ErrorCode.NETWORK_ERROR) from None
    except (ValueError, TypeError, UnicodeError):
        raise CodefError(ErrorCode.INVALID_RESPONSE) from None
