"""CODEF card approval lookups without an application attached.

Korean card issuers expose approval history through CODEF (codef.io). This
package wraps the parts that are painful to get right: direct issuer login,
RSA-encrypted card passwords, the fixed approval endpoint, two-way
authentication, and a failure classification that never echoes what the issuer
sent back.

    >>> from codef_client import build_approval_payload
    >>> payload = build_approval_payload(  # doctest: +SKIP
    ...     "samsung", login_id, password, "20260101", "20260107",
    ...     public_key=public_key,
    ... )

Failures raise :class:`CodefError`; check ``error.code`` against
:class:`ErrorCode` and render ``error.message(language)`` for text.
"""

from . import messages
from .card import (
    APPROVAL_PATH,
    CARD_ISSUERS,
    CHALLENGE_FIELDS,
    DEFAULT_MAX_PERIOD_DAYS,
    MAX_CHALLENGES,
    ApprovalSummary,
    CardApprovalClient,
    Issuer,
    build_approval_payload,
    classify_response,
    encrypt_password,
    issuer_for,
    mentioned_parameters,
    normalize_name,
    post_approval,
    post_request,
    query_approvals,
    registration_hint,
    summarize_approvals,
    two_way_challenge,
    validate_period,
)
from .connection import (
    API_HOSTS,
    DEMO_HOST,
    PRODUCTION_HOST,
    TOKEN_URL,
    NoRedirect,
    api_host,
    issue_token,
    validate_credential,
    validate_public_key,
)
from .errors import CodefError, ErrorCode, ProviderHint, Topic

__version__ = "0.1.1"

__all__ = [
    "APPROVAL_PATH",
    "API_HOSTS",
    "CARD_ISSUERS",
    "CHALLENGE_FIELDS",
    "DEFAULT_MAX_PERIOD_DAYS",
    "DEMO_HOST",
    "MAX_CHALLENGES",
    "PRODUCTION_HOST",
    "TOKEN_URL",
    "ApprovalSummary",
    "CardApprovalClient",
    "CodefError",
    "ErrorCode",
    "Issuer",
    "NoRedirect",
    "ProviderHint",
    "Topic",
    "api_host",
    "build_approval_payload",
    "classify_response",
    "encrypt_password",
    "issue_token",
    "issuer_for",
    "mentioned_parameters",
    "messages",
    "normalize_name",
    "post_approval",
    "post_request",
    "query_approvals",
    "registration_hint",
    "summarize_approvals",
    "two_way_challenge",
    "validate_credential",
    "validate_period",
    "validate_public_key",
]
