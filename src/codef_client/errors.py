"""Structured errors for :mod:`codef_client`.

The library raises :class:`CodefError` with a stable :attr:`~CodefError.code`
and, when the card issuer or CODEF replied with a failure, the provider's own
code in :attr:`~CodefError.provider_code`. No sentence is built inside the
request logic: the text is rendered from :mod:`codef_client.messages` when it is
needed, in the caller's language.

Provider messages are never included. They can contain the cardholder's name,
ID or phone number, so only a :class:`ProviderHint` (a fixed classification)
travels with the error.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from . import messages


class ErrorCode:
    """Codes raised by this library (as opposed to CODEF's ``CF-xxxxx`` codes)."""

    INVALID_PASSWORD_OR_KEY = "invalid_password_or_key"
    INVALID_PERIOD = "invalid_period"
    INVALID_PUBLIC_KEY = "invalid_public_key"
    CREDENTIAL_EMPTY = "credential_empty"
    CREDENTIAL_INVALID = "credential_invalid"
    INVALID_CREDENTIALS = "invalid_credentials"
    NAME_NOT_TEXT = "name_not_text"
    NAME_EMPTY = "name_empty"
    NAME_INVALID = "name_invalid"
    UNSUPPORTED_ISSUER = "unsupported_issuer"
    INVALID_LOGIN_ID = "invalid_login_id"
    INVALID_CARD_NUMBER = "invalid_card_number"
    INVALID_CARD_PIN = "invalid_card_pin"
    UNEXPECTED_CARD_CREDENTIALS = "unexpected_card_credentials"
    INVALID_IDENTITY = "invalid_identity"
    INVALID_PHONE = "invalid_phone"
    INVALID_TELECOM = "invalid_telecom"
    UNEXPECTED_PERSONAL_FIELDS = "unexpected_personal_fields"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    HTTP_UNAUTHORIZED = "http_unauthorized"
    HTTP_RATE_LIMITED = "http_rate_limited"
    HTTP_ERROR = "http_error"
    NETWORK_ERROR = "network_error"
    INVALID_RESPONSE = "invalid_response"
    INVALID_APPROVAL_LIST = "invalid_approval_list"
    CHALLENGE_INFO_INVALID = "challenge_info_invalid"
    CHALLENGE_FLAG_MISSING = "challenge_flag_missing"
    CHALLENGE_FIELDS_MISSING = "challenge_fields_missing"
    CHALLENGE_INFO_CONFLICT = "challenge_info_conflict"
    CHALLENGE_METHOD_CONFLICT = "challenge_method_conflict"
    CHALLENGE_LIMIT = "challenge_limit"
    CHALLENGE_UNSUPPORTED_METHOD = "challenge_unsupported_method"
    CHALLENGE_SESSION_INVALID = "challenge_session_invalid"
    CHALLENGE_ANSWER_INVALID = "challenge_answer_invalid"
    REGISTRATION_FAILED = "registration_failed"
    PROVIDER_ERROR = "provider_error"


class Topic:
    """Fixed topics a provider message can be classified into.

    Classification is a keyword reading of the issuer's own wording. It narrows
    down what to check; it never asserts the cause.
    """

    CAPTCHA = "topic.captcha"
    PASSWORD_CHANGE = "topic.password_change"
    EXTRA_AUTHENTICATION = "topic.extra_authentication"
    ACCESS_RESTRICTED = "topic.access_restricted"
    LOGIN_CREDENTIALS = "topic.login_credentials"
    MAINTENANCE = "topic.maintenance"
    ENTITLEMENT = "topic.entitlement"


@dataclass(frozen=True)
class ProviderHint:
    """What a provider response safely tells the caller.

    ``official`` holds CODEF codes whose official meaning is documented,
    ``topics`` the classified topics (keys of :class:`Topic`), and
    ``parameters`` the documented parameter names the response complained about
    (``None`` when the code does not ask for parameters, an empty tuple when it
    does but none were recognized), and ``detail_code`` the issuer-level code of
    a nested failure. No value from the response is kept.
    """

    official: tuple[str, ...] = ()
    topics: tuple[str, ...] = ()
    parameters: tuple[str, ...] | None = None
    detail_code: str | None = None

    def __bool__(self) -> bool:
        return bool(self.official or self.topics or self.parameters or self.detail_code)

    def describe(self, language: str | None = None) -> str:
        """Render this hint in ``language`` (defaults to the current language)."""
        parts = []
        if self.detail_code:
            parts.append(
                messages.message_for(
                    "hint.detail_code", language, detail_code=self.detail_code
                )
            )
        parts.extend(
            messages.message_for(f"official.{code}", language) for code in self.official
        )
        if self.topics:
            topics = " / ".join(
                messages.message_for(topic, language) for topic in self.topics
            )
            parts.append(messages.message_for("hint.topics", language, topics=topics))
        else:
            parts.append(messages.message_for("hint.topics_unknown", language))
        if self.parameters is not None:
            if self.parameters:
                parts.append(
                    messages.message_for(
                        "hint.parameters",
                        language,
                        parameters=", ".join(self.parameters),
                    )
                )
            else:
                parts.append(messages.message_for("hint.parameters_unknown", language))
        return " ".join(part for part in parts if part)


class CodefError(Exception):
    """A CODEF failure with a stable code and a message rendered on demand.

    :param code: one of :class:`ErrorCode`, or a free-form stable string
    :param params: values for the message template (never secrets)
    :param provider_code: the ``CF-xxxxx`` code the provider returned, if any
    :param hint: the safe classification of the provider response
    """

    def __init__(
        self,
        code: str,
        *,
        params: Mapping[str, object] | None = None,
        provider_code: str | None = None,
        hint: ProviderHint | None = None,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.params = dict(params or {})
        self.provider_code = provider_code
        self.hint = hint

    def message(self, language: str | None = None) -> str:
        """The message in ``language``, including any provider hint."""
        key = self.code
        if self.provider_code and messages.has_key(
            f"provider.{self.provider_code}", language
        ):
            key = f"provider.{self.provider_code}"
        text = messages.message_for(key, language, **self.params)
        if self.provider_code and self.provider_code not in text:
            suffix = messages.message_for(
                "code_suffix", language, provider_code=self.provider_code
            )
            text = f"{text} {suffix}".strip()
        hint = self.hint.describe(language) if self.hint else ""
        return f"{text} {hint}".strip() if hint else text

    def __str__(self) -> str:
        return self.message()
