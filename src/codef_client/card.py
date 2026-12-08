"""Card approval lookups through the CODEF card API.

What this module keeps from the original application code is the part that was
learned against real issuer behaviour: the six issuer organization codes, the
per-issuer login fields, the RSA password encryption, the fixed approval
endpoint, the bounded two-way authentication loop (SMS / PIN), and the refusal
to echo anything the issuer sends back.

What it drops is anything specific to one app: there is no Flask, no database,
no scheduler, no file configuration, and no wording inside the logic. Failures
are raised as :class:`~codef_client.CodefError` with a stable code; the text
comes from :mod:`codef_client.messages`.
"""

from __future__ import annotations

import base64
import http.client
import json
import re
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

from . import messages
from .connection import api_host, build_opener, validate_public_key
from .errors import CodefError, ErrorCode, ProviderHint, Topic

APPROVAL_PATH = "/v1/kr/card/p/account/approval-list"
OPERATION_PATHS = {
    "approval": APPROVAL_PATH,
    "register": "/v1/account/create",
    "bank_transactions": "/v1/kr/bank/p/account/transaction-list",
}
BODY_LIMIT = 4 * 1024 * 1024
REQUEST_TIMEOUT = 300.0
MAX_CHALLENGES = 3
DEFAULT_MAX_PERIOD_DAYS = 7
CHALLENGE_FIELDS = ("jobIndex", "threadIndex", "jti", "twoWayTimestamp")
CHALLENGE_METHODS = ("simpleAuth", "smsAuthNo", "emailAuthNo")
CHALLENGE_ANSWERS = {"smsAuthNo": r"[0-9]{1,32}", "simpleAuth": r"[A-Za-z0-9]{1,32}"}
DEFAULT_ANSWER_PATTERN = r"[A-Za-z0-9]{1,32}"


@dataclass(frozen=True)
class Issuer:
    """One supported card issuer: the CODEF organization code and its name."""

    key: str
    organization: str
    name: str


CARD_ISSUERS = {
    issuer.key: issuer
    for issuer in (
        Issuer("samsung", "0303", "삼성카드"),
        Issuer("hyundai", "0302", "현대카드"),
        Issuer("kb", "0301", "KB국민카드"),
        Issuer("shinhan", "0306", "신한카드"),
        Issuer("lotte", "0311", "롯데카드"),
        Issuer("woori", "0309", "우리카드"),
    )
}
HYUNDAI = "hyundai"
LOTTE = "lotte"
LOTTE_ORGANIZATION = CARD_ISSUERS[LOTTE].organization

# CODEF codes whose official meaning the published error table documents.
OFFICIAL_CODES = ("CF-12800", "CF-12831")

# Keyword topics read out of an issuer's own wording. Classification narrows
# down what to check; it never asserts the cause.
TOPIC_KEYWORDS = (
    (Topic.CAPTCHA, ("보안문자", "자동입력방지", "캡차", "captcha")),
    (Topic.PASSWORD_CHANGE, ("비밀번호변경", "비밀번호재설정", "비밀번호만료")),
    (
        Topic.EXTRA_AUTHENTICATION,
        (
            "추가인증",
            "본인인증",
            "본인확인",
            "휴대폰인증",
            "sms인증",
            "ars인증",
            "기기인증",
        ),
    ),
    (
        Topic.ACCESS_RESTRICTED,
        (
            "로그인제한",
            "접속제한",
            "이용제한",
            "계정잠금",
            "계정잠김",
            "아이디잠금",
            "차단",
        ),
    ),
    (
        Topic.LOGIN_CREDENTIALS,
        (
            "아이디또는비밀번호",
            "아이디/비밀번호",
            "아이디와비밀번호",
            "로그인정보",
            "계정정보",
        ),
    ),
    (Topic.MAINTENANCE, ("서비스점검", "시스템점검", "일시적", "잠시후", "서비스장애")),
    (Topic.ENTITLEMENT, ("이용권한", "상품권한", "미계약", "상품신청")),
)

# Parameter names it is safe to name back to the caller. Values and the
# provider's free text are never passed on.
ALLOWED_PARAMETERS = (
    "loginType",
    "id",
    "password",
    "connectedId",
    "birthDate",
    "userName",
    "identity",
    "phoneNo",
    "telecom",
    "commSession",
    "loginCardNo",
    "cardNo",
    "cardPassword",
    "certType",
    "certFile",
    "keyFile",
    "certPassword",
    "account",
    "accountPassword",
    "withdrawAccountNo",
    "withdrawAccountPassword",
    "derFile",
    "reqTimeOut",
)
PARAMETER_CODES = ("CF-12401", "CF-12411")
_MISSING_PARAMETER_CODE = "CF-12401"


@dataclass(frozen=True)
class ApprovalSummary:
    """Counts from an approval-list response. No merchant, card or amount is kept."""

    total: int = 0
    approval: int = 0
    cancel: int = 0
    partial: int = 0
    declined: int = 0
    invalid: int = 0

    def as_dict(self) -> dict[str, int]:
        """The counts as a plain dict, in the original application's shape."""
        return {
            "total": self.total,
            "approval": self.approval,
            "cancel": self.cancel,
            "partial": self.partial,
            "declined": self.declined,
            "invalid": self.invalid,
        }


def issuer_for(name: str) -> Issuer:
    """Look up a supported issuer by key (``"samsung"``, ``"hyundai"``, ...)."""
    if name not in CARD_ISSUERS:
        raise CodefError(
            ErrorCode.UNSUPPORTED_ISSUER, params={"issuers": ", ".join(CARD_ISSUERS)}
        )
    return CARD_ISSUERS[name]


def encrypt_password(public: str, password: str) -> str:
    """Encrypt a card password with the RSA public key CODEF supplies.

    CODEF expects PKCS#1 v1.5, base64 encoded. A password that does not fit, or
    a key that cannot be used, fails here without echoing either value.
    """
    public = validate_public_key(public)
    # Any: a non-RSA key is rejected below through AttributeError, not by type.
    key: Any
    if public.startswith("-----BEGIN"):
        key = serialization.load_pem_public_key(public.encode("ascii"))
    else:
        key = serialization.load_der_public_key(
            base64.b64decode("".join(public.split()))
        )
    try:
        value = password.encode("utf-8")
        if not value or len(value) > key.key_size // 8 - 11:
            raise ValueError()
        return base64.b64encode(key.encrypt(value, padding.PKCS1v15())).decode("ascii")
    except (ValueError, TypeError, AttributeError, UnicodeError):
        raise CodefError(ErrorCode.INVALID_PASSWORD_OR_KEY) from None


def validate_period(
    start: str, end: str, max_days: int | None = DEFAULT_MAX_PERIOD_DAYS
) -> None:
    """Check a ``YYYYMMDD`` period. CODEF's demo product allows at most 7 days."""
    if max_days is not None and (not isinstance(max_days, int) or max_days < 1):
        raise ValueError("max_days must be a positive integer or None")
    try:
        if not all(
            isinstance(value, str) and re.fullmatch(r"[0-9]{8}", value)
            for value in (start, end)
        ):
            raise ValueError()
        first = datetime.strptime(start, "%Y%m%d").date()
        last = datetime.strptime(end, "%Y%m%d").date()
        days = (last - first).days
        if days < 0 or (max_days is not None and days > max_days - 1):
            raise ValueError()
    except (ValueError, TypeError):
        raise CodefError(
            ErrorCode.INVALID_PERIOD, params={"max_days": max_days}
        ) from None


def normalize_name(value: object) -> str:
    """Clean a pasted cardholder name without changing what the name is.

    Only surrounding whitespace, BOM and zero-width spaces are removed, and
    Hangul is normalized to NFC. Inner order and spacing stay as given. Error
    messages never repeat the input.
    """
    if not isinstance(value, str):
        raise CodefError(ErrorCode.NAME_NOT_TEXT)
    value = re.sub(r"^[\s\ufeff\u200b]+|[\s\ufeff\u200b]+$", "", value)
    value = unicodedata.normalize("NFC", value)
    if not value:
        raise CodefError(ErrorCode.NAME_EMPTY)
    if (
        not 1 <= len(value) <= 80
        or not value.isprintable()
        or not any(character.isalpha() for character in value)
    ):
        raise CodefError(ErrorCode.NAME_INVALID)
    return value


def build_approval_payload(
    issuer: str,
    login_id: str,
    password: str,
    start: str,
    end: str,
    *,
    public_key: str,
    card_number: str = "",
    card_pin: str = "",
    user_name: str = "",
    identity: str = "",
    phone_no: str = "",
    telecom: str = "",
    max_period_days: int | None = DEFAULT_MAX_PERIOD_DAYS,
) -> dict:
    """Build the direct-login payload for an approval-list request.

    Hyundai also needs the full card number and the 4-digit card password, both
    encrypted with the same public key. Lotte also needs the cardholder name,
    ``identity`` (6-digit birth date plus the first digit of the resident
    number, never the whole number), a mobile phone number and a carrier code.
    Any extra field for another issuer is refused instead of being ignored.
    """
    card = issuer_for(issuer)
    validate_period(start, end, max_period_days)
    if (
        not isinstance(login_id, str)
        or not 1 <= len(login_id) <= 256
        or any(
            character.isspace() or not character.isprintable() for character in login_id
        )
    ):
        raise CodefError(ErrorCode.INVALID_LOGIN_ID, params={"issuer": card.name})
    payload = dict(
        organization=card.organization,
        loginType="1",
        id=login_id,
        password=encrypt_password(public_key, password),
        startDate=start,
        endDate=end,
        orderBy="0",
        inquiryType="1",
        memberStoreInfoType="0",
    )
    if issuer == HYUNDAI:
        if not isinstance(card_number, str) or not re.fullmatch(
            r"[0-9]{14,19}", card_number
        ):
            raise CodefError(ErrorCode.INVALID_CARD_NUMBER)
        if not isinstance(card_pin, str) or not re.fullmatch(r"[0-9]{4}", card_pin):
            raise CodefError(ErrorCode.INVALID_CARD_PIN)
        payload["loginCardNo"] = card_number
        # Hyundai can also ask for cardNo during the ownership check.
        payload["cardNo"] = card_number
        payload["cardPassword"] = encrypt_password(public_key, card_pin)
    elif card_number or card_pin:
        raise CodefError(ErrorCode.UNEXPECTED_CARD_CREDENTIALS)
    if issuer == LOTTE:
        payload["userName"] = normalize_name(user_name)
        if not isinstance(identity, str) or not re.fullmatch(r"[0-9]{7}", identity):
            raise CodefError(ErrorCode.INVALID_IDENTITY)
        payload["identity"] = identity
        if not isinstance(phone_no, str):
            raise CodefError(ErrorCode.INVALID_PHONE)
        phone_no = phone_no.replace("-", "").replace(" ", "")
        if not re.fullmatch(r"01[016789][0-9]{7,8}", phone_no):
            raise CodefError(ErrorCode.INVALID_PHONE)
        if telecom not in ("0", "1", "2", "3", "4", "5"):
            raise CodefError(ErrorCode.INVALID_TELECOM)
        payload["phoneNo"] = phone_no
        payload["telecom"] = telecom
    elif user_name or identity or phone_no or telecom != "":
        raise CodefError(ErrorCode.UNEXPECTED_PERSONAL_FIELDS)
    return payload


def post_request(
    token: str,
    payload: dict,
    operation: str = "approval",
    *,
    environment: str = "demo",
    timeout: float = REQUEST_TIMEOUT,
    opener: urllib.request.OpenerDirector | None = None,
) -> dict:
    """POST a URL-encoded JSON payload over HTTPS and return the parsed JSON.

    The request goes to one fixed host and one of a fixed set of paths, without
    following redirects and without retrying. Only a dict with a ``result`` dict
    is accepted as a response.
    """
    body = urllib.parse.quote(json.dumps(payload, ensure_ascii=False), safe="").encode(
        "ascii"
    )
    if operation not in OPERATION_PATHS:
        raise CodefError(ErrorCode.UNSUPPORTED_OPERATION)
    request = urllib.request.Request(
        api_host(environment) + OPERATION_PATHS[operation],
        data=body,
        method="POST",
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    opener = opener or build_opener()
    try:
        # A card issuer lookup is slower than an OAuth call; the caller decides
        # whether to wait in a worker thread.
        with opener.open(request, timeout=timeout) as response:
            if response.status != 200:
                raise CodefError(ErrorCode.HTTP_ERROR)
            content = response.read(BODY_LIMIT + 1)
        if len(content) > BODY_LIMIT:
            raise ValueError()
        text = content.decode("utf-8").strip()
        if not text.startswith("{"):
            text = urllib.parse.unquote_plus(text, errors="strict")
        result = json.loads(text)
        if not isinstance(result, dict) or not isinstance(result.get("result"), dict):
            raise ValueError()
        return result
    except urllib.error.HTTPError as error:
        status = error.code
        error.close()
        if status in (401, 403):
            raise CodefError(ErrorCode.HTTP_UNAUTHORIZED) from None
        if status == 429:
            raise CodefError(ErrorCode.HTTP_RATE_LIMITED) from None
        raise CodefError(ErrorCode.HTTP_ERROR) from None
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException):
        raise CodefError(ErrorCode.NETWORK_ERROR) from None
    except (ValueError, TypeError, UnicodeError):
        raise CodefError(ErrorCode.INVALID_RESPONSE) from None


def post_approval(
    token: str,
    payload: dict,
    *,
    environment: str = "demo",
    timeout: float = REQUEST_TIMEOUT,
    opener: urllib.request.OpenerDirector | None = None,
) -> dict:
    """POST to the approval-list endpoint."""
    return post_request(
        token,
        payload,
        "approval",
        environment=environment,
        timeout=timeout,
        opener=opener,
    )


def classify_response(result: dict) -> ProviderHint:
    """Turn a failure result into a fixed classification.

    The issuer's text can contain a name, an ID or a phone number, so it is
    read in memory and only the matched topics (and a documented official code
    meaning) leave this function.
    """
    code = result.get("code")
    known = code if isinstance(code, str) else ""
    official = (known,) if known in OFFICIAL_CODES else ()
    messages_ = [result.get(name) for name in ("message", "extraMessage")]
    text = " ".join(value[:4096] for value in messages_ if isinstance(value, str))
    normalized = "".join(unicodedata.normalize("NFKC", text).lower().split())
    topics = tuple(
        topic
        for topic, words in TOPIC_KEYWORDS
        if any(word in normalized for word in words)
    )
    return ProviderHint(official=official, topics=topics)


def mentioned_parameters(result: dict) -> tuple[str, ...]:
    """The allowlisted parameter names a missing-parameter response mentions."""
    text = " ".join(
        result[key][:4096]
        for key in ("message", "extraMessage")
        if isinstance(result.get(key), str)
    )
    keys = [
        key
        for key in ALLOWED_PARAMETERS
        if re.search(r"(?<![A-Za-z0-9_])" + key + r"(?![A-Za-z0-9_])", text)
    ]
    if result.get("code") == _MISSING_PARAMETER_CODE:
        # Only the documented reqUserPass symbol is translated; unknown values
        # and login attempt counts are never repeated.
        for name in ("userError", "errorUser"):
            value = result.get(name)
            key = "password" if value == "reqUserPass" else value
            if isinstance(key, str) and key in ALLOWED_PARAMETERS and key not in keys:
                keys.append(key)
    return tuple(keys)


def two_way_challenge(
    response: dict, organization: str, *, business_type: str = "CD"
) -> dict | None:
    """Extract a single-issuer two-way authentication challenge, or ``None``.

    Only an explicit challenge counts: the flag must be ``True``, the issuer and
    business type must match, and the four session fields must be present and
    consistent. A missing session is never guessed.
    """
    # Any: the response is untrusted JSON; each shape is checked before use.
    data: Any = response.get("data")
    result = response.get("result") or {}
    code = result.get("code")
    outer: Any = data
    source: Any
    if (code in ("CF-03002", "CF-04034")) and isinstance(data, dict):
        if code == "CF-04034" and organization != LOTTE_ORGANIZATION:
            return None
        source = data
    elif code == "CF-00000" and isinstance(data, dict):
        errors = data.get("errorList")
        if not isinstance(errors, list) or len(errors) != 1 or data.get("successList"):
            return None
        entry = errors[0]
        if (
            not isinstance(entry, dict)
            or entry.get("code") not in ("CF-03002", "CF-04034")
            or entry.get("organization") != organization
        ):
            return None
        if (
            entry.get("businessType", business_type) != business_type
            or entry.get("clientType", "P") != "P"
            or entry.get("countryCode", "KR") != "KR"
        ):
            return None
        code = entry["code"]
        if code == "CF-04034" and organization != LOTTE_ORGANIZATION:
            return None
        source = entry.get("data", entry)
        outer = entry
        if not isinstance(source, dict):
            return None
    else:
        return None
    info = source.get("twoWayInfo", data.get("twoWayInfo", source))
    if not isinstance(info, dict):
        raise CodefError(ErrorCode.CHALLENGE_INFO_INVALID, provider_code=code)
    flag = source.get(
        "continue2Way",
        info.get("continue2Way", outer.get("continue2Way", data.get("continue2Way"))),
    )
    if flag is not True:
        if code == "CF-04034":
            raise CodefError(ErrorCode.CHALLENGE_FLAG_MISSING, provider_code=code)
        return None
    if any(info.get(name) is None for name in CHALLENGE_FIELDS):
        missing = [name for name in CHALLENGE_FIELDS if info.get(name) is None]
        raise CodefError(
            ErrorCode.CHALLENGE_FIELDS_MISSING,
            params={"fields": ", ".join(missing)},
            provider_code=code,
        )
    if any(
        name in container and container[name] != info[name]
        for container in (source, outer, data)
        for name in CHALLENGE_FIELDS
    ):
        raise CodefError(ErrorCode.CHALLENGE_INFO_CONFLICT, provider_code=code)
    methods = [
        container.get("method")
        for container in (source, info, outer, data)
        if container.get("method") not in (None, "")
    ]
    if methods and any(method != methods[0] for method in methods):
        raise CodefError(ErrorCode.CHALLENGE_METHOD_CONFLICT, provider_code=code)
    return {
        "code": code,
        **{name: info[name] for name in CHALLENGE_FIELDS},
        "method": methods[0] if methods else None,
        "commSession": source.get(
            "commSession", outer.get("commSession", data.get("commSession"))
        ),
    }


def registration_hint(response: dict, organization: str) -> ProviderHint | None:
    """Detail for a single-institution ``CF-04000`` registration failure.

    Only a failure list with exactly one entry for this issuer is read; partial
    success or another institution's result is left to the generic message.
    """
    data = response.get("data")
    if organization not in {issuer.organization for issuer in CARD_ISSUERS.values()}:
        return None
    if not isinstance(data, dict):
        return None
    errors = data.get("errorList")
    if not isinstance(errors, list) or len(errors) != 1 or data.get("successList"):
        return None
    entry = errors[0]
    if not isinstance(entry, dict) or any(
        entry.get(key, default) != expected
        for key, default, expected in (
            ("organization", None, organization),
            ("countryCode", "KR", "KR"),
            ("businessType", "CD", "CD"),
            ("clientType", "P", "P"),
        )
    ):
        return None
    code = entry.get("code")
    if (
        not isinstance(code, str)
        or not re.fullmatch(r"CF-[0-9]{5}", code)
        or code == "CF-00000"
    ):
        return None
    detail = (
        ProviderHint(parameters=mentioned_parameters(entry))
        if code in PARAMETER_CODES
        else classify_response(entry)
    )
    return ProviderHint(
        official=detail.official,
        topics=detail.topics,
        parameters=detail.parameters,
        detail_code=code,
    )


def query_approvals(
    token: str,
    payload: dict,
    answer_challenge,
    *,
    sender=None,
    organization: str | None = None,
    environment: str = "demo",
    opener: urllib.request.OpenerDirector | None = None,
) -> list | dict:
    """Run an approval-list request, following only two-way authentication.

    ``answer_challenge`` is called as ``answer_challenge(method)`` and must
    return the code the cardholder received (or ``"1"`` for ``simpleAuth``).
    At most ``MAX_CHALLENGES`` additional authentications are followed; a login
    failure is never retried. Returns the ``data`` of a successful response.
    """
    request = dict(payload)
    if sender is None:

        def sender(token, body):
            return post_approval(token, body, environment=environment, opener=opener)

    organization = cast(str, organization or payload.get("organization"))
    for attempt in range(MAX_CHALLENGES + 1):
        response = sender(token, request)
        code = response["result"].get("code")
        challenge = two_way_challenge(response, organization)
        if code == "CF-00000" and challenge is None:
            return response.get("data")
        if challenge is not None:
            challenge_code = challenge["code"]
            if attempt == MAX_CHALLENGES:
                raise CodefError(
                    ErrorCode.CHALLENGE_LIMIT, provider_code=challenge_code
                )
            method = challenge.get("method")
            # Lotte documents an SMS challenge that arrives without a method,
            # but only once the issuer, code and continue2Way are confirmed here.
            if organization == LOTTE_ORGANIZATION and method in (None, ""):
                method = "smsAuthNo"
            if method not in CHALLENGE_METHODS:
                raise CodefError(
                    ErrorCode.CHALLENGE_UNSUPPORTED_METHOD, provider_code=challenge_code
                )
            session = (
                challenge.get("commSession")
                if organization == LOTTE_ORGANIZATION
                else None
            )
            if session is None and organization == LOTTE_ORGANIZATION:
                session = request.get("commSession")
            if session is not None and (
                not isinstance(session, str) or len(session) > 65536
            ):
                raise CodefError(ErrorCode.CHALLENGE_SESSION_INVALID)
            answer = answer_challenge(method)
            pattern = CHALLENGE_ANSWERS.get(method, DEFAULT_ANSWER_PATTERN)
            if (
                not isinstance(answer, str)
                or not re.fullmatch(pattern, answer)
                or (method == "simpleAuth" and answer != "1")
            ):
                raise CodefError(ErrorCode.CHALLENGE_ANSWER_INVALID)
            request = {
                **payload,
                method: answer,
                "is2Way": True,
                "twoWayInfo": {name: challenge[name] for name in CHALLENGE_FIELDS},
            }
            if session:
                request["commSession"] = session
            continue
        safe_code = (
            code
            if isinstance(code, str) and re.fullmatch(r"CF-[0-9]{5}", code)
            else None
        )
        if code == "CF-04000":
            raise CodefError(
                ErrorCode.REGISTRATION_FAILED,
                provider_code=safe_code,
                hint=registration_hint(response, organization),
            )
        if code in PARAMETER_CODES:
            hint = ProviderHint(parameters=mentioned_parameters(response["result"]))
        elif safe_code is None or not messages.has_key(f"provider.{safe_code}"):
            hint = classify_response(response["result"])
        else:
            # The catalog already explains this code.
            hint = None
        raise CodefError(ErrorCode.PROVIDER_ERROR, provider_code=safe_code, hint=hint)
    raise CodefError(ErrorCode.CHALLENGE_LIMIT)


def summarize_approvals(data) -> ApprovalSummary:
    """Count an approval-list response by status without keeping any row.

    A zero count is a valid result; an unknown structure is an error rather than
    being reported as zero. Partial cancellations stay in their own bucket.
    """
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict) and "resUsedDate" in data:
        rows = [data]
    else:
        raise CodefError(ErrorCode.INVALID_APPROVAL_LIST)
    counts = Counter(
        total=len(rows), approval=0, cancel=0, partial=0, declined=0, invalid=0
    )
    statuses = {"0": "approval", "1": "cancel", "2": "partial", "3": "declined"}
    for row in rows:
        try:
            if not isinstance(row, dict):
                raise ValueError()
            date, time = row.get("resUsedDate"), row.get("resUsedTime")
            if not isinstance(date, str) or not re.fullmatch(r"[0-9]{8}", date):
                raise ValueError()
            if not isinstance(time, str) or not re.fullmatch(r"[0-9]{6}", time):
                raise ValueError()
            datetime.strptime(date + time, "%Y%m%d%H%M%S")
            amount = row.get("resUsedAmount")
            if not isinstance(amount, str) or not re.fullmatch(
                r"-?(?:[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+)(?:\.[0-9]+)?", amount
            ):
                raise ValueError()
            cancel_flag: Any = row.get("resCancelYN")
            status = statuses.get(cancel_flag)
            if not status:
                raise ValueError()
            counts[status] += 1
        except (ValueError, TypeError):
            counts["invalid"] += 1
    return ApprovalSummary(**counts)


class CardApprovalClient:
    """A small client holding one access token and one environment.

    The module functions remain the core; this class only saves passing the
    token, environment and timeout to every call.
    """

    def __init__(
        self,
        access_token: str,
        *,
        environment: str = "demo",
        timeout: float = REQUEST_TIMEOUT,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        api_host(environment)
        self.access_token = access_token
        self.environment = environment
        self.timeout = timeout
        self.opener = opener

    def build_payload(self, **kwargs) -> dict:
        """Shorthand for :func:`build_approval_payload`."""
        return build_approval_payload(**kwargs)

    def query(self, *, answer_challenge, **kwargs) -> list | dict:
        """Build the payload from ``kwargs`` and run the approval request.

        ``kwargs`` are the keyword arguments of :func:`build_approval_payload`.
        """

        def sender(token, body):
            return post_approval(
                token,
                body,
                environment=self.environment,
                timeout=self.timeout,
                opener=self.opener,
            )

        payload = build_approval_payload(**kwargs)
        return query_approvals(
            self.access_token,
            payload,
            answer_challenge,
            sender=sender,
            organization=payload["organization"],
        )

    @staticmethod
    def summarize(data) -> ApprovalSummary:
        """Shorthand for :func:`summarize_approvals`."""
        return summarize_approvals(data)
