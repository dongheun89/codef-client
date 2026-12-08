"""User-facing messages for :mod:`codef_client`.

Every sentence a caller might show to a person lives in a catalog here, keyed by
a stable error/hint code. The library logic only deals in codes and parameters,
so callers can replace or extend the text without touching request handling.

Built-in languages: ``ko`` (default, the original Korean wording) and ``en``.
"""

from __future__ import annotations

from collections.abc import Mapping

KOREAN: dict[str, str] = {
    # 입력 검증
    "invalid_password_or_key": "카드사 비밀번호 길이와 CODEF 공개키 형식을 확인해 주세요.",
    "invalid_period": "조회 기간은 YYYYMMDD 형식의 최대 {max_days}일이어야 합니다.",
    "name_not_text": "본인 이름을 텍스트로 입력해 주세요.",
    "name_empty": "이름이 비어 있습니다. 등록된 본인 이름을 그대로 입력해 주세요.",
    "name_invalid": "이름 형식을 읽지 못했습니다. 등록된 이름만 그대로 입력해 주세요.",
    "unsupported_issuer": "지원하지 않는 카드사입니다. 가능한 값: {issuers}.",
    "invalid_login_id": "{issuer} 홈페이지 로그인 아이디 형식을 확인해 주세요.",
    "invalid_card_number": "전체 카드번호를 숫자만으로 입력해 주세요.",
    "invalid_card_pin": "카드 비밀번호는 숫자 4자리여야 합니다.",
    "unexpected_card_credentials": "카드번호·PIN은 현대카드 조회에서만 사용합니다.",
    "invalid_identity": (
        "본인 확인 값은 생년월일 6자리와 주민번호 뒷자리 첫 숫자를 합친 7자리만 "
        "입력하세요. 전체 주민번호는 입력하지 마세요."
    ),
    "invalid_phone": "본인 명의 휴대폰번호 형식을 확인해 주세요. 번호는 표시하지 않습니다.",
    "invalid_telecom": "통신사는 0~5 중 하나로 지정해 주세요.",
    "unexpected_personal_fields": "이름·본인 확인·휴대폰 정보는 롯데카드 조회에서만 사용합니다.",
    # 전송·응답
    "unsupported_operation": "허용되지 않은 CODEF 작업입니다.",
    "http_unauthorized": "CODEF 인증 또는 상품 이용 권한을 확인해 주세요.",
    "http_rate_limited": "CODEF 요청 한도에 도달했습니다. 반복 실행하지 마세요.",
    "http_error": "CODEF 서버가 요청을 처리하지 못했습니다.",
    "network_error": "조회 연결을 완료하지 못했습니다. 자동으로 재시도하지 않았습니다.",
    "invalid_response": "CODEF 응답 형식을 확인하지 못했습니다.",
    "invalid_public_key": "public_key를 RSA 공개키로 읽지 못했습니다. 전체 값을 다시 확인해 주세요.",
    "credential_empty": "{field} 값이 비어 있습니다.",
    "credential_invalid": "{field} 형식을 확인해 주세요. 항목 이름이 아닌 값만 넣어 주세요.",
    "invalid_credentials": "CODEF Client ID·Secret을 확인해 주세요.",
    "invalid_approval_list": "승인 응답의 목록 구조를 확인해야 합니다. 원문은 저장하지 않았습니다.",
    # 추가 인증
    "challenge_info_invalid": "추가 인증 연결 정보 형식을 확인하지 못했습니다.",
    "challenge_flag_missing": (
        "추가 인증 안내를 받았지만 인증 재개 플래그(continue2Way)가 True가 아니어서 "
        "자동으로 진행하지 않았습니다."
    ),
    "challenge_fields_missing": "인증 재개 정보가 누락돼 전송하지 않았습니다. 누락 키: {fields}.",
    "challenge_info_conflict": "추가 인증 연결 정보가 서로 달라 전송하지 않았습니다.",
    "challenge_method_conflict": "추가 인증 방식 안내가 서로 달라 전송하지 않았습니다.",
    "challenge_limit": "추가 인증 횟수를 초과했습니다. 자동으로 재시도하지 않았습니다.",
    "challenge_unsupported_method": "지원하지 않는 추가 인증 방식입니다.",
    "challenge_session_invalid": "추가 인증 세션 형식을 확인하지 못했습니다.",
    "challenge_answer_invalid": "추가 인증 입력 형식을 확인해 주세요. 재전송하지 않았습니다.",
    "registration_failed": (
        "사용자 계정정보 등록에 실패했습니다. 비밀번호 오류로 단정하지 않으며 "
        "자동으로 재시도하지 않았습니다."
    ),
    "provider_error": "카드사 조회를 완료하지 못했습니다. 자동으로 재시도하지 않았습니다.",
    "code_suffix": "[코드: {provider_code}]",
    # 공급자 응답 분류
    "hint.detail_code": "기관 상세 코드: {detail_code}.",
    "hint.topics": "응답 안내 주제(원인 확정 아님): {topics}.",
    "hint.topics_unknown": "응답 안내 주제: 분류 불가. 이 코드의 상세 원인은 CODEF 확인이 필요합니다.",
    "hint.parameters": "응답에 언급된 키: {parameters}.",
    "hint.parameters_unknown": "응답에 언급된 키: 확인 불가.",
    "topic.captcha": "보안문자·자동입력 방지",
    "topic.password_change": "비밀번호 변경·만료",
    "topic.extra_authentication": "추가 본인 인증",
    "topic.access_restricted": "접속 제한·잠금",
    "topic.login_credentials": "로그인·계정 정보",
    "topic.maintenance": "점검·일시적 장애",
    "topic.entitlement": "상품 이용 권한",
    "official.CF-12800": (
        "공식 코드 안내: 아이디 오류 응답입니다. 카드사 홈페이지 아이디를 확인해 주세요."
    ),
    "official.CF-12831": (
        "공식 코드 안내: 본인 인증 후 이용할 수 있습니다. "
        "카드사 홈페이지의 본인 인증 안내를 확인해 주세요."
    ),
    # 공급자 코드별 기본 안내
    "provider.CF-12108": "KB 카드 소지 확인이 필요합니다. 카드번호와 비밀번호 앞 2자리를 추가로 입력해야 합니다.",
    "provider.CF-12401": "로그인 파라미터 누락 응답입니다. 자동으로 재시도하지 않았습니다.",
    "provider.CF-12834": "카드 비밀번호 오류로 이용이 제한됐습니다. 재시도하지 말고 카드사에서 확인해 주세요.",
    "provider.CF-12851": "사용자 이름이 누락됐다는 응답입니다. user_name(본인 이름)을 입력해 주세요.",
    "provider.CF-12850": "본인 확인 정보가 누락됐다는 응답입니다. identity 7자리를 입력해 주세요.",
    "provider.CF-04034": (
        "추가 인증 안내를 받았지만 인증을 이어갈 연결 정보를 확인하지 못했습니다. "
        "로그인 정보 오류로 단정하지 않습니다."
    ),
    "provider.CF-04000": (
        "사용자 계정정보 등록에 실패했습니다. 비밀번호 오류로 단정하지 않으며 "
        "자동으로 재시도하지 않았습니다."
    ),
}

ENGLISH: dict[str, str] = {
    "invalid_password_or_key": "Check the card password length and the format of the CODEF public key.",
    "invalid_period": "The period must be YYYYMMDD dates spanning at most {max_days} days.",
    "name_not_text": "user_name must be text.",
    "name_empty": "user_name is empty. Enter the cardholder name exactly as registered.",
    "name_invalid": "Could not read the name format. Enter only the registered cardholder name.",
    "unsupported_issuer": "Unsupported card issuer. Possible values: {issuers}.",
    "invalid_login_id": "Check the {issuer} website login ID format.",
    "invalid_card_number": "The full card number must contain digits only.",
    "invalid_card_pin": "The card password must be exactly 4 digits.",
    "unexpected_card_credentials": "card_number and card_pin are only used for Hyundai Card lookups.",
    "invalid_identity": (
        "identity must be exactly 7 digits: the 6-digit birth date plus the first digit "
        "of the resident number. Never pass the full resident number."
    ),
    "invalid_phone": "Check the mobile phone number registered in the cardholder's name. It is never echoed.",
    "invalid_telecom": "telecom must be one of 0-5.",
    "unexpected_personal_fields": (
        "user_name, identity and phone details are only used for Lotte Card lookups."
    ),
    "unsupported_operation": "Unsupported CODEF operation.",
    "http_unauthorized": "Check the CODEF credentials and the approval-list product entitlement.",
    "http_rate_limited": "The CODEF rate limit was reached. Do not retry in a loop.",
    "http_error": "The CODEF server could not process the request.",
    "network_error": "The request could not be completed. Nothing was retried automatically.",
    "invalid_response": "Could not validate the format of the CODEF response.",
    "invalid_public_key": "Could not read public_key as an RSA public key. Check the whole value.",
    "credential_empty": "{field} is empty.",
    "credential_invalid": "{field} has an invalid format. Pass the value only, not its label.",
    "invalid_credentials": "Check the CODEF client ID and secret.",
    "invalid_approval_list": "The approval response has an unexpected shape. Nothing was stored.",
    "challenge_info_invalid": "Could not validate the two-way authentication context.",
    "challenge_flag_missing": (
        "A two-way authentication challenge arrived, but continue2Way was not True, "
        "so it was not resumed automatically."
    ),
    "challenge_fields_missing": "The challenge context was incomplete. Missing keys: {fields}.",
    "challenge_info_conflict": "The challenge context disagreed with itself, so nothing was sent.",
    "challenge_method_conflict": "The challenge method was inconsistent, so nothing was sent.",
    "challenge_limit": "The two-way authentication attempt limit was reached. Nothing was retried.",
    "challenge_unsupported_method": "Unsupported two-way authentication method.",
    "challenge_session_invalid": "Could not validate the challenge session.",
    "challenge_answer_invalid": "The two-way authentication answer format is invalid. It was not resent.",
    "registration_failed": (
        "Registering the user account failed. This does not prove a wrong password, "
        "and nothing was retried automatically."
    ),
    "provider_error": "The card issuer lookup did not complete. Nothing was retried automatically.",
    "code_suffix": "[code: {provider_code}]",
    "hint.detail_code": "Issuer detail code: {detail_code}.",
    "hint.topics": "Response topics (not a confirmed cause): {topics}.",
    "hint.topics_unknown": "Response topics: unclassified. CODEF must confirm this code.",
    "hint.parameters": "Keys mentioned in the response: {parameters}.",
    "hint.parameters_unknown": "Keys mentioned in the response: unknown.",
    "topic.captcha": "captcha / anti-bot input",
    "topic.password_change": "password change or expiry",
    "topic.extra_authentication": "extra identity verification",
    "topic.access_restricted": "access restriction or lock",
    "topic.login_credentials": "login or account details",
    "topic.maintenance": "maintenance or temporary outage",
    "topic.entitlement": "product entitlement",
    "official.CF-12800": (
        "Official code note: the issuer reported an ID error. "
        "Check the ID used on the card issuer's website."
    ),
    "official.CF-12831": (
        "Official code note: identity verification is required first. "
        "Check the issuer's identity verification instructions."
    ),
    "provider.CF-12108": (
        "KB Card ownership verification is required. "
        "Add the card number and the first 2 digits of its password."
    ),
    "provider.CF-12401": "The issuer reported missing login parameters. Nothing was retried automatically.",
    "provider.CF-12834": "The lookup was blocked after a wrong card password. Do not retry; check with the issuer.",
    "provider.CF-12851": "The issuer reported a missing user name. Pass user_name.",
    "provider.CF-12850": "The issuer reported missing identity details. Pass the 7-digit identity.",
    "provider.CF-04034": (
        "A two-way authentication challenge arrived without enough context to resume it. "
        "This does not prove the login details are wrong."
    ),
    "provider.CF-04000": (
        "Registering the user account failed. This does not prove a wrong password, "
        "and nothing was retried automatically."
    ),
}

CATALOGS: dict[str, dict[str, str]] = {"ko": KOREAN, "en": ENGLISH}
DEFAULT_LANGUAGE = "ko"
_language = DEFAULT_LANGUAGE


def available_languages() -> tuple[str, ...]:
    """Language codes with a catalog installed."""
    return tuple(CATALOGS)


def get_language() -> str:
    """Language used by :meth:`codef_client.CodefError.__str__` by default."""
    return _language


def set_language(language: str) -> None:
    """Choose the default language for messages."""
    if language not in CATALOGS:
        raise ValueError(
            f"unknown language {language!r}, available: {', '.join(available_languages())}"
        )
    global _language
    _language = language


def register_catalog(language: str, catalog: Mapping[str, str]) -> None:
    """Install or extend a catalog. Missing keys fall back to Korean, then English."""
    base = dict(KOREAN)
    for code, text in (CATALOGS.get(language) or ENGLISH).items():
        base.setdefault(code, text)
    base.update(catalog)
    CATALOGS[language] = base


def has_key(key: str, language: str | None = None) -> bool:
    """Whether ``key`` has a message in this language or a fallback catalog."""
    return key in (CATALOGS.get(language or _language) or {})


def message_for(key: str, language: str | None = None, **params: object) -> str:
    """Render the message for ``key``, falling back to the default language.

    An unknown key renders as the key itself so a missing translation never
    hides which code was involved.
    """
    catalog = CATALOGS.get(language or _language)
    if catalog is None:
        raise ValueError(f"unknown language {language!r}")
    template = catalog.get(key)
    if template is None:
        template = KOREAN.get(key) or ENGLISH.get(key) or key
    try:
        return template.format(**params)
    except (KeyError, IndexError, ValueError):
        return template
