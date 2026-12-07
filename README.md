# codef-client

[![PyPI](https://img.shields.io/pypi/v/codef-client.svg)](https://pypi.org/project/codef-client/)
[![CI](https://github.com/dongheun89/codef-client/actions/workflows/ci.yml/badge.svg)](https://github.com/dongheun89/codef-client/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

[한국어](#한국어)

A small Python client for **CODEF** card approval-history lookups
(`/v1/kr/card/p/account/approval-list`) with the six major Korean card issuers.

CODEF's card API is not a plain REST call: the card password must be RSA
encrypted with the issuer's public key, each issuer needs a different set of
personal fields, and some issuers answer with a two-way authentication challenge
(SMS or PIN) that has to be resumed with the exact session fields from the
previous response. This package handles that flow, and it refuses to echo
anything the issuer sends back, because those messages can contain a
cardholder's name, ID or phone number.

```python
from codef_client import CardApprovalClient, CodefError, ErrorCode, issue_token

token = issue_token(client_id, client_secret)          # in memory only
client = CardApprovalClient(token)

try:
    data = client.query(
        issuer="samsung",
        login_id="my-id",
        password="my-card-password",
        public_key=CODEF_PUBLIC_KEY,
        start="20260101",
        end="20260107",
        answer_challenge=lambda method: input(f"인증번호 ({method}): "),
    )
    print(client.summarize(data))     # ApprovalSummary(total=12, approval=11, ...)
except CodefError as error:
    print(error.code, error.provider_code, error.message("en"))
```

## Install

```bash
pip install codef-client
```

To use the latest unreleased `main`:

```bash
pip install git+https://github.com/dongheun89/codef-client
```

Only one runtime dependency: [`cryptography`](https://cryptography.io/) (for the
RSA encryption). Everything else is the standard library.

## What it does

| Piece | Behaviour |
| --- | --- |
| `issue_token(client_id, client_secret)` | OAuth client-credentials token. Returns the token for in-memory use; nothing is cached or written. |
| `build_approval_payload(...)` | Builds the direct-login body: issuer organization code, encrypted password, date range, and the issuer-specific fields (Hyundai: card number + 4-digit card password; Lotte: name, 7-digit identity, mobile number, carrier). |
| `query_approvals(...)` | Sends the request and follows at most 3 two-way authentication challenges. Login failures are never retried. |
| `summarize_approvals(data)` | Counts approvals/cancellations/partial cancellations/declines, plus rows that cannot be read. No merchant, card number or amount is kept. |
| `CardApprovalClient` | The same flow with the token, environment and timeout held once. |

Issuer keys: `samsung` (0303), `hyundai` (0302), `kb` (0301), `shinhan` (0306),
`lotte` (0311), `woori` (0309). Only the `demo`
(`https://development.codef.io`) and `production` (`https://api.codef.io`) hosts
are addressable, redirects are refused so the `Authorization` header can never
follow a `Location`, and a response is rejected unless it is a JSON object with
a `result` object.

## Errors are codes, messages are separate

The library never builds user-facing text inside request handling. Every failure
is a `CodefError` with:

- `code` — a stable library code (`ErrorCode.INVALID_PERIOD`, …)
- `provider_code` — CODEF's own code (`"CF-12834"`, …) when the issuer replied
- `hint` — a `ProviderHint` with documented official codes, classified topics
  (`Topic.CAPTCHA`, `Topic.ACCESS_RESTRICTED`, …) and, for missing-parameter
  responses, the allowlisted parameter names

`str(error)` and `error.message(language)` render text from
`codef_client.messages`. Korean is the default; English is built in:

```python
from codef_client import messages

messages.set_language("en")
str(error)                  # English
error.message("ko")         # Korean, for this call only
```

Text lives in an ordinary dict, so it can be replaced without touching logic:

```python
messages.register_catalog("ko", {
    "invalid_period": "조회 기간은 최대 {max_days}일입니다.",
})
```

Codes without a catalog entry render as the code itself, so a missing
translation never hides which failure happened.

### Provider messages are never surfaced

`error` carries a classification, not the issuer's text. The message and
`extraMessage` fields are read in memory, matched against fixed topics, and
discarded — so a name, ID, phone number or one-time code cannot leak into a log
line through an exception. Error messages also never repeat the values you
passed in (login ID, card number, password, phone number).

## Privacy notes

- The access token is returned to you and never stored by the library.
- No request is retried automatically, including after a wrong password: a
  wrong password usually locks the account.
- Requests go to fixed HTTPS hosts only, with a default TLS context and
  redirects disabled.
- `identity` is exactly 7 digits (birth date plus the first digit of the
  resident number). The full resident number is rejected before transmission.
- Demo CODEF access is limited to a 7-day window per request
  (`DEFAULT_MAX_PERIOD_DAYS`); pass `max_period_days=None` on a production
  contract if your product allows longer ranges.

## Scope

This is an unofficial client. It is not affiliated with CODEF or any card
issuer, and it does not include credentials: you need your own CODEF
application (client ID, secret and public key) and the card-approval product
enabled. Only the approval-list request is modelled: the transport also knows
CODEF's account-creation and bank-transaction paths, but this package builds no
payload for them.

## Development

```bash
python -m venv .venv
.venv/bin/pip install -e ".[test]"
.venv/bin/pytest
```

The tests use generated RSA keys, fake tokens and mocked responses; no network
call and no real card data is involved.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

---

## 한국어

CODEF 카드 승인내역 조회(`/v1/kr/card/p/account/approval-list`)를 위한 작은
파이썬 클라이언트입니다. 국내 6개 카드사(삼성·현대·KB국민·신한·롯데·우리)를
지원합니다.

CODEF 카드 API는 단순 REST 호출이 아닙니다. 카드 비밀번호를 카드사 공개키로
RSA 암호화해야 하고, 카드사마다 필요한 본인 정보가 다르며, 일부 카드사는
문자·PIN 추가 인증을 요구하는데 이때는 직전 응답의 세션 필드를 그대로 이어
보내야 합니다. 이 패키지는 그 흐름을 처리하면서, 카드사가 보낸 원문 메시지를
화면·로그·예외에 그대로 노출하지 않습니다. 그 안에는 이름·주민번호·휴대폰번호가
섞일 수 있기 때문입니다.

### 설치

```bash
pip install codef-client
```

런타임 의존성은 `cryptography` 하나입니다.

### 빠른 시작

```python
from codef_client import CardApprovalClient, CodefError, issue_token

token = issue_token(client_id, client_secret)   # 메모리에서만 사용
client = CardApprovalClient(token)

data = client.query(
    issuer="samsung",
    login_id="내아이디",
    password="카드비밀번호",
    public_key=CODEF_PUBLIC_KEY,
    start="20260101",
    end="20260107",
    answer_challenge=lambda method: input(f"인증번호 ({method}): "),
)
print(client.summarize(data))      # ApprovalSummary(total=12, approval=11, ...)
```

- `hyundai`는 `card_number`(전체 카드번호)와 `card_pin`(4자리)을 함께 넘깁니다.
- `lotte`는 `user_name`, `identity`(생년월일 6자리 + 주민번호 뒷자리 첫 숫자,
  총 7자리), `phone_no`, `telecom`(`"0"`~`"5"`)을 넘깁니다. 전체 주민번호는
  전송 전에 거부됩니다.
- 그 밖의 카드사에 카드번호·PIN이나 본인 정보를 넘기면 조용히 무시하지 않고
  오류로 알려 줍니다.

### 오류 코드와 메시지 분리

요청 처리 로직에는 안내 문구가 없습니다. 실패는 항상 `CodefError`로 올라오고,
호출자는 코드로 판단합니다.

```python
try:
    data = client.query(...)
except CodefError as error:
    error.code            # "invalid_period", "challenge_answer_invalid", ...
    error.provider_code   # "CF-12834" (카드사·CODEF가 준 코드)
    error.hint            # 공식 코드 안내·분류된 주제·누락 파라미터 이름
    print(error.message())        # 한국어(기본)
    print(error.message("en"))    # 영어
```

- 오류 코드는 `ErrorCode`, 응답 주제는 `Topic`에 상수로 있습니다.
- 문구는 `codef_client.messages`의 사전에 있고, `messages.set_language("en")`
  또는 `messages.register_catalog("ko", {...})`로 바꿀 수 있습니다.
- 카드사 원문(`message`, `extraMessage`)은 메모리에서 분류만 하고 버립니다.
  예외 메시지에 이름·전화번호·인증번호가 남지 않습니다.
- 자동 재시도는 하지 않습니다. 비밀번호 오류는 계정 잠금으로 이어질 수 있어
  추가 인증(최대 3회)만 이어 갑니다.

### 범위

비공식 클라이언트이며 CODEF·카드사와 무관합니다. 자격 증명은 포함하지 않으므로
직접 발급받은 CODEF 앱(client_id·client_secret·공개키)과 승인내역 상품 이용
권한이 필요합니다. 승인내역 요청만 모델링했고, 계좌 등록·은행 거래내역 경로는
전송 계층에만 있고 payload 생성기는 제공하지 않습니다. 데모 이용은 요청당 7일 범위로 제한되며
(`max_period_days`), 정식 계약에서 더 긴 기간이 허용되면 `None`으로 풀 수
있습니다.

### 개발·테스트

```bash
python -m venv .venv
.venv/bin/pip install -e ".[test]"
.venv/bin/pytest
```

테스트는 생성한 RSA 키, 가짜 토큰, 가짜 응답만 사용하며 실제 네트워크나 카드
데이터를 쓰지 않습니다.
