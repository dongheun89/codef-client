# moa → codef-client: what was kept, what was changed

Package directory: `work/codef-card-pkg/`
Distribution name: **codef-client** (PyPI 404 on 2026-12-06; `pycodef` and `codef-card` are also free)
Import name: `codef_client`

## 구조

```
codef-card-pkg/
├── pyproject.toml          PEP 621, setuptools>=77, MIT, 의존성 cryptography>=42 하나
├── LICENSE                 MIT (Copyright (c) 2026 DongHeun)
├── README.md               영문 본문 + 한국어 절
├── API-MIGRATION.md        이 문서
├── src/codef_client/
│   ├── __init__.py         공개 API 재노출, __version__ = "0.1.0"
│   ├── messages.py         한국어/영어 문구 사전, set_language/register_catalog
│   ├── errors.py           CodefError, ErrorCode, ProviderHint, Topic
│   ├── connection.py       고정 호스트·자격 증명 검증·토큰 발급·NoRedirect
│   └── card.py             카드사 코드·RSA 암호화·승인 조회·2-way 인증·요약
└── tests/
    ├── test_card.py        승인 payload·전송·추가 인증·요약 (38 테스트)
    ├── test_connection.py  호스트·토큰·자격 증명·공개키 (8 테스트)
    └── test_errors.py      오류 코드/문구 분리·언어·ProviderHint (13 테스트)
```

## 원본에서 그대로 가져온 것

- 카드사 organization 코드 6개(0303/0302/0301/0306/0311/0309)와 카드사별 로그인 필드
- RSA PKCS#1 v1.5 비밀번호 암호화(현대는 카드 비밀번호 4자리를 별도 암호화)
- 고정 승인 엔드포인트 `/v1/kr/card/p/account/approval-list`, 리다이렉트 차단 opener
- 2-way 추가 인증 3회 상한 루프, 롯데의 method 없는 SMS 챌린지 해석, commSession 전달
- 응답 원문 비노출, 오류 코드별 안내, 부분취소/판정불가 건 분리 집계
- 날짜 7일 제한(데모 기준), 롯데 이름 NFC 경계 정리, identity 7자리 규칙

## 함수 대응표

| moa (`codef_card.py` / `codef_connection.py`) | codef-client | 비고 |
| --- | --- | --- |
| `approval_payload(settings, card, id, pw, start, end, ...)` | `build_approval_payload(issuer, login_id, password, start, end, *, public_key, ...)` | `settings` dict 대신 `public_key` 인자 |
| `kb_payload(...)` | (삭제) | moa의 KB 시험 전용 래퍼 |
| `validate_dates(start, end)` | `validate_period(start, end, max_days=7)` | `max_days=None`이면 기간 제한 없음 |
| `validate_lotte_name(value)` | `normalize_name(value)` | 카드사 이름에 묶이지 않게 일반화 |
| `post_codef(token, payload, operation)` / `post_approval` | `post_request(...)` / `post_approval(...)` | `environment`, `timeout`, `opener` 주입 가능 |
| `two_way_challenge(response, organization)` | 동일 이름·시그니처 | 오류만 코드화 |
| `query_approvals(token, payload, answer_challenge, ...)` | 동일 이름·시그니처 (+`environment`, `opener`) | 성공 시 `data` 반환 |
| `summarize(data)` → dict | `summarize_approvals(data)` → `ApprovalSummary` | `as_dict()`로 기존 모양 유지 |
| `failure_hint(result)` → 문자열 | `classify_response(result)` → `ProviderHint` | 공식 코드/주제를 구조로 |
| `missing_parameter_hint(result)` → 문자열 | `mentioned_parameters(result)` → tuple | 허용 목록 밖 이름은 버림 |
| `registration_failure_hint(response, org)` → 문자열 | `registration_hint(response, org)` → `ProviderHint` | `detail_code` 필드로 기관 코드 보존 |
| `issue_token(settings)` (토큰 폐기) | `issue_token(client_id, client_secret, ...)` → 토큰 반환 | 라이브러리는 호출자에게 넘김 |
| `validate_settings` / `configuration` / DB `status` | (삭제) | 앱 설정·DB·Flask 전용 |
| `install(app, connect)`, `/api/codef/*` | (삭제) | Flask 라우트 |
| `owner_session`, `schema`, `config_digest` | (삭제) | DB·세션 전용 |
| `scripts/verify-codef-card.py` CLI | (삭제) | 패키지 범위 밖. 필요하면 별도 예제로 |

## 오류 코드로 바꾼 것 (핵심 변경)

원본은 로직 안에서 한국어 문장을 `raise CardCheckError("…")`로 만들었다. 패키지에서는 로직이
코드만 올리고 문장은 `messages.py`가 만든다.

```python
# moa
raise CardCheckError("조회 기간은 YYYYMMDD 형식의 최대 7일이어야 합니다.")

# codef-client
raise CodefError(ErrorCode.INVALID_PERIOD, params={"max_days": max_days})
# str(error)          → 조회 기간은 YYYYMMDD 형식의 최대 7일이어야 합니다.
# error.message("en") → The period must be YYYYMMDD dates spanning at most 7 days.
```

- 라이브러리 코드: `invalid_period`, `unsupported_issuer`, `invalid_identity`, `challenge_*`, …
  (`ErrorCode` 상수, 값은 `^[a-z][a-z0-9_]*$`)
- 카드사/CODEF 코드: `error.provider_code == "CF-12834"` (문구는 `provider.CF-12834`)
- 응답 분류: `ProviderHint(official=("CF-12800",), topics=(Topic.CAPTCHA,), parameters=None)`
- 접미사 `[코드: CF-xxxxx]`도 카탈로그 키 `code_suffix`에서 만든다.
- `messages.set_language("en")`, `messages.register_catalog("ko", {...})`로 문구 교체.
  번역이 없는 키는 키 그대로 표시되어 실패 원인을 숨기지 않는다.

## 의도적으로 바꾼 동작

1. **응답 원문은 어떤 경로로도 나가지 않는다.** 원본은 CF-12401 응답에서 허용 목록 파라미터 이름을
   뽑아 문자열에 붙였는데, 이제는 `mentioned_parameters()` 튜플로만 돌려주고 문장은 카탈로그가 만든다.
   지원하지 않는 추가 인증 방식 이름도 예외 메시지에 넣지 않는다(응답에서 온 값이므로).
2. **`query_approvals`의 `sender` 기본값**이 `post_approval`을 호출하도록 바뀌어 `environment`·`opener`가
   전달된다. 직접 `sender`를 주입하면 기존처럼 임의 전송 함수로 시험할 수 있다.
3. **`ApprovalSummary`**는 frozen dataclass. 기존 dict가 필요하면 `.as_dict()`.
4. CF-04000 안내의 "기관 상세 코드"는 `ProviderHint.detail_code`로 구조화했다.
5. 현대/롯데 외 카드사에 카드번호·PIN·본인 정보를 넘기면 원본과 동일하게 오류다(조용히 무시하지 않음).

## 테스트

원본 `tests/test_codef_card.py`(35), `tests/test_codef_connection.py`(14) 중 Flask 앱·CLI·브라우저
테스트를 제외하고, 오류 코드 분리 검증을 더했다.

```
$ .venv/bin/python -m pytest -q
59 passed, 175 subtests passed
```

- `test_card.py` (38개): PayloadTests 9, TransportTests 6, ChallengeTests 13, FailureTests 7,
  SummaryTests 2, ClientTests 1
- `test_connection.py` (8개): EnvironmentTests 2, TokenTests 3, CredentialTests 3
- `test_errors.py` (13개): 카탈로그 완전성, 코드 형식, 로직에 문장이 없는지, 언어 전환,
  카탈로그 교체, ProviderHint 렌더링

패키징 검증: `python -m build` → sdist·wheel 생성, `twine check` 통과, wheel을 새 venv에 설치해
`build_approval_payload`/`ApprovalSummary` 동작 확인.
