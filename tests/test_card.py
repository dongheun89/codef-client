"""Approval payloads, transport, two-way authentication and summaries.

Every response here is fabricated: no CODEF server, no issuer and no real card
data is involved.
"""

import base64
import io
import json
import unicodedata
import unittest
import urllib.error
import urllib.parse
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from codef_client import (
    APPROVAL_PATH,
    DEMO_HOST,
    MAX_CHALLENGES,
    CodefError,
    ErrorCode,
    NoRedirect,
    ProviderHint,
    build_approval_payload,
    classify_response,
    encrypt_password,
    mentioned_parameters,
    normalize_name,
    post_approval,
    query_approvals,
    registration_hint,
    summarize_approvals,
    two_way_challenge,
    validate_period,
)
from codef_client.card import BODY_LIMIT
from codef_client.connection import build_opener


def setUpModule():
    global PUBLIC_KEY, PUBLIC_B64
    PUBLIC_KEY = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    PUBLIC_B64 = base64.b64encode(
        PUBLIC_KEY.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).decode()


def payload(issuer, **extra):
    return build_approval_payload(
        issuer,
        "fixture-id",
        "fixture-password",
        "20260101",
        "20260107",
        public_key=PUBLIC_B64,
        **extra,
    )


def lotte(**extra):
    fields = dict(
        user_name="가상사용자",
        identity="0001010",
        phone_no="010-0000-0000",
        telecom="0",
    )
    fields.update(extra)
    return payload("lotte", **fields)


def http_error(status):
    return urllib.error.HTTPError(
        DEMO_HOST + APPROVAL_PATH,
        status,
        "fixture-private-message",
        {},
        io.BytesIO(b"fixture-secret"),
    )


def opener(result):
    mock = Mock()
    if isinstance(result, Exception):
        mock.open.side_effect = result
    else:
        response = io.BytesIO(result)
        response.status = 200
        mock.open.return_value = response
    return mock


class PayloadTests(unittest.TestCase):
    def test_direct_login_uses_documented_fields_and_encrypted_password(self):
        body = payload("kb")
        self.assertEqual(body["organization"], "0301")
        self.assertEqual(body["loginType"], "1")
        self.assertEqual(body["inquiryType"], "1")
        self.assertEqual(body["memberStoreInfoType"], "0")
        self.assertNotIn("connectedId", body)
        self.assertNotIn("cardPassword", body)
        self.assertEqual(
            PUBLIC_KEY.decrypt(base64.b64decode(body["password"]), padding.PKCS1v15()),
            b"fixture-password",
        )

    def test_each_issuer_uses_its_organization_and_no_extra_personal_fields(self):
        expected = {"samsung": "0303", "kb": "0301", "shinhan": "0306", "woori": "0309"}
        for issuer, organization in expected.items():
            with self.subTest(issuer=issuer):
                body = payload(issuer)
                self.assertEqual(body["organization"], organization)
                for field in (
                    "loginCardNo",
                    "cardNo",
                    "cardPassword",
                    "userName",
                    "identity",
                ):
                    self.assertNotIn(field, body)
                self.assertEqual(
                    PUBLIC_KEY.decrypt(
                        base64.b64decode(body["password"]), padding.PKCS1v15()
                    ),
                    b"fixture-password",
                )

    def test_hyundai_requires_card_number_and_encrypts_pin_separately(self):
        body = payload("hyundai", card_number="0" * 16, card_pin="0000")
        self.assertEqual(body["organization"], "0302")
        self.assertEqual(body["loginCardNo"], "0" * 16)
        self.assertEqual(body["cardNo"], "0" * 16)
        self.assertEqual(
            PUBLIC_KEY.decrypt(
                base64.b64decode(body["cardPassword"]), padding.PKCS1v15()
            ),
            b"0000",
        )
        self.assertNotEqual(body["cardPassword"], body["password"])

    def test_wrong_issuer_or_missing_hyundai_fields_fail_before_network(self):
        for issuer, number, pin in (
            ("unsupported", "", ""),
            ("hyundai", "", ""),
            ("hyundai", "0" * 16, "00"),
            ("hyundai", "fixture-private-number", "0000"),
            ("hyundai", "0" * 16, "00000"),
            ("samsung", "0" * 16, "0000"),
            ("samsung", "", "0000"),
        ):
            with self.assertRaises(CodefError) as error:
                payload(issuer, card_number=number, card_pin=pin)
            self.assertNotIn("fixture", str(error.exception))
        with self.assertRaises(CodefError) as error:
            payload("unsupported")
        self.assertEqual(error.exception.code, ErrorCode.UNSUPPORTED_ISSUER)
        self.assertIn("samsung", str(error.exception))

    def test_bad_dates_and_excessive_password_do_not_reach_network(self):
        for start, end in (
            ("20260101", "20260108"),
            ("20260230", "20260301"),
            ("20260102", "20260101"),
            ("2026-01-01", "20260107"),
            (20260101, "20260107"),
        ):
            with self.assertRaises(CodefError) as error:
                validate_period(start, end)
            self.assertEqual(error.exception.code, ErrorCode.INVALID_PERIOD)
        with self.assertRaises(CodefError):
            validate_period("20260101", "20260107", max_days=6)
        with self.assertRaises(ValueError):
            validate_period("20260101", "20260107", max_days=0)
        validate_period("20260101", "20260301", max_days=None)
        with self.assertRaises(CodefError) as error:
            encrypt_password(PUBLIC_B64, "fixture-secret" * 100)
        self.assertEqual(error.exception.code, ErrorCode.INVALID_PASSWORD_OR_KEY)
        self.assertNotIn("fixture-secret", str(error.exception))

    def test_lotte_rejects_missing_name_without_exposing_input(self):
        for name in ("", "  ", "가상\n사용자", "1234", "가" * 81, None):
            with self.assertRaises(CodefError):
                lotte(user_name=name)
        with self.assertRaises(CodefError) as error:
            payload("shinhan", user_name="fixture-private-name")
        self.assertNotIn("fixture-private", str(error.exception))
        self.assertEqual(error.exception.code, ErrorCode.UNEXPECTED_PERSONAL_FIELDS)

    def test_lotte_name_normalizes_only_boundaries_and_canonical_korean(self):
        decomposed = unicodedata.normalize("NFD", "가상사용자")
        self.assertEqual(
            normalize_name("\ufeff \u200b" + decomposed + " \u200b\r\n"), "가상사용자"
        )
        self.assertEqual(normalize_name("  FAMILY  Given  "), "FAMILY  Given")
        for value in ("\u200b \ufeff", "가상\u200b사용자", "가상\x00사용자", 42):
            with self.assertRaises(CodefError) as error:
                normalize_name(value)
            self.assertNotIn("가상", str(error.exception))

    def test_lotte_identity_accepts_only_seven_ascii_digits_and_never_truncates(self):
        for identity in (
            "",
            "0" * 13,
            "0" * 6,
            "0" * 8,
            "０００１０１０",
            "000101-0",
            "fixture-private",
            1010101,
        ):
            with self.assertRaises(CodefError) as error:
                lotte(identity=identity)
            self.assertEqual(error.exception.code, ErrorCode.INVALID_IDENTITY)
            self.assertNotIn("fixture-private", str(error.exception))
            self.assertNotIn("0" * 13, str(error.exception))
        with self.assertRaises(CodefError):
            payload("shinhan", identity="0001010")

    def test_lotte_phone_and_all_carrier_codes_are_validated_before_transmission(self):
        for telecom in ("0", "1", "2", "3", "4", "5"):
            body = lotte(telecom=telecom)
            self.assertEqual(body["phoneNo"], "01000000000")
            self.assertEqual(body["telecom"], telecom)
        for phone, telecom in (
            ("", "0"),
            ("fixture-private-phone", "0"),
            ("01000000000", "6"),
            ("01000000000", 0),
            ("01000000000", ""),
            (None, "0"),
        ):
            with self.assertRaises(CodefError) as error:
                lotte(phone_no=phone, telecom=telecom)
            self.assertNotIn("fixture-private", str(error.exception))
        with self.assertRaises(CodefError):
            payload("shinhan", telecom="0")


class TransportTests(unittest.TestCase):
    def test_fixed_https_url_encoded_json_and_no_redirect_handler(self):
        body = urllib.parse.quote(
            json.dumps({"result": {"code": "CF-00000"}, "data": []})
        ).encode()
        mock = opener(body)
        with patch("codef_client.card.build_opener", return_value=mock) as build:
            self.assertEqual(
                post_approval("fixture-token", {"id": "fixture-id"})["data"], []
            )
        build.assert_called_once_with()
        request = mock.open.call_args.args[0]
        self.assertEqual(
            request.full_url, "https://development.codef.io" + APPROVAL_PATH
        )
        self.assertEqual(request.get_header("Authorization"), "Bearer fixture-token")
        self.assertEqual(
            json.loads(urllib.parse.unquote(request.data.decode())),
            {"id": "fixture-id"},
        )
        self.assertTrue(
            any(isinstance(handler, NoRedirect) for handler in build_opener().handlers)
        )

    def test_unquoted_json_body_is_accepted_too(self):
        mock = opener(json.dumps({"result": {"code": "CF-00000"}, "data": []}).encode())
        with patch("codef_client.card.build_opener", return_value=mock):
            self.assertEqual(post_approval("fixture-token", {})["data"], [])

    def test_http_and_invalid_response_never_expose_body_or_retry(self):
        for status, code in (
            (403, ErrorCode.HTTP_UNAUTHORIZED),
            (401, ErrorCode.HTTP_UNAUTHORIZED),
            (429, ErrorCode.HTTP_RATE_LIMITED),
            (500, ErrorCode.HTTP_ERROR),
        ):
            mock = opener(http_error(status))
            with patch("codef_client.card.build_opener", return_value=mock):
                with self.assertRaises(CodefError) as error:
                    post_approval("fixture-token", {})
            self.assertEqual(error.exception.code, code)
            self.assertNotIn("fixture", str(error.exception))
            self.assertEqual(mock.open.call_count, 1)

    def test_malformed_and_oversized_responses_are_rejected(self):
        for content in (
            b"fixture-private-response",
            b"[1,2]",
            b'{"data":[]}',
            b'{"result":"x"}',
            b"x" * (BODY_LIMIT + 1),
        ):
            mock = opener(content)
            with patch("codef_client.card.build_opener", return_value=mock):
                with self.assertRaises(CodefError) as error:
                    post_approval("fixture-token", {})
            self.assertEqual(error.exception.code, ErrorCode.INVALID_RESPONSE)
            self.assertNotIn("fixture", str(error.exception))

    def test_network_failure_is_not_retried(self):
        for item in (
            urllib.error.URLError("fixture-private"),
            TimeoutError("fixture-private"),
        ):
            mock = opener(item)
            with patch("codef_client.card.build_opener", return_value=mock):
                with self.assertRaises(CodefError) as error:
                    post_approval("fixture-token", {})
            self.assertEqual(error.exception.code, ErrorCode.NETWORK_ERROR)
            self.assertNotIn("fixture", str(error.exception))
            self.assertEqual(mock.open.call_count, 1)

    def test_unknown_operation_is_refused_before_sending(self):
        from codef_client import post_request

        with self.assertRaises(CodefError) as error:
            post_request("fixture-token", {}, "delete_everything")
        self.assertEqual(error.exception.code, ErrorCode.UNSUPPORTED_OPERATION)


class ChallengeTests(unittest.TestCase):
    def challenge(self, **fields):
        data = dict(jobIndex=0, threadIndex=1, jti="fixture-session", twoWayTimestamp=1)
        data.update(fields)
        return {"result": {"code": "CF-03002"}, "data": data}

    def test_two_way_uses_original_payload_and_only_documented_session_fields(self):
        response = self.challenge(
            continue2Way=True, method="smsAuthNo", extraInfo="fixture-private"
        )
        answer = Mock(return_value="123456")
        with patch(
            "codef_client.card.post_approval",
            side_effect=[response, {"result": {"code": "CF-00000"}, "data": []}],
        ) as post:
            self.assertEqual(
                query_approvals("fixture-token", {"id": "fixture-id"}, answer), []
            )
        resumed = post.call_args.args[1]
        self.assertTrue(resumed["is2Way"])
        self.assertEqual(resumed["smsAuthNo"], "123456")
        self.assertEqual(resumed["id"], "fixture-id")
        self.assertNotIn("extraInfo", resumed["twoWayInfo"])

    def test_challenge_loop_is_bounded(self):
        response = self.challenge(continue2Way=True, method="simpleAuth")
        with patch("codef_client.card.post_approval", return_value=response) as post:
            with self.assertRaises(CodefError) as error:
                query_approvals("fixture-token", {}, lambda method: "1")
        self.assertEqual(error.exception.code, ErrorCode.CHALLENGE_LIMIT)
        self.assertEqual(post.call_count, MAX_CHALLENGES + 1)

    def test_lotte_sms_without_method_resumes_with_exact_session_fields(self):
        info = dict(
            jobIndex=0,
            threadIndex=0,
            jti="fixture-session",
            twoWayTimestamp="1234567890",
        )
        body = dict(
            organization="0311",
            id="fixture-id",
            password="fixture-encrypted",
            userName="가상사용자",
            identity="0001010",
            startDate="20260101",
            endDate="20260107",
        )
        challenge = {
            "result": {"code": "CF-03002"},
            "data": dict(continue2Way=True, **info, extraInfo="fixture-private"),
        }
        answer = Mock(return_value="123456")
        with patch(
            "codef_client.card.post_approval",
            side_effect=[challenge, {"result": {"code": "CF-00000"}, "data": []}],
        ) as post:
            self.assertEqual(query_approvals("fixture-token", body, answer), [])
        answer.assert_called_once_with("smsAuthNo")
        self.assertEqual(post.call_count, 2)
        self.assertEqual(post.call_args_list[0].args[1], body)
        self.assertEqual(
            post.call_args_list[1].args[1],
            dict(body, is2Way=True, smsAuthNo="123456", twoWayInfo=info),
        )
        self.assertNotIn("is2Way", body)

    def test_lotte_fallback_needs_continue_flag_and_does_not_override_unknown_method(
        self,
    ):
        for organization, flag, method, code in (
            ("0306", True, None, ErrorCode.CHALLENGE_UNSUPPORTED_METHOD),
            ("0311", False, None, ErrorCode.PROVIDER_ERROR),
            ("0311", "true", None, ErrorCode.PROVIDER_ERROR),
            ("0311", True, "unsupported", ErrorCode.CHALLENGE_UNSUPPORTED_METHOD),
        ):
            response = self.challenge(continue2Way=flag, method=method)
            answer = Mock()
            with patch(
                "codef_client.card.post_approval", return_value=response
            ) as post:
                with self.assertRaises(CodefError) as error:
                    query_approvals(
                        "fixture-token", {"organization": organization}, answer
                    )
            self.assertEqual(error.exception.code, code)
            answer.assert_not_called()
            self.assertEqual(post.call_count, 1)

    def test_lotte_comm_session_is_carried_in_memory_with_latest_two_way_info(self):
        info = dict(jobIndex=0, threadIndex=0, jti="fixture-session", twoWayTimestamp=1)
        first = {
            "result": {"code": "CF-03002"},
            "data": dict(
                continue2Way=True, **info, commSession="fixture-private-session"
            ),
        }
        updated = dict(info, threadIndex=1, twoWayTimestamp=2)
        second = {
            "result": {"code": "CF-03002"},
            "data": dict(continue2Way=True, **updated),
        }
        body = dict(organization="0311", phoneNo="01000000000", telecom="0")
        with patch(
            "codef_client.card.post_approval",
            side_effect=[first, second, {"result": {"code": "CF-00000"}, "data": []}],
        ) as post:
            self.assertEqual(
                query_approvals("fixture-token", body, lambda method: "123456"), []
            )
        self.assertEqual(post.call_count, 3)
        self.assertEqual(
            post.call_args_list[1].args[1]["commSession"], "fixture-private-session"
        )
        resumed = post.call_args_list[2].args[1]
        self.assertEqual(resumed["commSession"], "fixture-private-session")
        self.assertEqual(resumed["twoWayInfo"], updated)
        self.assertEqual(resumed["phoneNo"], body["phoneNo"])
        self.assertNotIn("commSession", body)

    def test_lotte_missing_session_information_does_not_request_sms_code(self):
        for missing in ("jobIndex", "threadIndex", "jti", "twoWayTimestamp"):
            data = dict(
                continue2Way=True,
                jobIndex=0,
                threadIndex=0,
                jti="fixture",
                twoWayTimestamp=1,
            )
            del data[missing]
            answer = Mock()
            with patch(
                "codef_client.card.post_approval",
                return_value={"result": {"code": "CF-03002"}, "data": data},
            ) as post:
                with self.assertRaises(CodefError) as error:
                    query_approvals("fixture-token", {"organization": "0311"}, answer)
            self.assertEqual(error.exception.code, ErrorCode.CHALLENGE_FIELDS_MISSING)
            self.assertIn(missing, str(error.exception))
            answer.assert_not_called()
            self.assertEqual(post.call_count, 1)

    def test_lotte_invalid_sms_answer_is_not_sent(self):
        response = self.challenge(continue2Way=True)
        with patch("codef_client.card.post_approval", return_value=response) as post:
            with self.assertRaises(CodefError) as error:
                query_approvals(
                    "fixture-token",
                    {"organization": "0311"},
                    lambda method: "fixture-private-code",
                )
        self.assertEqual(error.exception.code, ErrorCode.CHALLENGE_ANSWER_INVALID)
        self.assertEqual(post.call_count, 1)
        self.assertNotIn("fixture-private", str(error.exception))

    def test_simple_auth_accepts_only_documented_pin(self):
        response = self.challenge(continue2Way=True, method="simpleAuth")
        for answer in ("0", "12", "a"):
            with patch("codef_client.card.post_approval", return_value=response):
                with self.assertRaises(CodefError):
                    query_approvals("fixture-token", {}, lambda method: answer)

    def test_lotte_register_and_nested_challenges_wait_for_answer_before_resending(
        self,
    ):
        info = dict(
            jobIndex=0, threadIndex=0, jti="fixture-private-session", twoWayTimestamp=1
        )
        for code in ("CF-03002", "CF-04034"):
            for wrapped in (False, True):
                with self.subTest(code=code, wrapped=wrapped):
                    source = dict(continue2Way=True, twoWayInfo=info)
                    response = {"result": {"code": code}, "data": source}
                    if wrapped:
                        response = {
                            "result": {"code": "CF-00000"},
                            "data": {
                                "successList": [],
                                "errorList": [
                                    dict(
                                        code=code,
                                        organization="0311",
                                        businessType="CD",
                                        clientType="P",
                                        data=source,
                                    )
                                ],
                            },
                        }
                    answer = Mock(return_value="123456")
                    send = Mock(
                        side_effect=[
                            response,
                            {"result": {"code": "CF-00000"}, "data": []},
                        ]
                    )

                    def wait_for_operator(method):
                        self.assertEqual(send.call_count, 1)
                        return answer(method)

                    self.assertEqual(
                        query_approvals(
                            "fixture-token",
                            {"accountList": [dict(organization="0311")]},
                            wait_for_operator,
                            sender=send,
                            organization="0311",
                        ),
                        [],
                    )
                    answer.assert_called_once_with("smsAuthNo")
                    self.assertEqual(send.call_args.args[1]["twoWayInfo"], info)
                    self.assertEqual(send.call_args.args[1]["smsAuthNo"], "123456")

    def test_cf04034_without_complete_context_cannot_ask_or_send_sms(self):
        info = dict(jobIndex=0, threadIndex=0, jti="fixture-private", twoWayTimestamp=1)
        for data in (
            None,
            {},
            dict(continue2Way="true", **info),
            dict(continue2Way=True),
        ):
            answer = Mock()
            send = Mock(return_value={"result": {"code": "CF-04034"}, "data": data})
            with self.assertRaises(CodefError) as error:
                query_approvals(
                    "fixture-token", {"organization": "0311"}, answer, sender=send
                )
            self.assertEqual(error.exception.provider_code, "CF-04034")
            self.assertNotIn("fixture-private", str(error.exception))
            answer.assert_not_called()
            self.assertEqual(send.call_count, 1)

    def test_account_challenge_does_not_pick_other_institution_or_conflicting_metadata(
        self,
    ):
        info = dict(jobIndex=0, threadIndex=0, jti="fixture-private", twoWayTimestamp=1)
        for organization in ("0303", None):
            response = {
                "result": {"code": "CF-00000"},
                "data": {
                    "errorList": [
                        dict(
                            organization=organization,
                            code="CF-03002",
                            continue2Way=True,
                            **info,
                        )
                    ]
                },
            }
            self.assertIsNone(two_way_challenge(response, "0311"))
        with self.assertRaises(CodefError) as error:
            two_way_challenge(
                {
                    "result": {"code": "CF-03002"},
                    "data": dict(
                        continue2Way=True, **info, twoWayInfo=dict(info, threadIndex=1)
                    ),
                },
                "0311",
            )
        self.assertEqual(error.exception.code, ErrorCode.CHALLENGE_INFO_CONFLICT)

    def test_conflicting_methods_and_incomplete_context_are_refused(self):
        info = dict(jobIndex=0, threadIndex=0, jti="fixture-private", twoWayTimestamp=1)
        with self.assertRaises(CodefError) as error:
            two_way_challenge(
                {
                    "result": {"code": "CF-03002"},
                    "data": dict(
                        continue2Way=True,
                        method="smsAuthNo",
                        twoWayInfo=dict(info, method="simpleAuth"),
                        **info,
                    ),
                },
                "0311",
            )
        self.assertEqual(error.exception.code, ErrorCode.CHALLENGE_METHOD_CONFLICT)
        with self.assertRaises(CodefError) as error:
            two_way_challenge(
                {
                    "result": {"code": "CF-03002"},
                    "data": dict(continue2Way=True, twoWayInfo="x"),
                },
                "0311",
            )
        self.assertEqual(error.exception.code, ErrorCode.CHALLENGE_INFO_INVALID)

    def test_unknown_challenge_does_not_prompt_or_forward_arbitrary_fields(self):
        answer = Mock()
        response = {
            "result": {"code": "CF-03002"},
            "data": dict(
                continue2Way=True,
                method="fixture-private-method",
                jobIndex=0,
                threadIndex=0,
                jti="fixture",
                twoWayTimestamp=1,
            ),
        }
        with patch("codef_client.card.post_approval", return_value=response) as post:
            with self.assertRaises(CodefError) as error:
                query_approvals("fixture-token", {}, answer)
        self.assertEqual(error.exception.code, ErrorCode.CHALLENGE_UNSUPPORTED_METHOD)
        self.assertNotIn("fixture-private", str(error.exception))
        answer.assert_not_called()
        self.assertEqual(post.call_count, 1)


class FailureTests(unittest.TestCase):
    def test_login_failure_is_not_retried_and_provider_message_is_hidden(self):
        for code in ("CF-12108", "CF-12834", "fixture-private-code"):
            response = {"result": {"code": code, "message": "fixture-private-message"}}
            with patch(
                "codef_client.card.post_approval", return_value=response
            ) as post:
                with self.assertRaises(CodefError) as error:
                    query_approvals("fixture-token", {}, Mock())
            self.assertEqual(post.call_count, 1)
            self.assertNotIn("fixture-private", str(error.exception))
            self.assertNotIn("fixture-private", str(error.exception.message("en")))

    def test_cf12851_explains_missing_name_without_provider_message(self):
        for code, hint in (("CF-12851", "사용자 이름"), ("CF-12850", "본인 확인 정보")):
            with patch(
                "codef_client.card.post_approval",
                return_value={
                    "result": {"code": code, "message": "fixture-private-name"}
                },
            ) as post:
                with self.assertRaises(CodefError) as error:
                    query_approvals("fixture-token", {}, Mock())
            self.assertEqual(error.exception.provider_code, code)
            self.assertIn(hint, str(error.exception))
            self.assertNotIn("fixture-private", str(error.exception))
            self.assertEqual(post.call_count, 1)

    def test_cf12401_only_discloses_allowlisted_parameter_names(self):
        response = {
            "result": {
                "code": "CF-12401",
                "extraMessage": "누락: phoneNo, telecom; fixture-private-value",
            }
        }
        with patch("codef_client.card.post_approval", return_value=response) as post:
            with self.assertRaises(CodefError) as error:
                query_approvals("fixture-token", {}, Mock())
        self.assertEqual(error.exception.hint.parameters, ("phoneNo", "telecom"))
        self.assertIn("phoneNo, telecom", str(error.exception))
        self.assertNotIn("fixture-private", str(error.exception))
        self.assertEqual(post.call_count, 1)
        self.assertEqual(
            mentioned_parameters({"extraMessage": "fixture-private-phoneNoValue"}), ()
        )
        self.assertIn("확인 불가", ProviderHint(parameters=()).describe())

    def test_cf04000_reports_registration_failure_without_inventing_password_cause(
        self,
    ):
        answer = Mock()
        with patch(
            "codef_client.card.post_approval",
            return_value={
                "result": {"code": "CF-04000", "message": "fixture-private-value"}
            },
        ) as send:
            with self.assertRaises(CodefError) as caught:
                query_approvals("fixture-token", {"organization": "0302"}, answer)
        self.assertEqual(caught.exception.code, ErrorCode.REGISTRATION_FAILED)
        self.assertEqual(caught.exception.provider_code, "CF-04000")
        self.assertIn("사용자 계정정보 등록에 실패", str(caught.exception))
        self.assertIn("비밀번호 오류로 단정하지", str(caught.exception))
        self.assertNotIn("fixture-private-value", str(caught.exception))
        self.assertEqual(send.call_count, 1)
        answer.assert_not_called()

    def test_nested_registration_detail_only_names_its_own_institution(self):
        entry = dict(
            organization="0302",
            countryCode="KR",
            businessType="CD",
            clientType="P",
            code="CF-12401",
            extraMessage="누락: cardNo",
        )
        hint = registration_hint(
            {"result": {"code": "CF-04000"}, "data": {"errorList": [entry]}}, "0302"
        )
        self.assertEqual(hint.detail_code, "CF-12401")
        self.assertEqual(hint.parameters, ("cardNo",))
        self.assertIsNone(
            registration_hint(
                {
                    "result": {"code": "CF-04000"},
                    "data": {"errorList": [dict(entry, organization="0301")]},
                },
                "0302",
            )
        )
        self.assertIsNone(
            registration_hint(
                {
                    "result": {"code": "CF-04000"},
                    "data": {"errorList": [entry, dict(entry, organization="0302")]},
                },
                "0302",
            )
        )

    def test_failure_hint_classifies_topics_without_revealing_provider_text(self):
        for message, topic in (
            ("가상계정 fixture-private: 추가 인증 필요", "추가 본인 인증"),
            ("fixture-private 보안문자를 입력하세요", "보안문자·자동입력 방지"),
            ("fixture-private 비밀번호 변경 안내", "비밀번호 변경·만료"),
            ("fixture-private 로그인 정보 확인", "로그인·계정 정보"),
            ("fixture-private 접속 제한 안내", "접속 제한·잠금"),
            ("fixture-private 시스템 점검", "점검·일시적 장애"),
            ("fixture-private 상품 이용권한", "상품 이용 권한"),
        ):
            with self.subTest(topic=topic):
                hint = classify_response({"message": message})
                self.assertTrue(hint.topics)
                rendered = hint.describe()
                self.assertIn(topic, rendered)
                self.assertNotIn("fixture-private", rendered)
        hint = classify_response(
            {"message": None, "extraMessage": {"private": "fixture"}}
        )
        self.assertEqual(hint.topics, ())
        self.assertIn("분류 불가", hint.describe())
        self.assertNotIn("fixture", hint.describe())

    def test_cf12800_reports_safe_topic_and_is_not_assumed_wrong_password(self):
        response = {
            "result": {
                "code": "CF-12800",
                "message": "fixture-private",
                "extraMessage": "보안 문자 확인 필요",
            }
        }
        with patch("codef_client.card.post_approval", return_value=response) as post:
            with self.assertRaises(CodefError) as error:
                query_approvals("fixture-token", {}, Mock())
        self.assertEqual(post.call_count, 1)
        message = str(error.exception)
        self.assertIn("CF-12800", message)
        self.assertIn("보안문자·자동입력 방지", message)
        self.assertIn("원인 확정 아님", message)
        self.assertNotIn("fixture-private", message)


class SummaryTests(unittest.TestCase):
    def row(self, **extra):
        base = dict(
            resUsedDate="20260101",
            resUsedTime="120000",
            resUsedAmount="1,234",
            resCancelYN="0",
            resMemberStoreName="가상 상점",
            resCardNo="fixture-private",
        )
        base.update(extra)
        return base

    def test_real_field_names_and_ambiguous_cancellations_keep_separate_counts(self):
        rows = [self.row(resCancelYN=status) for status in ("0", "1", "2", "3")]
        rows[1]["resUsedAmount"] = "-1234"
        rows.append(self.row(resUsedDate="20260230"))
        rows.append(self.row(resUsedAmount="not-an-amount"))
        result = summarize_approvals(rows)
        self.assertEqual(
            result.as_dict(),
            dict(total=6, approval=1, cancel=1, partial=1, declined=1, invalid=2),
        )
        self.assertNotIn("fixture-private", json.dumps(result.as_dict()))
        self.assertNotIn("resMemberStoreName", result.as_dict())

    def test_empty_and_single_row_are_valid_but_unknown_structure_is_not_zero(self):
        self.assertEqual(summarize_approvals([]).total, 0)
        self.assertEqual(summarize_approvals(self.row()).approval, 1)
        for value in (None, {}, {"unexpected": []}, "rows"):
            with self.assertRaises(CodefError) as error:
                summarize_approvals(value)
            self.assertEqual(error.exception.code, ErrorCode.INVALID_APPROVAL_LIST)


class ClientTests(unittest.TestCase):
    def test_client_holds_token_environment_and_summarizes(self):
        from codef_client import CardApprovalClient

        client = CardApprovalClient("fixture-token")
        with self.assertRaises(ValueError):
            CardApprovalClient("fixture-token", environment="https://evil.example")
        body = client.build_payload(
            issuer="kb",
            login_id="fixture-id",
            password="pw",
            start="20260101",
            end="20260107",
            public_key=PUBLIC_B64,
        )
        self.assertEqual(body["organization"], "0301")
        with patch(
            "codef_client.card.post_approval",
            return_value={"result": {"code": "CF-00000"}, "data": []},
        ) as post:
            data = client.query(
                issuer="kb",
                login_id="fixture-id",
                password="pw",
                start="20260101",
                end="20260107",
                public_key=PUBLIC_B64,
                answer_challenge=Mock(),
            )
        self.assertEqual(data, [])
        self.assertEqual(post.call_args.args[0], "fixture-token")
        self.assertEqual(client.summarize(data).total, 0)
