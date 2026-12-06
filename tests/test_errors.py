"""Error codes and the message catalog are separate, and stay that way."""

import unittest

from codef_client import CodefError, ErrorCode, ProviderHint, Topic, messages


def error_codes():
    return {
        name: value
        for name, value in vars(ErrorCode).items()
        if not name.startswith("_") and isinstance(value, str)
    }


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self._catalogs = {
            language: dict(catalog) for language, catalog in messages.CATALOGS.items()
        }
        messages.set_language("ko")

    def tearDown(self):
        messages.CATALOGS.clear()
        messages.CATALOGS.update(self._catalogs)
        messages.set_language("ko")

    def test_every_error_code_has_a_message_in_every_built_in_language(self):
        for language in messages.available_languages():
            for name, code in error_codes().items():
                with self.subTest(language=language, code=name):
                    self.assertTrue(messages.has_key(code, language))

    def test_codes_are_stable_identifiers_not_sentences(self):
        for name, code in error_codes().items():
            with self.subTest(code=name):
                self.assertRegex(code, r"^[a-z][a-z0-9_]*$")
                self.assertNotIn(" ", code)
        self.assertEqual(len(set(error_codes().values())), len(error_codes()))

    def test_codes_are_not_built_into_the_logic(self):
        """The logic must not hold the sentences the catalog owns.

        Issuer brand names and the keywords used to read an issuer's own wording
        are data the matching needs, so only catalog sentences are checked.
        """
        import inspect

        from codef_client import card, connection, errors

        source = "\n".join(
            inspect.getsource(module) for module in (card, connection, errors)
        )
        for code, template in messages.KOREAN.items():
            sentence = template.split("{")[0].strip()
            if len(sentence) < 12:
                continue
            with self.subTest(code=code):
                self.assertNotIn(sentence, source)

    def test_provider_specific_codes_have_their_own_message(self):
        for code in (
            "CF-12108",
            "CF-12401",
            "CF-12834",
            "CF-12851",
            "CF-12850",
            "CF-04034",
        ):
            with self.subTest(code=code):
                self.assertTrue(messages.has_key(f"provider.{code}"))
                error = CodefError(ErrorCode.PROVIDER_ERROR, provider_code=code)
                self.assertNotEqual(
                    str(error), str(CodefError(ErrorCode.PROVIDER_ERROR))
                )
                self.assertIn(code, str(error))


class RenderingTests(unittest.TestCase):
    def setUp(self):
        self._catalogs = {
            language: dict(catalog) for language, catalog in messages.CATALOGS.items()
        }
        messages.set_language("ko")

    def tearDown(self):
        messages.CATALOGS.clear()
        messages.CATALOGS.update(self._catalogs)
        messages.set_language("ko")

    def test_default_language_is_korean_and_english_is_built_in(self):
        self.assertEqual(messages.get_language(), "ko")
        error = CodefError(ErrorCode.INVALID_PERIOD, params={"max_days": 7})
        self.assertEqual(
            str(error), "조회 기간은 YYYYMMDD 형식의 최대 7일이어야 합니다."
        )
        self.assertEqual(
            error.message("en"),
            "The period must be YYYYMMDD dates spanning at most 7 days.",
        )

    def test_language_can_be_set_globally_or_per_call(self):
        messages.set_language("en")
        error = CodefError(ErrorCode.INVALID_PERIOD, params={"max_days": 7})
        self.assertIn("7 days", str(error))
        self.assertIn("YYYYMMDD 형식", error.message("ko"))
        with self.assertRaises(ValueError):
            messages.set_language("xx")

    def test_a_catalog_can_be_replaced_without_touching_the_logic(self):
        messages.register_catalog(
            "ko",
            {
                "invalid_period": "조회 기간은 최대 {max_days}일입니다.",
                "provider_error": "조회 실패 ({provider_code})",
            },
        )
        self.assertEqual(
            str(CodefError(ErrorCode.INVALID_PERIOD, params={"max_days": 7})),
            "조회 기간은 최대 7일입니다.",
        )
        # Keys left out of the new catalog keep their built-in text.
        self.assertIn(
            "카드사 비밀번호", messages.message_for("invalid_password_or_key")
        )

    def test_unknown_codes_render_as_the_code_itself(self):
        error = CodefError("some_future_code")
        self.assertEqual(str(error), "some_future_code")
        self.assertEqual(error.message("en"), "some_future_code")

    def test_parameters_missing_from_a_template_do_not_raise(self):
        self.assertEqual(
            messages.message_for("invalid_period"),
            "조회 기간은 YYYYMMDD 형식의 최대 {max_days}일이어야 합니다.",
        )


class ProviderHintTests(unittest.TestCase):
    def tearDown(self):
        messages.set_language("ko")

    def test_hint_renders_every_part_in_both_languages(self):
        hint = ProviderHint(
            official=("CF-12831",),
            topics=(Topic.EXTRA_AUTHENTICATION,),
            parameters=("phoneNo", "telecom"),
            detail_code="CF-12401",
        )
        korean = hint.describe("ko")
        self.assertIn("기관 상세 코드: CF-12401", korean)
        self.assertIn("공식 코드 안내", korean)
        self.assertIn("추가 본인 인증", korean)
        self.assertIn("phoneNo, telecom", korean)
        english = hint.describe("en")
        self.assertIn("Issuer detail code: CF-12401", english)
        self.assertIn("extra identity verification", english)
        self.assertNotIn("추가", english)

    def test_parameters_none_and_empty_mean_different_things(self):
        self.assertNotIn("키:", ProviderHint().describe())
        self.assertIn("확인 불가", ProviderHint(parameters=()).describe())
        self.assertIn("unknown", ProviderHint(parameters=()).describe("en"))

    def test_error_text_carries_a_code_once_and_never_the_provider_text(self):
        error = CodefError(
            ErrorCode.PROVIDER_ERROR,
            provider_code="CF-12834",
            hint=ProviderHint(topics=(Topic.PASSWORD_CHANGE,)),
        )
        text = str(error)
        self.assertEqual(text.count("CF-12834"), 1)
        self.assertIn("카드 비밀번호 오류", text)
        self.assertIn("비밀번호 변경·만료", text)
        self.assertEqual(text, error.message())

    def test_error_messages_never_repeat_caller_values(self):
        error = CodefError(ErrorCode.INVALID_LOGIN_ID, params={"issuer": "삼성카드"})
        self.assertIn("삼성카드", str(error))
        for value in ("fixture-id", "fixture-password", "010-0000-0000", "0001010"):
            self.assertNotIn(value, str(error))
