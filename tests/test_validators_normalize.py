import random
import unittest

import helpers  # noqa: F401  (sets sys.path)
from voiceguard.generator import make_aadhaar, make_card
from voiceguard.normalize import compact_short_tokens, digit_runs, lexical, numeralize
from voiceguard.validators import (is_aadhaar, is_card_number, luhn_valid, verhoeff_check_digit,
                                   verhoeff_valid)


class TestChecksums(unittest.TestCase):
    def test_luhn_known_vectors(self):
        self.assertTrue(luhn_valid("4111111111111111"))
        self.assertTrue(luhn_valid("79927398713"))
        self.assertFalse(luhn_valid("4111111111111112"))
        self.assertFalse(luhn_valid(""))
        self.assertFalse(luhn_valid("41a1"))

    def test_card_requires_iin_and_length(self):
        self.assertTrue(is_card_number("4111111111111111"))
        self.assertFalse(is_card_number("9111111111111117"))   # no such IIN
        self.assertFalse(is_card_number("411111111111"))       # too short

    def test_verhoeff_known_vector(self):
        self.assertTrue(verhoeff_valid("2363"))
        self.assertEqual(verhoeff_check_digit("236"), "3")
        self.assertFalse(verhoeff_valid("2364"))

    def test_aadhaar_rules(self):
        rng = random.Random(1)
        for _ in range(200):
            a = make_aadhaar(rng)
            self.assertTrue(is_aadhaar(a), a)
            bad = a[:-1] + str((int(a[-1]) + 1) % 10)
            self.assertFalse(is_aadhaar(bad))     # Verhoeff catches every single-digit error
        self.assertFalse(is_aadhaar("1" + "0" * 11))    # cannot start with 0/1

    def test_generated_cards_valid(self):
        rng = random.Random(2)
        for _ in range(200):
            self.assertTrue(is_card_number(make_card(rng)))


class TestNormalisation(unittest.TestCase):
    def test_spoken_digits_english_hindi_double(self):
        self.assertEqual(digit_runs("four one one one double one"), ["411111"])
        self.assertEqual(digit_runs("char ek ek ek"), ["4111"])
        self.assertEqual(digit_runs("triple nine"), ["999"])

    def test_separators_join_runs(self):
        self.assertEqual(digit_runs("4111-1111 1111.1111"), ["4111111111111111"])

    def test_ambiguous_words_not_numbers_in_prose(self):
        self.assertEqual(digit_runs("I do 2 things"), ["2"])
        self.assertEqual(digit_runs("oh no, 5 things"), ["5"])
        self.assertEqual(digit_runs("ek do teen"), ["123"])

    def test_unicode_obfuscation(self):
        self.assertEqual(digit_runs("４１１１"), ["4111"])          # full-width
        self.assertEqual(digit_runs("4​1​1​1"), ["4111"])            # zero-width

    def test_lexical_leet_spacing_repeats(self):
        target = lexical("guaranteed")
        for v in ["GU4R4NT33D", "g u a r a n t e e d", "g.u.a.r.a.n.t.e.e.d", "guaaaaranteed"]:
            self.assertEqual(lexical(v), target, v)

    def test_lexical_keeps_pure_numbers(self):
        self.assertIn("4111", lexical("card 4111"))

    def test_pan_candidates_token_aligned(self):
        self.assertIn("ABCPE1234F", compact_short_tokens("a b c p e 1 2 3 4 f"))
        self.assertIn("ABCPE1234F", compact_short_tokens("ABCPE 1234 F"))
        # ordinary words must not merge into a PAN-shaped string
        self.assertNotIn("ABCPE1234F", compact_short_tokens("the abcpe12 34f thing"))

    def test_numeralize_preserves_words(self):
        self.assertEqual(numeralize("OTP is four two"), "otp is 42")


if __name__ == "__main__":
    unittest.main()
