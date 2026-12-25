import contextlib
import io
import itertools
import math
import string
import unittest
from unittest import mock

import Password_Generator as pg


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        pg.main(list(args))
    return out.getvalue().splitlines(), err.getvalue()


class GenerateTests(unittest.TestCase):
    def test_every_type_present_at_any_length(self):
        pools = pg.build_pools()
        for length in (8, 9, 20, 100):
            for _ in range(200):
                password = pg.generate_password(length)
                self.assertEqual(len(password), length)
                for pool in pools:
                    self.assertTrue(set(password) & set(pool))

    def test_redraws_when_a_type_is_missing(self):
        with mock.patch.object(pg.secrets, "choice", side_effect="aaaaaaaa" "aaaaaaa1"):
            self.assertEqual(pg.generate_password(8, ["a", "1"]), "aaaaaaa1")

    def test_rejects_short_length(self):
        with self.assertRaises(ValueError):
            pg.generate_password(7)


class PoolTests(unittest.TestCase):
    def test_exclude_ambiguous(self):
        pools = pg.build_pools(exclude_ambiguous=True)
        self.assertFalse(set("".join(pools)) & set(pg.AMBIGUOUS))

    def test_duplicate_symbols_collapse(self):
        self.assertEqual(pg.build_pools(symbols="!!-")[-1], "!-")

    def test_invalid_choices(self):
        for kwargs in (
            {"symbols": "a!"},
            {"symbols": " "},
            {"symbols": "|", "exclude_ambiguous": True},
            {"lower": False, "upper": False, "digits": False, "symbols": ""},
        ):
            with self.subTest(kwargs), self.assertRaises(ValueError):
                pg.build_pools(**kwargs)


class EntropyTests(unittest.TestCase):
    def test_matches_brute_force(self):
        pools = ["ab", "1", "!"]
        count = sum(
            all(set(candidate) & set(pool) for pool in pools)
            for candidate in itertools.product("".join(pools), repeat=5)
        )
        self.assertAlmostEqual(pg.entropy_bits(5, pools), math.log2(count))


class PassphraseTests(unittest.TestCase):
    def test_wordlist_is_complete(self):
        words = pg.load_words()
        self.assertEqual(len(words), 7776)
        self.assertEqual(len(set(words)), 7776)

    def test_joins_words(self):
        words = pg.generate_passphrase(5, ["apple", "pear"]).split("-")
        self.assertEqual(len(words), 5)
        self.assertLessEqual(set(words), {"apple", "pear"})

    def test_rejects_too_few_words(self):
        with self.assertRaises(ValueError):
            pg.generate_passphrase(3, ["apple"])


class CliTests(unittest.TestCase):
    def test_defaults(self):
        lines, err = run_cli()
        self.assertEqual([len(line) for line in lines], [pg.DEFAULT_LENGTH])
        self.assertEqual(err, "")

    def test_options(self):
        lines, err = run_cli("-l", "12", "-n", "5", "--no-symbols", "-s")
        self.assertEqual(len(lines), 5)
        for line in lines:
            self.assertEqual(len(line), 12)
            self.assertTrue(line.isalnum())
        self.assertIn("bits", err)

    def test_custom_symbols(self):
        (password,), _ = run_cli("--symbols=-_")
        self.assertLessEqual(set(password) & set(string.punctuation), set("-_"))

    def test_words(self):
        lines, err = run_cli("--words", "6", "-n", "3", "-s")
        self.assertEqual(len(lines), 3)
        for line in lines:
            # A few words in the list contain a hyphen themselves.
            self.assertRegex(line, r"^[a-z]+(-[a-z]+){5,}$")
        self.assertIn("78 bits", err)

    def test_bad_input_exits_with_usage_error(self):
        for args in (
            ["-l", "7"], ["-l", "abc"], ["-n", "0"], ["--symbols="], ["--symbols=a"],
            ["--no-symbols", "--symbols=!"],
            ["--words", "3"], ["--words", "6", "-l", "20"],
            ["--words", "6", "--no-digits"], ["--words", "6", "--symbols="],
            ["--no-lower", "--no-upper", "--no-digits", "--no-symbols"],
        ):
            with self.subTest(args), self.assertRaises(SystemExit) as caught:
                run_cli(*args)
            self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
