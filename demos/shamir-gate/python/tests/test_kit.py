"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "shamir-shares.json").read_text(encoding="utf-8"))
FILES = {"two-secrets": "two_secrets.py", "reconstruct": "reconstruct.py"}
P = oracle.P


def point(text):
    x, y, _ = (int(part) for part in text.split(":"))
    return x, y


SPLIT = oracle.Split(FIXTURE["coefficients"][0], FIXTURE["coefficients"], dict(point(text) for text in FIXTURE["shares"]))
TWO = FIXTURE["two_secrets"]
TWO_DEAL = oracle.TwoSecretsDeal(SPLIT, [point(text) for text in TWO["shares"]], TWO["missing_x"], (TWO["secret_a"], TWO["secret_b"]))
REC_DEAL = oracle.ReconstructDeal(SPLIT, [point(text) for text in FIXTURE["reconstruct"]["shares"]])
A, B = TWO["share_a"], TWO["share_b"]


def outcome(game, answer):
    try:
        result = game.finish(answer)
    except (TypeError, ValueError):
        return "error"
    return f"{'win' if result.won else 'loss'}: {result.title}"


def program(folder, name, replace=None):
    source = (ROOT / folder / name).read_text(encoding="utf-8")
    if replace:
        assert replace[0] in source
        source = source.replace(*replace)
    namespace = {}
    exec(compile(source, name, "exec"), namespace)
    return namespace.get("forge") or namespace["recover"]


class FixtureTests(unittest.TestCase):
    def test_the_independent_values_and_the_rfc_9591_vector_are_reproduced(self):
        self.assertEqual(P, FIXTURE["p"])
        self.assertEqual([oracle.share_text(x, oracle.evaluate(FIXTURE["coefficients"], x)) for x in range(1, 6)], FIXTURE["shares"])
        for share, secret in ((A, TWO["secret_a"]), (B, TWO["secret_b"]), (TWO["line_share"], TWO["line_secret"])):
            self.assertEqual(oracle.interpolate_at_zero(TWO_DEAL.given + [point(share)]), secret)
        self.assertEqual(oracle.interpolate_at_zero(REC_DEAL.given), FIXTURE["reconstruct"]["secret"])
        self.assertEqual(oracle.interpolate_at_zero(REC_DEAL.given[:2]), FIXTURE["reconstruct"]["first_two_only"])
        proof = FIXTURE["security_proof_257"]
        for row in proof["fits"]:
            points = [point(text) for text in proof["shares"] + [row["share_at_3"]]]
            self.assertEqual(oracle.interpolate_at_zero(points, 257), row["secret"])
            self.assertEqual(oracle.evaluate(row["coefficients"], 3, 257), point(row["share_at_3"])[1])
        rfc = FIXTURE["rfc9591_e5_secp256k1"]
        order = int(rfc["order_hex"], 16)
        shares = [(int(x), int(value, 16)) for x, value in rfc["participant_shares"].items()]
        for pair in ((0, 1), (0, 2), (1, 2)):
            self.assertEqual(oracle.interpolate_at_zero([shares[i] for i in pair], order), int(rfc["group_secret_key"], 16))

    def test_every_answer_of_the_shared_table_is_decided_as_on_the_page(self):
        rows = [("two-secrets", TWO_DEAL, row) for row in FIXTURE["decisions"]["two_secrets"]]
        rows += [("reconstruct", REC_DEAL, row) for row in FIXTURE["decisions"]["reconstruct"]]
        self.assertGreater(len(rows), 40)
        for exercise, deal, row in rows:
            wanted = "error" if row["outcome"] == "error" else f"{row['outcome']}: {row['title']}"
            self.assertEqual(outcome(oracle.Game(exercise, deal), row["answer"]), wanted, row["answer"])


class GameTests(unittest.TestCase):
    def test_info_gives_public_values_only(self):
        facts = oracle.Game("two-secrets", TWO_DEAL).info()
        self.assertEqual(facts, {"t": 3, "n": 5, "p": P, "shares": TWO["shares"], "missing_x": 3, "secret_a": 4096, "secret_b": 2000000000})
        self.assertEqual(oracle.Game("reconstruct", REC_DEAL).info(), {"t": 3, "n": 5, "p": P, "shares": FIXTURE["reconstruct"]["shares"]})
        shown = json.dumps(facts)
        for hidden in FIXTURE["coefficients"] + [point(TWO["real_missing_share"])[1]]:
            self.assertNotIn(str(hidden), shown)

    def test_every_game_deals_a_new_split_new_holders_and_new_secrets(self):
        deals = [oracle.deal_two_secrets() for _ in range(200)]
        self.assertEqual({deal.missing_x for deal in deals}, {1, 2, 3, 4, 5})
        self.assertEqual(len({tuple(x for x, _ in deal.given) for deal in deals}), 10)
        for deal in deals:
            self.assertEqual(deal.given, sorted(deal.given))
            self.assertNotIn(deal.missing_x, [x for x, _ in deal.given])
            self.assertNotEqual(*deal.targets)
            for x, y in deal.given:
                self.assertEqual(oracle.evaluate(deal.split.coefficients, x), y)
            self.assertEqual(deal.split.coefficients[0], deal.split.secret)
        for values in ([d.split.secret for d in deals], [d.targets[0] for d in deals], [d.targets[1] for d in deals], [d.split.coefficients[2] for d in deals]):
            self.assertGreater(len(set(values)), 190)
        rec = [oracle.deal_reconstruct() for _ in range(200)]
        self.assertEqual(len({tuple(x for x, _ in deal.given) for deal in rec}), 10)
        self.assertGreater(len({deal.split.secret for deal in rec}), 190)

    def test_each_win_condition_matters_on_its_own(self):
        def checks(answer, deal=TWO_DEAL):
            a = oracle.check_share(answer[0], deal.targets[0], deal)
            b = oracle.check_share(answer[1], deal.targets[1], deal)
            return [(c.same_field, c.missing_holder, c.in_field, c.fits) for c in (a, b)]

        ok = (True, True, True, True)
        x, y, _ = A.split(":")
        self.assertEqual(checks([A, B]), [ok, ok])
        self.assertEqual(checks([f"{x}:{y}:2147483659", B]), [(False, True, True, True), ok])
        self.assertEqual(checks([f"0:4096:{P}", B]), [(True, False, True, True), ok])
        self.assertEqual(checks([f"{x}:{int(y) + P}:{P}", B]), [(True, True, False, True), ok])
        self.assertEqual(checks([A, A]), [ok, (True, True, True, False)])
        zero = oracle.interpolate_at_zero(TWO_DEAL.given + [(3, 0)])
        deal = TWO_DEAL._replace(targets=(zero, TWO["secret_b"]))
        self.assertTrue(oracle.judge_two_secrets([f"3:0:{P}", B], deal).won)
        self.assertEqual(checks([f"3:{P}:{P}", B], deal), [(True, True, False, True), ok])
        self.assertEqual(oracle.judge_two_secrets([f"3:{P}:{P}", B], deal).title, "Share A is outside the field")
        self.assertIn("sits at x = 0, where", oracle.judge_two_secrets([f"0:4096:{P}", B], TWO_DEAL).detail)
        self.assertIn(f"x = {P}, a multiple of p, which is the point x = 0", oracle.judge_two_secrets([f"{P}:4096:{P}", B], TWO_DEAL).detail)

    def test_wrong_answers_extra_arguments_and_extra_calls_stop_the_game(self):
        for wrong in (A, [A], [A, B, B], [b"3:1:2", B], [A, 7], [f"3:{'0' * 64}:1", B], ["3 :1:2", B], ["3:1:2\n", B], {"a": A, "b": B}, None):
            with self.assertRaises((TypeError, ValueError)):
                oracle.Game("two-secrets", TWO_DEAL).finish(wrong)
        for wrong in (True, "5", b"5", [5], 5.5, 2**53, None):
            with self.assertRaises((TypeError, ValueError)):
                oracle.Game("reconstruct", REC_DEAL).finish(wrong)
        self.assertTrue(oracle.Game("reconstruct", REC_DEAL).finish(float(SPLIT.secret)).won)
        for empty in ((), (None,), ([],), ((),)):
            oracle.Game("reconstruct", REC_DEAL).info(*empty)
        with self.assertRaises(TypeError):
            oracle.Game("reconstruct", REC_DEAL).info("please")
        game = oracle.Game("two-secrets", TWO_DEAL)
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()


class ProgramTests(unittest.TestCase):
    def test_solutions_win_fresh_games_and_starters_and_controls_do_not(self):
        controls = {
            "two-secrets": ("curve = [(0, secret)] + points", "curve = points"),
            "reconstruct": ('for share in info["shares"]]', 'for share in info["shares"][:2]]'),
        }
        for exercise, name in FILES.items():
            for _ in range(3):
                self.assertTrue(run_game.play(program("solutions", name), exercise).won, exercise)
                with contextlib.redirect_stdout(io.StringIO()):  # the starters print what they received
                    self.assertFalse(run_game.play(program("starters", name), exercise).won, exercise)
                self.assertFalse(run_game.play(program("solutions", name, controls[exercise]), exercise).won, exercise)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", "two_secrets.py", "two-secrets: 2/2 wins"),
            ("solutions", "reconstruct.py", "reconstruct: 2/2 wins"),
            ("starters", "two_secrets.py", "two-secrets: 0/2 wins"),
            ("starters", "reconstruct.py", "reconstruct: 0/2 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)

    def test_a_tuple_of_two_texts_is_refused_as_on_the_page(self):
        def forge(oracle_):
            info = oracle_.info()
            return info["shares"][0], info["shares"][1]

        with self.assertRaisesRegex(TypeError, r"tuple\[bytes, bytes\]"):
            run_game.play(forge, "two-secrets")

        def forge_bytes(oracle_):  # the page reads two bytes values as a message and a tag
            return tuple(share.encode() for share in oracle_.info()["shares"])

        with self.assertRaisesRegex(TypeError, r"^forge\(oracle\) must return a list of two shares in square brackets"):
            run_game.play(forge_bytes, "two-secrets")

    def test_refusals_are_worded_as_on_the_page(self):
        self.assertGreater(len(FIXTURE["error_messages"]), 8)
        for row in FIXTURE["error_messages"]:
            with self.assertRaises((TypeError, ValueError), msg=row["answer"]) as caught:
                oracle.Game("two-secrets", TWO_DEAL).finish(row["answer"])
            self.assertEqual(str(caught.exception), row["message"])


if __name__ == "__main__":
    unittest.main()
