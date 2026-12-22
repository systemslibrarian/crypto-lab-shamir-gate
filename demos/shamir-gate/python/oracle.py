"""The Shamir Gate game: a dealer splits a secret into 5 shares, and any 3 of them rebuild it.

Every game makes a new secret and a new polynomial of degree at most 2 over the field of
whole numbers mod p = 2^31 - 1, and gives each of the 5 shareholders x = 1..5 the share
"x:y:p", where y is the polynomial's value at x.

two-secrets: you hold 2 shares. Write the missing third share twice: once so that the three
shares reconstruct to secret_a, and once for secret_b.
reconstruct: you hold 3 shares. Return the secret.

This file is a separate Python version of the game on the page. It uses only the Python
standard library.
"""

import re
import secrets
from collections import namedtuple

EXERCISES = ("two-secrets", "reconstruct")
P = 2**31 - 1
T = 3
N = 5
INFO_LIMIT = 8
SHARE_TEXT_LIMIT = 64
SAFE_INTEGER = 2**53 - 1
SHARE_FORMAT = re.compile(r"[0-9]+:[0-9]+:[0-9]+")

Split = namedtuple("Split", "secret coefficients shares")
TwoSecretsDeal = namedtuple("TwoSecretsDeal", "split given missing_x targets")
ReconstructDeal = namedtuple("ReconstructDeal", "split given")
Check = namedtuple("Check", "x y p duplicate same_field missing_holder in_field fits reconstructed")
Result = namedtuple("Result", "won title detail")


def evaluate(coefficients, x, p=P):
    """The polynomial's value at x, mod p (Horner's method)."""
    value = 0
    for coefficient in reversed(coefficients):
        value = (value * x + coefficient) % p
    return value


def interpolate_at_zero(points, p=P):
    """f(0) of the polynomial through the points, mod p, as in RFC 9591, Appendix C.1.1."""
    xs = [x for x, _ in points]
    total = 0
    for x_i, y_i in points:
        numerator, denominator = 1, 1
        for x_j in xs:
            if x_j != x_i:
                numerator = numerator * x_j % p
                denominator = denominator * (x_j - x_i) % p
        total = (total + y_i * numerator * pow(denominator, p - 2, p)) % p
    return total


def share_text(x, y):
    return f"{x}:{y}:{P}"


def new_split():
    secret = secrets.randbelow(P)
    coefficients = [secret] + [secrets.randbelow(P) for _ in range(T - 1)]
    return Split(secret, coefficients, {x: evaluate(coefficients, x) for x in range(1, N + 1)})


def shuffled_holders():
    holders = list(range(1, N + 1))
    for last in range(len(holders) - 1, 0, -1):
        pick = secrets.randbelow(last + 1)
        holders[last], holders[pick] = holders[pick], holders[last]
    return holders


def deal_two_secrets():
    split = new_split()
    first, second, missing_x = shuffled_holders()[:3]
    given = sorted([(first, split.shares[first]), (second, split.shares[second])])
    secret_a = secrets.randbelow(P)
    secret_b = secrets.randbelow(P)
    while secret_b == secret_a:
        secret_b = secrets.randbelow(P)
    return TwoSecretsDeal(split, given, missing_x, (secret_a, secret_b))


def deal_reconstruct():
    split = new_split()
    return ReconstructDeal(split, sorted((x, split.shares[x]) for x in shuffled_holders()[:3]))


def python_kind(item):
    """What a returned item is, in the same words as the page."""
    if item is None:
        return "None"
    if isinstance(item, bool):
        return "True or False"
    if isinstance(item, (int, float)):
        return "a number"
    if isinstance(item, (list, tuple)):
        return "a list"
    return "a dictionary"


def text_length(text):
    """The length of a text as the page counts it (UTF-16 code units)."""
    return len(text.encode("utf-16-le")) // 2


def read_shares(answer):
    """The answer of two-secrets: exactly two share texts. A broken rule is an error, never a loss."""
    # The page receives a pair (two bytes values) as a message and a tag, not as a list.
    if not isinstance(answer, (list, tuple)) or (isinstance(answer, tuple) and len(answer) == 2):
        raise TypeError('forge(oracle) must return a list of two shares in square brackets, [share_a, share_b], each a text such as "3:123:2147483647".')
    if len(answer) != 2:
        raise ValueError(f"forge(oracle) must return exactly two shares, [share_a, share_b], but the list has {len(answer)}.")
    for index, item in enumerate(answer):
        name = "Share A" if index == 0 else "Share B"
        if isinstance(item, bytes):
            raise TypeError(f'{name} is bytes. Return each share as text (str), for example f"{{x}}:{{y}}:{{p}}".')
        if not isinstance(item, str):
            raise TypeError(f'{name} must be a text (str) such as "3:123:2147483647", but it is {python_kind(item)}.')
        if text_length(item) > SHARE_TEXT_LIMIT:
            raise ValueError(f"{name} has {text_length(item)} characters, but a share has at most {SHARE_TEXT_LIMIT}.")
        if not SHARE_FORMAT.fullmatch(item):
            raise ValueError(f"{name} must look like the shares you hold: x:y:p, three whole numbers in decimal joined by colons, with no spaces or signs.")
    return list(answer)


def check_share(text, target, deal):
    x, y, p = (int(part) for part in text.split(":"))
    duplicate = any(x == given_x for given_x, _ in deal.given)
    new_holder = all((x - given_x) % P != 0 for given_x, _ in deal.given)
    reconstructed = interpolate_at_zero(list(deal.given) + [(x % P, y % P)]) if new_holder else None
    return Check(x, y, p, duplicate, p == P, x == deal.missing_x, y < P, reconstructed == target, reconstructed)


def all_met(check):
    return check.same_field and check.missing_holder and check.in_field and check.fits


def explain_share(label, check, target_name, target, deal):
    if check.duplicate:
        return Result(False, f"{label} repeats a shareholder", f"you already hold the share of x = {check.x}; use x = {deal.missing_x}")
    if not check.same_field:
        return Result(False, f"{label} is from another split", f"it names the prime {check.p}; write p = {P}")
    if not check.missing_holder:
        if check.x % P != 0:
            return Result(False, f"{label} is not the missing share", f"it sits at x = {check.x}; the missing shareholder is x = {deal.missing_x}")
        where = "x = 0" if check.x == 0 else f"x = {check.x}, a multiple of p, which is the point x = 0"
        return Result(False, f"{label} is not the missing share", f"it sits at {where}, where the value is the secret itself; use x = {deal.missing_x}")
    if not check.in_field:
        return Result(False, f"{label} is outside the field", f"y = {check.y} is not smaller than p = {P}; reduce it with % p")
    if not check.fits:
        return Result(False, f"{label} gives a different secret", f"it reconstructs to {check.reconstructed}, not to {target_name} = {target}")
    return None


def judge_two_secrets(answer, deal):
    """Check both shares and name the first thing that went wrong (Share A before Share B)."""
    a = check_share(answer[0], deal.targets[0], deal)
    b = check_share(answer[1], deal.targets[1], deal)
    if all_met(a) and all_met(b):
        return Result(True, "Both secrets fit the same two shares", f"they reconstruct to {deal.targets[0]} and {deal.targets[1]}")
    swapped = not a.fits and not b.fits and a.reconstructed == deal.targets[1] and b.reconstructed == deal.targets[0]
    if swapped and all_met(a._replace(fits=True)) and all_met(b._replace(fits=True)):
        return Result(False, "The two shares are swapped", "return the share for secret_a first")
    return (explain_share("Share A", a, "secret_a", deal.targets[0], deal)
            or explain_share("Share B", b, "secret_b", deal.targets[1], deal))


def read_secret(answer):
    """The answer of reconstruct: one whole number, as the page reads it."""
    if isinstance(answer, bool):
        raise TypeError("recover(oracle) returned True or False. Return the secret as a whole number (int).")
    if isinstance(answer, int) and abs(answer) <= SAFE_INTEGER:
        return answer
    if isinstance(answer, float) and answer.is_integer() and abs(answer) <= SAFE_INTEGER:
        return int(answer)  # the page cannot tell 5.0 from 5
    if isinstance(answer, str):
        raise TypeError("recover(oracle) returned text. Return the secret as a whole number (int), for example int(text).")
    raise TypeError("recover(oracle) must return the secret as one whole number (int).")


def judge_reconstruct(answer, deal):
    if answer == deal.split.secret:
        return Result(True, "Secret reconstructed", f"the secret of this split is {deal.split.secret}")
    if not 0 <= answer < P:
        return Result(False, "Not a number in the field", f"a secret is a whole number from 0 to {P - 1}; reduce your result with % p")
    return Result(False, "Not the secret", f"the secret of this split is {deal.split.secret}; use all three shares")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, deal=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        if exercise == "two-secrets":
            self._deal = deal or deal_two_secrets()
            self._info = {
                "t": T, "n": N, "p": P,
                "shares": [share_text(x, y) for x, y in self._deal.given],
                "missing_x": self._deal.missing_x,
                "secret_a": self._deal.targets[0],
                "secret_b": self._deal.targets[1],
            }
        else:
            self._deal = deal or deal_reconstruct()
            self._info = {"t": T, "n": N, "p": P, "shares": [share_text(x, y) for x, y in self._deal.given]}
        self._calls = 0

    def info(self, *arguments):
        """The public facts of this game: t, n, p, your shares and, in two-secrets, the missing x and the two secrets."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        empty = not arguments or (len(arguments) == 1 and (arguments[0] is None or (isinstance(arguments[0], (list, tuple)) and len(arguments[0]) == 0)))
        if not empty:
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {key: list(value) if isinstance(value, list) else value for key, value in self._info.items()}

    def finish(self, answer):
        if self._exercise == "two-secrets":
            return judge_two_secrets(read_shares(answer), self._deal)
        return judge_reconstruct(read_secret(answer), self._deal)


def create_game(exercise):
    return Game(exercise)
