# Shamir Gate Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-shamir-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/two_secrets.py` and read it. It already reads the shares for you and prints
   what the game gives you.
2. Run it. It returns the same share twice, so it wins no games yet.

   ```sh
   python3 run_game.py starters/two_secrets.py
   ```

3. Change the program until it wins. Then do the same with `starters/reconstruct.py`.

On Windows, type `py` instead of `python3`.

## The split

Every game is a new 3-of-5 split, as the Gate makes one. The field is the whole numbers mod
p = 2147483647 (2^31 - 1). The dealer picks a new secret and a new polynomial
f(x) = secret + a1·x + a2·x² mod p, with a1 and a2 drawn at random from the whole field, and
gives shareholder x the share `"x:f(x):p"`, for x = 1 to 5. Any 3 shares fix f, and the secret
is f(0). A share at x = 0 would be the secret itself, not a share.

All arithmetic is mod p. In Python, `pow(d, -1, p)` is the number that undoes "times d" mod p,
so `b * pow(d, -1, p) % p` is b divided by d. The lab's Polynomial tab steps through Lagrange
interpolation with small numbers.

## The two exercises

| File | Your program receives from `oracle.info()` | It must return |
| --- | --- | --- |
| `two_secrets.py` | `"shares"` (the two shares you hold), `"missing_x"`, `"secret_a"`, `"secret_b"` | `[share_a, share_b]`, a list of two share texts |
| `reconstruct.py` | `"shares"` (three shares) | the secret, one whole number (`int`) |

Both dictionaries also hold `"t"` (3), `"n"` (5) and `"p"` (2147483647). Call `oracle.info()`
with nothing between the parentheses. It is free, up to 8 times per game, and returns the same
dictionary every time. You return one answer per game.

**two-secrets.** You hold the shares of two shareholders. `"missing_x"` is the x of a third
shareholder whose share you do not hold, and `"secret_a"` and `"secret_b"` are two different
whole numbers from 0 to p - 1. Return two shares for that third shareholder, share_a and
share_b: together with the two shares you hold, share_a must reconstruct to secret_a and
share_b to secret_b. You win when share_a and share_b each

- name this split's prime, p = 2147483647,
- sit at x = missing_x,
- have a value y from 0 to p - 1, and
- together with the two shares you hold, reconstruct to their own secret.

Return the two shares as a list in square brackets: `return [share_a, share_b]`. A pair without
brackets (`return a, b`) is refused: the page and `run_game.py` read such a pair as a message and
a tag. A share is at most 64 characters, digits and two colons only.

**reconstruct.** You hold the shares of three of the five shareholders, chosen at random in
every game. You win when you return the secret, the value of the polynomial at x = 0, as one
whole number from 0 to p - 1. Reduce it with `% p` first: a whole number larger than
2^53 - 1 cannot be sent to the page, and `run_game.py` refuses it in the same way.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What to expect

- The worked programs win every game.
- The starters win nothing. In two-secrets both shares are equal, so they give one secret and
  cannot fit two different ones. In reconstruct, 0 is the secret in only one game in p.
- A two-secrets program that leaves out the point (0, secret) also returns two equal shares and
  wins nothing.
- A reconstruction from only two of the three shares returns the value at x = 0 of the straight
  line through them, secret - a2·x1·x2. That is the secret only when a2 = 0: one game in p,
  about one in 2.1 billion.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the dealer and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`. The fixture also holds the published 2-of-3 test
  vector of RFC 9591, Appendix E.5.

This is a teaching split with small numbers. Two shares give no information about the secret,
and three shares give it exactly. Plain shares carry no proof of where they came from:
verifiable secret sharing (RFC 9591, Appendix C.2) adds that check.
