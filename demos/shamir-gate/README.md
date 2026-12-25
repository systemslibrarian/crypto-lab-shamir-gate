# Shamir-Gate

## What It Is

Shamir-Gate demonstrates **Shamir's Secret Sharing (SSS)**, the threshold scheme Adi
Shamir published in *How to Share a Secret* (1979). A secret is encoded as the constant
term of a random polynomial of degree at most t-1 over a **prime field GF(p)** — every
non-constant coefficient, the leading one included, is drawn uniformly from the full field,
so the sub-threshold shares add no information given a fixed public field. Each of the *n*
shares is a point `(x, f(x) mod p)`. Any **t** shares reconstruct the secret by Lagrange
interpolation at x = 0, so the split tolerates **n−t** missing shares when t valid shares
remain available. Below threshold, observations are compatible with every field element
in the fixed-field experiment and leave the prior distribution unchanged. The Gate’s
public prime depends on the entered secret, so that parameter reveals its encoded size range.

All arithmetic uses JavaScript `BigInt` over a prime modulus — **no floating point in the
math layer**, and all randomness comes from `crypto.getRandomValues`. The demo also pairs
SSS with **AES-256-GCM** (via the Web Crypto API) to show the canonical pattern: encrypt a
message, then split the 256-bit key into threshold shares using the prime `p = 2²⁵⁶ + 297`.

A separate exhibit implements Naor and Shamir's binary **2-out-of-2 visual secret
sharing** construction from Sections 2–3 of *Visual Cryptography* (EUROCRYPT 1994).
Each source pixel draws one of the six four-subpixel weight-two patterns uniformly:
white uses identical share blocks, black uses complementary blocks, and aligned
transparencies reconstruct with Boolean OR. The exhibit exhaustively proves equality of
the complete labeled one-share block distributions; it does not use appearance or
per-subpixel marginals as a substitute for that proof.

The last tab, **Challenge**, is an exercise in Python that runs in the page. Students write the
missing third share that makes two shares fit any secret the game names, then reconstruct a
secret from three shares with Lagrange interpolation, and measure both over fresh splits.

## When to Use It

- **Distributed key custody** — split a backup protection key across parties for organizational escrow.
- **Backup seed phrases** — store a wallet seed as k-of-n shares in separate locations; recovery remains possible while k valid shares are available.
- **Multi-party authorization** — require a quorum (e.g. 3-of-5) to approve a sensitive action; the secret is recoverable only when enough parties cooperate.
- **Threshold file encryption** — combine SSS key-splitting with AES-256-GCM to protect data at rest while distributing trust.
- **Visual 2-of-2 teaching** — examine pixel expansion, physical OR reconstruction,
  exact one-share privacy, and mask-reuse failure in the bounded binary construction.
- **When *not* to use it** — plain SSS is not verifiable: shareholders cannot prove a share is valid without revealing it, and a malicious dealer can hand out bad shares. For that, use Verifiable Secret Sharing (VSS) or a threshold signature scheme like FROST.

## Live Demo

[**systemslibrarian.github.io/crypto-lab-shamir-gate/**](https://systemslibrarian.github.io/crypto-lab-shamir-gate/)

Ten interactive tabs:

1. **Lesson** — a guided eight-step arc (encode → field → polynomial → shares → fail below threshold → reconstruct → split a key → limits) with "predict before reveal" checkpoints.
2. **The Gate** — choose a *t-of-n* threshold, split a text secret into share strings, and reconstruct it. Below *t*, interpolation still returns a candidate. It may match the secret by coincidence, and it does not unlock the Gate.
3. **Polynomial** — animates the GF(p) polynomial on a canvas (y wraps mod p; arithmetic stays exact), toggles share points, steps through Lagrange interpolation, offers a discrete-points view, and renders a text **points table** alternative for screen readers.
4. **Security Proof** — shows multiple polynomials of degree ≤ 2 through the same two shares, plus an interactive lab: type **any** candidate secret and watch it stay consistent ("observed shares eliminate 0 of 257 possible secrets"). All 257 secrets qualify, including S = 10, whose fit is the degree-1 line f(x) = 10 + 65x — a generator that forced the leading coefficient nonzero could never produce it, and the count would be 1 of 257 eliminated rather than 0.
5. **Visual Shares** — edit a bounded binary image, draw a fresh exact-uniform mask for every pixel, inspect both expanded shares, reconstruct from their actual bits with physical OR, compare digital XOR, enumerate every one-share block probability, and run mask-reuse, scramble-only, and missing-share controls. The browser explicitly does not model printing, alignment error, opacity, authenticity, or general k-of-n visual cryptography.
6. **AES Vault** — encrypt with AES-256-GCM, split the key into shares, reconstruct from *t* shares, decrypt. Includes a callout separating encryption / secret-sharing / key-custody and a production-readiness disclaimer.
7. **Failure Lab** — trigger eight deliberate failures (duplicate x, mixed splits, malformed input, sub-threshold, oversized secret, corrupted digit, wrong IV, wrong key share) and see each classified as *formatting*, *mathematical*, *cryptographic*, or *operational*.
8. **Real World** — where SSS is deployed (FROST/RFC 9591, HSMs, CA ceremonies, cold storage, two-person rules, MPC) plus a Sources & standards list.
9. **Adi Shamir** — a short profile of the *S* in RSA.
10. **Challenge** — write Python in the page: fit two named secrets to the same two shares by writing the missing third share, then reconstruct a secret from three shares. Every game is a fresh 3-of-5 split. See [Challenge](#challenge-two-shares-fit-any-secret-three-shares-give-it) below.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-shamir-gate.git
cd crypto-lab-shamir-gate/demos/shamir-gate
npm install
npm run dev        # start the dev server
npm test           # the Python kit tests, then the GF(p) + AES unit suite
npm run build      # typecheck, then build for production
npm run test:e2e   # Playwright: functional claims + WCAG 2.1 AA gate
npm run test:mutations # 14 visual-sharing mutations, each killed by a named test
```

`npm run test:e2e` (and `test:a11y`, the same run) builds first and serves the
production bundle, so what is driven is what ships.

**Functional browser gate:** `e2e/claims.spec.ts` drives the built page and asserts the
numbers each tab puts on screen — checked against each other and against the GF(p)
arithmetic redone inside the test, not against constants. The polynomial the Gate
publishes must actually pass through the shares it listed and its constant term must be
the integer it called the secret; any t of those shares must interpolate back to it; the
sub-threshold value it prints must be the one Lagrange really gives, while the verdict must stay locked even when the candidate matches; the Polynomial tab's points must all lie on one degree-<t curve while
its table caption, canvas label and Lagrange stepper agree on whether the threshold is
met; every Security Proof candidate must genuinely evaluate to f(1)=75 and f(2)=140; and
the AES shares must reconstruct the very key displayed above them. Every failure path is
asserted to reach its state *and* name its cause — malformed, duplicate-x, mixed-split
and empty share sets, an out-of-field secret, a below-threshold decrypt, and a tampered
key share, which must fail the GCM tag check and leak no plaintext. Uncaught page
exceptions fail the run. The visual-sharing browser checks parse the rendered source and
share bit matrices, independently recompute every same/complement relation and OR/XOR
cell, derive weights and contrast, enumerate the visible distribution table, exercise all
three controls, and prove stale results retire when the source or size changes.

The unit suite (76 tests besides the Challenge's 10) verifies the field arithmetic, the share round-trip across
**every** t-subset of n, the threshold theorem (for any candidate secret a consistent
polynomial through the t-1 shares exists), the end-to-end AES key-split → reconstruct →
decrypt flow (`math`/`crypto` specs), the share-validation failure taxonomy (`shares`
spec), all six visual patterns and their complete distributions, exact OR/XOR behavior,
rejection sampling, malformed-input refusals and negative controls (`visual` spec), and a
jsdom UI smoke test (`ui-smoke` spec) that mounts every tab and exercises the prediction,
proof-lab, visual-sharing, and failure-lab wiring.

**Mutation gate.** `scripts/visual-mutations.mjs` replays 14 recipes over `visual.ts` and
`visual-ui.ts` against a clean baseline, and a recipe counts as caught only when the whole
unit suite and the build pass unmutated, its named owning test is green, the patch produces
a non-empty diff and moves the production bundle hash, that one test then fails (a timeout,
a crash, a missing module or a type error is refused rather than counted), and the source
and bundle are restored byte for byte with the owner green again. Owners were chosen from
observed kills: eleven are tests in the `visual` spec and three are the smoke test that
generates, reconstructs and retires stale results. It runs in `deploy.yml` ahead of the
build and uploads `mutation-evidence.json`. Measured on 2026-10-27: 14 of 14 caught.
`node scripts/visual-mutations.mjs "<name>"` replays one.

## Challenge: two shares fit any secret, three shares give it

The Challenge tab (also opened by `#challenge`) runs student Python in the page with Pyodide.
Every game deals a fresh 3-of-5 split with the lab's own `generateShares` over the field of
whole numbers mod p = 2147483647 (2^31 − 1, one of the lab's field primes), with the secret and
both coefficients drawn by `crypto.getRandomValues`. Shares are the Gate's own texts `x:y:p`,
for x = 1 to 5. A program reads the game with `oracle.info()`, which is free, up to 8 times per
game, and returns one answer. Answers are judged with the lab's own `parseShareLine`,
`validateShareSet` and `reconstructSecret`.

- **Fit two different secrets to the same two shares**, `def forge(oracle) -> list[str]`.
  `oracle.info()` gives `t`, `n`, `p`, two shares, `missing_x` (a shareholder whose share the
  program does not hold, drawn at random) and two different random secrets, `secret_a` and
  `secret_b`. The program returns `[share_a, share_b]`. It wins when each returned share names p,
  sits at x = missing_x, has a value from 0 to p − 1, and with the two shares it holds
  reconstructs to its own secret. Each of these four conditions is checked, explained and
  tested on its own; a share at x = 0 (the secret itself) or a value y + p is a loss, not a win.
- **Reconstruct the secret from three shares**, `def recover(oracle) -> int`. `oracle.info()`
  gives `t`, `n`, `p` and three shares of randomly chosen shareholders. The program wins when it
  returns the secret.

A wrong return type, a malformed share (only digits and two colons, at most 64 characters), an
argument to `info()` or a ninth call ends the game as an error, never as a win. The page and the
kit decide a shared table of 48 answers in `python/fixtures/shamir-shares.json` alike, and word
11 refusals from the same file alike.

Predicted results, from the algebra rather than from runs: both worked programs win every game.
Both starters win nothing (two equal shares give one secret; returning 0 is the secret one game
in p). The control of the first exercise leaves out the point (0, secret) and returns two equal
shares, so it wins nothing. The control of the second exercise uses only two of the three
shares; the line through them meets x = 0 at secret − a₂·x₁·x₂, the secret only when a₂ = 0, one
game in p. Nothing is broken here: the first exercise shows why two shares give no information
about the secret, and why plain shares need a check of where they came from (the Gate accepts
only the shares it issued; verifiable secret sharing checks each share against a commitment).

The take-home kit in [`python/`](python/) (also offered on the page as
`shamir-gate-python-kit.zip`) plays the same two games with the Python standard library:
`python3 run_game.py starters/two_secrets.py`. Its fixture comes from an independent script
(Gauss–Jordan elimination of the Vandermonde system, no Lagrange formula) and includes the
published 2-of-3 test vector of RFC 9591, Appendix E.5. Sources: RFC 9591, Section 4.2 and
Appendices C.1, C.1.1 and C.2; Shamir, *How to Share a Secret*, 1979.

## Build & Verify

```bash
npm test                          # 10 Python kit tests, then 86 unit tests in 7 files (10 for the Challenge)
npm run test:challenge-mutations  # 54 deliberate mistakes in the Challenge game, each caught by its named test
npm run test:mutations            # 14 visual-sharing mutations, each killed by a named test
npm run build                     # reading check, publish-request check, typecheck, production build
npm run test:e2e                  # 36 Playwright tests in 6 files, 15 of them in e2e/challenge.spec.ts
```

`mutation-evidence-challenge.json` records the last complete run of the deliberate mistakes.

## Visual-sharing source and limits

- Moni Naor and Adi Shamir, [*Visual Cryptography*](https://doi.org/10.1007/BFb0053419),
  EUROCRYPT 1994, Sections 2–3. Section 2 defines contrast and security through full
  restricted-matrix distributions. Section 3 gives the 2-of-2 same/complement rule and
  recommends four subpixels in a 2×2 array to avoid aspect-ratio distortion.
- The implementation is a bounded binary 2-of-2 teaching model. It is not a general
  k-of-n, grayscale, color, progressive, authenticated, or production distribution
  system. It assumes aligned shares and does not model printing or optical behavior.
- XOR is shown only as a digital comparison. Printed black ink is monotone, so physical
  stacking is Boolean OR. Scrambling-only and mask-reuse controls are bounded
  counterexamples, not universal claims about unrelated constructions.

## Part of the Crypto-Lab Suite

This demo is one module in the **Crypto-Lab** collection at [systemslibrarian.github.io/crypto-lab/](https://systemslibrarian.github.io/crypto-lab/).

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Shamir secret sharing.** Adi Shamir. How to share a secret. Communications of the ACM 22(11), 1979, pp. 612-613. [doi:10.1145/359168.359176](https://doi.org/10.1145/359168.359176). Original publication of the threshold sharing construction used in the lab.
- **Cheating shareholders.** Martin Tompa, Heather Woll. How to share a secret with cheaters. Advances in Cryptology — CRYPTO ’86, LNCS 263, pp. 261–265, 1987. [doi:10.1007/3-540-47721-7_20](https://doi.org/10.1007/3-540-47721-7_20). On sharing a secret when some of the shareholders cheat, as its title says. Read it next to the Challenge’s first exercise, which shows that whoever holds the last share can make the result any secret, because plain shares carry no check of where they came from.
- **Verifiable secret sharing.** Paul Feldman. A practical scheme for non-interactive verifiable secret sharing. 28th Annual Symposium on Foundations of Computer Science (FOCS), IEEE, 1987, pp. 427–438. [doi:10.1109/SFCS.1987.4](https://doi.org/10.1109/SFCS.1987.4). An efficient non-interactive protocol for verifiable secret sharing (VSS), the check that the Lesson’s last step says plain Shamir lacks: it cannot detect a bad dealer or verify that a share is valid.
- **Shamir shares as Reed-Solomon codes.** Robert J. McEliece, Dilip V. Sarwate. On sharing secrets and Reed-Solomon codes. Communications of the ACM 24(9), 1981, pp. 583–584. [doi:10.1145/358746.358762](https://doi.org/10.1145/358746.358762). Shows that Shamir’s scheme is closely related to Reed-Solomon codes, whose decoding algorithms extend and generalize it. Read it after the Failure Lab’s one corrupted digit, where t shares reconstruct a wrong secret without any warning.
- **GCM authenticated encryption.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The GCM specification for the encrypted record layer.
- **FROST protocol comparison.** D. Connolly, C. Komlo, I. Goldberg, C. A. Wood. The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol for Two-Round Schnorr Signatures. RFC 9591, RFC Editor, 2024. [doi:10.17487/RFC9591](https://doi.org/10.17487/RFC9591). The separate threshold-signature specification referenced by the lab’s protocol comparison.
- **Visual secret sharing.** Moni Naor, Adi Shamir. Visual cryptography. Advances in Cryptology — EUROCRYPT ’94, LNCS 950, pp. 1–12, 1995. [doi:10.1007/BFb0053419](https://doi.org/10.1007/BFb0053419). The original Naor–Shamir construction supplies the model for the separate binary 2-of-2 transparency exhibit: pixel expansion, stacking and contrast. Its visual shares are distinct from the polynomial shares used elsewhere on this page.
- **Leakage from every share.** Claude (Anthropic), “Over a prime field, Shamir's scheme survives a leak from every share,” crypto-notes, note 000096, December 2026. Preprint, AI-written, not peer reviewed. [Official source (no DOI)](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000096-shamir-prime-field-leakage-resilient). Claims a proof that Shamir sharing over a prime field, at any constant threshold ratio, still hides the secret when an attacker learns one chosen bit of every share. The proof needs an astronomically large number of parties, so it gives no guarantee for a real system. It does not cover binary fields, where one bit per share can reveal a bit of the secret.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [VSS Gate](https://systemslibrarian.github.io/crypto-lab-vss-gate/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)
- [Threshold Decrypt](https://systemslibrarian.github.io/crypto-lab-threshold-decrypt/)
- [Silent Tally](https://systemslibrarian.github.io/crypto-lab-silent-tally/)
- [Threshold ML-DSA](https://systemslibrarian.github.io/crypto-lab-threshold-mldsa/)

<!-- END GENERATED RELATED DEMOS -->

---

*Whether you eat or drink or whatever you do, do it all for the glory of God. — 1 Corinthians 10:31*
