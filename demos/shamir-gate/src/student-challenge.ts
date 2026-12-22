/**
 * The words and settings of the Challenge tab. The panel is a shared component; the games and
 * their rules are in challenge/shamir-shares.ts.
 */

import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import reconstructSolution from '../python/solutions/reconstruct.py?raw';
import twoSecretsSolution from '../python/solutions/two_secrets.py?raw';
import reconstructStarter from '../python/starters/reconstruct.py?raw';
import twoSecretsStarter from '../python/starters/two_secrets.py?raw';
import {
  FIELD_PRIME,
  INFO_LIMIT,
  SHAREHOLDERS,
  THRESHOLD,
  createReconstructChallenge,
  createTwoSecretsChallenge,
  type ShamirAnswer,
} from './challenge/shamir-shares';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

const P = FIELD_PRIME.toString();

const CONSTRUCTION =
  `A ${THRESHOLD}-of-${SHAREHOLDERS} split as the Gate makes it, over the whole numbers mod p = ${P}, one of the lab’s primes. The dealer picks a polynomial f(x) = secret + a₁x + a₂x² mod p, with a₁ and a₂ drawn at random from the whole field, and gives shareholder x the share "x:f(x):p", for x = 1 to ${SHAREHOLDERS}. Any ${THRESHOLD} shares fix f, and the secret is f(0).`;

const BUDGET = `Reading the game with oracle.info() is free, up to ${INFO_LIMIT} times. You get one answer per game.`;

const ARITHMETIC_NOTE =
  'All arithmetic is mod p. In Python, pow(d, -1, p) is the number that undoes “times d” mod p, so b * pow(d, -1, p) % p is b divided by d.';

const TWO_SECRETS_API =
  `def forge(oracle) -> list[str]. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "t" (${THRESHOLD}), "n" (${SHAREHOLDERS}), "p" (${P}), "shares" (the two shares you hold, as "x:y:p" texts), "missing_x" (the shareholder whose share you do not hold), and "secret_a" and "secret_b" (two different whole numbers from 0 to p − 1). Return [share_a, share_b].`;

const RECONSTRUCT_API =
  `def recover(oracle) -> int. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "t" (${THRESHOLD}), "n" (${SHAREHOLDERS}), "p" (${P}) and "shares" (three shares as "x:y:p" texts). Return the secret as one whole number (int).`;

/** The shared quick reference says that forge() returns m, t and that recover() returns bytes. Not in this lab. */
const QUICK_REFERENCE =
  'In this lab, <code>forge(oracle)</code> returns a list of two share texts in square brackets, for example <code>return [share_a, share_b]</code>, and <code>recover(oracle)</code> returns the secret as one whole number (<code>int</code>). A share text looks like <code>"3:123:2147483647"</code>: <code>f"{x}:{y}:{p}"</code> writes one, and <code>text.split(":")</code> reads one.';

const SHAMIR_1979 = { href: 'https://doi.org/10.1145/359168.359176', label: 'Shamir, How to Share a Secret (Communications of the ACM, 1979): the original paper' };

export const twoSecrets: StudentExercise<ShamirAnswer> = {
  id: 'shamir-two-secrets',
  label: 'Fit two different secrets to the same two shares',
  description:
    'You hold two shares of a 3-of-5 split. A third share would fix the polynomial, and with it the secret. Write that missing share twice: once so that the secret comes out as secret_a, and once so that it comes out as secret_b.',
  inputHint:
    `Return a list of two share texts in square brackets: [share_a, share_b]. Each share looks like the shares you hold, "x:y:p", with x = missing_x, a value y from 0 to p − 1, and p = ${P}. A pair without brackets (return a, b) is refused: the page reads such a pair as a message and a tag.`,
  apiHint: TWO_SECRETS_API,
  metric: {
    kind: 'forgery',
    explanation:
      `Success is the fraction of fresh games that you won. A game counts as won only when share_a and share_b each name this split’s prime, sit at the missing shareholder’s x, have a value from 0 to p − 1, and, together with the two shares you hold, reconstruct to their own secret with the lab’s Lagrange code: share_a to secret_a and share_b to secret_b. The result is about this lab’s 3-of-5 split over p = ${P}.`,
  },
  card: {
    construction: CONSTRUCTION,
    game:
      'You hold the shares of two shareholders. You also receive the x of a third shareholder whose share you do not hold, and two different secrets, secret_a and secret_b. Return two shares for that third shareholder, share_a and share_b. Together with the two shares you hold, share_a must reconstruct to secret_a and share_b to secret_b.',
    budget: BUDGET,
    predict:
      `Before you run anything, decide for how many of the ${P} possible secrets there is a missing share that makes the secret fit. Then predict your success rate.`,
    notes: [
      ARITHMETIC_NOTE,
      'A share at x = 0 would be the secret itself, not a share. RFC 9591 also says that the x of a share must never be 0.',
    ],
    links: [
      SHAMIR_1979,
      { href: 'https://doi.org/10.17487/RFC9591', label: 'RFC 9591, Appendix C.1: splitting a secret into shares and combining them again' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: twoSecretsStarter, apiHint: TWO_SECRETS_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: twoSecretsSolution,
    title: 'Put the secret in as the point (0, secret)',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'Three points with different x fix exactly one polynomial of degree at most 2. The program takes the two shares you hold and the point (0, secret_a), and reads that polynomial at missing_x. This value is the missing share. Together with the two shares you hold, it reconstructs to secret_a, because the polynomial passes through all three points. The same works for secret_b and for every other number from 0 to p − 1, so two shares rule out no secret: in this fixed field they give no information about it. Nothing is broken here. It also shows why plain shares need a check of where they came from: a holder of the last share can make the result any secret. The Gate tab accepts only shares that it issued, and verifiable secret sharing (RFC 9591, Appendix C.2) checks every share against a public commitment.',
  },
  createGame: () => createTwoSecretsChallenge(),
};

export const reconstruct: StudentExercise<ShamirAnswer> = {
  id: 'shamir-reconstruct',
  label: 'Reconstruct the secret from three shares',
  description:
    'Three shares fix the polynomial, and its value at x = 0 is the secret. Write the Lagrange interpolation that the Gate uses to find it.',
  inputHint: 'Return the secret as one whole number (int) from 0 to p − 1, for example return secret. Do not return it as text. Reduce it with % p first: a whole number larger than 2^53 − 1 cannot be sent to the page.',
  apiHint: RECONSTRUCT_API,
  metric: {
    kind: 'recovery',
    explanation:
      `Success is the fraction of fresh games in which your number was the secret of the split. The result is about this lab’s 3-of-5 split over p = ${P}.`,
  },
  card: {
    construction: CONSTRUCTION,
    game: 'You receive the shares of three of the five shareholders, chosen at random in every game. Return the secret, the value of the polynomial at x = 0.',
    budget: BUDGET,
    predict:
      'Before you run anything, decide how often a program wins when it uses only two of the three shares.',
    notes: [
      ARITHMETIC_NOTE,
      'The Polynomial tab of this lab steps through Lagrange interpolation with small numbers.',
    ],
    links: [
      { href: 'https://doi.org/10.17487/RFC9591', label: 'RFC 9591, Section 4.2 and Appendix C.1.1: the Lagrange coefficient and the value at x = 0' },
      SHAMIR_1979,
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: reconstructStarter, apiHint: RECONSTRUCT_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: reconstructSolution,
    title: 'Lagrange interpolation at x = 0',
    prediction:
      'Every fresh game is won: 100% success. The same program with only two of the three shares wins one game in p, about one in 2.1 billion.',
    explanation:
      'Each share gets a weight that depends only on the x values: the product of (0 − xⱼ) / (xᵢ − xⱼ) over the other shares. The sum of weight times y, mod p, is f(0), the secret. Any three shares give the same answer, because three points fix the polynomial. With two shares the same steps give the value at x = 0 of the straight line through them, which is secret − a₂·x₁·x₂. That is the secret only when a₂ = 0, one chance in p.',
  },
  createGame: () => createReconstructChallenge(),
};

export function mountShamirGateChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [twoSecrets, reconstruct],
    kind: 'Forge',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Show that two shares fit any secret, then rebuild the secret from three shares.',
    intro:
      'The Security Proof tab shows that two shares fit every possible secret. Now you show it yourself, in Python. For two secrets that the game names, you write the missing third share that makes each one fit. Then you write the Lagrange interpolation that the Gate uses to rebuild a secret from three shares.',
    rules:
      `Every game makes a new secret, a new polynomial and five new shares over p = ${P}, as the Gate does for a 3-of-5 split. In the first exercise you return two shares, share_a and share_b. You win when each of them names this prime, sits at the missing shareholder’s x, has a value from 0 to p − 1, and, together with the two shares you hold, reconstructs to its own secret. In the second exercise you win when you return the secret. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new split. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received from oracle.info(). The secret and the polynomial are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before you run anything, write down how many secrets two shares can rule out.',
        'Run the starter of the first exercise. Explain why two equal shares can never win.',
        'Write the first program, measure it, and compare the result with your prediction.',
        'Write the reconstruction. Then change it to use only two of the three shares and measure it again.',
        'In one sentence, explain why the first result and the last result say the same thing about two shares.',
      ],
      handIn: 'Hand in your two programs, the exported results and your sentence from the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'shamir-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'shamir-gate-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('serialized bytes')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
    },
  });
}
