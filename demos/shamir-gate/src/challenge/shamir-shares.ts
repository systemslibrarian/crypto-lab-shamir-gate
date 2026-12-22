/**
 * Challenge games for Shamir Gate.
 *
 * Exercise "two-secrets": the student holds t - 1 = 2 shares of a fresh 3-of-5 split and must
 * write the missing third share twice, once for each of two secrets that the game names. Both
 * must reconstruct correctly, which shows that two shares rule out no secret at all.
 *
 * Exercise "reconstruct": the student holds t = 3 shares and must return the secret, which is
 * Lagrange interpolation at x = 0.
 *
 * Every game draws a new secret and new coefficients with the lab's own `generateShares`, and
 * every answer is judged with the lab's own `parseShareLine`, `validateShareSet` and
 * `reconstructSecret`. Nothing here re-implements the field arithmetic.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { generateShares, randomBigInt, reconstructSecret } from '../math';
import { parseShareLine, validateShareSet } from '../shares';

/** p = 2^31 - 1, one of the lab's field primes. Every value stays below 2^53, so it travels as a number. */
export const FIELD_PRIME = 2147483647n;
/** Any 3 shares reconstruct the secret; 2 shares say nothing about it. */
export const THRESHOLD = 3;
/** Shares are issued at x = 1, 2, 3, 4, 5. */
export const SHAREHOLDERS = 5;
/** `oracle.info()` is free and returns the same dictionary every time, at most this often per game. */
export const INFO_LIMIT = 8;
/** One returned share text is at most this long. */
export const SHARE_TEXT_LIMIT = 64;

export type ShamirExercise = 'two-secrets' | 'reconstruct';
export interface Point {
  readonly x: bigint;
  readonly y: bigint;
}
export type TwoShares = readonly [string, string];
export type ShamirAnswer = TwoShares | bigint;

/** One dealer's split: the secret, the polynomial and all five shares. */
export interface Split {
  readonly secret: bigint;
  readonly coefficients: readonly bigint[];
  readonly shares: readonly Point[];
}

/** The Gate's own share text: x:y:p in decimal. */
export const shareText = (share: Point): string => `${share.x}:${share.y}:${FIELD_PRIME}`;

const byX = (a: Point, b: Point): number => (a.x < b.x ? -1 : 1);

/** A fresh secret and a fresh polynomial, split with the lab's own code. */
export async function newSplit(): Promise<Split> {
  const secret = await randomBigInt(0n, FIELD_PRIME);
  const { shares, coefficients } = await generateShares(secret, THRESHOLD, SHAREHOLDERS, FIELD_PRIME);
  return { secret, coefficients, shares };
}

/** The holders 1..5 in a fresh random order (Fisher-Yates with crypto randomness). */
async function shuffledHolders(): Promise<bigint[]> {
  const holders = Array.from({ length: SHAREHOLDERS }, (_, index) => BigInt(index + 1));
  for (let last = holders.length - 1; last > 0; last -= 1) {
    const pick = Number(await randomBigInt(0n, BigInt(last + 1)));
    [holders[last], holders[pick]] = [holders[pick], holders[last]];
  }
  return holders;
}

const shareOf = (split: Split, x: bigint): Point => split.shares.find((share) => share.x === x)!;

/* ---------- Exercise 1: two secrets, one pair of shares ---------- */

export interface TwoSecretsDeal {
  readonly split: Split;
  /** The two shares the student holds, sorted by x. */
  readonly given: readonly Point[];
  /** The shareholder whose share the student does not hold. */
  readonly missingX: bigint;
  /** secret_a and secret_b, always different. */
  readonly targets: readonly [bigint, bigint];
}

export async function dealTwoSecrets(): Promise<TwoSecretsDeal> {
  const split = await newSplit();
  const [first, second, missingX] = await shuffledHolders();
  const given = [shareOf(split, first), shareOf(split, second)].sort(byX);
  const secretA = await randomBigInt(0n, FIELD_PRIME);
  let secretB = await randomBigInt(0n, FIELD_PRIME);
  while (secretB === secretA) secretB = await randomBigInt(0n, FIELD_PRIME);
  return { split, given, missingX, targets: [secretA, secretB] };
}

/** What the lab decides about one returned share, against the secret it is meant for. */
export interface ShareCheck {
  readonly text: string;
  readonly x: bigint;
  readonly y: bigint;
  readonly p: bigint;
  /** The lab's own share check on the two given shares and this one. */
  readonly labCheck: ReturnType<typeof validateShareSet>;
  /** It names this split's prime. */
  readonly sameField: boolean;
  /** It sits at the x of the shareholder whose share is missing. */
  readonly missingHolder: boolean;
  /** Its value is a field element, 0 <= y < p. */
  readonly inField: boolean;
  /** The two given shares and this one reconstruct to the named secret. */
  readonly fits: boolean;
  /** What the three shares reconstruct to, when they have different x. */
  readonly reconstructed: bigint | null;
}

export interface TwoSecretsEvaluation {
  readonly a: ShareCheck;
  readonly b: ShareCheck;
  readonly won: boolean;
}

export function checkShare(text: string, target: bigint, deal: TwoSecretsDeal): ShareCheck {
  const parsed = parseShareLine(text);
  if (!parsed) throw new Error(`Not a share: ${text}`);
  const labCheck = validateShareSet([...deal.given.map(shareText), text].join('\n'));
  const sameField = parsed.p === FIELD_PRIME;
  const missingHolder = parsed.x === deal.missingX;
  const inField = parsed.y < FIELD_PRIME;
  const newHolder = deal.given.every((share) => (parsed.x - share.x) % FIELD_PRIME !== 0n);
  const reconstructed = newHolder
    ? reconstructSecret([...deal.given, { x: parsed.x, y: parsed.y }], FIELD_PRIME)
    : null;
  const fits = reconstructed === target;
  return { text, x: parsed.x, y: parsed.y, p: parsed.p, labCheck, sameField, missingHolder, inField, fits, reconstructed };
}

const allMet = (check: ShareCheck): boolean =>
  check.sameField && check.missingHolder && check.inField && check.fits;

/** Judge both shares with the lab's own functions and state every condition separately. */
export function evaluateTwoSecrets(answer: TwoShares, deal: TwoSecretsDeal): TwoSecretsEvaluation {
  const a = checkShare(answer[0], deal.targets[0], deal);
  const b = checkShare(answer[1], deal.targets[1], deal);
  return { a, b, won: allMet(a) && allMet(b) };
}

function explainShare(
  label: 'Share A' | 'Share B',
  check: ShareCheck,
  deal: TwoSecretsDeal,
): { readonly title: string; readonly detail: string } | null {
  const own = label === 'Share A' ? 'secret_a' : 'secret_b';
  const target = label === 'Share A' ? deal.targets[0] : deal.targets[1];
  if (!check.labCheck.ok && check.labCheck.category === 'mathematical') {
    return {
      title: `${label} repeats a shareholder`,
      detail: `${label} sits at x = ${check.x}, and you already hold the share of that shareholder. The lab's share check says: "${check.labCheck.message}" Use x = ${deal.missingX}, the shareholder whose share is missing.`,
    };
  }
  if (!check.sameField) {
    return {
      title: `${label} is from another split`,
      detail: `${label} names the prime ${check.p}. The lab's share check says: "Shares use different primes — they come from different splits and cannot be combined." Write p = ${FIELD_PRIME}, the prime in the two shares you hold.`,
    };
  }
  if (!check.missingHolder) {
    return {
      title: `${label} is not the missing share`,
      detail: check.x % FIELD_PRIME !== 0n
        ? `${label} sits at x = ${check.x}. The shareholder whose share is missing is x = ${deal.missingX}.`
        : `${label} sits at x = ${check.x}${check.x === 0n ? '' : ', which is the point x = 0 in this field, because it is a multiple of p'}. The value of the polynomial at x = 0 is the secret itself, not a share. Put your share at x = ${deal.missingX}, the shareholder whose share is missing.`,
    };
  }
  if (!check.inField) {
    return {
      title: `${label} is outside the field`,
      detail: `Its value y = ${check.y} is not smaller than p = ${FIELD_PRIME}. A share value is a whole number from 0 to p − 1. Reduce it with % p.`,
    };
  }
  if (!check.fits) {
    return {
      title: `${label} gives a different secret`,
      detail: `Together with the two shares you hold, ${label} reconstructs to ${check.reconstructed}, not to ${own} = ${target}.`,
    };
  }
  return null;
}

/** Say what happened in plain words, naming the first condition that failed (Share A before Share B). */
export function explainTwoSecrets(
  result: TwoSecretsEvaluation,
  deal: TwoSecretsDeal,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Both secrets fit the same two shares',
      detail: `Together with the two shares you hold, Share A reconstructs to secret_a = ${deal.targets[0]} and Share B to secret_b = ${deal.targets[1]}. Two shares rule out neither secret.`,
    };
  }
  const swapped = !result.a.fits && !result.b.fits
    && result.a.reconstructed === deal.targets[1] && result.b.reconstructed === deal.targets[0];
  if (swapped && allMet({ ...result.a, fits: true }) && allMet({ ...result.b, fits: true })) {
    return {
      title: 'The two shares are swapped',
      detail: 'Share A gives secret_b and Share B gives secret_a. Return the share for secret_a first: [share_a, share_b].',
    };
  }
  return explainShare('Share A', result.a, deal) ?? explainShare('Share B', result.b, deal)!;
}

/** What a returned item is, in the words of a Python program. The kit says the same. */
const pythonKind = (item: unknown): string => {
  if (item === null || item === undefined) return 'None';
  if (typeof item === 'boolean') return 'True or False';
  if (typeof item === 'number') return 'a number';
  if (Array.isArray(item)) return 'a list';
  return 'a dictionary';
};

/** parseResult of exercise 1: a list of exactly two share texts. A rule broken here is an error, never a loss. */
export function readShares(raw: unknown): TwoShares {
  if (!Array.isArray(raw)) {
    throw new Error('forge(oracle) must return a list of two shares in square brackets, [share_a, share_b], each a text such as "3:123:2147483647".');
  }
  if (raw.length !== 2) {
    throw new Error(`forge(oracle) must return exactly two shares, [share_a, share_b], but the list has ${raw.length}.`);
  }
  raw.forEach((item: unknown, index) => {
    const name = `Share ${index === 0 ? 'A' : 'B'}`;
    if (item instanceof Uint8Array) {
      throw new Error(`${name} is bytes. Return each share as text (str), for example f"{x}:{y}:{p}".`);
    }
    if (typeof item !== 'string') {
      throw new Error(`${name} must be a text (str) such as "3:123:2147483647", but it is ${pythonKind(item)}.`);
    }
    if (item.length > SHARE_TEXT_LIMIT) {
      throw new Error(`${name} has ${item.length} characters, but a share has at most ${SHARE_TEXT_LIMIT}.`);
    }
    if (!/^[0-9]+:[0-9]+:[0-9]+$/.test(item)) {
      throw new Error(`${name} must look like the shares you hold: x:y:p, three whole numbers in decimal joined by colons, with no spaces or signs.`);
    }
  });
  return [raw[0] as string, raw[1] as string];
}

/* ---------- Exercise 2: reconstruct the secret ---------- */

export interface ReconstructDeal {
  readonly split: Split;
  /** The three shares the student holds, sorted by x. */
  readonly given: readonly Point[];
}

export async function dealReconstruct(): Promise<ReconstructDeal> {
  const split = await newSplit();
  const [first, second, third] = await shuffledHolders();
  const given = [first, second, third].map((x) => shareOf(split, x)).sort(byX);
  return { split, given };
}

export interface ReconstructEvaluation {
  /** 0 <= answer < p. */
  readonly inField: boolean;
  /** The answer is the secret of this split. */
  readonly isSecret: boolean;
  readonly won: boolean;
}

export function evaluateReconstruct(answer: bigint, deal: ReconstructDeal): ReconstructEvaluation {
  const inField = answer >= 0n && answer < FIELD_PRIME;
  const isSecret = answer === deal.split.secret;
  return { inField, isSecret, won: isSecret };
}

export function explainReconstruct(
  result: ReconstructEvaluation,
  answer: bigint,
  deal: ReconstructDeal,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Secret reconstructed',
      detail: `Lagrange interpolation of the three shares gives ${deal.split.secret}, the secret of this split.`,
    };
  }
  if (!result.inField) {
    return {
      title: 'Not a number in the field',
      detail: `You returned ${answer}. A secret is a whole number from 0 to p − 1 = ${FIELD_PRIME - 1n}. Reduce your result with % p.`,
    };
  }
  return {
    title: 'Not the secret',
    detail: `You returned ${answer}, but the secret of this split is ${deal.split.secret}. Use all three shares: two shares fit every possible secret.`,
  };
}

/** parseResult of exercise 2: one whole number. */
export function readSecret(raw: unknown): bigint {
  if (typeof raw === 'number' && Number.isSafeInteger(raw)) return BigInt(raw);
  if (typeof raw === 'boolean') {
    throw new Error('recover(oracle) returned True or False. Return the secret as a whole number (int).');
  }
  if (typeof raw === 'string') {
    throw new Error('recover(oracle) returned text. Return the secret as a whole number (int), for example int(text).');
  }
  throw new Error('recover(oracle) must return the secret as one whole number (int).');
}

/* ---------- The games ---------- */

/** A game with one free method, info(), and one answer. */
function infoGame(
  info: WireValue,
  parseResult: (raw: unknown) => ShamirAnswer,
  judge: (answer: ShamirAnswer) => KitJudgement,
): StudentGame<ShamirAnswer> {
  return createBudgetedGame<ShamirAnswer>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult,
    judge,
  });
}

const field = (value: bigint): number => Number(value);

export interface TwoSecretsOptions {
  /** A fixed deal for tests. Real games always deal a new one. */
  readonly deal?: TwoSecretsDeal;
}

/** One fresh game of exercise 1. */
export async function createTwoSecretsChallenge(options: TwoSecretsOptions = {}): Promise<StudentGame<ShamirAnswer>> {
  const deal = options.deal ?? await dealTwoSecrets();
  const info: WireValue = {
    t: THRESHOLD,
    n: SHAREHOLDERS,
    p: field(FIELD_PRIME),
    shares: deal.given.map(shareText),
    missing_x: field(deal.missingX),
    secret_a: field(deal.targets[0]),
    secret_b: field(deal.targets[1]),
  };
  const conditions = (check: ShareCheck): WireValue => ({
    same_field: check.sameField,
    missing_holder: check.missingHolder,
    in_field: check.inField,
    fits: check.fits,
    reconstructs_to: check.reconstructed === null ? null : check.reconstructed.toString(),
  });
  return infoGame(info, readShares, (answer: ShamirAnswer): KitJudgement => {
    const shares = answer as TwoShares;
    const result = evaluateTwoSecrets(shares, deal);
    return {
      won: result.won,
      ...explainTwoSecrets(result, deal),
      record: {
        exercise: 'two-secrets',
        shares_given: deal.given.map(shareText),
        missing_x: field(deal.missingX),
        secret_a: field(deal.targets[0]),
        secret_b: field(deal.targets[1]),
        returned: [shares[0], shares[1]],
        share_a: conditions(result.a),
        share_b: conditions(result.b),
        real_secret: field(deal.split.secret),
        real_missing_share: shareText(shareOf(deal.split, deal.missingX)),
      },
    };
  });
}

export interface ReconstructOptions {
  /** A fixed deal for tests. Real games always deal a new one. */
  readonly deal?: ReconstructDeal;
}

/** One fresh game of exercise 2. */
export async function createReconstructChallenge(options: ReconstructOptions = {}): Promise<StudentGame<ShamirAnswer>> {
  const deal = options.deal ?? await dealReconstruct();
  const info: WireValue = {
    t: THRESHOLD,
    n: SHAREHOLDERS,
    p: field(FIELD_PRIME),
    shares: deal.given.map(shareText),
  };
  return infoGame(info, readSecret, (answer: ShamirAnswer): KitJudgement => {
    const secret = answer as bigint;
    const result = evaluateReconstruct(secret, deal);
    return {
      won: result.won,
      ...explainReconstruct(result, secret, deal),
      record: {
        exercise: 'reconstruct',
        shares_given: deal.given.map(shareText),
        returned: field(secret),
        secret: field(deal.split.secret),
        in_field: result.inField,
        is_secret: result.isSecret,
      },
    };
  });
}
