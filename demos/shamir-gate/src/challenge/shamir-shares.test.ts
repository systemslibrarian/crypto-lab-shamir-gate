import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { choosePrime, evalPoly, lagrangeEvalAt, reconstructSecret } from '../math';
import {
  FIELD_PRIME,
  INFO_LIMIT,
  SHAREHOLDERS,
  SHARE_TEXT_LIMIT,
  THRESHOLD,
  createReconstructChallenge,
  createTwoSecretsChallenge,
  dealReconstruct,
  dealTwoSecrets,
  evaluateReconstruct,
  evaluateTwoSecrets,
  explainReconstruct,
  explainTwoSecrets,
  shareText,
  type Point,
  type ReconstructDeal,
  type ShamirAnswer,
  type Split,
  type TwoSecretsDeal,
} from './shamir-shares';

/** Values from an independent script (Gauss-Jordan on the Vandermonde system) and RFC 9591, Appendix E.5. */
interface Decision { answer: unknown; outcome: 'win' | 'loss' | 'error'; title?: string }
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/shamir-shares.json', import.meta.url), 'utf8'),
) as {
  p: number; t: number; n: number; coefficients: number[]; shares: string[];
  two_secrets: {
    shares: string[]; missing_x: number; secret_a: number; secret_b: number; share_a: string; share_b: string;
    real_missing_share: string; line_share: string; line_secret: number;
  };
  reconstruct: { shares: string[]; secret: number; first_two_only: number };
  decisions: { two_secrets: Decision[]; reconstruct: Decision[] };
  error_messages: { answer: unknown; message: string }[];
  security_proof_257: { p: number; shares: string[]; fits: { secret: number; coefficients: number[]; share_at_3: string }[] };
  rfc9591_e5_secp256k1: { order_hex: string; group_secret_key: string; coefficient_1: string; participant_shares: Record<string, string> };
};

const point = (text: string): Point => {
  const [x, y] = text.split(':').map(BigInt);
  return { x, y };
};
const split: Split = {
  secret: BigInt(fixture.coefficients[0]),
  coefficients: fixture.coefficients.map(BigInt),
  shares: fixture.shares.map(point),
};
const twoDeal: TwoSecretsDeal = {
  split,
  given: fixture.two_secrets.shares.map(point),
  missingX: BigInt(fixture.two_secrets.missing_x),
  targets: [BigInt(fixture.two_secrets.secret_a), BigInt(fixture.two_secrets.secret_b)],
};
const recDeal: ReconstructDeal = { split, given: fixture.reconstruct.shares.map(point) };
const { share_a: A, share_b: B } = fixture.two_secrets;
const P = FIELD_PRIME;

const info = async (game: StudentGame<ShamirAnswer>): Promise<Record<string, unknown>> =>
  await game.oracles.info([]) as Record<string, unknown>;
const play = async (game: StudentGame<ShamirAnswer>, answer: unknown) => game.finish(game.parseResult(answer));

/** The worked attack of exercise 1: put (0, secret) next to the two shares and read the polynomial at missing_x. */
const missingShare = (given: readonly Point[], missingX: bigint, secret: bigint, withSecret = true): string =>
  shareText({ x: missingX, y: lagrangeEvalAt(withSecret ? [{ x: 0n, y: secret }, ...given] : [...given], missingX, P) });
const sharesFor = (deal: TwoSecretsDeal, withSecret = true): [string, string] =>
  [missingShare(deal.given, deal.missingX, deal.targets[0], withSecret), missingShare(deal.given, deal.missingX, deal.targets[1], withSecret)];
const parse = (shares: string[]): Point[] => shares.map(point);

describe('Shamir Gate Challenge', () => {
  it('pins the field, the threshold, the call limit and what info() discloses', async () => {
    expect([FIELD_PRIME, THRESHOLD, SHAREHOLDERS, INFO_LIMIT, SHARE_TEXT_LIMIT]).toEqual([2n ** 31n - 1n, 3, 5, 8, 64]);
    expect(choosePrime(FIELD_PRIME - 1n)).toBe(FIELD_PRIME);
    const two = await info(await createTwoSecretsChallenge({ deal: twoDeal }));
    expect(two).toEqual({
      t: 3, n: 5, p: 2147483647, shares: fixture.two_secrets.shares,
      missing_x: fixture.two_secrets.missing_x, secret_a: fixture.two_secrets.secret_a, secret_b: fixture.two_secrets.secret_b,
    });
    const rec = await info(await createReconstructChallenge({ deal: recDeal }));
    expect(rec).toEqual({ t: 3, n: 5, p: 2147483647, shares: fixture.reconstruct.shares });
    const hidden = [split.secret, ...split.coefficients.slice(1)];
    for (const shown of [JSON.stringify(two), JSON.stringify(rec)]) {
      for (const value of hidden) expect(shown).not.toContain(String(value));
    }
    expect(JSON.stringify(two)).not.toContain(String(point(fixture.two_secrets.real_missing_share).y));
  });

  it("reproduces the independent fixture and the RFC 9591 test vector with the lab's own functions", () => {
    expect(fixture.shares).toEqual(split.shares.map((share) => shareText({ x: share.x, y: evalPoly(split.coefficients as bigint[], share.x, P) })));
    expect(evaluateTwoSecrets([A, B], twoDeal).won).toBe(true);
    expect(sharesFor(twoDeal)).toEqual([A, B]);
    expect(reconstructSecret(parse([...fixture.two_secrets.shares, fixture.two_secrets.line_share]), P)).toBe(BigInt(fixture.two_secrets.line_secret));
    expect(reconstructSecret(recDeal.given as Point[], P)).toBe(BigInt(fixture.reconstruct.secret));
    expect(reconstructSecret(recDeal.given.slice(0, 2), P)).toBe(BigInt(fixture.reconstruct.first_two_only));

    // The Security Proof tab: every listed secret fits (1, 75) and (2, 140) over p = 257.
    const proof = fixture.security_proof_257;
    for (const row of proof.fits) {
      expect(reconstructSecret(parse([...proof.shares, row.share_at_3]), 257n)).toBe(BigInt(row.secret));
      expect(evalPoly(row.coefficients.map(BigInt), 3n, 257n)).toBe(point(row.share_at_3).y);
    }
    // RFC 9591, Appendix E.5: any two of the three secp256k1 shares give the group secret key.
    const rfc = fixture.rfc9591_e5_secp256k1;
    const order = BigInt(`0x${rfc.order_hex}`);
    const shares = Object.entries(rfc.participant_shares).map(([x, hex]) => ({ x: BigInt(x), y: BigInt(`0x${hex}`) }));
    for (const pair of [[0, 1], [0, 2], [1, 2]]) {
      expect(reconstructSecret(pair.map((index) => shares[index]), order)).toBe(BigInt(`0x${rfc.group_secret_key}`));
    }
  });

  it('decides every answer of the shared table as the kit does', async () => {
    const cases = [
      ...fixture.decisions.two_secrets.map((row) => ({ ...row, make: () => createTwoSecretsChallenge({ deal: twoDeal }) })),
      ...fixture.decisions.reconstruct.map((row) => ({ ...row, make: () => createReconstructChallenge({ deal: recDeal }) })),
    ];
    expect(cases.length).toBeGreaterThan(40);
    for (const { answer, outcome, title, make } of cases) {
      const game = await make();
      const seen = await play(game, answer).then((result) => `${result.won ? 'win' : 'loss'}: ${result.title}`, () => 'error');
      expect(seen, JSON.stringify(answer)).toBe(outcome === 'error' ? 'error' : `${outcome}: ${title}`);
    }
  });

  it('is won by the worked programs in fresh games and lost by the controls', async () => {
    for (let trial = 0; trial < 4; trial += 1) {
      const game = await createTwoSecretsChallenge();
      const given = await info(game);
      const deal = { given: parse(given.shares as string[]), missingX: BigInt(given.missing_x as number), targets: [BigInt(given.secret_a as number), BigInt(given.secret_b as number)] };
      expect(await play(game, sharesFor(deal as TwoSecretsDeal))).toMatchObject({ won: true, title: 'Both secrets fit the same two shares' });
      const control = await createTwoSecretsChallenge();
      const seen = await info(control);
      const line = missingShare(parse(seen.shares as string[]), BigInt(seen.missing_x as number), 0n, false);
      expect(await play(control, [line, line])).toMatchObject({ won: false, title: 'Share A gives a different secret' });

      const rec = await createReconstructChallenge();
      const points = parse((await info(rec)).shares as string[]);
      expect(await play(rec, Number(reconstructSecret(points, P)))).toMatchObject({ won: true, title: 'Secret reconstructed' });
      const short = await createReconstructChallenge();
      const two = parse((await info(short)).shares as string[]).slice(0, 2);
      expect(await play(short, Number(reconstructSecret(two, P)))).toMatchObject({ won: false, title: 'Not the secret' });
    }
  });

  it('deals a new split, new holders and new secrets in every game', async () => {
    const deals = await Promise.all(Array.from({ length: 200 }, () => dealTwoSecrets()));
    const missing = new Set<bigint>();
    const pairs = new Set<string>();
    for (const deal of deals) {
      expect(deal.given).toHaveLength(2);
      expect(deal.given[0].x < deal.given[1].x).toBe(true);
      expect(deal.given.some((share) => share.x === deal.missingX)).toBe(false);
      for (const share of [...deal.given, { x: 0n, y: deal.split.secret }]) {
        expect(evalPoly(deal.split.coefficients as bigint[], share.x, P)).toBe(share.y);
      }
      expect(deal.targets[0]).not.toBe(deal.targets[1]);
      missing.add(deal.missingX);
      pairs.add(deal.given.map((share) => share.x).join(','));
    }
    expect([...missing].sort()).toEqual([1n, 2n, 3n, 4n, 5n]);
    expect(pairs.size).toBe(10);
    for (const values of [deals.map((deal) => deal.split.secret), deals.map((deal) => deal.targets[0]), deals.map((deal) => deal.targets[1]), deals.map((deal) => deal.split.coefficients[2])]) {
      expect(new Set(values).size).toBeGreaterThan(190);
    }
    const rec = await Promise.all(Array.from({ length: 200 }, () => dealReconstruct()));
    expect(new Set(rec.map((deal) => deal.given.map((share) => share.x).join(','))).size).toBe(10);
    expect(new Set(rec.map((deal) => deal.split.secret)).size).toBeGreaterThan(190);
    for (const deal of rec.slice(0, 20)) expect(reconstructSecret(deal.given as Point[], P)).toBe(deal.split.secret);
  });

  it('needs the same split, the missing holder, a field value and the named secret, each on its own', () => {
    const conditions = (answer: [string, string], deal = twoDeal) => {
      const { a, b, won } = evaluateTwoSecrets(answer, deal);
      const pick = ({ sameField, missingHolder, inField, fits }: typeof a) => ({ sameField, missingHolder, inField, fits });
      return { a: pick(a), b: pick(b), won };
    };
    const ok = { sameField: true, missingHolder: true, inField: true, fits: true };
    const [x, y] = A.split(':');
    expect(conditions([A, B])).toEqual({ a: ok, b: ok, won: true });
    expect(conditions([`${x}:${y}:2147483659`, B])).toEqual({ a: { ...ok, sameField: false }, b: ok, won: false });
    expect(conditions([`0:${fixture.two_secrets.secret_a}:${P}`, B])).toEqual({ a: { ...ok, missingHolder: false }, b: ok, won: false });
    expect(conditions([`${x}:${BigInt(y) + P}:${P}`, B])).toEqual({ a: { ...ok, inField: false }, b: ok, won: false });
    expect(conditions([`${x}:${BigInt(y) + 1n}:${P}`, B])).toEqual({ a: { ...ok, fits: false }, b: ok, won: false });
    // A share for shareholder 4 that does fit secret_a is still not the missing share.
    const atFour = shareText({ x: 4n, y: lagrangeEvalAt([{ x: 0n, y: twoDeal.targets[0] }, ...twoDeal.given], 4n, P) });
    expect(conditions([atFour, B])).toEqual({ a: { ...ok, missingHolder: false }, b: ok, won: false });
    expect(conditions([A, `3:${point(B).y}:257`])).toEqual({ a: ok, b: { ...ok, sameField: false }, won: false });
    expect(conditions([A, `0:${fixture.two_secrets.secret_b}:${P}`])).toEqual({ a: ok, b: { ...ok, missingHolder: false }, won: false });
    expect(conditions([A, `3:${point(B).y + P}:${P}`])).toEqual({ a: ok, b: { ...ok, inField: false }, won: false });
    expect(conditions([A, A])).toEqual({ a: ok, b: { ...ok, fits: false }, won: false });

    // A deal whose missing share for secret_a is 0: then y = p is the same number mod p, and still not a field value.
    const zero = reconstructSecret([...twoDeal.given, { x: twoDeal.missingX, y: 0n }], P);
    const zeroDeal = { ...twoDeal, targets: [zero, twoDeal.targets[1]] as const };
    expect(conditions([`3:0:${P}`, B], zeroDeal).won).toBe(true);
    expect(conditions([`3:${P}:${P}`, B], zeroDeal)).toEqual({ a: { ...ok, inField: false }, b: ok, won: false });
  });

  it('needs the exact secret of the split', () => {
    const secret = BigInt(fixture.reconstruct.secret);
    expect(evaluateReconstruct(secret, recDeal)).toEqual({ inField: true, isSecret: true, won: true });
    expect(evaluateReconstruct(secret + P, recDeal)).toEqual({ inField: false, isSecret: false, won: false });
    expect(evaluateReconstruct(secret - P, recDeal)).toEqual({ inField: false, isSecret: false, won: false });
    expect(evaluateReconstruct(BigInt(fixture.reconstruct.first_two_only), recDeal)).toEqual({ inField: true, isSecret: false, won: false });
    expect(evaluateReconstruct(P - 1n, recDeal).inField).toBe(true);
    expect(evaluateReconstruct(P, recDeal).inField).toBe(false);
    expect(evaluateReconstruct(0n, recDeal).inField).toBe(true);
  });

  it('names the first thing that went wrong in plain words', () => {
    const say = (answer: [string, string]) => {
      const { title, detail } = explainTwoSecrets(evaluateTwoSecrets(answer, twoDeal), twoDeal);
      return `${title}: ${detail}`;
    };
    const [x, y] = A.split(':');
    expect(say([A, B])).toBe('Both secrets fit the same two shares: Together with the two shares you hold, Share A reconstructs to secret_a = 4096 and Share B to secret_b = 2000000000. Two shares rule out neither secret.');
    expect(say([B, A])).toBe('The two shares are swapped: Share A gives secret_b and Share B gives secret_a. Return the share for secret_a first: [share_a, share_b].');
    expect(say([fixture.two_secrets.shares[0], B])).toBe(
      `Share A repeats a shareholder: Share A sits at x = 2, and you already hold the share of that shareholder. The lab's share check says: "Duplicate share x-coordinates — Lagrange interpolation divides by (xᵢ − xⱼ), which is zero here." Use x = 3, the shareholder whose share is missing.`);
    expect(say([`${x}:${y}:2147483659`, B])).toBe(
      `Share A is from another split: Share A names the prime 2147483659. The lab's share check says: "Shares use different primes — they come from different splits and cannot be combined." Write p = 2147483647, the prime in the two shares you hold.`);
    expect(say([`0:4096:${P}`, B])).toBe(
      'Share A is not the missing share: Share A sits at x = 0. The value of the polynomial at x = 0 is the secret itself, not a share. Put your share at x = 3, the shareholder whose share is missing.');
    expect(say([`${P}:4096:${P}`, B])).toBe(
      `Share A is not the missing share: Share A sits at x = ${P}, which is the point x = 0 in this field, because it is a multiple of p. The value of the polynomial at x = 0 is the secret itself, not a share. Put your share at x = 3, the shareholder whose share is missing.`);
    expect(say([`4:${y}:${P}`, B])).toBe('Share A is not the missing share: Share A sits at x = 4. The shareholder whose share is missing is x = 3.');
    expect(say([`3:${BigInt(y) + P}:${P}`, B])).toBe(
      `Share A is outside the field: Its value y = ${BigInt(y) + P} is not smaller than p = 2147483647. A share value is a whole number from 0 to p − 1. Reduce it with % p.`);
    expect(say([fixture.two_secrets.line_share, fixture.two_secrets.line_share])).toBe(
      `Share A gives a different secret: Together with the two shares you hold, Share A reconstructs to ${fixture.two_secrets.line_secret}, not to secret_a = 4096.`);
    expect(say([A, A])).toBe(
      'Share B gives a different secret: Together with the two shares you hold, Share B reconstructs to 4096, not to secret_b = 2000000000.');
    expect(say([A, `3:${point(B).y}:257`])).toContain('Share B is from another split: Share B names the prime 257.');

    const secret = BigInt(fixture.reconstruct.secret);
    const tell = (answer: bigint) => {
      const { title, detail } = explainReconstruct(evaluateReconstruct(answer, recDeal), answer, recDeal);
      return `${title}: ${detail}`;
    };
    expect(tell(secret)).toBe(`Secret reconstructed: Lagrange interpolation of the three shares gives ${secret}, the secret of this split.`);
    expect(tell(secret + P)).toBe(`Not a number in the field: You returned ${secret + P}. A secret is a whole number from 0 to p − 1 = 2147483646. Reduce your result with % p.`);
    expect(tell(5n)).toBe(`Not the secret: You returned 5, but the secret of this split is ${secret}. Use all three shares: two shares fit every possible secret.`);
  });

  it('stops the game on a wrong return type, an argument to info() or too many calls', async () => {
    const game = await createTwoSecretsChallenge({ deal: twoDeal });
    expect(game.parseResult([A, B])).toEqual([A, B]);
    expect(() => game.parseResult(A)).toThrow(/list of two shares in square brackets/);
    expect(() => game.parseResult({ message: new Uint8Array(1), tag: new Uint8Array(1) })).toThrow(/list of two shares/);
    expect(() => game.parseResult([A])).toThrow(/exactly two shares.*has 1/);
    expect(() => game.parseResult([A, B, B])).toThrow(/exactly two shares.*has 3/);
    expect(() => game.parseResult([new Uint8Array(3), B])).toThrow(/Share A is bytes.*text \(str\)/);
    expect(() => game.parseResult([A, 7])).toThrow(/Share B must be a text \(str\).*a number/);
    expect(() => game.parseResult([A, null])).toThrow(/Share B must be a text \(str\).*None/);
    // The kit words these refusals in the same way (python/tests/test_kit.py reads the same table).
    expect(fixture.error_messages.length).toBeGreaterThan(8);
    for (const { answer, message } of fixture.error_messages) {
      expect(() => game.parseResult(answer), JSON.stringify(answer)).toThrow(message);
      let thrown = '';
      try { game.parseResult(answer); } catch (error) { thrown = (error as Error).message; }
      expect(thrown).toBe(message);
    }
    expect(() => game.parseResult([`3:${'0'.repeat(SHARE_TEXT_LIMIT)}:1`, B])).toThrow(/Share A has 68 characters, but a share has at most 64/);
    for (const bad of ['3 :1:2', '-3:1:2', '3:1', '3:1:2:4', '0x3:1:2', '3:1:2\n', '', '３:1:2']) {
      expect(() => game.parseResult([A, bad]), bad).toThrow(/Share B must look like the shares you hold: x:y:p/);
    }
    await expect(game.oracles.info('please')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles.info([])).rejects.toThrow(/ended/);

    const rec = await createReconstructChallenge({ deal: recDeal });
    expect(rec.parseResult(12)).toBe(12n);
    expect(rec.parseResult(-12)).toBe(-12n);
    expect(() => rec.parseResult(true)).toThrow(/returned True or False/);
    expect(() => rec.parseResult('12')).toThrow(/returned text.*int\(text\)/);
    for (const bad of [1.5, 2 ** 53, null, [12], new Uint8Array(2), { secret: 12 }]) {
      expect(() => rec.parseResult(bad), String(bad)).toThrow(/must return the secret as one whole number \(int\)/);
    }

    for (const make of [() => createTwoSecretsChallenge({ deal: twoDeal }), () => createReconstructChallenge({ deal: recDeal })]) {
      const busy = await make();
      for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info(null);
      await expect(busy.oracles.info(null)).rejects.toThrow(/at most 8 calls/);
    }
  });

  it('records the shares, the answer and each condition after the game', async () => {
    const outcome = await play(await createTwoSecretsChallenge({ deal: twoDeal }), [A, `3:${point(B).y + P}:${P}`]);
    expect(outcome.record).toEqual({
      exercise: 'two-secrets',
      shares_given: fixture.two_secrets.shares,
      missing_x: 3,
      secret_a: 4096,
      secret_b: 2000000000,
      returned: [A, `3:${point(B).y + P}:${P}`],
      share_a: { same_field: true, missing_holder: true, in_field: true, fits: true, reconstructs_to: '4096' },
      share_b: { same_field: true, missing_holder: true, in_field: false, fits: true, reconstructs_to: '2000000000' },
      real_secret: fixture.reconstruct.secret,
      real_missing_share: fixture.two_secrets.real_missing_share,
    });
    expect(outcome.queries).toHaveLength(0);
    const rec = await play(await createReconstructChallenge({ deal: recDeal }), fixture.reconstruct.first_two_only);
    expect(rec.record).toEqual({
      exercise: 'reconstruct', shares_given: fixture.reconstruct.shares, returned: fixture.reconstruct.first_two_only,
      secret: fixture.reconstruct.secret, in_field: true, is_secret: false,
    });
  });
});
