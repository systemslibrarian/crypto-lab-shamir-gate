# crypto-lab-shamir-gate

## What It Is

Browser-based Shamir's Secret Sharing demo covering the complete protocol:
polynomial construction over GF(p), Lagrange interpolation with step-by-step
visualization, information-theoretic privacy in a fixed public field, and AES-256-GCM
encryption with a split key. It also explains quorum roles in HSM operations
and points to FROST threshold signatures.

All arithmetic uses BigInt over a prime field. No floating point approximations.
The polynomial visualization shows what under-threshold shares actually mean —
multiple valid polynomials consistent with the same shares, each reaching a
different secret — making the security guarantee tangible rather than abstract.
An independent ninth exhibit implements Naor and Shamir's binary 2-of-2 visual
construction: it expands each source pixel into four subpixels, enumerates the
exact one-share distributions, reconstructs by physical Boolean OR, and keeps a
digital XOR comparison separate from transparency stacking.

A last tab, Challenge, lets students write Python in the page: the missing share that makes two
shares fit any named secret, and the reconstruction of a secret from three shares. The take-home
kit in `demos/shamir-gate/python/` plays the same games.

## When to Use It

- Distributing a secret across multiple custodians with a threshold requirement.
- Understanding why FROST, MPC, and HSM key ceremonies work.
- Teaching the difference between computational security (RSA, AES) and
  information-theoretic security (Shamir — secure even against infinite compute).
- Splitting an AES-256 key across administrators for high-assurance systems.
- Teaching exact 2-of-2 visual secret sharing, pixel expansion, contrast, and
  why fresh per-pixel masks matter.
- Do NOT use this as production key-management software — it is a teaching demo, not a hardened secret-sharing library or HSM.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-shamir-gate](https://systemslibrarian.github.io/crypto-lab-shamir-gate/)**

Build a `t`-of-`n` split over a prime field, watch the polynomial and Lagrange interpolation reconstruct the secret from any `t` valid shares, and see why `t-1` shares add no information in the fixed-field demonstration. The Gate chooses the public prime from the encoded input, so the prime reveals a size range. A worked example also splits an AES-256 key and decrypts once enough valid shares are combined.

In the Gate, a sub-threshold interpolation gives one possible secret. It can equal the original by chance. The classroom vault checks submitted shares against its current generated split before displaying a recovery. Standalone Shamir shares carry no such provenance check.

## What Can Go Wrong

- **Duplicate or reused share coordinates** — every share must sit at a distinct, non-zero evaluation point `x`; reusing an `x` (or leaking the secret's point `x=0`) breaks reconstruction or the secret outright.
- **Wrong field** — a non-prime modulus, or a field smaller than the secret, voids the information-theoretic guarantee; arithmetic must be exact over GF(p), never floating point.
- **No verifiability in plain Shamir** — a malicious dealer can hand out inconsistent shares and a shareholder can submit a forged one, with no way for honest parties to detect it. That is exactly what Verifiable Secret Sharing (Feldman/Pedersen VSS) adds.
- **The reconstruction point is a single point of compromise** — the full secret briefly exists in one place when shares are combined; that host/moment must be protected.
- **Weak coefficient randomness** — the polynomial's non-constant coefficients must be uniformly random in the field; predictable coefficients leak information about the secret.
- **Visual-mask reuse or misalignment** — reusing one four-subpixel mask leaks
  cross-pixel relations, while real transparencies also require exact physical
  registration. The browser model provides confidentiality, not authenticity
  or a model of printing and optical channels.

## Real-World Usage

- **Root DNSSEC ceremony** — [IANA’s policy §§5.8–5.10](https://www.iana.org/dnssec/procedures/ksk-operator/KSK_Key_Management_Policy_v3.7.pdf#page=8) describes a quorum of HSM activation credentials and shares of backup protection keys. The signing key itself is a separate application key.
- **Threshold signatures and MPC wallets** — FROST, GG20, and custody platforms split signing keys so no single party can sign alone.
- **HashiCorp Vault unseal keys** — Vault uses Shamir to split its master key across operators by default.
- **Key escrow, backup, and recovery** — high-assurance systems shard a secret so recovery needs a quorum, not any one administrator.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-shamir-gate
cd crypto-lab-shamir-gate/demos/shamir-gate
npm install
npm run dev
```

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

The page and this list share `demos/shamir-gate/src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](demos/shamir-gate/docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [VSS Gate](https://systemslibrarian.github.io/crypto-lab-vss-gate/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)
- [Threshold Decrypt](https://systemslibrarian.github.io/crypto-lab-threshold-decrypt/)
- [Silent Tally](https://systemslibrarian.github.io/crypto-lab-silent-tally/)
- [Threshold ML-DSA](https://systemslibrarian.github.io/crypto-lab-threshold-mldsa/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
