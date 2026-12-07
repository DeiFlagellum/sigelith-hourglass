# Sigelith Hourglass

A public clock of sequential work for the [Sigelith](https://sigelith.org) timestamp log.
Hourglass computes a **proof of sequential work** (Cohen-Pietrzak 2018) on SHA-256, in
segments, on one CPU core. Every segment absorbs a fresh Bitcoin block and the latest Sigelith
checkpoint into its seed and chains to the previous segment's root; its record is stamped in the
public log, where independent cosigners confirm it.

What it proves: **between two events at least a given amount of time elapsed** - a lower bound,
under an explicit, published assumption about hardware speed: k, "no one computes this more than
k times faster than the measured prover". It is not a VDF: a VDF from hash functions alone does
not exist in the random-oracle model, and the price of a hash-only construction is that the
checks guarantee only a share of the work (`claim_permille`, SPEC.md §6).

**Status: `v1` runs since 2026-11-23.** Two clocks: `sigelith` (operator sigelith.org, genesis
stamped as log entry #1353) and `konveria` (operator beatkey-konveria.org, genesis #1356). Every
record is signed by its operator, stamped in the log and confirmed by the log's cosigners; since
2026-12-07 the minimum age of log entries appears in the Sigelith API and on its certificates.
Phase 0 was a 30-day measurement on the Sigelith production server, from 2026-10-19 (genesis
stamped as log entry #453) to 2026-11-18, with test identifiers `p0`. The results, the dataset
(records, proofs, stamp receipts, per-minute metrics) and the analysis scripts are in technical
note no. 1: https://doi.org/10.5281/zenodo.24460343. k = 20 remains a published assumption,
justified in the note.

## What it does not do

- no public randomness and no encryption to the future;
- each clock has one operator: a clock can be stopped, but not silently forged - records are
  stamped in a public log confirmed by independent cosigners, and two different roots for one
  segment are visible to anyone;
- only lower bounds, and modest ones while k is conservative: with k = 20 and c ≈ 0.76, a week of
  segments proves about 6 hours.

## Check it yourself

    python -I reference/hourglass_ref.py verify <directory with genesis.json and segments/> [--key <base64>]
    python -I reference/hourglass_ref.py age <directory with segments i ... j> [--key <base64>]
    python -I reference/hourglass_ref.py fetch <empty directory> --digest <sha256 of the entry> --age 1d

Python standard library only. It recomputes the genesis root, every seed, every proof and every
rule of SPEC.md, and prints the minimum elapsed time under the published k. `--key` is a key from
the operator's published key history; with it, the v1 record signatures are checked too (Ed25519,
also with the standard library only). `age` checks the segments from the one that absorbed an
entry, without the genesis, and accepts proof prefixes (SPEC.md §10.1); with the files that
`fetch` writes, it also checks that the entry is in the checkpoint in the seed of the first
segment (§10.3), so the bound holds for the entry itself. `fetch` is the only command that uses
the network: it downloads from the Sigelith server the shortest run of segments with full proofs
for a requested age (`--age`, e.g. `1d`) or up to a segment (`--to j`), and checks nothing.

## Contents

| path | |
| --- | --- |
| `SPEC.md` | formats and algorithms (v1; phase 0 differences in §13) |
| `reference/` | reference implementation and verifier, Python standard library only; `gen_vectors.py` writes the test vectors |
| `vectors/vectors.json` | test vectors for any implementation |
| `prover/` | production prover in Rust with no dependencies: own SHA-256 (portable and SHA-NI), resumable run loop with durable state, proofs from subtrees; `prover/cavp/` - NIST CAVP vectors |
| `deploy/` | systemd units, input sync and installer used on the Sigelith server |
| `tests/` | reference, prover against the vectors and the reference, NIST CAVP, a differential SHA-256 test against `hashlib`, kill and resume of the run loop, the sync |

## Build and test

    cargo build --release --manifest-path prover/Cargo.toml
    cargo test --release --manifest-path prover/Cargo.toml
    python -I -m unittest discover -s tests -v
    prover/target/release/hourglass selftest
    prover/target/release/hourglass cavp prover/cavp
    prover/target/release/hourglass bench --n 22
    HOURGLASS_DIFF_COUNT=10000000 python -I -m unittest discover -s tests -k differential

Comments in the code are partly in Polish; identifiers such as D7 or D16 refer to the
operator's design decisions, which SPEC.md summarizes where they matter for the formats.

## Related

- [sigelith-cosigner](https://github.com/DeiFlagellum/sigelith-cosigner) - independent witnesses of the log
- Sigelith specification: <https://sigelith.org/spec/>
- Cohen, Pietrzak, *Simple Proofs of Sequential Work*, EUROCRYPT 2018

License: Apache-2.0 (LICENSE, NOTICE). How to cite: CITATION.cff.
