## Problem

<!-- What is wrong or missing, and how do you know? Link the issue, spec section, or ADR. -->

## Change

<!-- What changed and why this approach. Name behavior left unverified. -->

## Linked decisions

- Spec section or ADR (`docs/adr.d/`), or "none needed":

## Validation

<!-- Paste what you ran and what you saw. Delete lines that do not apply. -->

- [ ] A regression or behavior test that fails without this change
- [ ] `python scripts/audit-docs.py`
- [ ] `python scripts/audit-wire-discrepancies.py`
- [ ] `python scripts/audit-file-size.py` (with `--base origin/main` when available)
- [ ] `python -m unittest discover -s scripts -p "test_*.py"`
- [ ] `cargo fmt --all -- --check` (once the Cargo workspace exists)
- [ ] `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` (once the Cargo workspace exists)
- [ ] `cargo test --locked --workspace --all-features` (once the Cargo workspace exists)
- [ ] `cargo deny --all-features --locked check` (once the Cargo workspace exists)

## Conformance, secrets, and docs

- [ ] The matching `specs/conformance/*.json` manifest is updated, or this change does not alter supported behavior
- [ ] No operation is marked `exact` without sanitized Azure Key Vault differential evidence
- [ ] Docs, counts, and links I touched still agree with the manifests (`python scripts/audit-docs.py`)
- [ ] No real secret values, private keys, PFX passphrases, bearer tokens, raw Azure traffic, or private vault identifiers are included

## Sign-off

- [ ] Every commit has a `Signed-off-by` line (`git commit --signoff`) certifying the [Developer Certificate of Origin](https://developercertificate.org/)
