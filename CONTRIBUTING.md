# Contributing to Azcipher

Start with the [onboarding guide](ONBOARDING.md) and [product specification](docs/specs/azcipher.md). Discuss material changes to protocol behavior, cryptography, storage, security, or distribution in a public GitHub issue before implementing them. For security reports, use the [private reporting path](SECURITY.md) instead. Participation in this project is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Design and review

- Check the [ADR index](docs/adr.d/README.md) for existing rationale. If no record covers a new architectural, security, cryptographic, or protocol choice, draft a bounded proposal using the [ADR template](docs/adr.d/template.md) with falsifiable verification criteria before writing code. No new ADR is needed for an editorial fix.
- Open a focused pull request against `main` using the [PR template](.github/PULL_REQUEST_TEMPLATE.md). Explain the problem, what changed, how you verified it, and any behavior left unverified.
- Use conventional commit subjects and `git commit --signoff` for contributions you can certify under the [Developer Certificate of Origin](https://developercertificate.org/). Submit only work you have the right to publish under the repository's dual license ([MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE)).

## Validation

Run these stdlib-only checks from the repository root using an isolated Python 3.10+ environment (an active virtualenv or `uv run`):

```sh
python scripts/audit-docs.py
python scripts/audit-wire-discrepancies.py
python scripts/audit-file-size.py
python -m unittest discover -s scripts -p "test_*.py"
```

When comparing a feature branch against `main`, pass `--base origin/main` (or set `AUDIT_BASE`) to `scripts/audit-file-size.py` so growth in already-large files is checked as well.

`scripts/audit-docs.py` reads the release tags from Git, so it needs a clone with its tags (CI checks out with `fetch-depth: 0`). Docs name the latest published release or the version `Cargo.toml` prepares; the [release workflow](docs/releases.md#release-workflow) moves them in the release pull request.

Local pre-commit hooks are configured in [.pre-commit-config.yaml](.pre-commit-config.yaml) and can be run via `pre-commit run --all-files` in a virtualenv (never install Python packages globally).

Every PR must also pass the Rust merge gate on the [pinned toolchain](rust-toolchain.toml) (`1.101.0`):

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo deny --all-features --locked check
```

## Replaying documented commands

A `console` block whose line before the fence is `<!-- replay -->` is checked against the build. CI replays every marked block after the Rust tests on each system it checks, using Azuniverse's shared [`replay-docs.py`](https://github.com/monk-eee/azuniverse/blob/242d415a8dc68de64cd3573f4098f30339ea68f6/scripts/replay-docs.py) pinned to a commit ([Azuniverse ADR-0032](https://github.com/monk-eee/azuniverse/blob/242d415a8dc68de64cd3573f4098f30339ea68f6/docs/adr.d/0032-replay-documented-commands-in-every-product.md)). A line starting `$ ` is a command and the lines after it are its output; `[..]` matches any text within a line, a line of `...` any number of lines, and `[version]` the workspace version. Only `azcipher` and loopback `curl` run, without a shell. [replay.toml](replay.toml) names the binary, the ports `serve` announces and the line after which it is ready. When a block fails, correct the page, not the product. To replay locally from the repository root:

```sh
uv run https://raw.githubusercontent.com/monk-eee/azuniverse/242d415a8dc68de64cd3573f4098f30339ea68f6/scripts/replay-docs.py --repo-root .
```

To skip the build, pass `--binary target/debug/azcipher`; otherwise the script runs `cargo build --locked`. Don't copy the script into this repository; move the pin in this section and in [rust.yml](.github/workflows/rust.yml) to take a fix.

## Conformance manifests and recordings

- Update the matching manifest in [specs/conformance/](specs/conformance/) (`secrets.json`, `keys.json`, `certificates.json`) whenever supported operations or evidence change.
- Never mark an operation `exact` without sanitized live Azure Key Vault differential recordings reviewed and replayed offline; see [Azure contracts](docs/compatibility/azure-contracts.md).
- Record concrete disagreements between Microsoft Learn documentation, official Azure SDKs, and live Azure Key Vault responses in [docs/compatibility/wire-discrepancies.json](docs/compatibility/wire-discrepancies.json). Put documented matches and unsubstantiated leads in `observations`, not `entries`.
- Never commit real secret values, private keys, PFX passphrases, bearer tokens, subscription IDs, or private vault hostnames.

## Governor rules

Repository-specific governance rules live in [.github/governor.json](.github/governor.json) and [.github/governor.md](.github/governor.md). They extend the externally installed `multi-agent-governor` skill without duplicating its core four-gate engine. Inspect every extension result alongside branch/worktree hygiene and CI status rather than relying on a single summary exit code.

## Mac checks

Macs are scarce, so pull requests skip the Mac checks. They run on `main` after
every merge, and a release needs them to pass on its exact commit. If they fail,
hang or never get a Mac on `main`, an issue opens automatically. Cancelling a run
by hand doesn't open one. Run them before merging if you change:

- how files or folders are read, written, renamed, locked or deleted
- paths, links or temporary folders
- HTTPS, certificates or keys
- starting or stopping processes
- signals, sockets, pipes or shutdown

To do that, add the `mac` label to the pull request before your next push. The
label keeps the Mac checks on until you remove it. To test a branch without
pushing, run `gh workflow run ci.yml --ref your-branch` and link the run in the
pull request.
