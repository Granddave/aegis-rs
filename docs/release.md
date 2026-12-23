# Release process

This document describes the release process for the `aegis-rs` workspace (`aegis-vault-utils` library and `aegis-rs` CLI).

Both crates are versioned in lockstep via `[workspace.package]` in the root `Cargo.toml`.

The release process is designed to function as follows:

1. Let `cargo-release` run checks, bump the workspace version, create the git tag locally, and push
2. Let CI build the CLI release binaries and prepare a GitHub release draft
3. Write release notes and publish the GitHub release
4. Let CI publish `aegis-vault-utils` and `aegis-rs` to crates.io

See below for detailed steps.

## Prerequisites

Install [cargo-release](https://github.com/crate-ci/cargo-release):

```bash
cargo install cargo-release
```

## Actions

1. Start off with a clean repo on the `master` branch
2. Dry-run the release for the next version, e.g.
    - `cargo release patch`
    - `cargo release minor`
    - `cargo release major`
3. Release the next version by providing the `-x` flag, e.g.
    - `cargo release patch -x`
    - `cargo release minor -x`
    - `cargo release major -x`
4. Wait for CI to build the binaries and create a release draft on GitHub
5. Fill out the release notes
6. Publish the release on GitHub, which triggers publishing both crates to crates.io
7. Confirm that the crates.io publication workflow succeeds
8. Update the `latest` tag:
    - `git tag latest -f <newest-tag>` - Updates tag locally
    - `git push origin :latest` - Removes tag on origin
    - `git push origin latest` - Pushes updated tag to origin