# crisp-cloud-rs

## Unofficial encrypted cloud-drive clients

This is an independent, unofficial Rust project. It is not affiliated with,
endorsed by, or supported by Internxt or Filen.

`crisp-cloud-rs` bundles two independently usable protocol clients:

- [`crisp-internxt`](crates/crisp-internxt/) — path-aware Internxt Drive
  client, streaming and multipart transfers, durable resumable uploads, and
  the `crisp-internxt` CLI.
- [`crisp-filen`](crates/crisp-filen/) — Filen v1/v2/v3 crypto and API client,
  configurable chunk/file workers, resumable transfers, recursive operations,
  and the `crisp-filen` CLI.

The root `crisp-cloud-rs` crate re-exports both backends for applications that
want one dependency:

```toml
[dependencies]
crisp-cloud-rs = "0.1"
```

```rust,no_run
use crisp_cloud_rs::{filen, internxt};

fn type_names() {
    let _: Option<filen::FilenSession> = None;
    let _: Option<internxt::InternxtSession> = None;
}
```

## Application integration and source pins

Applications can use the shared crate or either provider crate independently. [CrispCloud](https://github.com/CrispStrobe/CrispCloud) also carries vendored native provider sources with their own [upstream record](https://github.com/CrispStrobe/CrispCloud/blob/main/packages/crisp_storage/native/UPSTREAM-CLOUD.md). Updating this repository does not change that consumer pin; provider changes need an explicit consumer sync and its bridge, license and transfer checks.

Use `cargo test --workspace --locked` for the local workspace contracts. Credential-dependent live suites remain separate from fixture tests; API compatibility and successful fixture tests do not establish live-provider interoperability for every operation.

## Execution model

The 0.x API is explicitly blocking-only. Both provider clients use blocking
HTTP and do not create a Tokio runtime. Async applications should run calls
at their own blocking boundary, such as `tokio::task::spawn_blocking`; the
crate does not promise async portability or mix blocking calls into an async
runtime implicitly.

## Session secrets

Session `encode()`/`decode()` remains available for CLI and test fixtures, but
encoded sessions contain bearer credentials. Production callers should
implement `SecretStore` and use `store_encoded_session`/
`load_encoded_session` with an OS keychain or other protected secret manager.
The crate does not write session files or select a persistence backend.

## Install either CLI

```sh
cargo install crisp-internxt
cargo install crisp-filen
```

Both CLIs are unofficial diagnostic tools. They read passwords from stdin or
explicit credential arguments as documented by their sub-crate README files;
session files contain sensitive bearer credentials and must be protected.

For Linux NAS systems, open the **Build Internxt Linux binaries** workflow in
GitHub Actions. The run provides static Internxt CLI archives for
`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`. Download the
artifact for the NAS architecture and use its SHA-256 file to verify the
archive before unpacking it.

## Internxt highlights

The Internxt client provides login and refresh, remote path resolution,
encryption-compatible file transfers, ranged downloads, serial multipart by
default, opt-in concurrent multipart workers, recursive transfers, search,
copy/update/move/rename, trash recovery, and persisted resume state containing
the original file key/index, upload UUID, upload ID, URLs, and completed ETags.

## Filen highlights

The Filen client provides v1/v2/v3 metadata crypto, 2FA-aware login,
keychain-friendly sessions, listing caches, path resolution, wildcard search,
recursive transfers, configurable chunk/file workers, durable resumable
uploads and downloads, progress callbacks, timestamps, replacement, copy,
trash, and restore.

## Testing

Run all hermetic tests from the workspace:

```sh
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo package -p crisp-cloud-rs --allow-dirty
cargo package -p crisp-internxt --allow-dirty
cargo package -p crisp-filen --allow-dirty
```

Receipt mutation fixtures also exercise fragmented HTTP requests and accepted
nonblocking sockets, including the Windows listener-inheritance case. Their
bounded blocking reads prevent fixture timing from being mistaken for a client
retry or replay. Production request timeouts, retry and redirect policy remain
covered separately.

Authenticated tests are ignored by default because they create remote data.
See each backend README for the required environment variables and cleanup
behavior. Use a dedicated test account or test folder.

## Releases

The three crates are versioned together. Release verification runs from a
`vX.Y.Z` tag and checks formatting, package metadata, MPL-2.0 license notices,
and README install commands. Publishing is an explicit workflow dispatch and
requires the repository `CRATES_API_TOKEN` secret; it publishes
`crisp-internxt`, `crisp-filen`, then `crisp-cloud-rs`.

## Status

The public API is `0.x` and may change between releases. The clients target
the currently observed gateway behavior and include local HTTP harnesses plus
crypto vectors, but cloud-provider endpoints are not stable public standards.

## License

Mozilla Public License 2.0. See [LICENSE](LICENSE).

## Dart / Rust compatibility

The [provider conformance suite](conformance/README.md) checks both language
implementations against independent golden vectors, loopback HTTP mocks and
cross-decrypted exports. Reports distinguish unexpected failures from exact
compatibility gaps; unresolved gaps block changing the default engine.

Trash listings preserve each file extension and exact UUID using the same gateway name composition as live folder listings. Folders, extensionless files and pagination retain their separate contracts. The isolated endpoint harness covers these cases without contacting production accounts.
