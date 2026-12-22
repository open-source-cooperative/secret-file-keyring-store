# Secret file keyring store

[![build](https://github.com/open-source-cooperative/secret-file-keyring-store/actions/workflows/ci.yaml/badge.svg)](https://github.com/open-source-cooperative/secret-file-keyring-store/actions) [![crates.io](https://img.shields.io/crates/v/secret-file-keyring-store.svg?style=flat-square)](https://crates.io/crates/secret-file-keyring-store) [![docs.rs](https://docs.rs/secret-file-keyring-store/badge.svg)](https://docs.rs/secret-file-keyring-store) [![codecov](https://codecov.io/gh/open-source-cooperative/secret-file-keyring-store/graph/badge.svg)](https://codecov.io/gh/open-source-cooperative/secret-file-keyring-store)

This library provides a credential store for use with the [keyring ecosystem](https://github.com/open-source-cooperative/keyring-rs/wiki/Keyring) that keeps credentials in a single file, encrypted with a secret supplied by the application. It is compatible with [keyring-core](https://crates.io/crates/keyring-core) v1, and requires a Unix-like platform.

Because it needs no keyring daemon or other platform service, this store is a good fit for sandboxed apps. In particular, it is suitable for use as the credential store of a [Flatpak](https://flatpak.org) app: the [Secret portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Secret.html) gives each sandboxed app its own stable secret, so the app does not need access to the host's Secret Service.

The secret is used directly as key material (via HKDF), with no password stretching. It should be a random, high-entropy secret such as the one the Secret portal provides, not a password chosen by a user.

## Usage

To use this credential store provider, you must take a dependency on the [keyring-core crate](https://crates.io/crates/keyring-core) and on [this crate](https://crates.io/crates/secret-file-keyring-store). Then you create a store from the path of the keyring file and your application's secret, and set it as your default credential store:

```rust
use secret_file_keyring_store::Store;

let store = Store::new("/path/to/application/keyring.json", &application_secret)?;
keyring_core::set_default_store(store);
```

The same secret must be supplied every time the file is opened. See the [docs for this crate](https://docs.rs/secret-file-keyring-store) for more detail.

The [flatpak example](examples/flatpak.rs) in this crate shows how to get the secret from the Secret portal and keep the keyring file in the app's private data directory. See [its README](examples/flatpak/README.md) for how to build and run it as a Flatpak.

The [`leakcheck` example](examples/leakcheck.rs) checks freed heap blocks for known secrets and their Base85 encodings during file-store operations. See its header comment for instructions.

## Changelog

See the [release history on GitHub](https://github.com/open-source-cooperative/secret-file-keyring-store/releases) for full details.

## License

Licensed under either of

* Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
* MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you shall be dual licensed as above, without any additional terms or conditions.
