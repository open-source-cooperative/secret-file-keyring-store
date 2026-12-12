# Running the example under Flatpak

[`examples/flatpak.rs`](../flatpak.rs) shows how a Flatpak app can use this
store without access to `org.freedesktop.secrets`. It gets its encryption
secret from the
[Secret portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Secret.html)
and keeps the encrypted keyring file in the app's private data directory
(`~/.var/app/<app-id>/data`). The portal gives each app its own secret, so
other apps cannot decrypt the file.

## Requirements

* `flatpak` and `flatpak-builder` (or `org.flatpak.Builder` from Flathub)
* The `org.freedesktop.Sdk//26.08` runtime and the
  `org.freedesktop.Sdk.Extension.rust-stable//26.08` extension, from Flathub
* A portal backend that implements `org.freedesktop.impl.portal.Secret`, such
  as GNOME Keyring or `oo7-portal`. To check that the portal is available:

  ```shell
  gdbus introspect --session --dest org.freedesktop.portal.Desktop \
      --object-path /org/freedesktop/portal/desktop | grep portal.Secret
  ```

## Build and run

From this directory:

```shell
flatpak-builder --user --install --force-clean build-dir org.example.SecretFileKeyringStore.yml
flatpak run org.example.SecretFileKeyringStore            # run it a few times
flatpak run org.example.SecretFileKeyringStore --delete   # clean up
flatpak uninstall --user --delete-data org.example.SecretFileKeyringStore
```

Each run prints the count saved by the previous run and saves it incremented:

```text
Using keyring file /home/you/.var/app/org.example.SecretFileKeyringStore/data/keyring.json
Run count read from the keyring: 1
Saved run count: 2
```

## Notes for real apps

* The manifest lets cargo download crates during the build, which keeps this
  example short. Apps published on Flathub build offline, so they must vendor
  their crates, for example with
  [`flatpak-cargo-generator`](https://github.com/flatpak/flatpak-builder-tools/tree/master/cargo).
* The app ID `org.example.SecretFileKeyringStore` is a placeholder. The portal
  ties the secret to the app ID, so renaming an app makes its existing keyring
  file unreadable.
