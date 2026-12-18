//! Example CLI app that uses this store inside a Flatpak sandbox.
//!
//! The encryption secret comes from the
//! [Secret portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Secret.html),
//! which hands each sandboxed app its own stable secret. The app therefore
//! needs no access to `org.freedesktop.secrets`, and other apps cannot read
//! its credentials.
//!
//! Each run reads a counter saved by the previous run, which only works if the
//! portal returned the same secret, and saves it incremented. Pass `--delete`
//! to remove the credential.
//!
//! See `examples/flatpak/README.md` for how to build and run it as a Flatpak.

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    use std::path::PathBuf;

    use keyring_core::{Entry, Error};
    use secret_file_keyring_store::Store;

    if std::env::var_os("FLATPAK_ID").is_none() {
        eprintln!(
            "warning: not running inside Flatpak; the Secret portal is meant for sandboxed apps"
        );
    }

    let secret = ashpd::desktop::secret::retrieve()
        .await
        .expect("the Secret portal did not return a secret");

    // Inside Flatpak, XDG_DATA_HOME is the app's private ~/.var/app/<app-id>/data.
    let dir = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let path = dir.join("keyring.json");
    keyring_core::set_default_store(Store::new(&path, &secret).unwrap());
    println!("Using keyring file {}", path.display());

    let entry = Entry::new("flatpak-example", "demo-user").unwrap();
    if std::env::args().any(|arg| arg == "--delete") {
        match entry.delete_credential() {
            Ok(()) => println!("Deleted the saved run count"),
            Err(Error::NoEntry) => println!("There was no saved run count"),
            Err(err) => panic!("Failed to delete the run count: {err}"),
        }
        return;
    }

    let runs: u64 = match entry.get_password() {
        Ok(saved) => saved.parse().expect("saved password is not a run count"),
        Err(Error::NoEntry) => 0,
        Err(err) => panic!("Failed to read the run count: {err}"),
    };
    println!("Run count read from the keyring: {runs}");
    entry.set_password(&(runs + 1).to_string()).unwrap();
    println!("Saved run count: {}", runs + 1);
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This example only runs on Linux, inside a Flatpak sandbox.");
}
