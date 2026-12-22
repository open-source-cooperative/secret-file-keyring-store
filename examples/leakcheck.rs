//! Check freed heap blocks for known secrets and their Base85 encodings.
//!
//! Run with `cargo run --example leakcheck`.
//! Returns non-zero exit code if any secrets are leaked.
//!
//! NOTE: Attribution relies on debug backtraces. In release builds,
//! inlining may hide file-module frames.
//!
//! Written by Claude Code Opus 5.5 on 2026-12-21.
//! Reviewed by @brotskydotcom on 2026-12-21.
//!
use std::alloc::{GlobalAlloc, Layout, System};
use std::backtrace::Backtrace;
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use keyring_core::Entry;
use secret_file_keyring_store::{Store, cred::Specifier};

const MASTER_SECRET: &[u8] = b"leakcheck-master-secret::rfc1924::0123456789";
const BINARY_SECRET: &[u8] = b"\x00LEAKCHECK-BINARY-INITIAL-secret-content-\xff";
const BINARY_UPDATED: &[u8] = b"\x00LEAKCHECK-BINARY-UPDATED-secret-content-\xfe";
const PASSWORD_SECRET: &str = "LEAKCHECK-PASSWORD-INITIAL-secret-content-0123456789";
const PASSWORD_UPDATED: &str = "LEAKCHECK-PASSWORD-UPDATED-secret-content-9876543210";
const TARGET_SECRET: &[u8] = b"LEAKCHECK-TARGET-COLLECTION-secret-content-0123456789";

#[global_allocator]
static GLOBAL: LeakCheckAllocator = LeakCheckAllocator;

struct LeakCheckAllocator;

unsafe impl GlobalAlloc for LeakCheckAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: this allocator delegates the allocation request unchanged to System.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if !WATCHING.load(Ordering::Acquire) {
            // SAFETY: ptr and layout are the original allocation request.
            unsafe { System.dealloc(ptr, layout) };
            return;
        }

        let entered = IN_DEALLOCATOR
            .try_with(|in_allocator| !in_allocator.replace(true))
            .unwrap_or(false);
        if !entered {
            // SAFETY: ptr and layout are the original allocation request.
            unsafe { System.dealloc(ptr, layout) };
            return;
        }
        let _guard = DeallocatorGuard;

        if layout.size() > 0 {
            // SAFETY: GlobalAlloc::dealloc requires ptr to point to a live allocation of
            // at least layout.size() bytes, and it remains live until System.dealloc below.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if let Some(patterns) = PATTERNS.get() {
                for pattern in patterns {
                    if contains(block, &pattern.bytes) {
                        report_match(pattern, layout.size());
                    }
                }
            }
        }

        // SAFETY: ptr and layout are the original allocation request.
        unsafe { System.dealloc(ptr, layout) };
    }
}

thread_local! {
    static IN_DEALLOCATOR: Cell<bool> = const { Cell::new(false) };
}

struct DeallocatorGuard;

impl Drop for DeallocatorGuard {
    fn drop(&mut self) {
        let _ = IN_DEALLOCATOR.try_with(|in_allocator| in_allocator.set(false));
    }
}

struct Pattern {
    label: &'static str,
    bytes: Vec<u8>,
}

static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();
static WATCHING: AtomicBool = AtomicBool::new(false);
static OPERATION: AtomicUsize = AtomicUsize::new(Operation::SelfTest as usize);
static FILE_MATCHES: AtomicUsize = AtomicUsize::new(0);
static OTHER_MATCHES: AtomicUsize = AtomicUsize::new(0);
static SELF_TEST_MATCHES: AtomicUsize = AtomicUsize::new(0);
static SELF_TEST_FILE_MATCHES: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy)]
#[repr(usize)]
enum Operation {
    SelfTest,
    CreateStore,
    CreateBinaryEntry,
    SetBinarySecret,
    GetBinarySecret,
    UpdateBinarySecret,
    DeleteBinaryCredential,
    CreatePasswordEntry,
    SetPasswordSecret,
    GetPasswordSecret,
    UpdatePasswordSecret,
    DeletePasswordCredential,
    CreateTargetEntry,
    SetTargetSecret,
    DeleteTarget,
}

impl Operation {
    fn label(self) -> &'static str {
        match self {
            Self::SelfTest => "allocator self-test",
            Self::CreateStore => "Store::new",
            Self::CreateBinaryEntry => "create binary entry",
            Self::SetBinarySecret => "set binary secret",
            Self::GetBinarySecret => "get binary secret",
            Self::UpdateBinarySecret => "update binary secret",
            Self::DeleteBinaryCredential => "delete binary credential",
            Self::CreatePasswordEntry => "create password entry",
            Self::SetPasswordSecret => "set password secret",
            Self::GetPasswordSecret => "get password secret",
            Self::UpdatePasswordSecret => "update password secret",
            Self::DeletePasswordCredential => "delete password credential",
            Self::CreateTargetEntry => "create target entry",
            Self::SetTargetSecret => "set target secret",
            Self::DeleteTarget => "delete target collection",
        }
    }

    fn current() -> Self {
        match OPERATION.load(Ordering::Relaxed) {
            0 => Self::SelfTest,
            1 => Self::CreateStore,
            2 => Self::CreateBinaryEntry,
            3 => Self::SetBinarySecret,
            4 => Self::GetBinarySecret,
            5 => Self::UpdateBinarySecret,
            6 => Self::DeleteBinaryCredential,
            7 => Self::CreatePasswordEntry,
            8 => Self::SetPasswordSecret,
            9 => Self::GetPasswordSecret,
            10 => Self::UpdatePasswordSecret,
            11 => Self::DeletePasswordCredential,
            12 => Self::CreateTargetEntry,
            13 => Self::SetTargetSecret,
            _ => Self::DeleteTarget,
        }
    }
}

struct WatchGuard {
    previous_operation: usize,
}

impl WatchGuard {
    fn new(operation: Operation) -> Self {
        let previous_operation = OPERATION.swap(operation as usize, Ordering::Relaxed);
        WATCHING.store(true, Ordering::Release);
        Self { previous_operation }
    }
}

impl Drop for WatchGuard {
    fn drop(&mut self) {
        WATCHING.store(false, Ordering::Release);
        OPERATION.store(self.previous_operation, Ordering::Relaxed);
    }
}

fn watch<T>(operation: Operation, action: impl FnOnce() -> T) -> T {
    let _guard = WatchGuard::new(operation);
    action()
}

fn register_secret(patterns: &mut Vec<Pattern>, label: &'static str, secret: &[u8]) {
    patterns.push(Pattern {
        label,
        bytes: secret.to_vec(),
    });
    patterns.push(Pattern {
        label: match label {
            "master secret (raw)" => "master secret (Base85)",
            "binary secret (raw)" => "binary secret (Base85)",
            "updated binary secret (raw)" => "updated binary secret (Base85)",
            "password secret (raw)" => "password secret (Base85)",
            "updated password secret (raw)" => "updated password secret (Base85)",
            _ => "target secret (Base85)",
        },
        bytes: base85::encode(secret).into_bytes(),
    });
}

fn contains(block: &[u8], pattern: &[u8]) -> bool {
    !pattern.is_empty() && block.windows(pattern.len()).any(|window| window == pattern)
}

fn report_match(pattern: &Pattern, block_size: usize) {
    let operation = Operation::current();
    let backtrace = Backtrace::force_capture();
    let backtrace = format!("{backtrace}");
    let in_file_module = backtrace.contains("secret_file_keyring_store::service::file");

    if in_file_module {
        FILE_MATCHES.fetch_add(1, Ordering::Relaxed);
    } else {
        OTHER_MATCHES.fetch_add(1, Ordering::Relaxed);
    }
    if matches!(operation, Operation::SelfTest) {
        SELF_TEST_MATCHES.fetch_add(1, Ordering::Relaxed);
        if in_file_module {
            SELF_TEST_FILE_MATCHES.fetch_add(1, Ordering::Relaxed);
        }
    }

    println!(
        "[LEAKCHECK] pattern={} block_size={} operation={} attribution={}",
        pattern.label,
        block_size,
        operation.label(),
        if in_file_module {
            "file module"
        } else {
            "outside file module"
        }
    );
    if std::env::var_os("LEAKCHECK_VERBOSE").is_some() {
        println!("{backtrace}");
    } else {
        for frame in backtrace.lines().filter(|line| {
            line.contains("secret_file_keyring_store::") || line.contains("leakcheck::")
        }) {
            println!("  {frame}");
        }
    }
}

fn main() {
    let mut patterns = Vec::new();
    register_secret(&mut patterns, "master secret (raw)", MASTER_SECRET);
    register_secret(&mut patterns, "binary secret (raw)", BINARY_SECRET);
    register_secret(&mut patterns, "updated binary secret (raw)", BINARY_UPDATED);
    register_secret(
        &mut patterns,
        "password secret (raw)",
        PASSWORD_SECRET.as_bytes(),
    );
    register_secret(
        &mut patterns,
        "updated password secret (raw)",
        PASSWORD_UPDATED.as_bytes(),
    );
    register_secret(&mut patterns, "target secret (raw)", TARGET_SECRET);
    PATTERNS
        .set(patterns)
        .unwrap_or_else(|_| panic!("patterns already initialized"));

    watch(Operation::SelfTest, || drop(BINARY_SECRET.to_vec()));
    assert!(
        SELF_TEST_MATCHES.load(Ordering::Relaxed) > 0,
        "allocator self-test did not detect its secret"
    );
    assert_eq!(
        SELF_TEST_FILE_MATCHES.load(Ordering::Relaxed),
        0,
        "allocator self-test was incorrectly attributed to the file module"
    );

    let directory = tempfile::tempdir().expect("create temporary directory");
    let store_path = directory.path().join("keyring.json");
    let store = watch(Operation::CreateStore, || {
        Store::new(&store_path, MASTER_SECRET).expect("create file store")
    });
    keyring_core::set_default_store(store);

    let binary_entry = watch(Operation::CreateBinaryEntry, || {
        Entry::new("leakcheck-binary", "user-binary").expect("create binary entry")
    });
    watch(Operation::SetBinarySecret, || {
        binary_entry
            .set_secret(BINARY_SECRET)
            .expect("set binary secret")
    });
    let binary_read = watch(Operation::GetBinarySecret, || {
        binary_entry.get_secret().expect("get binary secret")
    });
    assert_eq!(binary_read, BINARY_SECRET);
    watch(Operation::UpdateBinarySecret, || {
        binary_entry
            .set_secret(BINARY_UPDATED)
            .expect("update binary secret")
    });
    watch(Operation::DeleteBinaryCredential, || {
        binary_entry
            .delete_credential()
            .expect("delete binary credential")
    });

    let password_entry = watch(Operation::CreatePasswordEntry, || {
        Entry::new("leakcheck-password", "user-password").expect("create password entry")
    });
    watch(Operation::SetPasswordSecret, || {
        password_entry
            .set_password(PASSWORD_SECRET)
            .expect("set password secret")
    });
    let password_read = watch(Operation::GetPasswordSecret, || {
        password_entry.get_password().expect("get password secret")
    });
    assert_eq!(password_read, PASSWORD_SECRET);
    watch(Operation::UpdatePasswordSecret, || {
        password_entry
            .set_password(PASSWORD_UPDATED)
            .expect("update password secret")
    });
    watch(Operation::DeletePasswordCredential, || {
        password_entry
            .delete_credential()
            .expect("delete password credential")
    });

    let modifiers = HashMap::from([("target", "leakcheck-custom-target")]);
    let target_entry = watch(Operation::CreateTargetEntry, || {
        Entry::new_with_modifiers("leakcheck-target", "user-target", &modifiers)
            .expect("create target entry")
    });
    watch(Operation::SetTargetSecret, || {
        target_entry
            .set_secret(TARGET_SECRET)
            .expect("set target secret")
    });
    let specifier = target_entry
        .as_any()
        .downcast_ref::<Specifier>()
        .expect("entry is a Specifier");
    watch(Operation::DeleteTarget, || {
        specifier.delete_target().expect("delete target collection")
    });

    keyring_core::unset_default_store();
    let file_matches = FILE_MATCHES.load(Ordering::Relaxed);
    let other_matches = OTHER_MATCHES.load(Ordering::Relaxed);
    println!(
        "[LEAKCHECK] summary: file_module_matches={file_matches}, other_matches={other_matches}"
    );
    if file_matches > 0 {
        std::process::exit(1);
    }
}
