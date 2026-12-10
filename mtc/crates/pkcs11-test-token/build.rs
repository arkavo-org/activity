fn main() {
    // `pkcs11-test-token` statically links `aws-lc-sys`, which registers a
    // `pthread_key_create` thread-local destructor (`thread_local_destructor`).
    // On ELF platforms (Linux/BSD), `dlclose()` unmaps the shared object when
    // `cryptoki` drops the last `Pkcs11` handle, causing a SIGSEGV when worker
    // threads later exit and invoke the unloaded destructor. Setting
    // `DF_1_NODELETE` keeps the test token mapped for the process lifetime,
    // matching macOS dyld and standard HSM PKCS#11 modules.
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if matches!(
        target_os.as_str(),
        "linux" | "freebsd" | "netbsd" | "openbsd"
    ) {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,nodelete");
    }
}
