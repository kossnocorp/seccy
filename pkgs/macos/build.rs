fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/process_fallback.c");
        cc::Build::new()
            .file("src/process_fallback.c")
            .compile("process_fallback");
        println!("cargo:rerun-if-changed=src/Kem.swift");
        let out = std::env::var("OUT_DIR").unwrap();
        let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
            "aarch64" => "arm64",
            "x86_64" => "x86_64",
            _ => panic!("unsupported macOS architecture"),
        };
        assert!(
            std::process::Command::new("xcrun")
                .args([
                    "--sdk",
                    "macosx",
                    "swiftc",
                    "-emit-library",
                    "-static",
                    "-parse-as-library",
                    "-O",
                    "-module-name",
                    "SeccyKEM",
                    "-target",
                    &format!("{arch}-apple-macosx12.0"),
                    "src/Kem.swift",
                    "-o",
                    &format!("{out}/libSeccyKEM.a")
                ])
                .status()
                .unwrap()
                .success()
        );
        println!("cargo:rustc-link-search=native={out}");
        println!("cargo:rustc-link-lib=static=SeccyKEM");
        println!("cargo:rustc-link-lib=framework=CryptoKit");
    }
}
