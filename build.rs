fn main() {
    let locale_dir = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("locale");
    for language in ["de", "fr"] {
        let source = format!("po/{language}.po");
        let output = locale_dir
            .join(language)
            .join("LC_MESSAGES/safeincloud-linux.mo");
        std::fs::create_dir_all(output.parent().unwrap()).expect("create locale directory");
        let status = std::process::Command::new("msgfmt")
            .args(["--check", "-o"])
            .arg(&output)
            .arg(&source)
            .status()
            .expect("Gettext msgfmt is required to compile translations");
        assert!(status.success(), "failed to compile {source}");
        println!("cargo:rerun-if-changed={source}");
    }
    println!(
        "cargo:rustc-env=SAFEINCLOUD_BUILD_LOCALE_DIR={}",
        locale_dir.display()
    );
    if std::env::var_os("CARGO_FEATURE_GUI").is_some() {
        println!("cargo:rustc-link-lib=fontconfig");
    }
}
