#![cfg(feature = "gui")]

use std::process::Command;

#[test]
fn cli_uses_system_language_and_english_fallback() {
    for (language, help, error) in [
        ("en", "Ctrl+F Search", "Database path is missing."),
        (
            "fr",
            "Ctrl+F Rechercher",
            "Le chemin de la base de données est manquant.",
        ),
        ("de", "Strg+F Suchen", "Der Datenbankpfad fehlt."),
        ("es", "Ctrl+F Search", "Database path is missing."),
    ] {
        let run = |arg| {
            Command::new(env!("CARGO_BIN_EXE_safeincloud-linux"))
                .arg(arg)
                .env("LC_ALL", "fr_FR.UTF-8")
                .env("LANGUAGE", language)
                .output()
                .unwrap()
        };
        let output = run("--help");
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains(help));

        let output = run("--vault");
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(error));
    }
}
