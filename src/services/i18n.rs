//! Gettext initialization and translation for user-visible messages.
use anyhow::{anyhow, Context, Result};
use std::{
    ffi::{CStr, CString},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

const DOMAIN: &CStr = c"safeincloud-linux";

unsafe extern "C" {
    fn bindtextdomain(
        domain: *const libc::c_char,
        directory: *const libc::c_char,
    ) -> *mut libc::c_char;
    fn bind_textdomain_codeset(
        domain: *const libc::c_char,
        codeset: *const libc::c_char,
    ) -> *mut libc::c_char;
    fn dgettext(domain: *const libc::c_char, msgid: *const libc::c_char) -> *mut libc::c_char;
    fn dngettext(
        domain: *const libc::c_char,
        singular: *const libc::c_char,
        plural: *const libc::c_char,
        count: libc::c_ulong,
    ) -> *mut libc::c_char;
}

fn locale_directory() -> Result<PathBuf> {
    let executable = std::env::current_exe().context("Cannot locate the executable")?;
    let installed = executable
        .parent()
        .and_then(Path::parent)
        .map(|prefix| prefix.join("share/locale"));
    if let Some(directory) = installed.filter(|path| path.is_dir()) {
        return Ok(directory);
    }
    Ok(PathBuf::from(env!("SAFEINCLOUD_BUILD_LOCALE_DIR")))
}

/// Initialize the process locale and bind the application's catalog domain.
///
/// Call once, before creating threads or initializing the graphical interface.
pub fn init() -> Result<()> {
    // SAFETY: Initialization happens on the main thread before other threads.
    if unsafe { libc::setlocale(libc::LC_ALL, c"".as_ptr()) }.is_null() {
        eprintln!("The requested system locale is unavailable; using the default locale.");
    }
    let path = CString::new(locale_directory()?.as_os_str().as_bytes())
        .context("The translation directory contains a NUL byte")?;
    // SAFETY: Both arguments are valid, NUL-terminated strings for this call.
    if unsafe { bindtextdomain(DOMAIN.as_ptr(), path.as_ptr()) }.is_null() {
        return Err(anyhow!("Cannot bind the translation directory"));
    }
    // SAFETY: Both arguments are static NUL-terminated strings.
    if unsafe { bind_textdomain_codeset(DOMAIN.as_ptr(), c"UTF-8".as_ptr()) }.is_null() {
        return Err(anyhow!("Cannot configure the translation encoding"));
    }
    Ok(())
}

/// Translate a static English message, falling back to the original message.
pub fn tr(message: &str) -> String {
    let message = CString::new(message).expect("translation message contains a NUL byte");
    // SAFETY: The pointers are valid and Gettext returns a NUL-terminated string.
    unsafe { CStr::from_ptr(dgettext(DOMAIN.as_ptr(), message.as_ptr())) }
        .to_string_lossy()
        .into_owned()
}

/// Translate a message with the locale's plural rules.
pub fn ntr(singular: &str, plural: &str, count: u64) -> String {
    let singular = CString::new(singular).expect("translation message contains a NUL byte");
    let plural = CString::new(plural).expect("translation message contains a NUL byte");
    // SAFETY: The pointers are valid and Gettext returns a NUL-terminated string.
    unsafe {
        CStr::from_ptr(dngettext(
            DOMAIN.as_ptr(),
            singular.as_ptr(),
            plural.as_ptr(),
            count as libc::c_ulong,
        ))
    }
    .to_string_lossy()
    .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn selects_system_language_and_plural_forms() {
        if let Ok(language) = std::env::var("SAFEINCLOUD_TEST_LANGUAGE") {
            init().unwrap();
            let (search, debug_menu, one, two) = match language.as_str() {
                "fr" => (
                    "Rechercher",
                    "Menu de débogage",
                    "{count} entrée",
                    "{count} entrées",
                ),
                "de" => (
                    "Suchen",
                    "Debug-Menü",
                    "{count} Eintrag",
                    "{count} Einträge",
                ),
                _ => ("Search", "Debug menu", "{count} entry", "{count} entries"),
            };
            assert_eq!(tr("Search"), search);
            assert_eq!(tr("Debug menu"), debug_menu);
            assert_eq!(ntr("{count} entry", "{count} entries", 1), one);
            assert_eq!(ntr("{count} entry", "{count} entries", 2), two);
            assert_eq!(
                ntr("{count} entry", "{count} entries", 0),
                if language == "fr" { one } else { two }
            );
            assert_eq!(tr("Untranslated test message"), "Untranslated test message");
            return;
        }

        for language in ["fr", "de", "en", "es"] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "i18n::tests::selects_system_language_and_plural_forms",
                    "--nocapture",
                ])
                .env("LC_ALL", "fr_FR.UTF-8")
                .env("LANGUAGE", language)
                .env("SAFEINCLOUD_TEST_LANGUAGE", language)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "language {language} failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
