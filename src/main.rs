mod ui;

use anyhow::{bail, Result};
use safeincloud_linux::{
    services::{
        i18n::{self, tr},
        passwords, session,
    },
    vault,
};
use std::path::PathBuf;

#[derive(Default)]
pub struct Arguments {
    pub path: Option<PathBuf>,
    pub recovery: Option<session::Recovery>,
    pub notice: Option<String>,
    pub demo: bool,
    pub smoke: bool,
    pub screenshot: Option<PathBuf>,
}

fn arguments() -> Result<Arguments> {
    let mut result = Arguments::default();
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--vault") => {
                result.path = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("{}", tr("Database path is missing.")))?
                        .into(),
                )
            }
            Some("--recovery-fd") => {
                let fd = args
                    .next()
                    .and_then(|v| v.to_str().and_then(|s| s.parse().ok()))
                    .ok_or_else(|| anyhow::anyhow!("{}", tr("Recovery channel is missing.")))?;
                result.recovery = Some(session::read_recovery(fd)?);
            }
            Some("--notice") => {
                result.notice = args.next().map(|s| s.to_string_lossy().into_owned())
            }
            Some("--demo") => result.demo = true,
            Some("--smoke-test") => {
                result.demo = true;
                result.smoke = true;
            }
            Some("--screenshot") => {
                result.screenshot = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("{}", tr("Image path is missing.")))?
                        .into(),
                )
            }
            Some("--gui") => {} // Existing desktop launchers remain compatible.
            Some("--version") | Some("-V") => {
                println!(
                    "SafeInCloud Linux {} (Rust + GTK4)",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            Some("--help") | Some("-h") => {
                println!("{}", tr("SafeInCloud Linux\n\n  safeincloud-linux [--vault FILE]\n  safeincloud-linux --demo\n  safeincloud-linux --smoke-test\n\nCtrl+F Search · Ctrl+N New · Ctrl+E Edit · Ctrl+G Generator · Ctrl+L Lock"));
                std::process::exit(0);
            }
            Some(value) if value.starts_with('-') => bail!("{}", tr("Unknown option. See --help.")),
            _ if result.path.is_none() => result.path = Some(arg.into()),
            _ => bail!("{}", tr("Please select only one database.")),
        }
    }
    if result.demo && (result.path.is_some() || result.recovery.is_some()) {
        bail!("{}", tr("The demo uses fictional data only."));
    }
    Ok(result)
}

fn main() -> Result<()> {
    i18n::init()?;
    session::prevent_core_dumps();
    let args = arguments()?;
    ui::run(args);
    Ok(())
}
