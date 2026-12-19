#![cfg_attr(not(test), windows_subsystem = "windows")]

#[path = "antivirust/brand.rs"]
mod brand;
#[path = "antivirust/model.rs"]
mod model;
#[path = "antivirust/runner.rs"]
mod runner;
#[path = "antivirust/theme.rs"]
mod theme;
#[path = "antivirust/tray.rs"]
mod tray;
#[path = "antivirust/ui.rs"]
mod ui;

use std::{io::Write, process::ExitCode};

use anyhow::{Result, ensure};

fn run() -> Result<()> {
    ensure!(
        std::env::args_os().nth(1).is_none(),
        "AntiviRUST masaüstü uygulaması komut satırı argümanı kabul etmez."
    );
    runner::ensure_standard_user_token()?;
    runner::lock_process_mitigations()?;
    ui::run_desktop_app()
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        let msg = format!("AntiviRUST başlatılamadı: {err}");
        let _ = writeln!(std::io::stderr(), "{msg}");
        if !runner::is_stderr_piped() {
            ui::show_fatal_error(&msg);
        }
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
