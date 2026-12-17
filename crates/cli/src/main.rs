//! `openfirewall` command line.

mod args;
mod commands;
mod config_path;
mod error_report;

use std::process::ExitCode;

use clap::Parser;

use crate::args::{Args, Command};

fn main() -> ExitCode {
    let args = Args::parse();
    let config_path = config_path::resolve(&args.config);
    let result = match args.command {
        Command::Run => commands::run(&config_path),
        Command::Check => commands::check(&config_path),
        Command::Schema { file } => commands::schema(file),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", error_report::render(&error));
            ExitCode::FAILURE
        }
    }
}
