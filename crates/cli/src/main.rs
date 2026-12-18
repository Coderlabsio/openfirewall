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
        Command::Routes { site } => commands::routes(&config_path, site.as_deref()),
        Command::Test {
            site,
            peer,
            headers,
            data,
            data_file,
            method,
            target,
        } => commands::read_body(data, data_file.as_deref()).and_then(|body| {
            commands::test(
                &config_path,
                &commands::TestRequest {
                    site,
                    peer,
                    headers,
                    body,
                    method,
                    target,
                },
            )
        }),
        Command::Schema { file } => commands::schema(file),
        Command::Init {
            dir,
            kind,
            host,
            upstream,
            openapi,
        } => commands::init(&commands::InitOptions {
            dir: &dir,
            kind,
            host: &host,
            upstream: &upstream,
            openapi: openapi.as_deref(),
        }),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", error_report::render(&error));
            ExitCode::FAILURE
        }
    }
}
