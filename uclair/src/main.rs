// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧭 Lightweight OpenWrt `uhttpd` replacement built on `hyper 1.x`, `rustls`,
//! and `uclair-static`.

mod certs;
mod cgi;
mod cli;
mod server;
mod ubus;
mod ubus_wire;
mod uci;

use crate::cli::Cli;

fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    if std::env::args().len() <= 1 {
        use clap::CommandFactory;
        Cli::command().print_help().ok();
        println!();
        return Ok(());
    }

    use clap::Parser;
    let cli = Cli::parse();

    let level = if cli.verbose { "debug" } else { "info" };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    cli::dispatch::run(cli.command)
}
