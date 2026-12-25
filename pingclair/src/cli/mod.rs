// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🖥️ Command-line interface for uclair (OpenWrt `uhttpd` replacement).

use clap::{Parser, Subcommand};

pub(crate) mod config;
pub(crate) mod dispatch;

#[derive(Parser)]
#[command(name = "pingclair")]
#[command(author, version = env!("PINGCLAIR_VERSION"), about = "Lightweight OpenWrt uhttpd replacement built on hyper and rustls")]
pub(crate) struct Cli {
    /// Enable verbose logging
    #[arg(short, long, global = true)]
    pub(crate) verbose: bool,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Run the server with a UCI (/etc/config/uhttpd) or JSON configuration file
    Run {
        /// Path to the configuration file (default: /etc/config/uhttpd)
        path: Option<String>,

        /// Path to the configuration file (alternative flag)
        #[arg(short = 'c', long, conflicts_with = "path")]
        config: Option<String>,

        /// Configuration format override (uci or json)
        #[arg(long, value_enum)]
        adapter: Option<config::ConfigAdapter>,
    },

    /// Validate a UCI or JSON configuration file and its TLS certificates
    Validate {
        /// Path to the configuration file (default: /etc/config/uhttpd)
        path: Option<String>,

        #[arg(short = 'c', long, conflicts_with = "path")]
        config: Option<String>,

        #[arg(long, value_enum)]
        adapter: Option<config::ConfigAdapter>,
    },

    /// Start a quick static file server
    #[command(name = "file-server")]
    FileServer {
        /// Root directory to serve
        #[arg(short, long, default_value = "/www")]
        root: String,

        /// Listen address (e.g. 0.0.0.0:8080)
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        listen: String,

        /// Enable directory browsing
        #[arg(short, long)]
        browse: bool,
    },

    /// Show version information
    Version,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_cli() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
