use std::{ffi::OsString, path::PathBuf};

use chimera_server_lib::{
    ConfigFormat, ConfigType, Error,
    hysteria2_server::{Hysteria2Plan, initialize},
    resolve_config_source,
};
use clap::{Parser, ValueEnum};

#[derive(Parser)]
#[command(
    name = "chimera-hysteria2-server",
    version,
    about = "Run the Chimera Hysteria2 performance-test server"
)]
struct Cli {
    directory: Option<PathBuf>,

    #[arg(
        short,
        long,
        value_name = "SOURCE",
        default_value = "config.json5",
        help = "Specify configuration file or external config source"
    )]
    config: String,

    #[arg(long, value_enum)]
    format: Option<CliConfigFormat>,

    #[arg(long, default_value_t = false)]
    check: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliConfigFormat {
    Json,
    Json5,
}

impl From<CliConfigFormat> for ConfigFormat {
    fn from(value: CliConfigFormat) -> Self {
        match value {
            CliConfigFormat::Json => ConfigFormat::Json,
            CliConfigFormat::Json5 => ConfigFormat::Json5,
        }
    }
}

fn main() -> Result<(), Error> {
    let cli = Cli::parse_from(normalized_args());
    let base_dir = match cli.directory.as_ref() {
        Some(directory) => directory.clone(),
        None => std::env::current_dir()?,
    };
    let config_source =
        resolve_config_source(&cli.config, Some(base_dir.as_path()))?;
    let config_format = cli.format.map(Into::into);
    let cwd = cli.directory.map(|path| path.to_string_lossy().to_string());

    let config = ConfigType::File(config_source).try_parse(config_format)?;
    if !cli.check {
        initialize(&config, cwd.as_deref())?;
    }
    let plan = Hysteria2Plan::compile(config)?;
    if cli.check {
        return Ok(());
    }
    let prepared = plan.prepare()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let running = prepared.start().await?;
        running.supervise().await
    })
}

fn normalized_args() -> Vec<OsString> {
    std::env::args_os()
        .map(|arg| {
            let Some(raw) = arg.to_str() else {
                return arg;
            };

            normalize_legacy_flag(raw)
                .map(OsString::from)
                .unwrap_or(arg)
        })
        .collect()
}

fn normalize_legacy_flag(arg: &str) -> Option<String> {
    if arg == "-version" {
        return Some("--version".to_string());
    }

    for name in ["config", "format", "check"] {
        let long = format!("--{name}");
        let legacy = format!("-{name}");
        if arg == legacy {
            return Some(long);
        }
        if let Some(value) = arg.strip_prefix(&format!("{legacy}=")) {
            return Some(format!("{long}={value}"));
        }
    }

    None
}
