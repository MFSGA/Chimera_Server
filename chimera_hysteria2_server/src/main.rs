use chimera_server_lib::{
    ConfigFormat, ConfigType, Error,
    hysteria2_server::{Hysteria2Plan, initialize},
};
use clap::{Parser, ValueEnum};

#[derive(Parser)]
#[command(
    name = "chimera-hysteria2-server",
    version,
    about = "Run the Chimera Hysteria2 performance-test server"
)]
struct Cli {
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
    let cli = Cli::parse();

    // 1. Load and validate the test configuration.
    let config =
        ConfigType::File(cli.config).try_parse(cli.format.map(Into::into))?;
    if !cli.check {
        initialize(&config, None)?;
    }
    let plan = Hysteria2Plan::compile(config)?;
    if cli.check {
        return Ok(());
    }

    // 2. Prepare the runtime and start the HY2 listener.
    let prepared = plan.prepare()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let running = prepared.start().await?;

        // 3. The listener forwards traffic while supervision waits for shutdown.
        running.supervise().await
    })
}
