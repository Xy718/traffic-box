use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tb_api::{run_unified_serve, TRAFFIC_BOX_VERSION};
use tb_config::KernelConfig;
use tb_srs::CompiledRuleSet;
use traffic_box::RunningKernel;

#[derive(Parser, Debug)]
#[command(
    name = "traffic-box",
    version = TRAFFIC_BOX_VERSION,
    about = "High-performance pure-Rust proxy, routing, and TUN kernel"
)]
struct Cli {
    /// Disable ANSI color codes in log output (sing-box CLI contract compatibility)
    #[arg(long, global = true, default_value_t = false)]
    disable_color: bool,

    /// Working directory override
    #[arg(short = 'D', long = "directory", global = true)]
    directory: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Validate configuration file without starting listeners
    Check {
        #[arg(short = 'c', long = "config")]
        config: PathBuf,
    },
    /// Run proxy, routing, Clash API, and TUN data plane
    Run {
        #[arg(short = 'c', long = "config")]
        config: PathBuf,
    },
    /// Rule-set compilation and binary `.srs` inspection utilities
    #[command(name = "rule-set")]
    RuleSet {
        #[command(subcommand)]
        action: RuleSetCommands,
    },
    /// Print traffic-box kernel version and build environment
    Version,
    /// Run unified standalone daemon serving `/api/*` and embedded/static `ui_dist`
    Serve {
        #[arg(short = 'c', long = "config", default_value = "config.json")]
        config: PathBuf,
        #[arg(long = "kernel-config")]
        kernel_config: Option<PathBuf>,
        #[arg(long = "ui-dir")]
        ui_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum RuleSetCommands {
    /// Decompile a binary `.srs` rule-set file into human-readable JSON
    Decompile {
        /// Path to input `.srs` file
        input: PathBuf,
        /// Optional output JSON file path (prints to stdout if omitted)
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if let Some(dir) = &cli.directory {
        std::env::set_current_dir(dir)
            .with_context(|| format!("change working directory to {}", dir.display()))?;
    }

    match cli.command {
        Commands::Version => {
            println!("traffic-box version {TRAFFIC_BOX_VERSION}");
            println!(
                "Environment: rust ({}/{})",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            Ok(())
        }
        Commands::Check { config } => {
            let _ = KernelConfig::from_file(&config)?;
            Ok(())
        }
        Commands::RuleSet { action } => match action {
            RuleSetCommands::Decompile { input, output } => {
                let compiled = CompiledRuleSet::from_file(&input)?;
                let decompiled = compiled.decompile();
                let pretty = serde_json::to_string_pretty(&decompiled)?;
                if let Some(out_path) = output {
                    fs::write(&out_path, pretty)
                        .with_context(|| format!("write {}", out_path.display()))?;
                } else {
                    println!("{pretty}");
                }
                Ok(())
            }
        },
        Commands::Run { config } => {
            let cfg = KernelConfig::from_file(&config)?;
            init_logging(&cfg, cli.disable_color);

            let mut kernel = RunningKernel::start(cfg).await?;
            tracing::info!("traffic-box {TRAFFIC_BOX_VERSION} started");

            wait_for_termination_signal().await;
            tracing::info!("traffic-box shutting down");
            kernel.shutdown();
            Ok(())
        }
        Commands::Serve {
            config,
            kernel_config,
            ui_dir,
        } => {
            init_default_logging(cli.disable_color);
            let mut running = if let Some(kpath) = kernel_config {
                let kcfg = KernelConfig::from_file(&kpath)?;
                Some(RunningKernel::start(kcfg).await?)
            } else {
                None
            };

            let ob = running.as_ref().map(|k| std::sync::Arc::clone(&k.outbounds));
            let rt = running.as_ref().map(|k| std::sync::Arc::clone(&k.router));
            let serve_res = run_unified_serve(config, ui_dir, ob, rt).await;
            if let Some(mut k) = running.take() {
                k.shutdown();
            }
            serve_res
        }
    }
}

fn init_logging(cfg: &KernelConfig, disable_color: bool) {
    let disabled = cfg.log.as_ref().map(|l| l.disabled).unwrap_or(false);
    if disabled {
        return;
    }
    let level = cfg
        .log
        .as_ref()
        .and_then(|l| l.level.as_deref())
        .unwrap_or("info");
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(!disable_color)
        .with_target(false)
        .try_init();
}

fn init_default_logging(disable_color: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(!disable_color)
        .with_target(false)
        .try_init();
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(s) = &mut sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_shutdown};
        let mut c = ctrl_c().ok();
        let mut brk = ctrl_break().ok();
        let mut cls = ctrl_close().ok();
        let mut shut = ctrl_shutdown().ok();
        tokio::select! {
            _ = async { if let Some(s) = &mut c { let _ = s.recv().await; } else { std::future::pending::<()>().await; } } => {}
            _ = async { if let Some(s) = &mut brk { let _ = s.recv().await; } else { std::future::pending::<()>().await; } } => {}
            _ = async { if let Some(s) = &mut cls { let _ = s.recv().await; } else { std::future::pending::<()>().await; } } => {}
            _ = async { if let Some(s) = &mut shut { let _ = s.recv().await; } else { std::future::pending::<()>().await; } } => {}
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
