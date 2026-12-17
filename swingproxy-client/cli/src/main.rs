use anyhow::Result;
use clap::{Parser, ValueEnum};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;
use swingproxy_core::config::default_config_path;
use swingproxy_core::{ClientConfig, Engine, Mode, Phase, SplitMode};

#[derive(Clone, Copy, ValueEnum)]
enum CliMode {
    /// Local SOCKS5/HTTP proxy only (no admin rights)
    Proxy,
    /// Full VPN: all traffic (needs admin/root)
    Tun,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliSplit {
    Exclude,
    Include,
}

#[derive(Parser)]
#[command(name = "swingpro-cli", version, about = "SwingPRO client (command line)")]
struct Cli {
    /// Config file (shared with the GUI app)
    #[arg(short, long, default_value_os_t = default_config_path())]
    config: PathBuf,
    /// Connection link: https://KEY@host/path
    #[arg(short, long)]
    link: Option<String>,
    #[arg(short, long, value_enum)]
    mode: Option<CliMode>,
    /// Local proxy address, e.g. 127.0.0.1:1080
    #[arg(long)]
    listen: Option<String>,
    /// Do not fall back to the normal network when the VPN is down
    #[arg(long)]
    no_fallback: bool,
    /// Split tunnel: `exclude` (rules skip the VPN) or `include` (only rules use the VPN)
    #[arg(long, value_enum)]
    split_mode: Option<CliSplit>,
    /// Split tunnel rule, repeatable: domain.com, *.domain.com, *bank*, 1.2.3.4, 192.168.*, 10.0.0.0/8
    #[arg(long = "rule", value_name = "RULE")]
    rules: Vec<String>,
    /// Full VPN DNS: `on` = fake IP (temporary 198.18.x.x addresses), `off` = real addresses looked up through the VPN (default)
    #[arg(long, value_name = "on|off", value_parser = clap::builder::BoolishValueParser::new())]
    fake_ip: Option<bool>,
    /// Save the given options to the config file
    #[arg(long)]
    save: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,tun2proxy=warn,ipstack=warn,tun=warn")),
        )
        .init();
    swingproxy_core::fdlimit::raise();

    let mut cfg = ClientConfig::load(&cli.config)?;
    if let Some(l) = cli.link {
        cfg.link = l;
    }
    if let Some(m) = cli.mode {
        cfg.mode = match m {
            CliMode::Proxy => Mode::Proxy,
            CliMode::Tun => Mode::Tun,
        };
    }
    if let Some(l) = cli.listen {
        cfg.listen = l;
    }
    if cli.no_fallback {
        cfg.fallback_direct = false;
    }
    if let Some(m) = cli.split_mode {
        cfg.split_mode = match m {
            CliSplit::Exclude => SplitMode::Exclude,
            CliSplit::Include => SplitMode::Include,
        };
    }
    if let Some(f) = cli.fake_ip {
        cfg.fake_ip = f;
    }
    if !cli.rules.is_empty() {
        cfg.split_rules = cli.rules;
    }
    if cli.save {
        cfg.save(&cli.config)?;
        println!("Saved to {}", cli.config.display());
    }
    let cloud = cfg.jumpers.iter().any(|j| j.cloud_id().is_some());
    if (cfg.route.uses_vpn() || cloud) && cfg.link.trim().is_empty() {
        anyhow::bail!("no connection link: pass --link https://... (add --save to remember it)");
    }

    // Routes left behind if SwingPRO crashed or was killed last time.
    swingproxy_core::tun_mode::cleanup_stale();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let mut engine = Engine::new(rt.handle().clone());
    let status = engine.status();
    engine.start(cfg);

    let exit_code = rt.block_on(async {
        let mut last = Phase::Stopped;
        let mut tick = tokio::time::interval(Duration::from_millis(300));
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return 0,
                _ = tick.tick() => {
                    let p = status.phase();
                    if p != last {
                        match &p {
                            Phase::Connected => println!("== Connected. Press Ctrl+C to stop."),
                            Phase::Reconnecting(why) => println!("== Reconnecting: {why}"),
                            Phase::Direct(why) => println!("== VPN not reachable, using the normal network (retrying): {why}"),
                            Phase::Failed(e) => { eprintln!("== Failed: {e}"); return 1; }
                            Phase::Stopped => return 0,
                            _ => {}
                        }
                        last = p;
                    }
                }
            }
        }
    });
    engine.shutdown(Duration::from_secs(10));
    let c = &status.counters;
    println!(
        "Sent {:.1} MB, received {:.1} MB",
        c.tx.load(Ordering::Relaxed) as f64 / 1e6,
        c.rx.load(Ordering::Relaxed) as f64 / 1e6
    );
    std::process::exit(exit_code);
}
