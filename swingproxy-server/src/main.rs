mod admin;
mod approval;
mod config;
mod devices;
mod relay;
mod server;
mod speed;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use config::{Config, default_config_path, random_hex};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "swingproxy-server", version, about = "SwingProxy tunnel server (runs on your VPS)")]
struct Cli {
    /// Config file
    #[arg(short, long, global = true, default_value_os_t = default_config_path())]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a config file with a random secret path
    Init {
        /// Public address clients connect to, e.g. https://vpn.example.com
        #[arg(long)]
        public_url: String,
        /// Local listen address (nginx proxies to it)
        #[arg(long, default_value = "127.0.0.1:9443")]
        listen: String,
        /// Overwrite an existing config
        #[arg(long)]
        force: bool,
    },
    /// Run the server
    Run,
    /// Manage device keys
    #[command(subcommand)]
    Device(DeviceCmd),
    /// Admin portal (the secret path in a browser)
    #[command(subcommand)]
    Admin(AdminCmd),
    /// Print the nginx snippet for this config
    Nginx,
    /// Print the connection link (for `auth = path`, i.e. no keys)
    Link,
}

#[derive(Subcommand)]
enum DeviceCmd {
    /// Create a key for a device and print its connection link
    Add {
        name: String,
        /// Print only the link (for scripts)
        #[arg(long)]
        link_only: bool,
    },
    /// List devices
    List,
    /// Revoke a device's key
    Remove { name: String },
}

#[derive(Subcommand)]
enum AdminCmd {
    /// Set the admin portal password (asked twice)
    Password {
        /// Read the password from one line of standard input instead (for scripts)
        #[arg(long)]
        stdin: bool,
    },
}

fn nginx_snippet(cfg: &Config) -> String {
    format!(
        r#"    # --- SwingProxy (inside your existing `server {{ listen 443 ssl; ... }}` block) ---
    location = {path} {{
        proxy_pass http://{listen};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
        proxy_buffering off;
        proxy_request_buffering off;
    }}"#,
        path = cfg.path,
        listen = cfg.listen
    )
}

/// A fresh config with a random secret path; SWINGPROXY_* environment
/// variables (path, auth, listen, public URL) are applied and saved with it.
fn new_config(listen: String, public_url: Option<String>) -> Result<Config> {
    let mut cfg = Config {
        listen,
        path: format!("/{}", random_hex(12)),
        public_url,
        tls_cert: None,
        tls_key: None,
        allow_private: false,
        auth: config::AuthMode::Key,
        devices_file: PathBuf::from("devices.toml"),
        require_approval: true,
        admin_file: PathBuf::from("admin.toml"),
        state_dir: None,
    };
    cfg.apply_env(|k| std::env::var(k).ok());
    cfg.validate()?;
    Ok(cfg)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init { public_url, listen, force } => {
            if cli.config.exists() && !force {
                bail!("{} already exists (use --force to overwrite)", cli.config.display());
            }
            let cfg = new_config(listen, Some(public_url))?;
            cfg.save(&cli.config)?;
            println!("Config written to {}\n", cli.config.display());
            println!("Add this to nginx:\n\n{}\n", nginx_snippet(&cfg));
            println!("Next: swingproxy-server device add <device-name>");
        }
        Cmd::Nginx => {
            let cfg = Config::load(&cli.config)?;
            println!("{}", nginx_snippet(&cfg));
        }
        Cmd::Link => {
            let cfg = Config::load(&cli.config)?;
            if cfg.auth != config::AuthMode::Path {
                bail!("keys are required (auth = key): use `swingproxy-server device add <name>` to get a link");
            }
            match cfg.client_link(None) {
                Some(link) => println!("{link}"),
                None => bail!("set public_url (or SWINGPROXY_PUBLIC_URL) to print a link"),
            }
        }
        Cmd::Admin(AdminCmd::Password { stdin }) => {
            let cfg = Config::load(&cli.config)?;
            let path = cfg.admin_path(&cli.config);
            let pw = if stdin {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line.trim_end_matches(['\r', '\n']).to_string()
            } else {
                let a = rpassword::prompt_password(format!("New admin password (min {} characters): ", admin::MIN_PASSWORD))?;
                let b = rpassword::prompt_password("Repeat: ")?;
                if a != b {
                    bail!("the two passwords differ, nothing changed");
                }
                a
            };
            admin::set_password(&path, &pw)?;
            println!("Admin password saved ({}).\n", path.display());
            if std::env::var("SWINGPROXY_ADMIN_PASSWORD").is_ok_and(|v| !v.trim().is_empty()) {
                println!("Note: SWINGPROXY_ADMIN_PASSWORD is set and wins over this file: change it there instead.\n");
            }
            println!("To open the portal: in your browser set the cookie {}={} for your domain,", admin::GATE_COOKIE, admin::GATE_VALUE);
            match cfg.client_link(None) {
                Some(url) => println!("then open {url} and type the password in the field under the 404 page."),
                None => println!("then open https://<your domain>{} and type the password under the 404 page.", cfg.path),
            }
        }
        Cmd::Device(d) => {
            let cfg = Config::load(&cli.config)?;
            let path = cfg.devices_path(&cli.config);
            match d {
                DeviceCmd::Add { name, link_only } => {
                    let token = devices::add(&path, &name)?;
                    if link_only {
                        println!("{}", cfg.client_link(Some(&token)).unwrap_or(token));
                        return Ok(());
                    }
                    println!("Device '{name}' added.\n");
                    match cfg.client_link(Some(&token)) {
                        Some(link) => println!("Connection link (paste into the client, keep it secret):\n\n  {link}\n"),
                        None => println!("Key: {token}\n(set public_url in the config to get a full link)\n"),
                    }
                    println!("This key is shown only once.");
                }
                DeviceCmd::List => {
                    let list = devices::load(&path)?;
                    if list.is_empty() {
                        println!("No devices.");
                    }
                    for d in list {
                        println!("{:<24} id={} {}", d.name, d.id, if d.disabled { "(disabled)" } else { "" });
                    }
                }
                DeviceCmd::Remove { name } => {
                    devices::remove(&path, &name)?;
                    println!("Device '{name}' removed. Its key no longer works for new connections.");
                }
            }
        }
        Cmd::Run => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                )
                .init();
            // First start (e.g. `docker compose up` without `init`): create the config
            // from the environment instead of failing in a restart loop.
            if !cli.config.exists() {
                let cfg = new_config("127.0.0.1:9443".into(), None)?;
                cfg.save(&cli.config)?;
                tracing::info!(config = %cli.config.display(), path = %cfg.path, "created a new config");
                if cfg.public_url.is_none() {
                    tracing::warn!("SWINGPROXY_PUBLIC_URL is not set: links will not include your domain");
                }
            }
            let cfg = Config::load(&cli.config)?;
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            rt.block_on(server::run(cfg, &cli.config))?;
        }
    }
    Ok(())
}
