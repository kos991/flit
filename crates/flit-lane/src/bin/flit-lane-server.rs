use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use tokio::sync::watch;

use flit_lane::sockopt::bind_dual_stack_tcp_listener;
use flit_lane::{KeygenOptions, ServerConfig, generate_server_bundle, serve_with_shutdown};

fn usage() -> &'static str {
    "Usage:
  flit-lane-server keygen --host <HOST_OR_IP> [--port 443] [--sni <SNI>] [--name <NODE_NAME>] [--lanes 8] [--fallback 127.0.0.1:8080] [--out-dir /etc/flit-lane]
  flit-lane-server run --config /etc/flit-lane/server.json"
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("{}", usage());
        std::process::exit(2);
    }
    let sub = args.remove(0);
    match sub.as_str() {
        "keygen" => cmd_keygen(&args),
        "run" => cmd_run(&args).await,
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => bail!("unknown subcommand '{other}'\n{}", usage()),
    }
}

fn cmd_keygen(args: &[String]) -> Result<()> {
    let mut host: Option<String> = None;
    let mut port: u16 = 443;
    let mut sni: Option<String> = None;
    let mut name: String = "flit_vps".to_string();
    let mut lanes: u8 = 8;
    let mut fallback: Option<SocketAddr> = None;
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].clone();
        let mut val = || -> Result<&str> {
            i += 1;
            args.get(i)
                .map(String::as_str)
                .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--host" => host = Some(val()?.to_string()),
            "--port" => port = val()?.parse().context("invalid --port")?,
            "--sni" => sni = Some(val()?.to_string()),
            "--name" => name = val()?.to_string(),
            "--lanes" => lanes = val()?.parse().context("invalid --lanes")?,
            "--fallback" => fallback = Some(val()?.parse().context("invalid --fallback addr")?),
            "--out-dir" => out_dir = Some(PathBuf::from(val()?)),
            other => bail!("unknown flag '{other}'\n{}", usage()),
        }
        i += 1;
    }

    let host = host.ok_or_else(|| anyhow::anyhow!("--host is required\n{}", usage()))?;
    let sni = sni.unwrap_or_else(|| host.clone());
    let mut bundle = generate_server_bundle(&KeygenOptions {
        host,
        port,
        sni,
        node_name: name,
        lanes,
    })?;
    bundle.server_config.fallback_addr = fallback;

    if let Some(dir) = out_dir {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create dir {}", dir.display()))?;
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        let cfg_path = dir.join("server.json");
        std::fs::write(&cert_path, &bundle.server_config.cert_pem)?;
        std::fs::write(&key_path, &bundle.server_config.key_pem)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        let disk_cfg = ServerConfig {
            listen_addr: bundle.server_config.listen_addr,
            cert_pem: String::new(),
            key_pem: String::new(),
            cert_file: Some(cert_path.to_string_lossy().into_owned()),
            key_file: Some(key_path.to_string_lossy().into_owned()),
            tokens_hex: bundle.server_config.tokens_hex,
            fallback_addr: bundle.server_config.fallback_addr,
            max_skew_secs: bundle.server_config.max_skew_secs,
        };
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_cfg)? + "\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600));
        }
        println!("WROTE_CONFIG={}", cfg_path.display());
    }
    println!("SHARE_LINK={}", bundle.share_link);
    Ok(())
}

async fn cmd_run(args: &[String]) -> Result<()> {
    let mut cfg_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                i += 1;
                let p = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("missing value for --config"))?;
                cfg_path = Some(PathBuf::from(p));
            }
            other => bail!("unknown flag '{other}'\n{}", usage()),
        }
        i += 1;
    }
    let cfg_path = cfg_path.ok_or_else(|| anyhow::anyhow!("--config is required\n{}", usage()))?;
    let cfg = ServerConfig::load_file(&cfg_path)?;
    let listener = bind_dual_stack_tcp_listener(cfg.listen_addr)
        .with_context(|| format!("bind {}", cfg.listen_addr))?;
    let local = listener.local_addr()?;
    eprintln!(
        "flit-lane-server listening on {local} (fallback={:?})",
        cfg.fallback_addr
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = shutdown_tx.send(true);
    });
    serve_with_shutdown(listener, cfg, shutdown_rx).await
}
