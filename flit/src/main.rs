use std::env;
use std::io::{self, Write};
use std::process::{Command, ExitCode};

mod backup;
mod config_cli;
#[cfg(target_os = "linux")]
mod daemon;
mod installer;
#[cfg(unix)]
mod migrate;
mod network;
mod obf;
mod package;
mod panel;
mod protection;
#[cfg(target_os = "linux")]
mod qos;
mod reload;
mod setup;
mod upgrade;

const CORE_UNIT: &str = "flitd.service";
const HELP: &str = "Usage: flit status | doctor | reset-password <username> | upgrade <status|apply package.deb sha256|worker package.deb sha256|rollback> | backup <export file.flitbak [--with-admin] | import file.flitbak> | factory-reset [--yes] | uninstall [--yes] | version";

fn run(program: &str, args: &[&str]) -> Result<ExitCode, String> {
    let status = Command::new(program)
        .args(args)
        .status()
        .map_err(|e| format!("{program}: {e}"))?;
    Ok(ExitCode::from(
        status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(1),
    ))
}

fn service_args(action: &str) -> Result<Vec<&str>, String> {
    match action {
        "status" => Ok(vec!["--no-pager", "status", CORE_UNIT]),
        "start" | "stop" | "restart" => Ok(vec![action, CORE_UNIT]),
        _ => Err(format!("unknown service action {action:?}\n{HELP}")),
    }
}

fn dispatch(args: &[String]) -> Result<ExitCode, String> {
    match args {
        [] => {
            println!("{HELP}");
            Ok(ExitCode::SUCCESS)
        }
        [arg] if matches!(arg.as_str(), "help" | "--help" | "-h") => {
            println!("{HELP}");
            Ok(ExitCode::SUCCESS)
        }
        [arg] if matches!(arg.as_str(), "version" | "--version" | "-v") => {
            println!("flit {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(target_os = "linux")]
        [cmd, rest @ ..] if cmd == "daemon" => {
            daemon::run(rest).map_err(|err| format!("{err:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        [cmd] if cmd == "admin-operation" => {
            panel::sysapi::admin::run().map_err(|e|format!("{e:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        [arg] if arg == "doctor" => {
            let core = if std::path::Path::new("/usr/lib/flit/flit-core").is_file() {
                "/usr/lib/flit/flit-core"
            } else {
                "flit-core"
            };
            run(core, &["probe"])
        }
        [cmd] if cmd == "status" => run("systemctl", &service_args("status")?),
        [cmd, username] if cmd == "reset-password" => {
            set_admin_credentials(username, true).map_err(|err| format!("{err:#}"))?;
            println!("Reset administrator credentials for {username}");
            Ok(ExitCode::SUCCESS)
        }
        [cmd, args @ ..] if cmd == "backup" => {
            backup::run_cli(args).map_err(|err| format!("{err:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        [cmd, rest @ ..] if cmd == "factory-reset" => {
            let confirmed = match rest {
                [flag] if flag == "--yes" => true,
                [] => confirm_prompt("Erase all Flit configuration and admin credentials? [yes/no]: ")?,
                _ => return Err("usage: flit factory-reset [--yes]".to_owned()),
            };
            backup::factory_reset(confirmed, &backup::BackupPaths::system_default())
                .map_err(|err| format!("{err:#}"))?;
            println!("Flit factory reset complete");
            Ok(ExitCode::SUCCESS)
        }
        [cmd, rest @ ..] if cmd == "uninstall" => {
            let confirmed = match rest {
                [flag] if flag == "--yes" => true,
                [] => confirm_prompt("Uninstall Flit services, nft tables, and state? [yes/no]: ")?,
                _ => return Err("usage: flit uninstall [--yes]".to_owned()),
            };
            backup::uninstall_all(confirmed).map_err(|err| format!("{err:#}"))?;
            println!("Flit uninstalled cleanly");
            Ok(ExitCode::SUCCESS)
        }
        [cmd, action] if cmd == "service" && action == "reload" => reload::run(false),
        [cmd, action, flag] if cmd == "service" && action == "reload" && flag == "--restart" => {
            reload::run(true)
        }
        [cmd, action] if cmd == "service" => run("systemctl", &service_args(action)?),
        [cmd] if cmd == "panel" => start_panel(None),
        [cmd, listen] if cmd == "panel" => start_panel(Some(listen)),
        #[cfg(target_os = "linux")]
        [cmd, config] if cmd == "qos" => {
            qos::run(config.as_ref()).map_err(|err| format!("{err:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        [cmd, action, username] if cmd == "admin" && action == "init" => {
            set_admin_credentials(username, false).map_err(|err| format!("{err:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        [cmd, action, username] if cmd == "admin" && action == "reset" => {
            set_admin_credentials(username, true).map_err(|err| format!("{err:#}"))?;
            println!("Reset administrator credentials for {username}");
            Ok(ExitCode::SUCCESS)
        }
        [cmd, action, source] if cmd == "admin" && action == "import" => {
            let destination = admin_database().map_err(|err| format!("{err:#}"))?;
            flit_auth::import_admin(source.as_ref(), &destination)
                .map_err(|err| format!("{err:#}"))?;
            println!("Imported the administrator credential");
            Ok(ExitCode::SUCCESS)
        }
        [cmd, version, arch, assets, output] if cmd == "package" => {
            package::build(version, arch, assets.as_ref(), output.as_ref())
                .map_err(|err| format!("{err:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        [cmd, executable, package, output] if cmd == "wrap" => {
            installer::wrap(executable.as_ref(), package.as_ref(), output.as_ref())
                .map_err(|err| format!("{err:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        [cmd, args @ ..] if cmd == "install" && !args.is_empty() => {
            installer::install(args).map_err(|err| format!("{err:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        [cmd, args @ ..] if cmd == "setup" && !args.is_empty() => {
            setup::run_cli(args).map_err(|err| format!("{err:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        [cmd, action, archive] if cmd == "config" => {
            config_cli::run(action, archive.as_ref()).map_err(|err| format!("{err:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        [cmd, args @ ..] if cmd == "network" => {
            network::run(args).map_err(|err| format!("{err:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        [cmd, args @ ..] if cmd == "protection" => {
            protection::run(args).map_err(|err| format!("{err:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        [cmd, root, source, rest @ ..] if cmd == "migrate" && ((source=="rollback" && rest.is_empty()) || (source!="rollback" && rest.len()==1)) => {
            migrate::run(root.as_ref(), source, rest.first().map(std::path::Path::new)).map_err(|e|format!("{e:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        [cmd, args @ ..] if cmd == "upgrade" => {
            upgrade::run(args).map_err(|err| format!("{err:#}"))?;
            Ok(ExitCode::SUCCESS)
        }
        _ => Err(HELP.to_owned()),
    }
}

fn start_panel(listen: Option<&str>) -> Result<ExitCode, String> {
    let runtime = tokio::runtime::Runtime::new().map_err(|err| err.to_string())?;
    runtime
        .block_on(panel::serve(listen))
        .map_err(|err| format!("{err:#}"))?;
    Ok(ExitCode::SUCCESS)
}

fn confirm_prompt(prompt: &str) -> Result<bool, String> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "yes" | "y"))
}

fn init_admin(username: &str) -> anyhow::Result<()> {
    set_admin_credentials(username, false)
}

fn set_admin_credentials(username: &str, replace: bool) -> anyhow::Result<()> {
    let password = rpassword::prompt_password("Password: ")?;
    let confirmation = rpassword::prompt_password("Confirm password: ")?;
    anyhow::ensure!(password == confirmation, "passwords do not match");
    if replace {
        flit_auth::reset(&admin_database()?, username, &password)
    } else {
        flit_auth::initialize(&admin_database()?, username, &password)
    }
}

fn admin_database() -> anyhow::Result<std::path::PathBuf> {
    let directory = std::path::Path::new("/var/lib/flit/state");
    let path = directory.join("flit.db");
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(directory)?;

    Ok(path)
}

fn main() -> ExitCode {
    match dispatch(&env::args().skip(1).collect::<Vec<_>>()) {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln!(io::stderr(), "{err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_actions_are_bound_to_the_core_unit() {
        for action in ["start", "stop", "restart", "status"] {
            assert_eq!(service_args(action).unwrap().last(), Some(&CORE_UNIT));
        }
        assert!(service_args("reload").is_err());
        assert!(service_args("enable").is_err());
    }
}
