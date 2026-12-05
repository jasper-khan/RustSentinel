#![forbid(unsafe_code)]
//! rustban: brute-force protection for a single Linux host, backed by nftables.
//!
//! One process is the only writer of `nftables` and of `state.json`: the daemon while it
//! runs, otherwise an offline CLI that holds the same lock. The CLI subcommands are
//! dispatched from here and the daemon's single-writer engine loop lives in this file.

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
rustban <run|check|test|status|ban|unban|reload> [options]

options, before or after the subcommand:
  -c, --config FILE     configuration file (default /etc/rustban/config.toml)
      --state-dir DIR   state directory holding state.json and the writer lock
                        (default /var/lib/rustban)
      --socket PATH     control socket of the running daemon
                        (default /run/rustban/control.sock)
      --nft PATH        nftables binary (default /usr/sbin/nft)
  -h, --help            print this help
      --version         print the version

commands:
  run                        run the daemon in the foreground
  check                      validate the configuration and print what it means
  test --jail NAME FILE      dry-run a log sample through a jail (no root, no nftables)
  status                     show active bans and state/kernel differences
  ban IP DURATION|permanent  ban an address by hand (all ports)
  unban IP [--jail NAME]     lift a ban; without --jail every source of it
  reload                     validate and reload the configuration of the running daemon
";

#[derive(Debug, PartialEq)]
enum Cmd {
    Run,
    Check,
    Test { jail: String, file: PathBuf },
    Status,
    Ban { ip: String, duration: String },
    Unban { ip: String, jail: Option<String> },
    Reload,
}

#[derive(Debug)]
struct Opts {
    config: PathBuf,
    state_dir: PathBuf,
    socket: PathBuf,
    nft: PathBuf,
    cmd: Cmd,
}

fn parse_args(args: &[String]) -> Result<Opts, String> {
    let (mut config, mut state_dir, mut socket, mut nft, mut jail) = (None, None, None, None, None);
    let mut pos: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if matches!(
            arg.as_str(),
            "-c" | "--config" | "--state-dir" | "--socket" | "--nft" | "--jail"
        ) {
            let value = it
                .next()
                .filter(|v| !v.is_empty())
                .ok_or(format!("{arg} needs a value"))?
                .clone();
            match arg.as_str() {
                "-c" | "--config" => config = Some(PathBuf::from(&value)),
                "--state-dir" => state_dir = Some(PathBuf::from(&value)),
                "--socket" => socket = Some(PathBuf::from(&value)),
                "--nft" => nft = Some(PathBuf::from(&value)),
                _ => jail = Some(value),
            }
            continue;
        }
        match arg.as_str() {
            s if s.starts_with('-') && s != "-" => return Err(format!("unknown option {s}")),
            s => pos.push(s.to_string()),
        }
    }
    let usage = |what: &str| format!("{what}\n\n{USAGE}");
    let cmd = match pos.as_slice() {
        [c, rest @ ..] => {
            let name = c.as_str();
            match (name, rest.len()) {
                ("run" | "check" | "status" | "reload", 0) => match name {
                    "run" => Cmd::Run,
                    "check" => Cmd::Check,
                    "status" => Cmd::Status,
                    _ => Cmd::Reload,
                },
                ("test", 1) => Cmd::Test {
                    jail: jail
                        .clone()
                        .ok_or_else(|| usage("test needs --jail NAME"))?,
                    file: PathBuf::from(&rest[0]),
                },
                ("ban", 2) => Cmd::Ban {
                    ip: rest[0].clone(),
                    duration: rest[1].clone(),
                },
                ("unban", 1) => Cmd::Unban {
                    ip: rest[0].clone(),
                    jail: jail.clone(),
                },
                _ => {
                    return Err(usage(&format!(
                        "unknown command or wrong arguments: {}",
                        pos.join(" ")
                    )))
                }
            }
        }
        _ => return Err(usage("missing command")),
    };
    Ok(Opts {
        config: config.unwrap_or_else(|| PathBuf::from("/etc/rustban/config.toml")),
        state_dir: state_dir.unwrap_or_else(|| PathBuf::from("/var/lib/rustban")),
        socket: socket.unwrap_or_else(|| PathBuf::from("/run/rustban/control.sock")),
        nft: nft.unwrap_or_else(|| PathBuf::from("/usr/sbin/nft")),
        cmd,
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version") {
        println!("rustban {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("rustban: {e}");
            return ExitCode::from(2);
        }
    };
    eprintln!(
        "rustban: not implemented yet: {:?} (config {:?}, state {:?}, socket {:?}, nft {:?})",
        opts.cmd, opts.config, opts.state_dir, opts.socket, opts.nft
    );
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Opts, String> {
        parse_args(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn global_options_go_before_or_after_the_command() {
        let a = p(&["ban", "--socket", "/tmp/s.sock", "10.0.0.1", "5m"]).unwrap();
        let b = p(&["--socket", "/tmp/s.sock", "ban", "10.0.0.1", "5m"]).unwrap();
        assert_eq!(a.socket, PathBuf::from("/tmp/s.sock"));
        assert_eq!(a.cmd, b.cmd);
        assert_eq!(
            a.cmd,
            Cmd::Ban {
                ip: "10.0.0.1".into(),
                duration: "5m".into()
            }
        );
    }

    #[test]
    fn unknown_or_incomplete_commands_are_usage_errors() {
        assert!(p(&["nope"]).is_err());
        assert!(p(&[]).is_err());
        assert!(p(&["test", "/var/log/auth.log"]).is_err());
        assert!(p(&["ban", "10.0.0.1"]).is_err());
        assert!(p(&["status", "--bogus"]).is_err());
        assert!(p(&["--socket"]).is_err());
    }

    #[test]
    fn defaults_point_at_the_installed_layout() {
        let o = p(&["status"]).unwrap();
        assert_eq!(o.config, PathBuf::from("/etc/rustban/config.toml"));
        assert_eq!(o.state_dir, PathBuf::from("/var/lib/rustban"));
        assert_eq!(o.socket, PathBuf::from("/run/rustban/control.sock"));
        assert_eq!(o.nft, PathBuf::from("/usr/sbin/nft"));
    }
}
