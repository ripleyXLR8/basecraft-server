use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use basecraft_server::{Config, DenyAll, hosting, serve};

const USAGE: &str =
    "usage: basecraft-server [--port N] [--bind IP] [--name NAME] [--databases DIR]";

fn main() -> ExitCode {
    // ponytail: IPv4 only by default (NET-01 B-1 wants IPv4 and IPv6); use --bind :: for IPv6.
    let mut bind = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let mut port = 5003u16;
    let mut name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "basecraft".into());
    let mut databases: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let v = args.next();
        let ok = match (a.as_str(), v) {
            ("--port", Some(v)) => v.parse().map(|p| port = p).is_ok(),
            ("--bind", Some(v)) => v.parse().map(|b| bind = b).is_ok(),
            ("--name", Some(v)) => {
                name = v;
                true
            }
            ("--databases", Some(v)) => {
                databases = Some(v.into());
                true
            }
            _ => false,
        };
        if !ok {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }

    if let Some(dir) = &databases {
        match hosting::scan(dir) {
            Ok(files) => {
                for (file, state) in files {
                    eprintln!("database {file:?}: {state:?}");
                }
            }
            Err(e) => eprintln!("database folder {}: {e}", dir.display()),
        }
    }

    let addr = SocketAddr::new(bind, port);
    let listener = match TcpListener::bind(addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {addr}: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "basecraft-server {} listening on {addr}",
        env!("CARGO_PKG_VERSION")
    );
    let config = Arc::new(Config::new(name, Arc::new(DenyAll)));
    match serve(listener, config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
