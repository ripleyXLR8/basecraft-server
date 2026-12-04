use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use basecraft_server::{Config, hosting, random_u64, serve, tls};

const USAGE: &str = "usage: basecraft-server [--port N] [--bind IP] [--name NAME] [--databases DIR]                      [--tls-cert PEM --tls-key PEM | --tls-self-signed] [--https-port N] [--max-body-mb N]";

fn main() -> ExitCode {
    // ponytail: IPv4 only by default (NET-01 B-1 wants IPv4 and IPv6); use --bind :: for IPv6.
    let mut bind = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let mut port = 5003u16;
    // FileMaker Pro uploads container data above about 1 MB there (0: off).
    let mut https_port = 443u16;
    let mut name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "basecraft".into());
    let mut databases: Option<PathBuf> = None;
    let mut cert: Option<PathBuf> = None;
    let mut key: Option<PathBuf> = None;
    let mut self_signed = false;
    let mut max_body = basecraft_server::DEFAULT_MAX_BODY;

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--tls-self-signed" {
            self_signed = true;
            continue;
        }
        let v = args.next();
        let ok = match (a.as_str(), v) {
            ("--port", Some(v)) => v.parse().map(|p| port = p).is_ok(),
            ("--https-port", Some(v)) => v.parse().map(|p| https_port = p).is_ok(),
            ("--max-body-mb", Some(v)) => v.parse::<u64>().map(|m| max_body = m << 20).is_ok(),
            ("--bind", Some(v)) => v.parse().map(|b| bind = b).is_ok(),
            ("--name", Some(v)) => {
                name = v;
                true
            }
            ("--databases", Some(v)) => {
                databases = Some(v.into());
                true
            }
            ("--tls-cert", Some(v)) => {
                cert = Some(v.into());
                true
            }
            ("--tls-key", Some(v)) => {
                key = Some(v.into());
                true
            }
            _ => false,
        };
        if !ok {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }

    let host = match &databases {
        Some(dir) => match hosting::Host::open_dir(dir, random_u64) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("database folder {}: {e}", dir.display());
                return ExitCode::FAILURE;
            }
        },
        None => hosting::Host::default(),
    };
    for f in &host.files {
        eprintln!("database {:?}: {:?}, file id {}", f.name, f.state(), f.id);
    }

    let tls = match (cert, key, self_signed) {
        (None, None, false) => None,
        (Some(c), Some(k), false) => match tls::from_pem(&c, &k) {
            Ok(t) => Some(t),
            Err(e) => {
                eprintln!("TLS: {e}");
                return ExitCode::FAILURE;
            }
        },
        (None, None, true) => {
            let mut names = vec![name.clone(), "localhost".into()];
            if !bind.is_unspecified() {
                names.push(bind.to_string());
            }
            match tls::self_signed(names) {
                Ok((t, pem)) => {
                    eprintln!(
                        "TLS: self-signed certificate
{pem}"
                    );
                    Some(t)
                }
                Err(e) => {
                    eprintln!("TLS: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    let addr = SocketAddr::new(bind, port);
    let listener = match TcpListener::bind(addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {addr}: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "basecraft-server {} listening on {addr}{}",
        env!("CARGO_PKG_VERSION"),
        if tls.is_some() { ", TLS and clear" } else { "" }
    );
    let tls = tls.map(Arc::new);
    // The HTTPS port uses the 5003 certificate, or a self-signed one.
    let https = match &tls {
        _ if https_port == 0 => None,
        Some(t) => Some(t.clone()),
        None => match tls::self_signed(vec![name.clone(), "localhost".into()]) {
            Ok((t, _)) => Some(Arc::new(t)),
            Err(e) => {
                eprintln!("HTTPS: {e}");
                None
            }
        },
    };
    let mut config = Config::new(name, Arc::new(host));
    config.tls = tls;
    config.https_port = https_port;
    config.max_body = max_body;
    let config = Arc::new(config);
    if let Some(cert) = https {
        let addr = SocketAddr::new(bind, https_port);
        match TcpListener::bind(addr) {
            Ok(l) => {
                eprintln!("HTTPS (Data API, container uploads) on {addr}");
                let c = config.clone();
                std::thread::spawn(move || basecraft_server::http::serve(l, cert, c));
            }
            Err(e) => eprintln!("bind {addr}: {e}; large container uploads will fail"),
        }
    }
    match serve(listener, config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
