use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use basecraft_server::{Config, hosting, random_u64, serve, tls};

const USAGE: &str = "usage: basecraft-server [--port N] [--bind IP] [--name NAME] [--databases DIR]                      [--tls-cert PEM --tls-key PEM | --tls-self-signed] [--https-port N] [--max-body-mb N]
                       [--giop-fragment OCTETS]
                       [--backups DIR] [--progressive DIR [--progressive-minutes N]] [--schedules FILE]
                       [--allow-ip CIDR,...] [--deny-ip CIDR,...] [--max-clients N]
                       [--idle-minutes N] [--list-all-files] [--admin FILE]
       basecraft-server admin-password --user NAME --file FILE   (password read from standard input)
       basecraft-server backup --databases DIR --to DIR [--name NAME] [--keep N] [--verify] [--clone]";

/// `backup`: the files of a database folder as they are on disk.
fn backup_cmd(args: impl Iterator<Item = String>) -> ExitCode {
    let (mut dbdir, mut to, mut name) = (None, None, "Backup".to_string());
    let mut opts = basecraft_server::backup::Options::default();
    let mut args = args;
    while let Some(a) = args.next() {
        let ok = match a.as_str() {
            "--verify" => {
                opts.verify = true;
                true
            }
            "--clone" => {
                opts.clone = true;
                true
            }
            _ => match (a.as_str(), args.next()) {
                ("--databases", Some(v)) => {
                    dbdir = Some(PathBuf::from(v));
                    true
                }
                ("--to", Some(v)) => {
                    to = Some(PathBuf::from(v));
                    true
                }
                ("--name", Some(v)) => {
                    name = v;
                    true
                }
                ("--keep", Some(v)) => v.parse().map(|k| opts.keep = k).is_ok(),
                _ => false,
            },
        };
        if !ok {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    let (Some(dbdir), Some(to)) = (dbdir, to) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match basecraft_server::backup::offline(&dbdir, &to, &name, opts) {
        Ok(r) => {
            for f in &r.files {
                let bad = r.failed.contains(f);
                eprintln!(
                    "{f}{}",
                    if bad {
                        ": consistency check FAILED"
                    } else {
                        ""
                    }
                );
            }
            for d in &r.removed {
                eprintln!("removed {}", d.display());
            }
            println!("{}", r.dir.display());
            if r.failed.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// `admin-password`: writes the server administrator file (SEC-05) with
/// a PBKDF2 hash of the password read from standard input.
fn admin_password_cmd(args: impl Iterator<Item = String>) -> ExitCode {
    let (mut user, mut file) = (None, None);
    let mut args = args;
    while let Some(a) = args.next() {
        match (a.as_str(), args.next()) {
            ("--user", Some(v)) => user = Some(v),
            ("--file", Some(v)) => file = Some(PathBuf::from(v)),
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(user), Some(file)) = (user, file) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    eprintln!("password for {user:?} (one line on standard input):");
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return ExitCode::FAILURE;
    }
    let password = line.trim_end_matches(['\r', '\n']);
    if password.len() < 8 {
        eprintln!("the password needs at least 8 characters");
        return ExitCode::FAILURE;
    }
    match basecraft_server::admin::Account::save(
        &file,
        &user,
        password,
        basecraft_server::admin::ROUNDS,
    ) {
        Ok(()) => {
            eprintln!("administrator {user:?} written to {}", file.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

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
    // Further `--databases`: additional database folders (HOST-01).
    let mut more_databases: Vec<PathBuf> = Vec::new();
    let mut progressive: Option<PathBuf> = None;
    let mut progressive_minutes = 5u64;
    let mut cert: Option<PathBuf> = None;
    let mut key: Option<PathBuf> = None;
    let mut self_signed = false;
    let mut max_body = basecraft_server::DEFAULT_MAX_BODY;
    let mut giop_fragment = 0usize;

    let mut backups: Option<PathBuf> = None;
    let mut schedules: Option<PathBuf> = None;
    let mut access = basecraft_server::access::Access::default();
    let (mut max_clients, mut idle_minutes, mut list_all) = (0usize, 0u64, false);

    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("backup") {
        args.next();
        return backup_cmd(args);
    }
    if args.peek().map(String::as_str) == Some("admin-password") {
        args.next();
        return admin_password_cmd(args);
    }
    let mut admin = None;
    while let Some(a) = args.next() {
        if a == "--tls-self-signed" {
            self_signed = true;
            continue;
        }
        if a == "--list-all-files" {
            list_all = true;
            continue;
        }
        let v = args.next();
        let ok = match (a.as_str(), v) {
            ("--port", Some(v)) => v.parse().map(|p| port = p).is_ok(),
            ("--https-port", Some(v)) => v.parse().map(|p| https_port = p).is_ok(),
            ("--max-body-mb", Some(v)) => v.parse::<u64>().map(|m| max_body = m << 20).is_ok(),
            ("--giop-fragment", Some(v)) => v.parse().map(|n| giop_fragment = n).is_ok(),
            ("--bind", Some(v)) => v.parse().map(|b| bind = b).is_ok(),
            ("--allow-ip" | "--deny-ip", Some(v)) => match basecraft_server::access::parse_list(&v)
            {
                Ok(l) => {
                    let to = if a == "--allow-ip" {
                        &mut access.allow
                    } else {
                        &mut access.deny
                    };
                    to.extend(l);
                    true
                }
                Err(e) => {
                    eprintln!("{a}: {e}");
                    false
                }
            },
            ("--max-clients", Some(v)) => v.parse().map(|n| max_clients = n).is_ok(),
            ("--idle-minutes", Some(v)) => v.parse().map(|n| idle_minutes = n).is_ok(),
            ("--name", Some(v)) => {
                name = v;
                true
            }
            ("--databases", Some(v)) => {
                match databases {
                    None => databases = Some(v.into()),
                    Some(_) => more_databases.push(v.into()),
                }
                true
            }
            ("--progressive", Some(v)) => {
                progressive = Some(v.into());
                true
            }
            ("--progressive-minutes", Some(v)) => v
                .parse()
                .map(|n: u64| progressive_minutes = n.max(1))
                .is_ok(),
            ("--backups", Some(v)) => {
                backups = Some(v.into());
                true
            }
            ("--admin", Some(v)) => match basecraft_server::admin::Account::load(v.as_ref()) {
                Ok(a) => {
                    admin = Some(a);
                    true
                }
                Err(e) => {
                    eprintln!("--admin: {e}");
                    return ExitCode::FAILURE;
                }
            },
            ("--schedules", Some(v)) => {
                schedules = Some(v.into());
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

    let mut host = match &databases {
        Some(dir) => match hosting::Host::open_dir(dir, random_u64) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("database folder {}: {e}", dir.display());
                return ExitCode::FAILURE;
            }
        },
        None => hosting::Host::default(),
    };
    for dir in &more_databases {
        if let Err(e) = host.add_dir(dir, random_u64) {
            eprintln!("database folder {}: {e}", dir.display());
            return ExitCode::FAILURE;
        }
    }
    host.list_all_files = list_all;
    host.max_clients = max_clients;
    let host = Arc::new(host);
    if let Some(f) = &schedules
        && let Err(e) = basecraft_server::schedule::load(f)
    {
        eprintln!("schedules: {e}");
        return ExitCode::FAILURE;
    }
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
    let mut scheduler = None;
    if backups.is_some() || schedules.is_some() {
        let s = Arc::new(basecraft_server::schedule::Scheduler::new(
            host.clone(),
            schedules,
            backups,
        ));
        s.spawn();
        scheduler = Some(s);
    }
    match &progressive {
        Some(dir) => {
            eprintln!(
                "progressive backup every {progressive_minutes} minute(s) to {}",
                dir.display()
            );
            let (host, dir) = (host.clone(), dir.clone());
            let every = std::time::Duration::from_secs(progressive_minutes * 60);
            std::thread::spawn(move || {
                loop {
                    if let Err(e) = basecraft_server::backup::progressive(&host, &dir) {
                        basecraft_server::schedule::event(
                            "Error",
                            0,
                            &format!("Progressive backup: {e}"),
                        );
                    }
                    std::thread::sleep(every);
                }
            });
        }
        None => {
            basecraft_server::schedule::event("Information", 779, "Progressive backup is disabled.")
        }
    }
    // Files dropped into a database folder are listed, closed (HOST-01).
    if databases.is_some() {
        let host = host.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(10));
                host.rescan();
            }
        });
    }
    let mut config = Config::new(name, host);
    config.scheduler = scheduler;
    if let Some(a) = &admin {
        eprintln!("Admin API: administrator {:?}", a.user);
    }
    config.admin = admin;
    config.tls = tls;
    config.https_port = https_port;
    config.max_body = max_body;
    config.giop_fragment = giop_fragment;
    let show = |l: &[basecraft_server::access::Net]| {
        l.iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    if !access.allow.is_empty() || !access.deny.is_empty() {
        eprintln!(
            "access: allow [{}], deny [{}]",
            show(&access.allow),
            show(&access.deny)
        );
    }
    config.access = access;
    config.client_idle =
        (idle_minutes > 0).then(|| std::time::Duration::from_secs(idle_minutes * 60));
    let config = Arc::new(config);
    basecraft_server::console::spawn(config.clone());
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
