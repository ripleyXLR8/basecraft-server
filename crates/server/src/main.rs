use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use basecraft_server::settings::Settings;
use basecraft_server::{Config, hosting, logs as log, random_u64, serve, tls};
use serde_json::json;

const USAGE: &str = "usage: basecraft-server [--port N] [--bind IP] [--name NAME] [--databases DIR]
                       [--tls-cert PEM --tls-key PEM | --tls-self-signed] [--https-port N] [--max-body-mb N]
                       [--https-tunnel]
                       [--giop-fragment OCTETS]
                       [--backups DIR] [--progressive DIR [--progressive-minutes N]]
                       [--schedules FILE] [--scripts-dir DIR]
                       [--allow-ip CIDR,...] [--deny-ip CIDR,...] [--max-clients N]
                       [--idle-minutes N] [--list-all-files] [--admin FILE]
                       [--config FILE] [--logs DIR]
       basecraft-server fmsadmin COMMAND ...   (basecraft-server fmsadmin help)
                       [--ear-keys FILE] [--lockout N] [--lockout-minutes N]
                       [--certs DIR [--certs-secret FILE]]
       basecraft-server admin-password --user NAME --file FILE   (password read from standard input)
       basecraft-server backup --databases DIR --to DIR [--name NAME] [--keep N] [--verify] [--clone]
       basecraft-server certificate request --certs DIR [--certs-secret FILE] --subject /CN=HOST[/O=..] [--curve prime256v1|secp384r1]
       basecraft-server certificate import --certs DIR [--certs-secret FILE] --cert PEM [--key PEM] [--chain PEM] [--allow-expired]
                       (an encrypted --key: its password is read from standard input)
       basecraft-server tool --<command> ...   (file tools: basecraft-server tool --help)";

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
                        ": consistency check or clone FAILED"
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

/// `certificate`: a signing request, or an import (or renewal) into the
/// certificate folder (SEC-02); a running server picks it up within a
/// minute.
fn certificate_cmd(args: impl Iterator<Item = String>) -> ExitCode {
    let mut args = args;
    let what = args.next().unwrap_or_default();
    let (mut dir, mut subject, mut curve, mut secret) = (None, None, None, None);
    let (mut cert, mut key, mut chain, mut expired) = (None, None, None, false);
    while let Some(a) = args.next() {
        if a == "--allow-expired" {
            expired = true;
            continue;
        }
        let v = args.next();
        match (a.as_str(), v) {
            ("--certs", Some(v)) => dir = Some(PathBuf::from(v)),
            ("--certs-secret", Some(v)) => secret = Some(PathBuf::from(v)),
            ("--subject", Some(v)) => subject = Some(v),
            ("--curve", Some(v)) => curve = Some(v),
            ("--cert", Some(v)) => cert = Some(PathBuf::from(v)),
            ("--key", Some(v)) => key = Some(PathBuf::from(v)),
            ("--chain", Some(v)) => chain = Some(PathBuf::from(v)),
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let read = |p: Option<PathBuf>| -> Result<Option<String>, String> {
        p.map(|p| std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display())))
            .transpose()
    };
    let r = match (what.as_str(), dir) {
        ("request", Some(d)) => match subject {
            Some(s) => {
                basecraft_server::certs::request(&d, secret.as_deref(), &s, curve.as_deref()).map(
                    |csr| {
                        println!("{csr}");
                        format!(
                            "request written to {}; its key to {}",
                            d.join(basecraft_server::certs::REQUEST).display(),
                            d.join(basecraft_server::certs::REQUEST_KEY).display()
                        )
                    },
                )
            }
            None => Err("--subject is needed".into()),
        },
        ("import", Some(d)) => (|| {
            let cert = read(cert)?.ok_or("--cert is needed")?;
            let (key, chain) = (read(key)?, read(chain)?);
            // An encrypted key: its password from standard input, so it
            // is not seen in the process list.
            let mut password = None;
            if key
                .as_deref()
                .is_some_and(|k| k.contains("ENCRYPTED PRIVATE KEY"))
            {
                eprintln!("password of the private key:");
                let mut line = String::new();
                std::io::stdin()
                    .read_line(&mut line)
                    .map_err(|e| e.to_string())?;
                password = Some(line.trim_end_matches(['\r', '\n']).to_string());
            }
            let i = basecraft_server::certs::import_files(
                &d,
                secret.as_deref(),
                &cert,
                key.as_deref(),
                password.as_deref(),
                chain.as_deref(),
                expired,
            )?;
            Ok(format!(
                "imported {} (issuer {}), valid until {} UTC",
                i.subject, i.issuer, i.not_after
            ))
        })(),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match r {
        Ok(m) => {
            eprintln!("{m}");
            ExitCode::SUCCESS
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

/// Applies the command-line options onto the settings (ADM-01).
fn apply_args(st: &mut Settings, mut args: impl Iterator<Item = String>) -> Result<(), String> {
    // The first `--databases` replaces the file's folder; further ones
    // are additional database folders (HOST-01).
    let mut seen_databases = false;
    while let Some(a) = args.next() {
        let flag = match a.as_str() {
            "--tls-self-signed" => Some(("server", "tlsSelfSigned")),
            "--https-tunnel" => Some(("server", "httpsTunnel")),
            "--list-all-files" => Some(("security", "listAllFiles")),
            _ => None,
        };
        if let Some((sec, key)) = flag {
            st.set(sec, key, json!(true))?;
            continue;
        }
        let v = args.next().ok_or(USAGE)?;
        let num = |v: &str| {
            v.parse::<u64>()
                .map(|n| json!(n))
                .map_err(|_| format!("{a}: {v:?} is not a number"))
        };
        let (sec, key, val) = match a.as_str() {
            "--config" => continue,
            "--port" => ("server", "port", num(&v)?),
            "--https-port" => ("server", "httpsPort", num(&v)?),
            "--max-body-mb" => ("server", "maxBodyMB", num(&v)?),
            "--bind" => {
                v.parse::<IpAddr>().map_err(|e| format!("--bind: {e}"))?;
                ("server", "bind", json!(v))
            }
            "--name" => ("server", "name", json!(v)),
            "--databases" if !seen_databases => {
                seen_databases = true;
                ("server", "databases", json!(v))
            }
            "--databases" => {
                let mut l = st.list("server", "additionalDatabases");
                l.push(v);
                ("server", "additionalDatabases", json!(l))
            }
            "--giop-fragment" => ("server", "giopFragment", num(&v)?),
            "--progressive" => ("server", "progressive", json!(v)),
            "--progressive-minutes" => ("server", "progressiveMinutes", num(&v)?),
            "--backups" => ("server", "backups", json!(v)),
            "--schedules" => ("server", "schedules", json!(v)),
            "--scripts-dir" => ("server", "scriptsDir", json!(v)),
            "--admin" => ("server", "admin", json!(v)),
            "--logs" => ("server", "logs", json!(v)),
            "--tls-cert" => ("server", "tlsCert", json!(v)),
            "--tls-key" => ("server", "tlsKey", json!(v)),
            "--max-clients" => ("general", "maxProConnections", num(&v)?),
            "--idle-minutes" => ("security", "idleMinutes", num(&v)?),
            "--lockout" => ("security", "lockout", num(&v)?),
            "--lockout-minutes" => ("security", "lockoutMinutes", num(&v)?),
            "--certs" => ("server", "certs", json!(v)),
            "--certs-secret" => ("server", "certsSecret", json!(v)),
            "--ear-keys" => ("server", "earKeys", json!(v)),
            "--allow-ip" | "--deny-ip" => {
                basecraft_server::access::parse_list(&v).map_err(|e| format!("{a}: {e}"))?;
                let key = if a == "--allow-ip" {
                    "allowIP"
                } else {
                    "denyIP"
                };
                let mut l = st.list("security", key);
                l.extend(
                    v.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty()),
                );
                ("security", key, json!(l))
            }
            _ => return Err(USAGE.into()),
        };
        st.set(sec, key, val)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("backup") => return backup_cmd(args.into_iter().skip(1)),
        Some("admin-password") => return admin_password_cmd(args.into_iter().skip(1)),
        Some("certificate") => return certificate_cmd(args.into_iter().skip(1)),
        Some("tool") => return basecraft_server::tools::cli(args.into_iter().skip(1)),
        Some("fmsadmin") => return basecraft_server::fmsadmin::main(&args[1..]),
        _ => {}
    }
    // --config FILE first, then the other options over it.
    let config_file = args
        .iter()
        .position(|a| a == "--config")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);
    let mut st = match &config_file {
        Some(f) => match Settings::load(f) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("--config: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => Settings::default(),
    };
    if let Err(e) = apply_args(&mut st, args.into_iter()) {
        eprintln!("{e}");
        return ExitCode::from(2);
    }
    let path = |k: &str| st.text("server", k).map(PathBuf::from);
    if let Some(dir) = path("logs") {
        let max = st.int("logging", "sizeMB") << 20;
        if let Err(e) = basecraft_server::logs::init(&dir, max) {
            eprintln!("logs {}: {e}", dir.display());
            return ExitCode::FAILURE;
        }
    }
    let bind: IpAddr = st
        .text("server", "bind")
        .and_then(|b| b.parse().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let port = st.int("server", "port") as u16;
    // FileMaker Pro uploads container data above about 1 MB there (0: off).
    let https_port = st.int("server", "httpsPort") as u16;
    let name = st.text("server", "name").unwrap_or_else(|| {
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "basecraft".into())
    });
    let databases = path("databases");
    // Further `--databases`: additional database folders (HOST-01).
    let more_databases: Vec<PathBuf> = st
        .list("server", "additionalDatabases")
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let progressive = path("progressive");
    let progressive_minutes = st.int("server", "progressiveMinutes").max(1);
    let giop_fragment = st.int("server", "giopFragment") as usize;
    let (cert, key) = (path("tlsCert"), path("tlsKey"));
    let self_signed = st.flag("server", "tlsSelfSigned");
    let max_body = st.int("server", "maxBodyMB") << 20;
    let backups = path("backups");
    let scripts_dir = path("scriptsDir");
    let schedules = path("schedules");
    let ear_keys = path("earKeys");
    let certs_dir = path("certs");
    let lockout = st.int("security", "lockout") as u32;
    let lockout_minutes = st.int("security", "lockoutMinutes");
    let mut access = basecraft_server::access::Access::default();
    for (key, to) in [("allowIP", &mut access.allow), ("denyIP", &mut access.deny)] {
        for x in st.list("security", key) {
            match basecraft_server::access::parse_list(&x) {
                Ok(l) => to.extend(l),
                Err(e) => {
                    eprintln!("security.{key}: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
    }
    let max_clients = st.int("general", "maxProConnections") as usize;
    let idle_minutes = st.int("security", "idleMinutes");
    let list_all = st.flag("security", "listAllFiles");
    let admin = match path("admin") {
        Some(f) => match basecraft_server::admin::Account::load(&f) {
            Ok(a) => Some(a),
            Err(e) => {
                eprintln!("admin: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    startup_events(&st, &name);

    let mut host = match &databases {
        Some(dir) => match hosting::Host::open_dir_keys(dir, random_u64, ear_keys.as_deref()) {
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
    host.max_clients = max_clients.into();
    let max_files = st.int("general", "maxFiles") as usize;
    if host.files.len() > max_files {
        for f in host.files.iter().skip(max_files) {
            log::event(
                log::WARNING,
                0,
                &format!(
                    "Database \"{}\" not hosted: more than {max_files} files.",
                    f.name
                ),
            );
        }
        host.files.truncate(max_files);
    }
    if !st.flag("general", "openDatabasesOnStart") {
        for f in &host.files {
            if let Ok(mut s) = f.state.lock() {
                *s = hosting::FileState::Closed;
            }
        }
    }
    host.set_max_psos(st.int("general", "maxPSOS") as usize);
    host.require_password = st.flag("security", "requireSecureDB").into();
    host.deny_guest = st.flag("security", "denyGuestAndAutoLogin").into();
    // `onlyOpenLastOpenedDatabases`: the files open when the server last
    // ran are kept beside the settings file.
    let open_list = config_file.as_ref().map(|f| f.with_extension("open.json"));
    let last_open = open_list
        .as_deref()
        .filter(|_| st.flag("general", "onlyOpenLastOpenedDatabases"))
        .and_then(hosting::read_open_list);
    host.start_states(last_open.as_deref());
    let lockout_window = std::time::Duration::from_secs(lockout_minutes * 60);
    host.lockout = basecraft_server::lockout::Lockout::new(lockout, lockout_window);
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

    // The certificate folder (SEC-02): its certificate, else a
    // self-signed one, replaced while running.
    let mut certs = None;
    if let Some(dir) = certs_dir {
        if cert.is_some() || key.is_some() {
            eprintln!(
                "--certs replaces --tls-cert and --tls-key
{USAGE}"
            );
            return ExitCode::from(2);
        }
        let mut names = vec![name.clone(), "localhost".into()];
        if !bind.is_unspecified() {
            names.push(bind.to_string());
        }
        match basecraft_server::certs::Certs::open(Some(dir), path("certsSecret"), names) {
            Ok(c) => {
                c.watch();
                certs = Some(c);
            }
            Err(e) => {
                eprintln!("certificates: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    let tls = match (cert, key, self_signed) {
        _ if certs.is_some() => match certs.clone().map(basecraft_server::certs::server_config) {
            Some(Ok(t)) => Some(t),
            _ => {
                eprintln!("TLS: no configuration");
                return ExitCode::FAILURE;
            }
        },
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
        let mut s = basecraft_server::schedule::Scheduler::new(host.clone(), schedules, backups);
        s.scripts_dir = scripts_dir;
        // E-mail notifications (HOST-03); the password is never logged.
        match basecraft_server::mail::Smtp::from_settings(&st) {
            Ok(m) => s.mail = m,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        }
        // general.useSchedules off: loaded but paused (the Admin API turns it on).
        s.paused = (!st.flag("general", "useSchedules")).into();
        let s = Arc::new(s);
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
        eprintln!("Admin API: administrator {:?}", a.user());
    }
    config.admin = admin;
    config.certs = certs;
    config.admin_api.lockout = basecraft_server::lockout::Lockout::new(lockout, lockout_window);
    config.tls = tls;
    config.https_port = https_port;
    config.https_tunnel = st.flag("server", "httpsTunnel");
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
    config.admin_api.set_data_api(st.flag("dataAPI", "enabled"));
    let (stats, top, clients) = (
        st.flag("logging", "stats"),
        st.flag("logging", "topCallStats"),
        st.flag("logging", "clientStats"),
    );
    let sample = ((stats || top || clients) && st.text("server", "logs").is_some())
        .then(|| std::time::Duration::from_secs(st.int("logging", "statsSeconds")));
    config.settings = std::sync::Mutex::new(st);
    config.settings_file = config_file;
    let config = Arc::new(config);
    if let Some(every) = sample {
        log::spawn_stats(config.clone(), every, stats, top, clients);
    }
    log::event(log::INFO, 486, "Database Server started.");
    if let Some(path) = open_list {
        // Written when the open files change, not while the server is
        // stopped (stopping closes them all).
        let c = config.clone();
        std::thread::spawn(move || {
            let mut written = None;
            loop {
                let stopped = c
                    .admin_api
                    .stopped
                    .load(std::sync::atomic::Ordering::Relaxed);
                let now = c.host.open_names();
                if !stopped && written.as_ref() != Some(&now) {
                    if let Err(e) = hosting::write_open_list(&path, &now) {
                        eprintln!("{}: {e}", path.display());
                    }
                    written = Some(now);
                }
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
        });
    }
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

/// The start-up block of `Event.log` (ADM-03): the settings in force.
fn startup_events(st: &Settings, name: &str) {
    let on = |b: bool| if b { "on" } else { "off" };
    let path = |k: &str| st.text("server", k).unwrap_or_else(|| "(none)".into());
    for (id, msg) in [
        (
            162,
            format!("Starting Database Server {}...", env!("CARGO_PKG_VERSION")),
        ),
        (120, format!("Server host name: {name}")),
        (
            74,
            format!(
                "Maximum number of hosted files: {}",
                st.int("general", "maxFiles")
            ),
        ),
        (
            166,
            format!("Database cache size: {} MB", st.int("general", "cacheSize")),
        ),
        (
            613,
            format!(
                "Maximum number of FileMaker Pro connections: {}",
                st.int("general", "maxProConnections")
            ),
        ),
        (
            936,
            format!(
                "Maximum number of scripts run at once in server sessions: {}",
                st.int("general", "maxPSOS")
            ),
        ),
        (606, format!("Database folder: {}", path("databases"))),
        (434, format!("Default backup folder: {}", path("backups"))),
        (
            968,
            format!(
                "Open databases when the Database Server starts: {}",
                on(st.flag("general", "openDatabasesOnStart"))
            ),
        ),
        (
            1259,
            format!(
                "Only open the databases last opened: {}",
                on(st.flag("general", "onlyOpenLastOpenedDatabases"))
            ),
        ),
        (
            468,
            format!(
                "File list filtering: {}",
                on(!st.flag("security", "listAllFiles"))
            ),
        ),
        (
            472,
            format!(
                "Server schedules: {}",
                on(st.flag("general", "useSchedules"))
            ),
        ),
        (
            178,
            format!("Maximum log file size: {} MB", st.int("logging", "sizeMB")),
        ),
        (
            492,
            format!(
                "Statistics sampled every {} seconds.",
                st.int("logging", "statsSeconds")
            ),
        ),
        (
            597,
            format!("Statistics logging: {}", on(st.flag("logging", "stats"))),
        ),
        (
            1003,
            format!(
                "Client statistics logging: {}",
                on(st.flag("logging", "clientStats"))
            ),
        ),
        (
            1004,
            format!(
                "Top call statistics logging: {}",
                on(st.flag("logging", "topCallStats"))
            ),
        ),
    ] {
        log::event(log::INFO, id, &msg);
    }
}
