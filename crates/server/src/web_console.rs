//! The web admin console (ADM-05) at `/admin-console` on the HTTPS port:
//! one page, a style sheet and a script, built into the binary. The page
//! holds no data of its own: every figure and every action goes through
//! the Admin API v2 (admin.rs) with the administrator's bearer token.

use crate::dataapi::Reply;

const FILES: [(&str, &str, &str); 3] = [
    (
        "",
        "text/html; charset=utf-8",
        include_str!("web_console/index.html"),
    ),
    (
        "console.css",
        "text/css; charset=utf-8",
        include_str!("web_console/console.css"),
    ),
    (
        "console.js",
        "text/javascript; charset=utf-8",
        include_str!("web_console/console.js"),
    ),
];

/// Whether `path` (with its query) belongs to the console.
pub fn wants(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or_default();
    p == "/admin-console" || p.starts_with("/admin-console/")
}

/// The console file for a GET of `path`; 404 for anything else. `secure`
/// is false for clear HTTP from another machine: the page is refused
/// there (403), so no login form ever sends a password in clear text.
pub fn page(method: &str, path: &str, secure: bool) -> Reply {
    let p = path.split('?').next().unwrap_or_default();
    let name = p
        .strip_prefix("/admin-console")
        .unwrap_or("?")
        .trim_start_matches('/');
    let found = FILES.iter().find(|(n, _, _)| *n == name);
    let (status, content_type, body) = match (method, found) {
        _ if !secure => (
            403,
            "text/plain",
            &b"The admin console needs HTTPS from another machine"[..],
        ),
        ("GET", Some((_, t, b))) => (200, *t, b.as_bytes()),
        _ => (404, "text/plain", &b"Not Found"[..]),
    };
    Reply {
        status,
        content_type,
        headers: vec![
            // Only the console's own files run; no framing by other sites.
            (
                "Content-Security-Policy",
                "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
                    .into(),
            ),
            ("X-Content-Type-Options", "nosniff".into()),
            ("Referrer-Policy", "no-referrer".into()),
            ("Cache-Control", "no-store".into()),
        ],
        body: body.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        assert!(wants("/admin-console") && wants("/admin-console/x") && wants("/admin-console?a"));
        assert!(!wants("/admin-consoles") && !wants("/fmi/admin/api/v2"));
        let r = page("GET", "/admin-console?x=1", true);
        assert_eq!((r.status, r.content_type), (200, FILES[0].1));
        assert_eq!(page("GET", "/admin-console/", true).status, 200);
        assert_eq!(page("GET", "/admin-console/console.js", true).status, 200);
        assert_eq!(page("GET", "/admin-console/../admin.rs", true).status, 404);
        assert_eq!(page("POST", "/admin-console", true).status, 404);
        // Clear HTTP from another machine: refused, nothing of the page sent.
        let r = page("GET", "/admin-console", false);
        assert_eq!(r.status, 403);
        assert!(!String::from_utf8_lossy(&r.body).contains("<form"));
    }
}
