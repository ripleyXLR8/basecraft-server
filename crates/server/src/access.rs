//! Network access (SEC-01, docs/admin/security.md): IP allow and deny
//! lists checked when a connection is accepted, on port 5003 and on the
//! HTTPS port.

use std::net::IpAddr;
use std::str::FromStr;

/// An address range: `10.0.0.0/8`, `192.168.1.7`, `fe80::/10`, `::1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl FromStr for Net {
    type Err = String;

    fn from_str(s: &str) -> Result<Net, String> {
        let s = s.trim();
        let (a, p) = s.split_once('/').map_or((s, None), |(a, p)| (a, Some(p)));
        let addr: IpAddr = a.parse().map_err(|_| format!("{s:?}: not an IP address"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            None => max,
            Some(p) => match p.parse::<u8>() {
                Ok(n) if n <= max => n,
                _ => return Err(format!("{s:?}: bad prefix length")),
            },
        };
        Ok(Net { addr, prefix })
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Bits of an address, IPv4 in the low 32 bits.
fn bits(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => u32::from(a).into(),
        IpAddr::V6(a) => a.into(),
    }
}

impl Net {
    pub fn contains(&self, ip: IpAddr) -> bool {
        // An IPv4 client seen on an IPv6 socket (`::ffff:a.b.c.d`).
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        if ip.is_ipv4() != self.addr.is_ipv4() {
            return false;
        }
        let width = if ip.is_ipv4() { 32 } else { 128 };
        let shift = width - u32::from(self.prefix);
        let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
        bits(ip) & mask == bits(self.addr) & mask
    }
}

/// A comma-separated list of ranges.
pub fn parse_list(s: &str) -> Result<Vec<Net>, String> {
    s.split(',')
        .filter(|t| !t.trim().is_empty())
        .map(str::parse)
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct Access {
    /// When not empty, only these clients are accepted.
    pub allow: Vec<Net>,
    /// Refused even if allowed.
    pub deny: Vec<Net>,
}

impl Access {
    pub fn admits(&self, ip: IpAddr) -> bool {
        !self.deny.iter().any(|n| n.contains(ip))
            && (self.allow.is_empty() || self.allow.iter().any(|n| n.contains(ip)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or_else(|e| panic!("{e}"))
    }

    fn list(s: &str) -> Vec<Net> {
        parse_list(s).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn ranges() {
        let n = list("10.1.0.0/16, 127.0.0.5, fe80::/10, ::1, 0.0.0.0/0");
        assert!(n[0].contains(ip("10.1.255.3")));
        assert!(!n[0].contains(ip("10.2.0.1")));
        assert!(n[1].contains(ip("127.0.0.5")));
        assert!(!n[1].contains(ip("127.0.0.4")));
        assert!(n[2].contains(ip("fe80::1234")));
        assert!(!n[2].contains(ip("fec0::1")));
        assert!(n[3].contains(ip("::1")));
        assert!(!n[3].contains(ip("127.0.0.1")));
        assert!(n[4].contains(ip("203.0.113.9")));
        assert!(!n[4].contains(ip("2001:db8::1")));
        // IPv4-mapped IPv6 peers match IPv4 ranges.
        assert!(n[0].contains(ip("::ffff:10.1.2.3")));
        for bad in ["10.0.0.0/33", "::/129", "host", "10.0.0/8", "1.2.3.4/x"] {
            assert!(parse_list(bad).is_err(), "{bad}");
        }
        assert!(parse_list("").is_ok_and(|l| l.is_empty()));
    }

    #[test]
    fn allow_and_deny() {
        let open = Access::default();
        assert!(open.admits(ip("198.51.100.1")));
        let a = Access {
            allow: list("127.0.0.5,192.168.0.0/16"),
            deny: list("192.168.9.0/24"),
        };
        assert!(a.admits(ip("127.0.0.5")));
        assert!(!a.admits(ip("127.0.0.4")));
        assert!(a.admits(ip("192.168.1.1")));
        assert!(!a.admits(ip("192.168.9.1")), "deny wins");
        let d = Access {
            allow: vec![],
            deny: list("::1,127.0.0.0/8"),
        };
        assert!(!d.admits(ip("::1")) && !d.admits(ip("127.0.0.9")));
        assert!(d.admits(ip("10.0.0.1")));
    }
}
