//! Credential protection inside `Perform` commands
//! (docs/protocol/authentication.md).

use hmac::{KeyInit, Mac};

/// Key of the host-level commands (§3.1).
pub const HOST_KEY: [u8; 20] = [0x63; 20];

/// PBKDF2-HMAC-SHA1 of `key` with the connection salt, 1 iteration, `n`
/// octets (§2).
pub fn keystream(key: &[u8], salt: &[u8; 16], n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 20);
    let mut block = 1u32;
    while out.len() < n {
        let Ok(mut m) = hmac::Hmac::<sha1::Sha1>::new_from_slice(key) else {
            break;
        };
        m.update(salt);
        m.update(&block.to_be_bytes());
        out.extend_from_slice(&m.finalize().into_bytes());
        block += 1;
    }
    out.truncate(n);
    out
}

/// A protected text as pushed by the client, recovered (§2).
pub fn recover(blob: &[u8], key: &[u8], salt: &[u8; 16]) -> String {
    let plain: Vec<u8> = blob
        .iter()
        .zip(keystream(key, salt, blob.len()))
        .map(|(b, k)| b ^ k)
        .collect();
    fmp12::text(&plain)
}

/// The LOGIN key (§3.2).
pub fn login_key(open_value: u32, file_value: u32, salt: &[u8; 16]) -> [u8; 20] {
    let n = (!open_value).wrapping_add(file_value);
    fmp12::security::password_hash(&n.to_string(), &salt[..10])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
            .collect()
    }

    /// authentication.md §6.
    pub const SALT: [u8; 16] = [
        0x71, 0x69, 0x65, 0xd2, 0xf5, 0xd6, 0x4f, 0xf4, 0x4a, 0xb6, 0xbf, 0x24, 0xfc, 0xcd, 0xfc,
        0x10,
    ];

    #[test]
    fn host_level_vectors() {
        assert_eq!(keystream(&HOST_KEY, &SALT, 8), hex("b8ab2b3cf85c2d48"));
        assert_eq!(recover(&hex("a3951c0fcc"), &HOST_KEY, &SALT), "Admin");
        assert_eq!(recover(&hex("96940212933444"), &HOST_KEY, &SALT), "test123");
        assert_eq!(recover(&hex("849c1016d2"), &HOST_KEY, &SALT), "fmapp");
        assert_eq!(recover(&hex("97821414"), &HOST_KEY, &SALT), "user");
        // Longer than one SHA-1 block.
        assert_eq!(keystream(&HOST_KEY, &SALT, 45).len(), 45);
        assert_eq!(
            keystream(&HOST_KEY, &SALT, 45)[..8],
            hex("b8ab2b3cf85c2d48")
        );
    }

    #[test]
    fn login_vectors() {
        let key = login_key(0x8786_5d2f, 0x6b09_affc, &SALT);
        assert_eq!(
            key.to_vec(),
            hex("23d8d987cbf7c47bedf455bd35b1a9ae0d760cf4")
        );
        assert_eq!(keystream(&key, &SALT, 8), hex("57b7ead80ed7de5c"));
        assert_eq!(recover(&hex("4c89ddeb3a"), &key, &SALT), "Admin");
        assert_eq!(recover(&hex("7988c3f665bfb7"), &key, &SALT), "test123");
        assert_eq!(recover(&hex("7a9fdfec33bc"), &key, &SALT), "wrong1");
    }
}
