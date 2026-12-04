//! Pure-std scrubbing primitive for infrastructure collection.
//! Enforces:
//! - Device MACs and IPs are preserved.
//! - The strings "secret", "password", "Bearer", "CVAAS_KEY" are always scrubbed.
//! - Password hashes ($1$, $5$, $6$, $2a$, $2b$, $argon2id$, etc.) are scrubbed.
//! - Bearer tokens and credential values are scrubbed.

/// Scrub sensitive keys, secrets, password hashes, and Bearer tokens from text.
pub fn scrub_credentials(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        // 1. Check for password hashes starting with '$' (e.g. $6$rounds=5000$..., $1$..., $2a$...)
        if chars[i] == '$' && i + 3 < len {
            // Check if there is another '$' within next 15 chars
            let mut second_dollar = None;
            for j in (i + 1)..len.min(i + 15) {
                if chars[j] == '$' {
                    second_dollar = Some(j);
                    break;
                }
                if chars[j].is_whitespace() || chars[j] == '"' || chars[j] == ',' {
                    break;
                }
            }
            if let Some(sec_idx) = second_dollar {
                // Look for end of hash (whitespace, quote, comma, end of string)
                let mut end_idx = sec_idx + 1;
                while end_idx < len && !chars[end_idx].is_whitespace() && chars[end_idx] != '"' && chars[end_idx] != ',' && chars[end_idx] != ';' && chars[end_idx] != '}' && chars[end_idx] != ']' {
                    end_idx += 1;
                }
                out.push_str("[SCRUBBED_HASH]");
                i = end_idx;
                continue;
            }
        }

        // 2. Check for "bearer " (case-insensitive)
        if i + 6 <= len {
            let slice: String = chars[i..i + 6].iter().collect();
            if slice.eq_ignore_ascii_case("bearer") && (i + 6 == len || chars[i + 6].is_whitespace() || chars[i + 6] == '=' || chars[i + 6] == ':') {
                out.push_str("[SCRUBBED_BEARER]");
                i += 6;
                // Skip following whitespace and token
                while i < len && (chars[i].is_whitespace() || chars[i] == '=' || chars[i] == ':') {
                    i += 1;
                }
                while i < len && !chars[i].is_whitespace() && chars[i] != '"' && chars[i] != ',' && chars[i] != ';' && chars[i] != '}' && chars[i] != ']' {
                    i += 1;
                }
                continue;
            }
        }

        // 3. Check for "password" or "secret" or "cvaas_key" key-value assignments
        let mut matched_key_len = 0;
        for kw in &["cvaas_key", "password", "secret"] {
            let kw_len = kw.len();
            if i + kw_len <= len {
                let slice: String = chars[i..i + kw_len].iter().collect();
                if slice.eq_ignore_ascii_case(kw) {
                    matched_key_len = kw_len;
                    break;
                }
            }
        }

        if matched_key_len > 0 {
            // Check if followed by optional whitespace and '=' or ':'
            let mut peek = i + matched_key_len;
            while peek < len && chars[peek].is_whitespace() {
                peek += 1;
            }
            if peek < len && (chars[peek] == '=' || chars[peek] == ':') {
                // Key-value credential!
                peek += 1;
                while peek < len && (chars[peek].is_whitespace() || chars[peek] == '"') {
                    peek += 1;
                }
                let mut val_end = peek;
                while val_end < len && !chars[val_end].is_whitespace() && chars[val_end] != '"' && chars[val_end] != ',' && chars[val_end] != ';' && chars[val_end] != '}' && chars[val_end] != ']' {
                    val_end += 1;
                }
                out.push_str("[SCRUBBED_CREDENTIAL]");
                i = val_end;
                continue;
            } else {
                // Just the standalone keyword itself
                out.push_str("[SCRUBBED]");
                i += matched_key_len;
                continue;
            }
        }

        out.push(chars[i]);
        i += 1;
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scrub_credentials() {
        let raw = r#"{"msg": "User admin password = supersecret123 with Bearer eyJhbGciOiJIUzI1NiJ9 and CVAAS_KEY=abc-123-xyz, hash=$6$rounds=5000$saltsalt$hashed12345"}"#;
        let scrubbed = scrub_credentials(raw);

        assert!(!scrubbed.contains("secret"));
        assert!(!scrubbed.contains("password"));
        assert!(!scrubbed.contains("Bearer"));
        assert!(!scrubbed.contains("CVAAS_KEY"));
        assert!(!scrubbed.contains("supersecret123"));
        assert!(!scrubbed.contains("eyJhbGci"));
        assert!(!scrubbed.contains("abc-123-xyz"));
        assert!(!scrubbed.contains("$6$rounds=5000"));

        // MAC and IP preservation test
        let net_info = "Device 02:00:00:00:00:01 at 10.0.0.1 link up";
        let preserved = scrub_credentials(net_info);
        assert!(preserved.contains("02:00:00:00:00:01"));
        assert!(preserved.contains("10.0.0.1"));
    }
}
