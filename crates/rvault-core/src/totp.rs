// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{Error, Result};
use std::time::{SystemTime, UNIX_EPOCH};
use totp_rs::TOTP;

pub struct TotpCode {
    pub code: String,
    pub seconds_remaining: u32,
}

fn parse(uri: &str) -> Result<TOTP> {
    // `from_url` (checked) rejects secrets shorter than 128 bits per RFC 4226's
    // recommendation. Many real-world issuers (and common TOTP test vectors,
    // including the one used below) still hand out 80-bit base32 secrets, so we
    // use `from_url_unchecked` to stay interoperable. That skips totp-rs's own
    // digit-count/secret-length checks entirely, so we re-validate the fields
    // that matter for *our* safety below: `step` (divide-by-zero in `generate`)
    // and `digits` (unbounded `10^digits` computation / allocation).
    //
    // Do not interpolate the underlying totp-rs error: `TotpUrlError::Secret`'s
    // `Display` impl embeds the raw secret, and this error text can reach the
    // CLI's stderr.
    let totp =
        TOTP::from_url_unchecked(uri).map_err(|_| Error::Crypto("invalid otpauth uri".into()))?;
    if totp.step == 0 {
        return Err(Error::Crypto(
            "invalid otpauth uri: period must be > 0".into(),
        ));
    }
    if !(6..=8).contains(&totp.digits) {
        return Err(Error::Crypto(
            "invalid otpauth uri: digits must be 6-8".into(),
        ));
    }
    Ok(totp)
}

pub fn code_at(otpauth_uri: &str, unix_seconds: u64) -> Result<TotpCode> {
    let totp = parse(otpauth_uri)?;
    let code = totp.generate(unix_seconds);
    // `parse` guarantees `step > 0`; `.max(1)` is a defense-in-depth no-op.
    let step = totp.step.max(1);
    let seconds_remaining = (step - (unix_seconds % step)) as u32;
    Ok(TotpCode {
        code,
        seconds_remaining,
    })
}

pub fn current_code(otpauth_uri: &str) -> Result<TotpCode> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| Error::Crypto(format!("clock: {e}")))?
        .as_secs();
    code_at(otpauth_uri, now)
}

/// True if `s` looks like a (possibly padded) base32 secret: uppercase
/// A-Z/2-7 with optional trailing `=` padding, ignoring surrounding
/// whitespace. Used to stop a "secret" that is actually a query-string
/// injection (e.g. `AAAA&period=0`) from being interpolated unescaped into
/// an otpauth URI we build ourselves.
fn is_base32_secret(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() {
        return false;
    }
    let (data, padding) = match s.find('=') {
        Some(idx) => (&s[..idx], &s[idx..]),
        None => (s, ""),
    };
    if data.is_empty()
        || !data
            .chars()
            .all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c))
    {
        return false;
    }
    padding.chars().all(|c| c == '=')
}

pub fn normalize_secret_or_uri(input: &str, label: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.starts_with("otpauth://") {
        // validate it parses before storing
        parse(trimmed)?;
        return Ok(trimmed.to_string());
    }
    // treat as a base32 secret; reject anything that isn't valid base32
    // *before* interpolating it into a URI, since an unvalidated string
    // could inject extra query parameters (e.g. `AAAA&period=0`).
    if !is_base32_secret(trimmed) {
        return Err(Error::Crypto("invalid base32 secret".into()));
    }
    let safe_label = label.replace(['/', '?', '#', '&'], "-");
    let uri = format!("otpauth://totp/rvault:{safe_label}?secret={trimmed}&issuer=rvault");
    parse(&uri)?;
    Ok(uri)
}

#[cfg(test)]
mod tests {
    use super::*;
    // RFC 6238 test vector: secret "12345678901234567890" (base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
    // SHA1, 8 digits, at T=59s → "94287082". We check 6-digit truncation is consistent instead of
    // hardcoding, since our default is 6 digits.
    #[test]
    fn code_at_is_deterministic_and_6_digits() {
        let uri = "otpauth://totp/ACME:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ACME";
        let a = code_at(uri, 59).unwrap();
        let b = code_at(uri, 59).unwrap();
        assert_eq!(a.code, b.code);
        assert_eq!(a.code.len(), 6);
        assert!(a.code.chars().all(|c| c.is_ascii_digit()));
        // seconds_remaining is within (0, 30] for a 30s step
        assert!(a.seconds_remaining >= 1 && a.seconds_remaining <= 30);
    }
    #[test]
    fn different_time_windows_differ() {
        let uri = "otpauth://totp/ACME:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ACME";
        assert_ne!(
            code_at(uri, 0).unwrap().code,
            code_at(uri, 120).unwrap().code
        );
    }
    #[test]
    fn normalize_raw_secret_builds_uri() {
        let out = normalize_secret_or_uri("JBSWY3DPEHPK3PXP", "GitHub").unwrap();
        assert!(out.starts_with("otpauth://totp/"));
        assert!(out.contains("secret=JBSWY3DPEHPK3PXP"));
        // a full uri passes through unchanged
        let uri = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";
        assert_eq!(normalize_secret_or_uri(uri, "x").unwrap(), uri);
    }
    #[test]
    fn invalid_uri_errors_not_panics() {
        assert!(code_at("not-a-uri", 0).is_err());
    }
    #[test]
    fn zero_period_errors_not_panics() {
        let uri = "otpauth://totp/ACME:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=0";
        assert!(code_at(uri, 0).is_err());
    }
    #[test]
    fn oversized_digits_errors_not_panics() {
        let uri = "otpauth://totp/ACME:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=20";
        assert!(code_at(uri, 0).is_err());
    }
    #[test]
    fn normalize_rejects_query_injection_in_secret() {
        assert!(normalize_secret_or_uri("AAAA&period=0", "x").is_err());
    }
    #[test]
    fn normalize_error_does_not_leak_secret() {
        let err = normalize_secret_or_uri("not valid base32!!", "x").unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains("not valid base32!!"));
    }
    #[test]
    fn full_uri_with_undecodable_secret_does_not_leak_secret_in_error() {
        // Valid base32 alphabet chars but not a valid base32 encoding (odd
        // length group); this is the underlying totp-rs `TotpUrlError::Secret`
        // path, whose `Display` embeds the raw value, e.g. "NOTVALIDSECRET1!".
        let uri = "otpauth://totp/x?secret=NOTVALIDSECRET1!";
        let msg = match code_at(uri, 0) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("expected an error for an undecodable secret"),
        };
        assert!(!msg.contains("NOTVALIDSECRET1!"));
    }
}
