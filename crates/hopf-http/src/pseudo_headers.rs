// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Shared request pseudo-header validation — RFC 9113 §8.3.1 (HTTP/2) and
//! RFC 9114 §4.3.1 (HTTP/3) require the same presence/ordering/uniqueness
//! rules, including RFC 8441 / RFC 9220 Extended CONNECT's `:protocol`.
//! Protocol-specific rules (H2's connection-specific-header/TE rejection)
//! stay with their own transport.

/// Pseudo-headers a server recognizes on inbound requests, including
/// `:protocol` for Extended CONNECT.
const KNOWN_REQUEST_PSEUDO_HEADERS: &[&str] =
    &[":method", ":scheme", ":authority", ":path", ":protocol"];

/// Validate a decoded request header list's pseudo-headers: presence,
/// ordering (must precede regular fields), uniqueness, and the CONNECT /
/// Extended CONNECT pseudo-header set. `Err(())` means the request is
/// malformed and must be rejected with a stream error.
pub(crate) fn validate_request_pseudo_headers(pairs: &[(String, String)]) -> Result<(), ()> {
    // One bit for each known pseudo-header, by position in the list above:
    // a request has at most five, so a set of strings is not needed.
    let mut seen_pseudo: u8 = 0;
    let bit = |name: &str| KNOWN_REQUEST_PSEUDO_HEADERS.iter().position(|k| *k == name).map(|i| 1u8 << i);
    let has = |seen: u8, name: &str| bit(name).is_some_and(|b| seen & b != 0);
    let mut seen_regular = false;
    let mut method: Option<&str> = None;

    for (name, value) in pairs {
        if let Some(pseudo) = name.strip_prefix(':') {
            if seen_regular {
                return Err(()); // pseudo-header after a regular header
            }
            let Some(bit) = bit(name) else {
                return Err(()); // unknown pseudo-header
            };
            if seen_pseudo & bit != 0 {
                return Err(()); // duplicated pseudo-header
            }
            seen_pseudo |= bit;
            if pseudo == "method" {
                method = Some(value.as_str());
            }
        } else {
            seen_regular = true;
        }
    }

    let is_connect = method.is_some_and(|m| m.eq_ignore_ascii_case("CONNECT"));
    let is_extended_connect = is_connect && has(seen_pseudo, ":protocol");

    if is_connect && !is_extended_connect {
        // Plain CONNECT: only :method and :authority, no :scheme/:path.
        if !has(seen_pseudo, ":method") || !has(seen_pseudo, ":authority") {
            return Err(());
        }
        if has(seen_pseudo, ":scheme") || has(seen_pseudo, ":path") {
            return Err(());
        }
    } else {
        // Regular requests and Extended CONNECT both require :method,
        // :scheme, :path.
        for required in [":method", ":scheme", ":path"] {
            if !has(seen_pseudo, required) {
                return Err(());
            }
        }
    }

    // RFC 9114 §4.3.1: pseudo-header values and routing targets must be valid.
    for (name, value) in pairs {
        match name.as_str() {
            ":path" if !is_connect || is_extended_connect => {
                if !crate::utils::is_valid_request_target(value) {
                    return Err(());
                }
            }
            ":authority" => {
                if !crate::utils::is_valid_host(value) {
                    return Err(());
                }
            }
            _ => {}
        }
    }

    if is_connect && !is_extended_connect {
        return Ok(());
    }

    // RFC 9114 §4.3.1: routing requires :authority or Host.
    let has_authority = pairs.iter().any(|(n, _)| n == ":authority");
    if !has_authority {
        let Some(host) = pairs
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.as_str())
        else {
            return Err(());
        };
        if !crate::utils::is_valid_host(host) {
            return Err(());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect()
    }

    #[test]
    fn valid_request_accepted() {
        let p = pairs(&[(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "x")]);
        assert!(validate_request_pseudo_headers(&p).is_ok());
    }

    #[test]
    fn missing_pseudo_header_rejected() {
        let p = pairs(&[(":method", "GET"), (":scheme", "https")]);
        assert!(validate_request_pseudo_headers(&p).is_err());
    }

    #[test]
    fn duplicate_pseudo_header_rejected() {
        let p = pairs(&[(":method", "GET"), (":method", "POST"), (":scheme", "https"), (":path", "/")]);
        assert!(validate_request_pseudo_headers(&p).is_err());
    }

    #[test]
    fn pseudo_header_after_regular_rejected() {
        let p = pairs(&[(":method", "GET"), ("x-a", "b"), (":scheme", "https"), (":path", "/")]);
        assert!(validate_request_pseudo_headers(&p).is_err());
    }

    #[test]
    fn unknown_pseudo_header_rejected() {
        let p = pairs(&[(":method", "GET"), (":scheme", "https"), (":path", "/"), (":bogus", "x")]);
        assert!(validate_request_pseudo_headers(&p).is_err());
    }

    #[test]
    fn extended_connect_accepted() {
        let p = pairs(&[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":path", "/chat"),
            (":authority", "x"),
        ]);
        assert!(validate_request_pseudo_headers(&p).is_ok());
    }

    #[test]
    fn plain_connect_accepted_forbids_scheme_path() {
        let p = pairs(&[(":method", "CONNECT"), (":authority", "x:443")]);
        assert!(validate_request_pseudo_headers(&p).is_ok());

        let p2 = pairs(&[(":method", "CONNECT"), (":authority", "x:443"), (":scheme", "https")]);
        assert!(validate_request_pseudo_headers(&p2).is_err());
    }

    #[test]
    fn empty_path_rejected() {
        let p = pairs(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", ""),
            (":authority", "x"),
        ]);
        assert!(validate_request_pseudo_headers(&p).is_err());
    }

    #[test]
    fn missing_authority_and_host_rejected() {
        let p = pairs(&[(":method", "GET"), (":scheme", "https"), (":path", "/")]);
        assert!(validate_request_pseudo_headers(&p).is_err());
    }

    #[test]
    fn host_without_authority_accepted() {
        let p = pairs(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            ("host", "example.com"),
        ]);
        assert!(validate_request_pseudo_headers(&p).is_ok());
    }

    #[test]
    fn each_pseudo_header_may_appear_only_once() {
        let base = [(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "x")];
        assert!(validate_request_pseudo_headers(&pairs(&base)).is_ok());
        for (name, value) in base {
            let mut doubled = base.to_vec();
            doubled.push((name, value));
            assert!(validate_request_pseudo_headers(&pairs(&doubled)).is_err(), "{name} twice");
        }
        let mut with_protocol = base.to_vec();
        with_protocol.push((":protocol", "websocket"));
        // :protocol is known but a GET with it is not CONNECT, so it needs the usual three only.
        assert!(validate_request_pseudo_headers(&pairs(&with_protocol)).is_ok());
        with_protocol.push((":protocol", "websocket"));
        assert!(validate_request_pseudo_headers(&pairs(&with_protocol)).is_err());
    }
}
