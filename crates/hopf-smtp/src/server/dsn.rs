// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! RFC 3461 Delivery Status Notifications for stock SMTP handlers.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use rmimeparser::EmailAddress;

use crate::server::delivery::{DeliveryRequirements, DsnRecipientParams, DsnReturn};

/// Per-recipient delivery outcome used when building a DSN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsnAction {
    /// Message successfully delivered to the mailbox / next hop.
    Delivered,
    /// Permanent or temporary failure to deliver.
    Failed,
    /// Not delivered yet but still being tried (RFC 3464 section 2.3.3).
    Delayed,
}

impl DsnAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Failed => "failed",
            Self::Delayed => "delayed",
        }
    }

    fn status(self) -> &'static str {
        match self {
            Self::Delivered => "2.0.0",
            Self::Failed => "5.0.0",
            Self::Delayed => "4.0.0",
        }
    }
}

/// One recipient line in a DSN.
#[derive(Debug, Clone)]
pub struct DsnRecipientReport {
    /// Final recipient (RFC822 address).
    pub final_recipient: String,
    /// ORCPT original recipient, if supplied (`type;address`).
    pub original_recipient: Option<String>,
    /// Outcome for this recipient.
    pub action: DsnAction,
    /// Human-readable diagnostic (optional).
    pub diagnostic: Option<String>,
}

/// Where the original message of a notification is read from.
#[derive(Debug, Clone)]
pub enum DsnOriginal {
    /// The message itself.
    Bytes(Vec<u8>),
    /// A file holding the message, read as the notification is written, so
    /// that returning a large message in full does not hold it in memory. A
    /// file that cannot be read is taken as an empty message.
    File(PathBuf),
}

impl Default for DsnOriginal {
    fn default() -> Self {
        Self::Bytes(Vec::new())
    }
}

impl From<Vec<u8>> for DsnOriginal {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Bytes(bytes)
    }
}

/// How much of an original is read to find where its headers end.
const HEADER_READ_LIMIT: u64 = 64 * 1024;

impl DsnOriginal {
    fn open(&self) -> Option<Box<dyn Read + '_>> {
        match self {
            Self::Bytes(bytes) => Some(Box::new(bytes.as_slice())),
            Self::File(path) => File::open(path).ok().map(|f| Box::new(f) as Box<dyn Read>),
        }
    }

    /// The start of the message, as far as its headers go (up to a limit).
    fn headers(&self) -> String {
        let mut prefix = Vec::new();
        if let Some(reader) = self.open() {
            let _ = reader.take(HEADER_READ_LIMIT).read_to_end(&mut prefix);
        }
        headers_only(&prefix)
    }

    /// Write the whole message as it is, and say whether it ended with a
    /// newline.
    fn copy_to(&self, out: &mut dyn Write) -> io::Result<bool> {
        let Some(mut reader) = self.open() else {
            return Ok(false);
        };
        let mut buf = vec![0u8; 32 * 1024];
        let mut last = None;
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                // What could be read is what is returned.
                Err(_) => break,
            };
            out.write_all(&buf[..n])?;
            last = Some(buf[n - 1]);
        }
        Ok(last == Some(b'\n'))
    }
}

/// Inputs for a complete RFC 3461 `multipart/report; report-type=delivery-status`.
#[derive(Debug, Clone)]
pub struct DeliveryStatusNotification {
    /// Reporting MTA hostname.
    pub reporting_mta: String,
    /// Envelope sender that should receive the DSN (null → do not send).
    pub reverse_path: Option<EmailAddress>,
    /// Message-level delivery requirements (RET / ENVID).
    pub delivery: DeliveryRequirements,
    /// Per-recipient outcomes.
    pub recipients: Vec<DsnRecipientReport>,
    /// The original message (all of it when `RET=FULL`; headers-only when
    /// `RET=HDRS` or REQUIRETLS forces headers, RFC 8689 §4.5).
    pub original_message: DsnOriginal,
}

impl DeliveryStatusNotification {
    /// Whether any recipient report should produce a DSN for the reverse-path.
    pub fn should_notify(recipients: &[(DsnRecipientParams, DsnAction)]) -> bool {
        recipients.iter().any(|(params, action)| match action {
            DsnAction::Delivered => params.notify.wants_success(),
            DsnAction::Failed => params.notify.wants_failure(),
            DsnAction::Delayed => params.notify.wants_delay(),
        })
    }

    /// Filter to the recipients that actually requested this notification.
    pub fn filter_reports(
        reports: Vec<(DsnRecipientParams, DsnRecipientReport)>,
    ) -> Vec<DsnRecipientReport> {
        reports
            .into_iter()
            .filter_map(|(params, report)| {
                let want = match report.action {
                    DsnAction::Delivered => params.notify.wants_success(),
                    DsnAction::Failed => params.notify.wants_failure(),
                    DsnAction::Delayed => params.notify.wants_delay(),
                };
                want.then_some(report)
            })
            .collect()
    }

    /// Render a complete RFC 5322 message (headers + body) suitable for
    /// delivery to the reverse-path. A notification that returns a large
    /// original in full is better written with [`Self::render_to`].
    pub fn render(&self) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        match self.render_to(&mut bytes) {
            Ok(true) => Some(bytes),
            _ => None,
        }
    }

    /// Write the message [`render`](Self::render) makes to `out`, reading the
    /// original as it goes. `Ok(false)` if there is nothing to send: no
    /// reverse-path (a null sender is never answered), or no recipients.
    pub fn render_to(&self, sink: &mut dyn Write) -> io::Result<bool> {
        let Some(to) = self.reverse_path.as_ref() else {
            return Ok(false);
        };
        if self.recipients.is_empty() {
            return Ok(false);
        }

        let boundary = "----=_hopf-dsn";
        let date = smtp_date_now();
        let message_id = format!(
            "<dsn.{}.{}@{}>",
            now_secs(),
            self.recipients.len(),
            self.reporting_mta
        );

        let mut out = String::new();
        let _ = writeln!(out, "From: Mail Delivery System <mailer-daemon@{}>", self.reporting_mta);
        let _ = writeln!(out, "To: {}", to.address());
        let _ = writeln!(out, "Date: {date}");
        let _ = writeln!(out, "Message-ID: {message_id}");
        let all_delayed = self.recipients.iter().all(|r| r.action == DsnAction::Delayed);
        let subject = if all_delayed {
            "Delayed Mail (still being retried)"
        } else {
            "Delivery Status Notification"
        };
        let _ = writeln!(out, "Subject: {subject}");
        let _ = writeln!(out, "MIME-Version: 1.0");
        let _ = writeln!(
            out,
            "Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\""
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "This is a MIME-formatted message.");
        let _ = writeln!(out);
        let _ = writeln!(out, "--{boundary}");
        let _ = writeln!(out, "Content-Type: text/plain; charset=utf-8");
        let _ = writeln!(out);
        out.push_str(&self.human_text());
        let _ = writeln!(out);
        let _ = writeln!(out, "--{boundary}");
        let _ = writeln!(out, "Content-Type: message/delivery-status");
        let _ = writeln!(out);
        out.push_str(&self.delivery_status_body());
        let _ = writeln!(out, "--{boundary}");

        let ret_full = matches!(self.delivery.dsn_ret, Some(DsnReturn::Full))
            && !self.delivery.require_tls;
        if ret_full {
            let _ = writeln!(out, "Content-Type: message/rfc822");
            let _ = writeln!(out);
            sink.write_all(out.as_bytes())?;
            if !self.original_message.copy_to(sink)? {
                sink.write_all(b"\n")?;
            }
            out = String::new();
        } else {
            let _ = writeln!(out, "Content-Type: text/rfc822-headers");
            let _ = writeln!(out);
            out.push_str(&self.original_message.headers());
            if !out.ends_with('\n') {
                let _ = writeln!(out);
            }
        }
        let _ = writeln!(out, "--{boundary}--");
        sink.write_all(out.as_bytes())?;
        Ok(true)
    }

    fn human_text(&self) -> String {
        let mut text = String::from(
            "This is the mail system at host {}. A message you sent has produced a delivery status notification.\r\n\r\n",
        );
        text = text.replace("{}", &self.reporting_mta);
        for r in &self.recipients {
            let _ = writeln!(
                text,
                "  <{}>: {}",
                r.final_recipient,
                r.action.as_str()
            );
            if let Some(d) = &r.diagnostic {
                let _ = writeln!(text, "    ({d})");
            }
        }
        text
    }

    fn delivery_status_body(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Reporting-MTA: dns;{}", self.reporting_mta);
        if let Some(envid) = &self.delivery.dsn_envid {
            let _ = writeln!(out, "Original-Envelope-Id: {envid}");
        }
        let _ = writeln!(out, "Arrival-Date: {}", smtp_date_now());
        let _ = writeln!(out);
        for r in &self.recipients {
            if let Some(orcpt) = &r.original_recipient {
                let _ = writeln!(out, "Original-Recipient: {orcpt}");
            }
            let _ = writeln!(out, "Final-Recipient: rfc822;{}", r.final_recipient);
            let _ = writeln!(out, "Action: {}", r.action.as_str());
            let _ = writeln!(out, "Status: {}", r.action.status());
            if let Some(d) = &r.diagnostic {
                let _ = writeln!(out, "Diagnostic-Code: smtp;{d}");
            }
            let _ = writeln!(out);
        }
        out
    }
}

fn headers_only(message: &[u8]) -> String {
    let text = String::from_utf8_lossy(message);
    if let Some(idx) = text.find("\r\n\r\n") {
        text[..idx + 2].to_string()
    } else if let Some(idx) = text.find("\n\n") {
        text[..idx + 1].to_string()
    } else {
        text.into_owned()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn smtp_date_now() -> String {
    // RFC 5322-ish UTC date without pulling in a full time crate.
    let secs = now_secs();
    let days = secs / 86400;
    let time = secs % 86400;
    let hour = time / 3600;
    let min = (time % 3600) / 60;
    let sec = time % 60;
    // Civil date from days since Unix epoch (1970-01-01 = Thursday).
    let (y, m, d) = civil_from_days(days as i64);
    let wday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days % 7) as usize];
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(m - 1) as usize];
    format!("{wday}, {d:02} {month} {y} {hour:02}:{min:02}:{sec:02} +0000")
}

/// Algorithm from Howard Hinnant's `civil_from_days`.
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

/// Format an ORCPT field (`type;address`) from DSN recipient params.
pub fn orcpt_field(params: &DsnRecipientParams) -> Option<String> {
    match (&params.orcpt_type, &params.orcpt_address) {
        (Some(ty), Some(addr)) => Some(format!("{ty};{addr}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::delivery::DsnNotify;

    #[test]
    fn default_notify_wants_failure_not_success() {
        let n = DsnNotify::default();
        assert!(n.wants_failure());
        assert!(!n.wants_success());
    }

    #[test]
    fn render_includes_envid_and_headers_only_by_default() {
        let dsn = DeliveryStatusNotification {
            reporting_mta: "mail.example".into(),
            reverse_path: Some(EmailAddress::new(None, "alice", "example.com", true)),
            delivery: DeliveryRequirements {
                dsn_envid: Some("abc123".into()),
                dsn_ret: Some(DsnReturn::Hdrs),
                ..Default::default()
            },
            recipients: vec![DsnRecipientReport {
                final_recipient: "bob@example.com".into(),
                original_recipient: Some("rfc822;bob@example.com".into()),
                action: DsnAction::Failed,
                diagnostic: Some("mailbox full".into()),
            }],
            original_message: b"From: a\r\nSubject: hi\r\n\r\nbody\r\n".to_vec().into(),
        };
        let bytes = dsn.render().unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("Original-Envelope-Id: abc123"));
        assert!(text.contains("Action: failed"));
        assert!(text.contains("text/rfc822-headers"));
        assert!(!text.contains("\r\nbody\r\n"));
    }

    fn notice(action: DsnAction, diagnostic: Option<&str>) -> String {
        let dsn = DeliveryStatusNotification {
            reporting_mta: "mail.example".into(),
            reverse_path: Some(EmailAddress::new(None, "alice", "example.com", true)),
            delivery: DeliveryRequirements::default(),
            recipients: vec![DsnRecipientReport {
                final_recipient: "bob@example.com".into(),
                original_recipient: None,
                action,
                diagnostic: diagnostic.map(Into::into),
            }],
            original_message: b"Subject: s\r\n\r\nbody\r\n".to_vec().into(),
        };
        String::from_utf8(dsn.render().unwrap()).unwrap()
    }

    #[test]
    fn a_delay_notice_says_the_message_is_delayed_and_with_a_temporary_status() {
        // RFC 3464 section 2.3.3 and 2.3.4: Action delayed, and a 4.X.X status.
        let text = notice(DsnAction::Delayed, Some("451 4.2.1 mailbox busy"));
        assert!(text.contains("Action: delayed\r\n") || text.contains("Action: delayed\n"), "{text}");
        assert!(text.contains("Status: 4.0.0"), "{text}");
        assert!(text.contains("Diagnostic-Code: smtp;451 4.2.1 mailbox busy"));
        assert!(text.contains("Subject: Delayed Mail"), "{text}");
        assert!(!text.contains("Action: failed"));
    }

    #[test]
    fn a_failure_notice_keeps_its_subject() {
        assert!(notice(DsnAction::Failed, None).contains("Subject: Delivery Status Notification"));
    }

    #[test]
    fn only_a_recipient_that_asked_for_a_delay_notice_gets_one() {
        let wants = DsnRecipientParams::default();
        let no_delay = DsnRecipientParams { notify: DsnNotify { failure: true, ..Default::default() }, ..Default::default() };
        assert!(DeliveryStatusNotification::should_notify(&[(wants, DsnAction::Delayed)]));
        assert!(!DeliveryStatusNotification::should_notify(&[(no_delay, DsnAction::Delayed)]));
    }

    #[test]
    fn requiretls_forces_headers_even_with_ret_full() {
        let dsn = DeliveryStatusNotification {
            reporting_mta: "mail.example".into(),
            reverse_path: Some(EmailAddress::new(None, "alice", "example.com", true)),
            delivery: DeliveryRequirements {
                require_tls: true,
                dsn_ret: Some(DsnReturn::Full),
                ..Default::default()
            },
            recipients: vec![DsnRecipientReport {
                final_recipient: "bob@example.com".into(),
                original_recipient: None,
                action: DsnAction::Failed,
                diagnostic: None,
            }],
            original_message: b"Subject: s\r\n\r\nsecret\r\n".to_vec().into(),
        };
        let rendered = dsn.render().unwrap();
        let text = String::from_utf8_lossy(&rendered);
        assert!(text.contains("text/rfc822-headers"));
        assert!(!text.contains("secret"));
    }
}
