// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:SDK
// SPDX-License-Identifier: Apache-2.0

//! RFC 5322/MIME parsing - header extraction, envelope, body structure,
//! preview text. Deliberately a pragmatic parser: it extracts the fields
//! the data model needs (message-id, references, from/to/cc/bcc, subject,
//! date, attachments list, preview) without a full MIME tree.

use std::collections::BTreeMap;

/// Parse failure modes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("no header terminator found")]
    MissingHeaderTerminator,
}

/// A parsed message - the fields Email8:Store persists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedMessage {
    /// Byte offset where the body starts (after the blank line).
    pub body_offset: usize,
    /// Headers in original order, lowercase names, unfolded values.
    pub headers: Vec<(String, String)>,
    /// Fast header lookup (lowercase name → value).
    pub header_map: BTreeMap<String, String>,
}

impl ParsedMessage {
    /// Parse the raw message bytes (headers only; the body stays in the
    /// blob and is read as ranges).
    pub fn parse(raw: &[u8]) -> Result<Self, ParseError> {
        let sep = find_header_end(raw).ok_or(ParseError::MissingHeaderTerminator)?;
        let (head, _body) = raw.split_at(sep);
        let headers = parse_headers(head);
        let mut header_map = BTreeMap::new();
        for (k, v) in &headers {
            header_map.insert(k.clone(), v.clone());
        }
        Ok(Self {
            body_offset: sep + if sep < raw.len() { 0 } else { 0 },
            headers,
            header_map,
        })
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.header_map
            .get(&name.to_ascii_lowercase())
            .map(|s| s.as_str())
    }

    /// Message-ID angle-bracket contents.
    pub fn message_id(&self) -> Option<&str> {
        angle_bracket(self.header("message-id")?)
    }

    /// All `References:` + `In-Reply-To:` ids in order.
    pub fn reference_ids(&self) -> Vec<String> {
        let mut ids = Vec::new();
        if let Some(refs) = self.header("references") {
            ids.extend(extract_angle_bracket_ids(refs));
        }
        if let Some(irt) = self.header("in-reply-to") {
            for id in extract_angle_bracket_ids(irt) {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        ids
    }

    /// The first `From:` address.
    pub fn from_address(&self) -> Option<String> {
        extract_address(self.header("from")?)
    }

    pub fn to_addresses(&self) -> Vec<String> {
        self.header("to").map(extract_addresses).unwrap_or_default()
    }

    pub fn subject(&self) -> Option<&str> {
        self.header("subject").map(|s| s.trim())
    }

    /// Date header parsed to a Unix timestamp (best effort).
    pub fn sent_at(&self) -> Option<i64> {
        self.header("date")
            .and_then(|d| chrono::DateTime::parse_from_rfc2822(d.trim()).ok())
            .map(|dt| dt.timestamp())
    }

    /// Does the MIME structure contain an attachment? (heuristic: any
    /// Content-Disposition: attachment in the raw headers/body prefix.)
    pub fn has_attachment(&self, raw: &[u8]) -> bool {
        if raw.len() > 512 * 1024 {
            return raw.windows(40).any(|w| w.starts_with(b"attachment"));
        }
        memchr_contains(raw, b"Content-Disposition: attachment")
            || memchr_contains(raw, b"content-disposition: attachment")
    }

    /// Preview text - the first ~120 printable body characters from the
    /// first text/plain part, or the first text/html stripped of tags.
    pub fn preview(&self, raw: &[u8], max_chars: usize) -> String {
        let body = &raw[self.body_offset.min(raw.len())..];
        // The part's content type lives in the headers (this parser treats
        // single-part messages); a body that opens with an HTML tag is
        // handled as HTML regardless.
        let content_type = self
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_html = content_type.contains("text/html")
            || body.starts_with(b"<")
            || body.windows(6).take(64).any(|w| w.starts_with(b"<html>"));
        extract_preview_text(body, max_chars, is_html)
    }
}

/// Find the `\r\n\r\n` (or `\n\n`) header terminator offset.
fn find_header_end(raw: &[u8]) -> Option<usize> {
    if let Some(pos) = memchr::memmem::find(raw, b"\r\n\r\n") {
        return Some(pos + 2); // body starts after the first line's CRLF
    }
    if let Some(pos) = memchr::memmem::find(raw, b"\n\n") {
        return Some(pos + 1);
    }
    // Headers-only message (no body) - everything after is absent.
    if raw.len() < 1024 * 1024 {
        return Some(raw.len());
    }
    None
}

/// Unfold continuation lines (leading whitespace joins the previous value).
fn parse_headers(head: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(head);
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in text.split_inclusive('\n') {
        let line = line.trim_end_matches('\r').trim_end_matches('\n');
        if line.is_empty() {
            continue;
        }
        if let Some(continuation) = line.strip_prefix(|c: char| c == ' ' || c == '\t') {
            if let Some(last) = headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(continuation.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    headers
}

/// Strip comments/whitespace and return the contents of the first
/// `<...>` token.
fn angle_bracket(value: &str) -> Option<&str> {
    let start = value.find('<')?;
    let end = value[start + 1..].find('>')? + start + 1;
    Some(&value[start + 1..end])
}

/// All `<...>` ids in a header value.
fn extract_angle_bracket_ids(value: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find('<') {
        if let Some(rel_end) = rest[start + 1..].find('>') {
            ids.push(rest[start + 1..start + 1 + rel_end].to_string());
            rest = &rest[start + rel_end + 2..];
        } else {
            break;
        }
    }
    ids
}

/// First bare address in an address header (no display-name parsing).
fn extract_address(value: &str) -> Option<String> {
    if let Some(ab) = angle_bracket(value) {
        return Some(ab.to_string());
    }
    value
        .split(',')
        .next()
        .map(|s| s.trim().trim_end_matches('.').to_string())
        .filter(|s| s.contains('@'))
}

fn extract_addresses(value: &str) -> Vec<String> {
    value
        .split(',')
        .filter_map(|part| {
            let part = part.trim();
            if part.is_empty() {
                return None;
            }
            if let Some(ab) = angle_bracket(part) {
                return Some(ab.to_string());
            }
            part.contains('@')
                .then(|| part.trim_end_matches('.').to_string())
        })
        .collect()
}

fn memchr_contains(haystack: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(haystack, needle).is_some()
}

/// Pull preview text out of a body: `text/plain` verbatim, `text/html`
/// with tags stripped.
fn extract_preview_text(body: &[u8], max_chars: usize, is_html: bool) -> String {
    let text = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]).to_string();
    let mut cleaned: String = if is_html { strip_html(&text) } else { text };
    cleaned = cleaned
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    cleaned.truncate(cleaned.len().min(max_chars * 4));
    let mut out = String::with_capacity(max_chars);
    for ch in cleaned.chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

/// Conservative HTML -> text: drop tags, drop `script`/`style` bodies,
/// decode the common entities.
///
/// The skip region is delimited by the SCRIPT/STYLE element itself: once
/// `<script>` is seen, nothing is emitted until the matching `</script>`.
/// A one-way "skip from here on" flag (the previous implementation
/// incremented a depth it never decremented) silently swallowed the WHOLE
/// remainder of the document after the first `<script>`, so a message
/// whose first element was a script produced an EMPTY preview - and an
/// empty preview is also an empty search corpus (SEC-04).
fn strip_html(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(html.len() / 2);
    // Byte ranges [start, end) of text we must not emit.
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'<' => {
                // Find the element name that follows.
                let name_start = index + 1;
                let mut name_end = name_start;
                while name_end < bytes.len()
                    && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'/')
                {
                    name_end += 1;
                }
                let tag = &lower[name_start..name_end];
                let closing = tag.starts_with('/');
                let name = tag.trim_start_matches('/');

                if !closing && (name == "script" || name == "style") {
                    // Skip the element's CONTENT, then its closing tag.
                    let open_end = lower[index..]
                        .find('>')
                        .map(|p| index + p + 1)
                        .unwrap_or(bytes.len());
                    let close = format!("</{name}");
                    match lower[open_end..].find(&close) {
                        Some(rel) => {
                            let close_at = open_end + rel;
                            index = lower[close_at..]
                                .find('>')
                                .map(|p| close_at + p + 1)
                                .unwrap_or(bytes.len());
                        }
                        // Unterminated: drop the rest.
                        None => index = bytes.len(),
                    }
                    continue;
                }
                // Any other tag: its markup is dropped, the text after it
                // is kept (that is the whole point of a preview).
                index += 1;
                continue;
            }
            b'>' => {
                index += 1;
                continue;
            }
            _ => {}
        }
        // Copy this byte's character (the input may be multi-byte UTF-8;
        // copy from the ORIGINAL string, not the lowercased one).
        let ch = html[index..].chars().next().unwrap_or(' ');
        out.push(ch);
        index += ch.len_utf8();
    }
    decode_entities(&out)
}

fn decode_entities(s: &str) -> String {
    s.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}


    #[test]
    fn html_preview_keeps_text_after_a_script_element() {
        let html = b"<script>alert('x')</script><style>body{}</style><p>Visible text only</p>";
        let out = strip_html(&String::from_utf8_lossy(html));
        assert!(!out.contains("alert"), "script body survived: {out:?}");
        assert!(!out.contains("body{}"), "style body survived: {out:?}");
        assert!(out.contains("Visible text only"), "visible text lost: {out:?}");
    }

    #[test]
    fn html_preview_drops_an_unterminated_script() {
        let out = strip_html("<p>Keep</p><script>evil()");
        assert!(out.contains("Keep"));
        assert!(!out.contains("evil"));
    }

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Hello there\r\nDate: Sat, 07 Feb 2026 10:00:00 +0000\r\nMessage-ID: <abc-1@example.com>\r\nReferences: <root-0@example.com> <def-2@example.com>\r\nIn-Reply-To: <root-0@example.com>\r\n\r\nSome body text\r\nthat continues.\r\n";

    #[test]
    fn parses_headers_and_envelope() {
        let m = ParsedMessage::parse(SAMPLE).unwrap();
        assert_eq!(m.from_address().as_deref(), Some("alice@example.com"));
        assert_eq!(m.subject(), Some("Hello there"));
        assert_eq!(m.message_id(), Some("abc-1@example.com"));
        assert_eq!(m.to_addresses(), vec!["bob@example.com".to_string()]);
        assert_eq!(
            m.reference_ids(),
            vec![
                "root-0@example.com".to_string(),
                "def-2@example.com".to_string()
            ]
        );
        assert!(m.sent_at().is_some());
    }

    #[test]
    fn preview_skips_headers() {
        let m = ParsedMessage::parse(SAMPLE).unwrap();
        let p = m.preview(SAMPLE, 40);
        assert!(p.starts_with("Some body text"));
    }

    #[test]
    fn unfold_continuations() {
        let raw = b"Subject: first part\r\n second part\r\n\r\nbody\r\n";
        let m = ParsedMessage::parse(raw).unwrap();
        assert_eq!(m.subject(), Some("first part second part"));
    }

    #[test]
    fn html_preview_strips_tags() {
        let raw =
            b"Content-Type: text/html\r\n\r\n<html><body><p>Hello &amp; welcome</p></body></html>";
        let m = ParsedMessage::parse(raw).unwrap();
        let p = m.preview(raw, 80);
        assert!(p.contains("Hello & welcome"), "got: {p}");
    }
}
