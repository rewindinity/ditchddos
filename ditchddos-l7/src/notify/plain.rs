use super::discord::Message;
use std::fmt::Write as _;
use time::OffsetDateTime;

/// Undoes the Discord markdown of a message text: every dynamic string in one was escaped, so an
/// unescaped `**` or `<t:…>` is always the notifier's own.
#[must_use]
pub fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(ch) = rest.chars().next() {
        if ch == '\\'
            && let Some(escaped) = rest[1..].chars().next()
        {
            out.push(escaped);
            rest = &rest[1 + escaped.len_utf8()..];
        } else if let Some(after) = rest.strip_prefix("**") {
            rest = after;
        } else if let Some((stamp, after)) = timestamp(rest) {
            out.push_str(&stamp);
            rest = after;
        } else {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

fn timestamp(text: &str) -> Option<(String, &str)> {
    let inner = text.strip_prefix("<t:")?;
    let end = inner.find('>')?;
    let (secs, style) = match inner[..end].split_once(':') {
        Some((secs, style)) => (secs, style),
        None => (&inner[..end], "f"),
    };
    let secs: i64 = secs.parse().ok()?;
    let at = OffsetDateTime::from_unix_timestamp(secs).ok()?;
    let clock = format!("{:02}:{:02} UTC", at.hour(), at.minute());
    let shown = match style {
        "t" => clock,
        "T" => format!("{:02}:{:02}:{:02} UTC", at.hour(), at.minute(), at.second()),
        "d" | "D" => format!(
            "{:04}-{:02}-{:02}",
            at.year(),
            u8::from(at.month()),
            at.day()
        ),
        "R" | "f" | "F" => format!(
            "{:04}-{:02}-{:02} {clock}",
            at.year(),
            u8::from(at.month()),
            at.day()
        ),
        _ => return None,
    };
    Some((shown, &inner[end + 1..]))
}

impl Message {
    /// The title, and a body with each field on its own line, for channels without markdown.
    #[must_use]
    pub fn plain_text(&self) -> (String, String) {
        let mut body = plain(&self.description);
        for (name, value, _) in &self.fields {
            let value = plain(value);
            let value = value.trim_end();
            if !body.is_empty() {
                body.push('\n');
            }
            if value.contains('\n') {
                let _ = write!(body, "\n{}:\n{value}", plain(name));
            } else {
                let _ = write!(body, "{}: {value}", plain(name));
            }
        }
        (plain(&self.title), body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::escape_markdown;

    #[test]
    fn escaped_text_comes_back_as_it_was_written() {
        let hostile = "@everyone **x** [a](b) <t:1:R> \\ path/.env";
        let escaped = escape_markdown(hostile, 200);

        assert_eq!(plain(&escaped), hostile);
    }

    #[test]
    fn markup_of_the_notifier_is_rendered() {
        assert_eq!(
            plain("Started <t:1762858800:R>, caught by **rate limiting**."),
            "Started 2025-11-11 11:00 UTC, caught by rate limiting."
        );
        assert_eq!(plain("to <t:1762858800:t>"), "to 11:00 UTC");
        assert_eq!(plain("<t:x:R> <t:1"), "<t:x:R> <t:1");
    }

    #[test]
    fn fields_follow_the_description() {
        let message = Message {
            title: "Attack on shop\\.example".to_string(),
            description: "Started.".to_string(),
            ..Message::default()
        }
        .field("Nodes", "edge\\-1", false)
        .field("Top paths", "/a — 1\n/b — 2\n", false);

        let (subject, body) = message.plain_text();

        assert_eq!(subject, "Attack on shop.example");
        assert_eq!(
            body,
            "Started.\nNodes: edge-1\n\nTop paths:\n/a — 1\n/b — 2"
        );
    }
}
