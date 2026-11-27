use super::super::clearance::push_hex;
use super::super::web::{html, noscript};
use super::session::Answer;
use super::{Entropy, Puzzle, View, script_policy};
use crate::i18n::Locale;
use http::header::HeaderValue;
use std::sync::LazyLock;

const TTL_MS: u64 = 120_000;
const SCRIPT: &str = include_str!("basic_page.js");

static POLICY: LazyLock<HeaderValue> = LazyLock::new(|| script_policy(Some(SCRIPT), None));

pub(super) fn puzzle(l: &Locale) -> Puzzle {
    Puzzle {
        answer: Answer::Click,
        ttl_ms: TTL_MS,
        view: View {
            heading: l.tr("Security check").to_owned(),
            style: "label { display: flex; gap: 0.75rem; justify-content: center; align-items: center; cursor: pointer; } input[type=checkbox] { width: 1.4rem; height: 1.4rem; }".to_string(),
            fields: format!(
                r#"<label><input type="checkbox" id="robot"> {}</label>{}"#,
                html(l, "I'm not a robot"),
                noscript(l)
            ),
            script: Some(SCRIPT),
            policy: POLICY.clone(),
        },
    }
}

/// The form field stays empty until the page script has seen a real visitor, so a client that only
/// parses the HTML has nothing to submit.
pub(super) fn locked_token(token: &str, rng: &mut Entropy) -> String {
    let mask: Vec<u8> = (0..token.len()).map(|_| rng.byte()).collect();
    let locked: Vec<u8> = token.bytes().zip(&mask).map(|(a, b)| a ^ b).collect();

    let mut field = String::with_capacity(96 + token.len() * 4);
    field.push_str(r#"<input type="hidden" name="challenge_token" data-locked=""#);
    push_hex(&mut field, &locked);
    field.push_str(r#"" data-mask=""#);
    push_hex(&mut field, &mask);
    field.push_str(r#"">"#);
    field
}

#[cfg(test)]
mod tests {
    use super::super::tests::entropy;
    use super::*;

    fn attribute<'a>(field: &'a str, name: &str) -> &'a str {
        let marker = format!(r#"{name}=""#);
        let (_, rest) = field.split_once(&marker).expect("attribute");
        rest.split_once('"').expect("closing quote").0
    }

    fn decode(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn the_page_holds_the_token_only_in_locked_form() {
        let token = "secret-session-token";

        let field = locked_token(token, &mut entropy());

        assert!(!field.contains(token));
        assert!(!field.contains(" value="));
        let unlocked: Vec<u8> = decode(attribute(&field, "data-locked"))
            .iter()
            .zip(decode(attribute(&field, "data-mask")))
            .map(|(byte, mask)| byte ^ mask)
            .collect();
        assert_eq!(unlocked, token.as_bytes());
    }

    #[test]
    fn each_page_uses_a_new_mask() {
        let field = |rng: &mut Entropy| locked_token("token", rng);

        assert_ne!(field(&mut entropy()), field(&mut entropy()));
    }
}
