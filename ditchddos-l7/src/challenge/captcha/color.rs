use super::super::clearance::decode_hex;
use super::session::Answer;
use super::{Entropy, Puzzle, View, script_policy};
use crate::i18n::Locale;
use http::header::HeaderValue;
use std::fmt::Write as _;
use std::sync::LazyLock;

const TTL_MS: u64 = 60_000;
const BUTTONS: usize = 4;
const CHOICE_PREFIX: &str = "tok_";
const SHADE_JITTER: usize = 17;

const PALETTE: [(&str, [u8; 3]); 6] = [
    ("Red", [220, 50, 50]),
    ("Blue", [50, 110, 230]),
    ("Green", [40, 160, 80]),
    ("Yellow", [215, 175, 30]),
    ("Purple", [150, 80, 220]),
    ("Pink", [230, 90, 170]),
];

static POLICY: LazyLock<HeaderValue> = LazyLock::new(|| script_policy(None, None));

fn shade(rng: &mut Entropy, base: [u8; 3]) -> String {
    let [r, g, b] = base.map(|channel| channel.saturating_sub(rng.below(SHADE_JITTER) as u8));
    format!("#{r:02x}{g:02x}{b:02x}")
}

/// A button's real colour and label exist only in randomized CSS variables, while its class, text
/// and hidden label name the next button's colour. Rotating the labels guarantees that the button a
/// DOM parser picks for the target is never the right one.
fn color_name<'a>(l: &'a Locale, name: &'a str) -> &'a str {
    match name {
        "Red" => l.tr("Red"),
        "Blue" => l.tr("Blue"),
        "Green" => l.tr("Green"),
        "Yellow" => l.tr("Yellow"),
        "Purple" => l.tr("Purple"),
        "Pink" => l.tr("Pink"),
        other => other,
    }
}

/// A CSS string holds the label, so quotes and backslashes in a translation cannot end it.
fn css_string(text: &str) -> String {
    text.chars()
        .filter(|ch| !ch.is_control())
        .map(|ch| match ch {
            '"' | '\\' | '<' => format!("\\{:x} ", u32::from(ch)),
            _ => ch.to_string(),
        })
        .collect()
}

pub(super) fn puzzle(rng: &mut Entropy, l: &Locale) -> Puzzle {
    let mut colors = PALETTE;
    rng.shuffle(&mut colors);
    let colors = &colors[..BUTTONS];
    let target = rng.below(BUTTONS);

    let mut choices = [[0; 4]; BUTTONS];
    for choice in &mut choices {
        *choice = rng.bytes();
    }

    let mut variables = Vec::with_capacity(BUTTONS * 2);
    let mut rules = String::new();
    let mut buttons = String::new();
    for (index, (name, base)) in colors.iter().enumerate() {
        let (label_var, color_var, class) = (rng.class_name(), rng.class_name(), rng.class_name());
        variables.push(format!(
            "--{label_var}:\"{}\";",
            css_string(color_name(l, name))
        ));
        variables.push(format!("--{color_var}:{};", shade(rng, *base)));
        let _ = write!(
            rules,
            ".{class}::after{{content:var(--{label_var});background:var(--{color_var})}}"
        );

        let (decoy, _) = colors[(index + 1) % BUTTONS];
        let [a, b, c, d] = choices[index];
        let _ = write!(
            buttons,
            r#"<button type="submit" class="btn-{} {class}" name="choice" value="{CHOICE_PREFIX}{a:02x}{b:02x}{c:02x}{d:02x}">{}</button>"#,
            decoy.to_ascii_lowercase(),
            super::super::web::escape_html(color_name(l, decoy)),
        );
    }
    rng.shuffle(&mut variables);

    Puzzle {
        answer: Answer::Choice(choices[target]),
        ttl_ms: TTL_MS,
        view: View {
            heading: l.trf(
                "Click the {color} button",
                &[("color", &color_name(l, colors[target].0))],
            ),
            style: format!(
                ":root{{{}}}.choices{{display:grid;grid-template-columns:1fr 1fr;gap:.75rem}}.choices button{{font-size:0;padding:0;background:none;overflow:hidden}}.choices button::after{{display:block;font-size:1rem;padding:1rem;color:#fff}}{rules}",
                variables.concat(),
            ),
            fields: format!(r#"<div class="choices">{buttons}</div>"#),
            script: None,
            policy: POLICY.clone(),
        },
    }
}

pub(super) fn is_correct(submitted: &str, expected: [u8; 4]) -> bool {
    submitted
        .strip_prefix(CHOICE_PREFIX)
        .and_then(decode_hex::<4>)
        == Some(expected)
}

#[cfg(test)]
mod tests {
    use super::super::tests::entropy;
    use super::*;

    #[derive(Debug)]
    struct Button {
        choice: String,
        dom_text: String,
        dom_class: String,
        shown_label: String,
    }

    /// Resolves each button through the one-time CSS, as a browser would.
    fn buttons(view: &View) -> Vec<Button> {
        view.fields
            .split("<button ")
            .skip(1)
            .map(|button| {
                let (attributes, rest) = button.split_once('>').expect("tag end");
                let dom_text = rest.split_once('<').expect("text end").0.to_string();
                let classes = attributes
                    .split_once(r#"class=""#)
                    .expect("class")
                    .1
                    .split_once('"')
                    .expect("class end")
                    .0;
                let (dom_class, one_time) = classes.split_once(' ').expect("two classes");
                let choice = attributes
                    .split_once(r#"value=""#)
                    .expect("value")
                    .1
                    .split_once('"')
                    .expect("value end")
                    .0
                    .to_string();

                let rule = format!(".{one_time}::after{{content:var(--");
                let variable = view
                    .style
                    .split_once(&rule)
                    .expect("label rule")
                    .1
                    .split_once(')')
                    .expect("variable end")
                    .0;
                let declaration = format!("--{variable}:\"");
                let shown_label = view
                    .style
                    .split_once(&declaration)
                    .expect("label variable")
                    .1
                    .split_once('"')
                    .expect("label end")
                    .0
                    .to_string();

                Button {
                    choice,
                    dom_text,
                    dom_class: dom_class.to_string(),
                    shown_label,
                }
            })
            .collect()
    }

    fn target_name(view: &View) -> &str {
        view.heading
            .strip_prefix("Click the ")
            .and_then(|rest| rest.strip_suffix(" button"))
            .expect("heading")
    }

    fn choice_bytes(puzzle: &Puzzle) -> [u8; 4] {
        match puzzle.answer {
            Answer::Choice(choice) => choice,
            other => panic!("not a choice: {other:?}"),
        }
    }

    #[test]
    fn the_button_the_visitor_sees_as_the_target_is_the_sealed_answer() {
        for _ in 0..300 {
            let puzzle = puzzle(&mut entropy(), crate::i18n::source());
            let target = target_name(&puzzle.view);
            let buttons = buttons(&puzzle.view);

            assert_eq!(buttons.len(), BUTTONS);
            let correct: Vec<&Button> = buttons
                .iter()
                .filter(|button| button.shown_label == target)
                .collect();
            assert_eq!(correct.len(), 1, "{buttons:?}");
            assert!(is_correct(&correct[0].choice, choice_bytes(&puzzle)));
        }
    }

    #[test]
    fn a_bot_reading_the_dom_always_picks_the_wrong_button() {
        for _ in 0..300 {
            let puzzle = puzzle(&mut entropy(), crate::i18n::source());
            let target = target_name(&puzzle.view);
            let expected = choice_bytes(&puzzle);
            let buttons = buttons(&puzzle.view);

            for button in &buttons {
                let by_text = button.dom_text == target;
                let by_class = button.dom_class == format!("btn-{}", target.to_ascii_lowercase());
                assert_eq!(by_text, by_class, "{button:?}");
                assert_ne!(button.dom_text, button.shown_label, "{button:?}");
                if by_text {
                    assert!(!is_correct(&button.choice, expected), "{button:?}");
                }
            }
        }
    }

    #[test]
    fn the_real_colours_are_not_in_the_markup() {
        let puzzle = puzzle(&mut entropy(), crate::i18n::source());

        assert!(!puzzle.view.fields.contains("style="));
        assert!(!puzzle.view.fields.contains('#'));
        assert!(!puzzle.view.fields.contains("--"));
    }

    #[test]
    fn choices_are_new_on_every_page() {
        let (first, second) = (
            puzzle(&mut entropy(), crate::i18n::source()),
            puzzle(&mut entropy(), crate::i18n::source()),
        );

        assert_ne!(choice_bytes(&first), choice_bytes(&second));
    }

    #[test]
    fn only_the_exact_choice_is_correct() {
        let expected = [0x8f, 0x91, 0xa0, 0x01];

        assert!(is_correct("tok_8f91a001", expected));
        for refused in [
            "tok_8f91a002",
            "8f91a001",
            "tok_",
            "",
            "tok_8F91A001",
            "tok_8f91a00100",
        ] {
            assert!(!is_correct(refused, expected), "{refused}");
        }
    }
}
