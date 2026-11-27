use super::super::web::html;
use super::session::Answer;
use super::{Entropy, Puzzle, View, script_policy};
use crate::i18n::Locale;
use http::header::HeaderValue;
use std::fmt::Write as _;
use std::sync::LazyLock;

const TTL_MS: u64 = 60_000;
const MAX_OPERAND: i16 = 40;
const DECOYS: usize = 5;
const DECOY_CHARS: &[u8] = b"0123456789+-";

static POLICY: LazyLock<HeaderValue> = LazyLock::new(|| script_policy(None, None));

/// Splits the equation into shuffled characters that only one-time CSS puts back in order, among
/// decoys that it hides, so the source alone does not read as an equation.
fn split_equation(equation: &str, rng: &mut Entropy) -> (String, String) {
    let shown: String = equation.chars().filter(|ch| *ch != ' ').collect();
    let mut spans = Vec::with_capacity(shown.len() + DECOYS);
    let mut style = String::new();

    for (order, ch) in shown.chars().enumerate() {
        let class = rng.class_name();
        let _ = write!(style, ".{class}{{order:{order}}}");
        spans.push((ch, format!(r#"<i class="{class}">{ch}</i>"#)));
    }
    for _ in 0..DECOYS {
        let class = rng.class_name();
        let ch = char::from(DECOY_CHARS[rng.below(DECOY_CHARS.len())]);
        let _ = write!(style, ".{class}{{display:none}}");
        spans.push((ch, format!(r#"<i class="{class}">{ch}</i>"#)));
    }

    // A shuffle that leaves the equation's characters in a row would let the source alone be read.
    for _ in 0..16 {
        rng.shuffle(&mut spans);
        let source: String = spans.iter().map(|(ch, _)| *ch).collect();
        if !source.contains(&shown) {
            break;
        }
    }
    (spans.into_iter().map(|(_, span)| span).collect(), style)
}

pub(super) fn puzzle(rng: &mut Entropy, l: &Locale) -> Puzzle {
    let mut operand = || 1 + rng.below(MAX_OPERAND as usize) as i16;
    let (a, b) = (operand(), operand());
    let (operator, result) = if rng.below(2) == 0 {
        ('+', a + b)
    } else {
        ('-', a - b)
    };
    let answer = Answer::Number(result as i8);
    let (spans, split_style) = split_equation(&format!("{a} {operator} {b} ="), rng);

    Puzzle {
        answer,
        ttl_ms: TTL_MS,
        view: View {
            heading: l.tr("Solve to continue").to_owned(),
            style: format!(
                ".equation{{display:flex;justify-content:center;gap:.2em;font-size:2rem;margin:0 0 1.5rem}}.equation i{{font-style:normal}}{split_style}"
            ),
            fields: format!(
                r#"<div class="equation">{spans}</div><div class="row"><input type="text" name="answer" inputmode="text" autocomplete="off" required autofocus pattern="-?[0-9]{{1,3}}"><button type="submit">{verify}</button></div>"#,
                verify = html(l, "Verify"),
            ),
            script: None,
            policy: POLICY.clone(),
        },
    }
}

pub(super) fn is_correct(submitted: &str, expected: i8) -> bool {
    submitted.trim().parse::<i16>() == Ok(i16::from(expected))
}

#[cfg(test)]
mod tests {
    use super::super::tests::entropy;
    use super::*;

    /// Lays the page out as a browser would: spans in CSS `order`, hidden ones left out.
    fn rendered_equation(view: &View) -> String {
        let mut shown: Vec<(usize, char)> = Vec::new();
        for span in view.fields.split(r#"<i class=""#).skip(1) {
            let (class, rest) = span.split_once(r#"">"#).expect("class");
            let ch = rest.chars().next().expect("character");
            let marker = format!(".{class}{{order:");
            if let Some((_, order)) = view.style.split_once(&marker) {
                let order = order.split_once('}').expect("rule end").0;
                shown.push((order.parse().expect("order"), ch));
            } else {
                assert!(view.style.contains(&format!(".{class}{{display:none}}")));
            }
        }
        shown.sort_unstable();
        shown.into_iter().map(|(_, ch)| ch).collect()
    }

    fn solve(equation: &str) -> (i32, i32, i32) {
        let equation = equation.strip_suffix('=').expect("ends with =");
        let index = equation.rfind(['+', '-']).expect("operator");
        let (a, b) = equation.split_at(index);
        let a: i32 = a.parse().expect("first operand");
        let b: i32 = b[1..].parse().expect("second operand");
        let result = if equation.as_bytes()[index] == b'+' {
            a + b
        } else {
            a - b
        };
        (a, b, result)
    }

    #[test]
    fn what_the_visitor_sees_always_matches_the_sealed_answer() {
        for _ in 0..500 {
            let puzzle = puzzle(&mut entropy(), crate::i18n::source());
            let Answer::Number(expected) = puzzle.answer else {
                panic!("not a number: {:?}", puzzle.answer);
            };

            let (a, b, result) = solve(&rendered_equation(&puzzle.view));

            assert!((1..=40).contains(&a), "{a}");
            assert!((1..=40).contains(&b), "{b}");
            assert_eq!(result, i32::from(expected));
        }
    }

    #[test]
    fn negative_results_occur_and_both_operators_are_used() {
        let results: Vec<i8> = (0..300)
            .map(
                |_| match puzzle(&mut entropy(), crate::i18n::source()).answer {
                    Answer::Number(number) => number,
                    other => panic!("not a number: {other:?}"),
                },
            )
            .collect();

        assert!(results.iter().any(|result| *result < 0));
        assert!(results.iter().any(|result| *result > 40));
    }

    #[test]
    fn the_extremes_fit_the_sealed_type() {
        assert_eq!((1 - 40) as i8, -39);
        assert_eq!((40 + 40) as i8, 80);
    }

    #[test]
    fn the_source_order_does_not_spell_the_equation() {
        let unchanged = (0..50)
            .filter(|_| {
                let puzzle = puzzle(&mut entropy(), crate::i18n::source());
                let source: String = puzzle
                    .view
                    .fields
                    .split(r#"<i class=""#)
                    .skip(1)
                    .filter_map(|span| span.split_once(r#"">"#)?.1.chars().next())
                    .collect();
                source.contains(&rendered_equation(&puzzle.view))
            })
            .count();

        assert_eq!(unchanged, 0);
    }

    #[test]
    fn answers_are_compared_as_numbers() {
        for accepted in ["-7", " -7 ", "-007"] {
            assert!(is_correct(accepted, -7), "{accepted:?}");
        }
        for refused in ["7", "", "-", "abc", "-7.0", "--7", "99999999"] {
            assert!(!is_correct(refused, -7), "{refused:?}");
        }
    }

    #[test]
    fn the_answer_is_nowhere_in_the_form_fields_as_a_value() {
        let puzzle = puzzle(&mut entropy(), crate::i18n::source());

        assert!(!puzzle.view.fields.contains("value="));
    }
}
