use super::super::clearance::parse_digits;
use super::super::web::noscript;
use super::session::Answer;
use super::{Entropy, Puzzle, View, script_policy};
use crate::i18n::Locale;
use http::header::HeaderValue;
use std::sync::LazyLock;

const TIME_LIMIT_MS: i64 = 15_000;
/// Covers the page load and the submission, which happen outside the 15 seconds on the clock.
const TOKEN_GRACE_MS: u64 = 5_000;
const MIN_BALLOONS: usize = 4;
const MAX_BALLOONS: usize = 6;

const WIDTH: i64 = 480;
const HEIGHT: i64 = 320;
const RADIUS: i64 = 26;
const REACH: i64 = 32;

const PATH_SCRIPT: &str = include_str!("balloons_path.js");
const PAGE_SCRIPT: &str = include_str!("balloons_page.js");

static SCRIPT: LazyLock<String> = LazyLock::new(|| [PATH_SCRIPT, PAGE_SCRIPT].concat());
static POLICY: LazyLock<HeaderValue> = LazyLock::new(|| script_policy(Some(&SCRIPT), None));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Balloon {
    x: i64,
    y: i64,
    vx: i64,
    vy: i64,
}

/// Must stay in step with `balloons_path.js`.
fn paths(seed: u32, count: usize) -> Vec<Balloon> {
    let mut state = seed;
    let mut draw = |range: i64| {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        i64::from(state >> 16) % range
    };

    (0..count)
        .map(|_| {
            let x = RADIUS + draw(WIDTH - 2 * RADIUS + 1);
            let y = RADIUS + draw(HEIGHT - 2 * RADIUS + 1);
            let mut speed = || {
                let pixels_per_second = 50 + draw(61);
                if draw(2) == 0 {
                    pixels_per_second
                } else {
                    -pixels_per_second
                }
            };
            let (vx, vy) = (speed(), speed());
            Balloon { x, y, vx, vy }
        })
        .collect()
}

const fn axis(start: i64, speed: i64, size: i64, ms: i64) -> i64 {
    let span = (size - 2 * RADIUS) * 1000;
    let period = 2 * span;
    let offset = (start - RADIUS) * 1000 + speed * ms;
    let phase = offset.rem_euclid(period);
    RADIUS * 1000 + if phase <= span { phase } else { period - phase }
}

impl Balloon {
    const fn touched(&self, x: i64, y: i64, ms: i64) -> bool {
        let dx = x * 1000 - axis(self.x, self.vx, WIDTH, ms);
        let dy = y * 1000 - axis(self.y, self.vy, HEIGHT, ms);
        dx * dx + dy * dy <= (REACH * 1000) * (REACH * 1000)
    }
}

pub(super) fn puzzle(rng: &mut Entropy, l: &Locale) -> Puzzle {
    let seed = u32::from_be_bytes(rng.bytes());
    let count = MIN_BALLOONS + rng.below(MAX_BALLOONS - MIN_BALLOONS + 1);

    Puzzle {
        answer: Answer::Balloons {
            seed,
            count: count as u8,
        },
        ttl_ms: TIME_LIMIT_MS.unsigned_abs() + TOKEN_GRACE_MS,
        view: View {
            heading: l.tr("Pop every balloon in 15 seconds").to_owned(),
            style: "canvas{width:100%;max-width:480px;background:#0b0e14;border-radius:8px;touch-action:none;cursor:pointer}".to_string(),
            fields: format!(
                r#"<input type="hidden" name="hits"><canvas id="balloons" width="{WIDTH}" height="{HEIGHT}" data-seed="{seed}" data-count="{count}"></canvas>{noscript}"#,
                noscript = noscript(l),
            ),
            script: Some(&SCRIPT),
            policy: POLICY.clone(),
        },
    }
}

/// Bounding the coordinates also keeps the replay's arithmetic from overflowing.
fn parse_hit(hit: &str) -> Option<(i64, i64, i64)> {
    let mut fields = hit.split('.');
    let (x, y, ms) = (fields.next()?, fields.next()?, fields.next()?);
    if fields.next().is_some() {
        return None;
    }

    let (x, y, ms) = (parse_digits(x)?, parse_digits(y)?, parse_digits(ms)?);
    (x <= WIDTH && y <= HEIGHT).then_some((x, y, ms))
}

/// Replays every click against the seeded paths. The elapsed check is what stops a solver from
/// computing the paths and claiming clicks later than the time that really passed.
pub(super) fn is_solved(hits: &str, seed: u32, count: u8, elapsed_ms: u64) -> bool {
    let count = usize::from(count);
    if !(MIN_BALLOONS..=MAX_BALLOONS).contains(&count) {
        return false;
    }

    let balloons = paths(seed, count);
    let mut popped = [false; MAX_BALLOONS];
    let mut hit_count = 0;
    let mut last_ms = 0;

    for hit in hits.split('_') {
        let Some((x, y, ms)) = parse_hit(hit) else {
            return false;
        };
        hit_count += 1;
        let in_time = ms >= last_ms && ms < TIME_LIMIT_MS && ms.unsigned_abs() <= elapsed_ms;
        if hit_count > count || !in_time {
            return false;
        }
        last_ms = ms;

        let unpopped =
            (0..count).find(|&index| !popped[index] && balloons[index].touched(x, y, ms));
        let Some(index) = unpopped else {
            return false;
        };
        popped[index] = true;
    }

    hit_count == count
}

#[cfg(test)]
mod tests {
    use super::super::tests::entropy;
    use super::*;
    use std::process::Command;

    const SEED: u32 = 0xdead_beef;
    const COUNT: u8 = 5;

    fn position(balloon: &Balloon, ms: i64) -> (i64, i64) {
        let x = axis(balloon.x, balloon.vx, WIDTH, ms);
        let y = axis(balloon.y, balloon.vy, HEIGHT, ms);
        (x.div_euclid(1000), y.div_euclid(1000))
    }

    fn hits_at(times: &[i64]) -> Vec<String> {
        paths(SEED, usize::from(COUNT))
            .iter()
            .zip(times)
            .map(|(balloon, ms)| {
                let (x, y) = position(balloon, *ms);
                format!("{x}.{y}.{ms}")
            })
            .collect()
    }

    fn solved(hits: &[String], elapsed_ms: u64) -> bool {
        is_solved(&hits.join("_"), SEED, COUNT, elapsed_ms)
    }

    const TIMES: [i64; 5] = [800, 1600, 2400, 3200, 4000];

    #[test]
    fn a_click_on_each_balloon_at_its_position_solves_it() {
        assert!(solved(&hits_at(&TIMES), 5_000));
    }

    #[test]
    fn a_click_just_inside_the_reach_counts_and_just_outside_does_not() {
        for ms in [0, 1_000, 7_777, 14_999] {
            let balloon = Balloon {
                x: 240,
                y: 160,
                vx: 0,
                vy: 0,
            };
            assert!(balloon.touched(240 + REACH, 160, ms));
            assert!(!balloon.touched(240 + REACH + 1, 160, ms));
        }
    }

    #[test]
    fn a_click_where_a_balloon_was_earlier_misses_it() {
        let mut hits = hits_at(&TIMES);
        let (x, y) = position(&paths(SEED, 5)[0], 800);
        hits[0] = format!("{x}.{y}.2800");

        assert!(!is_solved(&hits.join("_"), SEED, COUNT, 5_000));
    }

    #[test]
    fn every_balloon_must_be_popped() {
        let mut hits = hits_at(&TIMES);
        hits.pop();

        assert!(!solved(&hits, 5_000));
    }

    #[test]
    fn one_balloon_cannot_be_popped_twice() {
        let mut hits = hits_at(&TIMES);
        hits[1] = hits[0].clone();

        assert!(!solved(&hits, 5_000));
    }

    #[test]
    fn extra_clicks_are_refused() {
        let mut hits = hits_at(&TIMES);
        hits.push(hits[4].clone());

        assert!(!solved(&hits, 5_000));
    }

    #[test]
    fn clicks_must_be_in_time_order() {
        let mut hits = hits_at(&[1600, 800, 2400, 3200, 4000]);
        assert!(!solved(&hits, 5_000));

        hits = hits_at(&TIMES);
        hits.swap(3, 4);
        assert!(!solved(&hits, 5_000));
    }

    #[test]
    fn a_solver_cannot_claim_clicks_later_than_the_time_that_really_passed() {
        let hits = hits_at(&TIMES);

        assert!(solved(&hits, 4_000));
        assert!(!solved(&hits, 3_999));
    }

    #[test]
    fn the_whole_task_must_finish_inside_the_time_limit() {
        let on_time = hits_at(&[800, 1600, 2400, 3200, 14_999]);
        let late = hits_at(&[800, 1600, 2400, 3200, 15_000]);

        assert!(solved(&on_time, 19_000));
        assert!(!solved(&late, 19_000));
    }

    #[test]
    fn malformed_clicks_are_refused() {
        let valid = hits_at(&TIMES);
        for bad in [
            "", "1.2", "1.2.3.4", "a.b.c", "-1.2.3", "1.2.-3", "+1.2.3", "..", "_",
        ] {
            let mut hits = valid.clone();
            hits[2] = bad.to_string();

            assert!(!solved(&hits, 5_000), "{bad:?}");
        }
        assert!(!is_solved("", SEED, COUNT, 5_000));
    }

    #[test]
    fn huge_coordinates_cannot_overflow_the_replay() {
        let (x, y) = position(&paths(SEED, 5)[0], 100);
        for hit in [
            format!("{0}.{0}.100", i64::MAX),
            format!("{}.{y}.100", i64::MAX / 1000),
            format!("{x}.{}.100", i64::MAX / 1000),
            format!("{}.{y}.100", WIDTH + 1),
            format!("{x}.{}.100", HEIGHT + 1),
            format!("{x}.{y}.{}", i64::MAX),
            "9".repeat(40),
        ] {
            assert!(parse_hit("1.2.3").is_some());
            assert!(!is_solved(&hit, SEED, COUNT, u64::MAX), "{hit}");
        }
    }

    #[test]
    fn a_count_outside_the_plan_is_refused() {
        let hits = hits_at(&TIMES).join("_");

        assert!(!is_solved(&hits, SEED, 3, 5_000));
        assert!(!is_solved(&hits, SEED, 7, 5_000));
    }

    #[test]
    fn a_page_shows_between_four_and_six_balloons() {
        let mut seen = [false; MAX_BALLOONS + 1];
        for _ in 0..100 {
            match puzzle(&mut entropy(), crate::i18n::source()).answer {
                Answer::Balloons { count, .. } => seen[usize::from(count)] = true,
                other => panic!("not balloons: {other:?}"),
            }
        }

        assert_eq!(seen, [false, false, false, false, true, true, true]);
    }

    #[test]
    fn balloons_stay_on_the_canvas_for_the_whole_time_limit() {
        for seed in [0, 1, 7, SEED, u32::MAX] {
            for balloon in paths(seed, MAX_BALLOONS) {
                for ms in (0..TIME_LIMIT_MS).step_by(37) {
                    let (x, y) = position(&balloon, ms);
                    assert!((RADIUS..=WIDTH - RADIUS).contains(&x), "{x}");
                    assert!((RADIUS..=HEIGHT - RADIUS).contains(&y), "{y}");
                }
            }
        }
    }

    #[test]
    fn the_browser_script_follows_exactly_the_same_paths() {
        const HARNESS: &str = r"
            const vm = require('node:vm');
            const scope = {};
            vm.createContext(scope);
            vm.runInContext(process.env.PATH_SCRIPT + `
                this.result = JSON.parse(SEEDS).map((seed) => balloonPaths(seed, 6).map((b) =>
                    ({ ...b, at: JSON.parse(TIMES).map((ms) => [
                        balloonAxis(b.x, b.vx, BALLOON_WIDTH, ms),
                        balloonAxis(b.y, b.vy, BALLOON_HEIGHT, ms),
                        balloonTouched(b, 240, 160, ms),
                    ]) })));
            `.replace('SEEDS', JSON.stringify(process.env.SEEDS))
             .replace(/TIMES/g, JSON.stringify(process.env.TIMES)), scope);
            console.log(JSON.stringify(scope.result));
        ";

        let seeds: Vec<u32> = [0, 1, 7, 0x7fff_ffff, 0x8000_0000, SEED, u32::MAX]
            .into_iter()
            .chain((0..200).map(|i| 2_654_435_761_u32.wrapping_mul(i)))
            .collect();
        let times: Vec<i64> = (0..TIME_LIMIT_MS).step_by(211).collect();

        let output = Command::new("node")
            .args(["-e", HARNESS])
            .env("PATH_SCRIPT", PATH_SCRIPT)
            .env("SEEDS", serde_json::to_string(&seeds).expect("json"))
            .env("TIMES", serde_json::to_string(&times).expect("json"))
            .output();
        let output = match output {
            Ok(output) => output,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("skipped: node is not installed, so the path script was not exercised");
                return;
            }
            Err(err) => panic!("failed to start node: {err}"),
        };
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );

        let browser: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("json output");
        for (seed_index, seed) in seeds.iter().enumerate() {
            for (index, balloon) in paths(*seed, MAX_BALLOONS).iter().enumerate() {
                let seen = &browser[seed_index][index];
                assert_eq!(seen["x"], balloon.x, "seed {seed}");
                assert_eq!(seen["y"], balloon.y, "seed {seed}");
                assert_eq!(seen["vx"], balloon.vx, "seed {seed}");
                assert_eq!(seen["vy"], balloon.vy, "seed {seed}");

                for (time_index, ms) in times.iter().enumerate() {
                    let at = &seen["at"][time_index];
                    assert_eq!(
                        at[0],
                        axis(balloon.x, balloon.vx, WIDTH, *ms),
                        "seed {seed}"
                    );
                    assert_eq!(
                        at[1],
                        axis(balloon.y, balloon.vy, HEIGHT, *ms),
                        "seed {seed}"
                    );
                    assert_eq!(at[2], balloon.touched(240, 160, *ms), "seed {seed}");
                }
            }
        }
    }
}
