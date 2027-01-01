//! Goes from watching to asking the provider one step at a time, and back the same way.

use crate::config::{DefenseMode, EscalationConfig, Step};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

const HISTORY_KEPT: usize = 200;

/// Why a step changed, for the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    AttackStarted,
    /// The step before did not stop enough of it.
    StillGettingThrough,
    /// No filter on this node can help a full link.
    LinkSaturated,
    Calm,
    /// The operator changed the settings or removed the domain.
    SettingsChanged,
    #[serde(other)]
    Other,
}

/// `domain` is `None` for the node as a whole, which stands for its networks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub at: u64,
    #[serde(default)]
    pub domain: Option<String>,
    pub from: Step,
    pub to: Step,
    pub reason: Reason,
    /// Whether the step took effect, or was only noted.
    pub enforced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rung {
    #[serde(default)]
    pub domain: Option<String>,
    pub step: Step,
    pub since: u64,
    pub reason: Reason,
}

/// One second of one domain, or of the node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pressure {
    pub attacked: bool,
    /// More than the threshold still reaches the backend or the host.
    pub getting_through: bool,
    pub saturated: bool,
}

#[derive(Debug, Clone, Copy)]
struct Ladder {
    step: Step,
    since: u64,
    reason: Reason,
    /// Seconds in a row it kept getting through on this step.
    pressed: u32,
    calm: u32,
}

/// What survives a restart: an attack does not start over because the node did.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    pub steps: Vec<Rung>,
    pub history: VecDeque<Change>,
}

#[derive(Debug, Default)]
pub struct Escalation {
    ladders: BTreeMap<Option<String>, Ladder>,
    history: VecDeque<Change>,
}

impl Escalation {
    #[must_use]
    pub fn restore(saved: Saved) -> Self {
        Self {
            ladders: saved
                .steps
                .into_iter()
                .filter(|rung| rung.step > Step::Observe)
                .map(|rung| {
                    (
                        rung.domain,
                        Ladder {
                            step: rung.step,
                            since: rung.since,
                            reason: rung.reason,
                            pressed: 0,
                            calm: 0,
                        },
                    )
                })
                .collect(),
            history: saved.history,
        }
    }

    #[must_use]
    pub fn save(&self) -> Saved {
        Saved {
            steps: self.rungs(),
            history: self.history.clone(),
        }
    }

    /// Those above `observe`.
    #[must_use]
    pub fn rungs(&self) -> Vec<Rung> {
        self.ladders
            .iter()
            .map(|(domain, ladder)| Rung {
                domain: domain.clone(),
                step: ladder.step,
                since: ladder.since,
                reason: ladder.reason,
            })
            .collect()
    }

    /// Oldest first.
    #[must_use]
    pub const fn history(&self) -> &VecDeque<Change> {
        &self.history
    }

    #[must_use]
    pub fn step_of(&self, domain: Option<&str>) -> Step {
        self.ladders
            .get(&domain.map(str::to_owned))
            .map_or(Step::Observe, |ladder| ladder.step)
    }

    fn note(&mut self, change: Change) {
        if self.history.len() >= HISTORY_KEPT {
            self.history.pop_front();
        }
        self.history.push_back(change);
    }

    /// Call once a second with every configured domain and the node. Returns what changed.
    pub fn tick(
        &mut self,
        config: &EscalationConfig,
        pressures: &BTreeMap<Option<String>, Pressure>,
        now: u64,
    ) -> Vec<Change> {
        let enforced = config.mode == DefenseMode::Enforce;
        let mut changes = Vec::new();
        let gone: Vec<Option<String>> = self
            .ladders
            .keys()
            .filter(|scope| config.mode == DefenseMode::Off || !pressures.contains_key(*scope))
            .cloned()
            .collect();
        for scope in gone {
            if let Some(ladder) = self.ladders.remove(&scope) {
                changes.push(Change {
                    at: now,
                    domain: scope,
                    from: ladder.step,
                    to: Step::Observe,
                    reason: Reason::SettingsChanged,
                    enforced,
                });
            }
        }
        if config.mode != DefenseMode::Off {
            for (scope, pressure) in pressures {
                // The provider sees addresses, never domains.
                let top = if scope.is_some() {
                    config.max_step.min(Step::Ban)
                } else {
                    config.max_step
                };
                let held = self.ladders.get(scope).copied();
                if held.is_none() && !pressure.attacked && !pressure.saturated {
                    continue;
                }
                let mut ladder = held.unwrap_or(Ladder {
                    step: Step::Observe,
                    since: now,
                    reason: Reason::AttackStarted,
                    pressed: 0,
                    calm: 0,
                });
                let from = ladder.step;
                if let Some((to, reason)) = ladder.decide(*pressure, config, top) {
                    ladder = Ladder {
                        step: to,
                        since: now,
                        reason,
                        pressed: 0,
                        calm: 0,
                    };
                    changes.push(Change {
                        at: now,
                        domain: scope.clone(),
                        from,
                        to,
                        reason,
                        enforced,
                    });
                }
                if ladder.step == Step::Observe {
                    self.ladders.remove(scope);
                } else {
                    self.ladders.insert(scope.clone(), ladder);
                }
            }
        }
        for change in &changes {
            self.note(change.clone());
        }
        changes
    }
}

impl Ladder {
    fn decide(
        &mut self,
        pressure: Pressure,
        config: &EscalationConfig,
        top: Step,
    ) -> Option<(Step, Reason)> {
        if self.step > top {
            return Some((top, Reason::SettingsChanged));
        }
        if pressure.saturated && self.step < top {
            return Some((top, Reason::LinkSaturated));
        }
        let busy = pressure.attacked || pressure.saturated;
        if self.step == Step::Observe {
            let to = Step::Limit.min(top);
            return (busy && to > Step::Observe).then_some((to, Reason::AttackStarted));
        }
        if busy {
            self.calm = 0;
            if pressure.getting_through {
                self.pressed += 1;
            } else {
                // The step works, so there is no reason for a harder one.
                self.pressed = 0;
            }
            if self.pressed >= config.step_up_after_secs && self.step < top {
                return Some((self.step.next().min(top), Reason::StillGettingThrough));
            }
            return None;
        }
        self.pressed = 0;
        self.calm += 1;
        (self.calm >= config.step_down_after_secs).then(|| (self.step.previous(), Reason::Calm))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HIT: Pressure = Pressure {
        attacked: true,
        getting_through: true,
        saturated: false,
    };
    const HELD: Pressure = Pressure {
        attacked: true,
        getting_through: false,
        saturated: false,
    };
    const FULL: Pressure = Pressure {
        attacked: true,
        getting_through: true,
        saturated: true,
    };
    const CALM: Pressure = Pressure {
        attacked: false,
        getting_through: false,
        saturated: false,
    };

    struct Lab {
        escalation: Escalation,
        config: EscalationConfig,
        now: u64,
        scope: Option<String>,
    }

    impl Lab {
        fn new(scope: Option<&str>) -> Self {
            Self {
                escalation: Escalation::default(),
                config: EscalationConfig {
                    mode: DefenseMode::Enforce,
                    step_up_after_secs: 5,
                    step_down_after_secs: 10,
                    ..EscalationConfig::default()
                },
                now: 0,
                scope: scope.map(str::to_owned),
            }
        }

        fn run(&mut self, pressure: Pressure, seconds: u32) -> Step {
            for _ in 0..seconds {
                self.now += 1;
                let all = BTreeMap::from([(self.scope.clone(), pressure)]);
                self.escalation.tick(&self.config, &all, self.now);
            }
            self.escalation.step_of(self.scope.as_deref())
        }
    }

    #[test]
    fn it_climbs_while_the_attack_gets_through_and_comes_back_when_it_ends() {
        let mut lab = Lab::new(Some("shop.example"));
        assert_eq!(lab.run(CALM, 5), Step::Observe);
        assert_eq!(lab.run(HIT, 1), Step::Limit);
        assert_eq!(lab.run(HIT, 5), Step::Challenge);
        assert_eq!(lab.run(HELD, 100), Step::Challenge, "this step works");
        assert_eq!(lab.run(HIT, 4), Step::Challenge);
        assert_eq!(lab.run(HIT, 1), Step::Ban);
        assert_eq!(lab.run(HIT, 100), Step::Ban, "a provider knows no domains");
        assert_eq!(lab.run(CALM, 10), Step::Challenge);
        assert_eq!(lab.run(CALM, 9), Step::Challenge);
        assert_eq!(lab.run(CALM, 11), Step::Observe);
        let history = lab.escalation.history();
        assert_eq!(history.len(), 6);
        assert_eq!(history[0].reason, Reason::AttackStarted);
        assert_eq!(history[2].reason, Reason::StillGettingThrough);
        assert_eq!(history[5].reason, Reason::Calm);
    }

    #[test]
    fn a_full_link_goes_straight_to_the_provider() {
        let mut lab = Lab::new(None);
        assert_eq!(lab.run(FULL, 1), Step::Upstream);
        assert_eq!(lab.escalation.history()[0].reason, Reason::LinkSaturated);
        let mut lab = Lab::new(None);
        lab.config.max_step = Step::Challenge;
        assert_eq!(
            lab.run(FULL, 100),
            Step::Challenge,
            "no further than allowed"
        );
    }

    #[test]
    fn a_restart_resumes_and_a_removed_domain_lets_go() {
        let mut lab = Lab::new(Some("shop.example"));
        lab.run(HIT, 6);
        let saved = serde_json::to_vec(&lab.escalation.save()).expect("json");
        lab.escalation = Escalation::restore(serde_json::from_slice(&saved).expect("saved"));
        assert_eq!(lab.run(HELD, 1), Step::Challenge);

        lab.escalation.tick(&lab.config, &BTreeMap::new(), 99);
        assert!(lab.escalation.rungs().is_empty());
        lab.run(HIT, 1);
        lab.config.mode = DefenseMode::Off;
        assert_eq!(lab.run(HIT, 1), Step::Observe);
    }
}
