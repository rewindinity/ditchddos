use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hitter {
    pub key: String,
    pub count: u64,
}

/// Space-Saving: a new key takes over the smallest counter once all slots are taken, so memory
/// stays at `capacity` keys however many distinct values a flood sends, and every key whose true
/// count is above `total / capacity` is kept.
#[derive(Debug, Clone)]
pub(crate) struct TopK {
    capacity: usize,
    counts: HashMap<String, u64>,
}

impl TopK {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            counts: HashMap::with_capacity(capacity.max(1)),
        }
    }

    pub(crate) fn add(&mut self, key: &str, weight: u64) {
        if let Some(count) = self.counts.get_mut(key) {
            *count = count.saturating_add(weight);
            return;
        }
        if self.counts.len() < self.capacity {
            self.counts.insert(key.to_owned(), weight);
            return;
        }
        let Some((smallest, floor)) = self
            .counts
            .iter()
            .min_by_key(|(_, count)| **count)
            .map(|(key, count)| (key.clone(), *count))
        else {
            return;
        };
        self.counts.remove(&smallest);
        self.counts
            .insert(key.to_owned(), floor.saturating_add(weight));
    }

    pub(crate) fn top(&self, limit: usize) -> Vec<Hitter> {
        let mut entries: Vec<Hitter> = self
            .counts
            .iter()
            .map(|(key, count)| Hitter {
                key: key.clone(),
                count: *count,
            })
            .collect();
        entries.sort_by(|left, right| {
            right
                .count
                .cmp(&left.count)
                .then_with(|| left.key.cmp(&right.key))
        });
        entries.truncate(limit);
        entries
    }

    pub(crate) fn clear(&mut self) {
        self.counts.clear();
    }
}

/// Sums lists from several nodes, which may each have kept different keys.
pub(crate) fn merge(lists: &[&[Hitter]], limit: usize) -> Vec<Hitter> {
    let mut sums: HashMap<&str, u64> = HashMap::new();
    for list in lists {
        for hitter in *list {
            let sum = sums.entry(hitter.key.as_str()).or_default();
            *sum = sum.saturating_add(hitter.count);
        }
    }
    let mut merged: Vec<Hitter> = sums
        .into_iter()
        .map(|(key, count)| Hitter {
            key: key.to_owned(),
            count,
        })
        .collect();
    merged.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.key.cmp(&right.key))
    });
    merged.truncate(limit);
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heavy_keys_survive_a_flood_of_distinct_ones() {
        let mut top = TopK::new(8);
        for round in 0..10_000u32 {
            top.add("203.0.113.7", 1);
            if round % 2 == 0 {
                top.add("198.51.100.1", 1);
            }
            top.add(&format!("random-{round}"), 1);
        }

        let listed = top.top(2);
        assert_eq!(listed[0].key, "203.0.113.7");
        assert_eq!(listed[1].key, "198.51.100.1");
        assert!(top.counts.len() <= 8);
    }

    #[test]
    fn counts_are_exact_while_there_is_room() {
        let mut top = TopK::new(4);
        top.add("a", 3);
        top.add("b", 1);
        top.add("a", 2);

        assert_eq!(
            top.top(5),
            [
                Hitter {
                    key: "a".to_string(),
                    count: 5
                },
                Hitter {
                    key: "b".to_string(),
                    count: 1
                },
            ]
        );
    }

    #[test]
    fn lists_from_several_nodes_are_summed() {
        let first = [
            Hitter {
                key: "PL".to_string(),
                count: 10,
            },
            Hitter {
                key: "DE".to_string(),
                count: 4,
            },
        ];
        let second = [Hitter {
            key: "DE".to_string(),
            count: 9,
        }];

        let merged = merge(&[&first, &second], 1);

        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].key, "DE");
        assert_eq!(merged[0].count, 13);
    }
}
