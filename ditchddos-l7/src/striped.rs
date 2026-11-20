//! Counters split across cache lines by thread, so that cores counting the same event do not take
//! turns owning one line. Readers add the stripes up.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const MAX_STRIPES: usize = 16;

fn stripe_count() -> usize {
    std::thread::available_parallelism()
        .map_or(8, std::num::NonZero::get)
        .next_power_of_two()
        .min(MAX_STRIPES)
}

#[inline]
fn thread_stripe() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static STRIPE: usize = NEXT.fetch_add(1, Ordering::Relaxed);
    }
    STRIPE.with(|stripe| *stripe)
}

#[repr(align(128))]
struct Line<const N: usize>([AtomicU64; N]);

pub(crate) struct Striped<const N: usize> {
    lines: Box<[Line<N>]>,
}

impl<const N: usize> Default for Striped<N> {
    fn default() -> Self {
        Self {
            lines: (0..stripe_count())
                .map(|_| Line(std::array::from_fn(|_| AtomicU64::new(0))))
                .collect(),
        }
    }
}

impl<const N: usize> std::fmt::Debug for Striped<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries((0..N).map(|field| self.get(field)))
            .finish()
    }
}

impl<const N: usize> Striped<N> {
    #[inline]
    fn line(&self) -> &Line<N> {
        &self.lines[thread_stripe() & (self.lines.len() - 1)]
    }

    #[inline]
    pub(crate) fn add(&self, field: usize, value: u64) {
        self.line().0[field].fetch_add(value, Ordering::Relaxed);
    }

    /// The previous value of this thread's stripe only.
    #[inline]
    pub(crate) fn add_local(&self, field: usize, value: u64) -> u64 {
        self.line().0[field].fetch_add(value, Ordering::Relaxed)
    }

    pub(crate) fn get(&self, field: usize) -> u64 {
        self.lines.iter().fold(0, |sum, line| {
            sum.wrapping_add(line.0[field].load(Ordering::Relaxed))
        })
    }

    /// Reads and zeroes the field; a concurrent add lands either in this read or the next.
    pub(crate) fn take(&self, field: usize) -> u64 {
        self.lines.iter().fold(0, |sum, line| {
            sum.wrapping_add(line.0[field].swap(0, Ordering::Relaxed))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn adds_from_every_thread_are_summed_and_taken_once() {
        let counters = Arc::new(Striped::<2>::default());
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let counters = Arc::clone(&counters);
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        counters.add(0, 1);
                        counters.add(1, 3);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("thread");
        }
        assert_eq!(counters.get(0), 8000);
        assert_eq!(counters.take(1), 24_000);
        assert_eq!(counters.get(1), 0);
    }
}
