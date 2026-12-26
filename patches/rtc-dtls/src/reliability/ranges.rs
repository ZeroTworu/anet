//! Parts of a message.

#[cfg(test)]
mod ranges_test;

use std::ops::Range;

/// A set of positions, as sorted ranges that neither overlap nor touch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ranges(Vec<Range<usize>>);

impl Ranges {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn first(&self) -> Option<Range<usize>> {
        self.0.first().cloned()
    }

    pub(crate) fn insert(&mut self, mut new: Range<usize>) {
        if new.is_empty() {
            return;
        }
        self.0.retain(|old| {
            let is_apart = old.end < new.start || new.end < old.start;
            if !is_apart {
                new = new.start.min(old.start)..new.end.max(old.end);
            }
            is_apart
        });
        let index = self.0.partition_point(|old| old.start < new.start);
        self.0.insert(index, new);
    }

    pub(crate) fn remove(&mut self, gone: &Range<usize>) {
        if gone.is_empty() {
            return;
        }
        self.0 = std::mem::take(&mut self.0)
            .into_iter()
            .flat_map(|old| {
                [
                    old.start..old.end.min(gone.start),
                    old.start.max(gone.end)..old.end,
                ]
            })
            .filter(|range| !range.is_empty())
            .collect();
    }

    /// What is in both.
    pub(crate) fn intersection(&self, other: &Range<usize>) -> impl Iterator<Item = Range<usize>> {
        self.0
            .iter()
            .map(|range| range.start.max(other.start)..range.end.min(other.end))
            .filter(|range| !range.is_empty())
    }
}
