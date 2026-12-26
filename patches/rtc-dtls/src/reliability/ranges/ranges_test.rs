use super::*;

/// Compares with a plain list of booleans, for all ranges in a small space.
#[test]
fn ranges_act_like_a_set() {
    const SIZE: usize = 7;
    let all: Vec<Range<usize>> = (0..=SIZE)
        .flat_map(|start| (start..=SIZE).map(move |end| start..end))
        .collect();
    let set = |ranges: &Ranges| -> Vec<bool> {
        (0..SIZE)
            .map(|at| ranges.0.iter().any(|range| range.contains(&at)))
            .collect()
    };
    for first in &all {
        for second in &all {
            let mut ranges = Ranges::default();
            ranges.insert(first.clone());
            ranges.insert(second.clone());
            for third in &all {
                let has = |at: usize| first.contains(&at) || second.contains(&at);
                let mut removed = ranges.clone();
                removed.remove(third);
                let expected: Vec<bool> = (0..SIZE)
                    .map(|at| has(at) && !third.contains(&at))
                    .collect();
                assert_eq!(set(&removed), expected);

                let common = Ranges(ranges.intersection(third).collect());
                let expected: Vec<bool> =
                    (0..SIZE).map(|at| has(at) && third.contains(&at)).collect();
                assert_eq!(set(&common), expected);

                for result in [&ranges, &removed] {
                    assert!(result.0.windows(2).all(|pair| pair[0].end < pair[1].start));
                    assert!(result.0.iter().all(|range| !range.is_empty()));
                }
            }
        }
    }
}
