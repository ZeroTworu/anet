use super::*;

const INTERVAL: Duration = Duration::from_millis(400);
const LARGE: usize = 1200;

fn number(epoch: u64, sequence_number: u64) -> RecordNumber {
    RecordNumber {
        epoch,
        sequence_number,
    }
}

fn numbers(range: std::ops::Range<u64>) -> Vec<RecordNumber> {
    range.map(|sequence| number(2, sequence)).collect()
}

#[test]
fn nothing_is_sent_unless_it_is_asked_for() {
    let now = Instant::now();
    let mut acks = AckScheduler::default();
    acks.add(number(2, 0));
    assert_eq!(acks.poll_timeout(), None);
    assert_eq!(acks.take(now, LARGE), None);
}

#[test]
fn an_ack_is_sorted_and_has_each_number_once() {
    let now = Instant::now();
    let mut acks = AckScheduler::default();
    for received in [number(2, 1), number(0, 7), number(2, 0), number(2, 1)] {
        acks.add(received);
    }
    acks.send_now(now);
    assert_eq!(acks.poll_timeout(), Some(now));
    assert_eq!(
        acks.take(now, LARGE),
        Some(vec![number(0, 7), number(2, 0), number(2, 1)])
    );
    assert_eq!(acks.poll_timeout(), None);
    assert_eq!(acks.take(now, LARGE), None);
}

#[test]
fn part_of_a_flight_is_acknowledged_after_a_quarter_of_the_interval() {
    let now = Instant::now();
    let mut acks = AckScheduler::default();
    acks.add(number(2, 0));
    acks.send_later(now, INTERVAL);
    let due = now + INTERVAL / 4;
    // More records do not move it.
    acks.add(number(2, 1));
    acks.send_later(now + INTERVAL / 8, INTERVAL);
    assert_eq!(acks.poll_timeout(), Some(due));
    assert_eq!(acks.take(due - Duration::from_millis(1), LARGE), None);
    assert_eq!(acks.take(due, LARGE), Some(numbers(0..2)));

    // A gap does not wait for it.
    acks.send_later(now, INTERVAL);
    acks.send_now(now);
    assert_eq!(acks.take(now, LARGE), Some(numbers(0..2)));
}

#[test]
fn an_answer_makes_the_ack_unnecessary() {
    let now = Instant::now();
    let mut acks = AckScheduler::default();
    acks.add(number(2, 0));
    acks.send_later(now, INTERVAL);
    acks.clear();
    assert_eq!(acks.poll_timeout(), None);

    // The next flight is acknowledged alone.
    acks.add(number(2, 1));
    acks.send_now(now);
    assert_eq!(acks.take(now, LARGE), Some(numbers(1..2)));
}

#[test]
fn undecryptable_records_are_answered_once_per_interval() {
    let now = Instant::now();
    let mut acks = AckScheduler::default();
    acks.send_for_undecryptable(now, INTERVAL);
    assert_eq!(acks.take(now, LARGE), Some(vec![]));

    let later = now + INTERVAL - Duration::from_millis(1);
    acks.send_for_undecryptable(later, INTERVAL);
    assert_eq!(acks.take(later, LARGE), None);
    // Not even the next flight changes that.
    acks.clear();
    acks.send_for_undecryptable(later, INTERVAL);
    assert_eq!(acks.take(later, LARGE), None);

    acks.send_for_undecryptable(now + INTERVAL, INTERVAL);
    assert_eq!(acks.take(now + INTERVAL, LARGE), Some(vec![]));
}

#[test]
fn a_small_ack_prefers_what_was_not_acknowledged() {
    let now = Instant::now();
    let mut acks = AckScheduler::default();
    let mut take = |new: std::ops::Range<u64>, content_len| {
        for received in numbers(new) {
            acks.add(received);
        }
        acks.send_now(now);
        acks.take(now, content_len).unwrap()
    };
    let three = 2 + 3 * 16;
    assert_eq!(take(0..5, three), numbers(2..5));
    assert_eq!(take(5..5, three), [numbers(0..2), numbers(4..5)].concat());
    assert_eq!(take(5..6, three), numbers(3..6));
    // It never becomes empty.
    assert_eq!(take(6..7, 0), numbers(6..7));
}

#[test]
fn the_number_of_numbers_is_limited() {
    let now = Instant::now();
    let mut acks = AckScheduler::default();
    let max = MAX_NUMBERS as u64;
    for received in numbers(0..max) {
        acks.add(received);
    }
    acks.send_now(now);
    // Of these, 10 to 63 are acknowledged.
    let content_len = 2 + (MAX_NUMBERS - 10) * 16;
    assert_eq!(acks.take(now, content_len), Some(numbers(10..max)));

    for received in numbers(max..max + 5) {
        acks.add(received);
    }
    acks.send_now(now);
    assert_eq!(
        acks.take(now, usize::MAX),
        Some([numbers(0..10), numbers(15..max + 5)].concat())
    );
    // If none is acknowledged, the oldest goes.
    acks.clear();
    for received in numbers(0..max + 1) {
        acks.add(received);
    }
    acks.send_now(now);
    assert_eq!(acks.take(now, usize::MAX), Some(numbers(1..max + 1)));
}

#[test]
fn a_plaintext_ack_is_only_about_plaintext_records() {
    let of = |list: &[RecordNumber]| read_ack(0, &ack::encode(list), false);
    assert_eq!(of(&[]), Ok(Some(vec![])));
    assert_eq!(of(&[number(0, 3)]), Ok(Some(vec![number(0, 3)])));
    assert_eq!(of(&[number(0, 3), number(2, 0)]), Ok(None));
    for malformed in [&[][..], &[0], &[0, 1, 0], &[0, 16, 0]] {
        assert_eq!(read_ack(0, malformed, false), Ok(None));
    }
}

#[test]
fn a_wrong_encrypted_ack_is_an_error() {
    let content = ack::encode(&[number(0, 1), number(2, 1), number(3, 1)]);
    assert_eq!(
        read_ack(2, &content, false).unwrap_err().description,
        AlertDescription::IllegalParameter
    );
    assert_eq!(read_ack(3, &content, false).unwrap().unwrap().len(), 3);
    // After the handshake, the epochs of both directions are independent.
    assert_eq!(read_ack(2, &content, true).unwrap().unwrap().len(), 3);
    assert_eq!(
        read_ack(3, &content[1..], true).unwrap_err().description,
        AlertDescription::DecodeError
    );
}
