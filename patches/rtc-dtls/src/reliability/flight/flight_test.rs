use super::*;
use crate::fragment_buffer::FragmentBuffer;

const INTERVAL: Duration = Duration::from_millis(400);
const SHORT: Duration = Duration::from_millis(100);

/// Keeps the content of the records, by datagram.
struct Sink {
    mtu: usize,
    next: u64,
    datagrams: Vec<Vec<(RecordNumber, Vec<u8>)>>,
}

impl Sink {
    fn size(&self) -> usize {
        self.datagrams.last().map_or(0, |records| {
            records.iter().map(|(_, data)| data.len()).sum()
        })
    }
}

impl RecordSink for Sink {
    fn room(&self, _epoch: u64) -> usize {
        self.mtu.saturating_sub(self.size())
    }

    fn next_datagram(&mut self) {
        if self.size() > 0 {
            self.datagrams.push(vec![]);
        }
    }

    fn write(&mut self, epoch: u64, content: &[u8]) -> Result<RecordNumber> {
        let number = RecordNumber {
            epoch,
            sequence_number: self.next,
        };
        self.next += 1;
        if self.size() + content.len() > self.mtu {
            self.next_datagram();
        }
        if self.datagrams.is_empty() {
            self.datagrams.push(vec![]);
        }
        let records = self.datagrams.last_mut().unwrap();
        records.push((number, content.to_vec()));
        Ok(number)
    }
}

type Sent = Vec<(RecordNumber, Vec<u8>)>;

struct Test {
    flight: ReliableFlight,
    now: Instant,
    mtu: usize,
    next: u64,
}

impl Test {
    /// A flight of messages with bodies of these lengths.
    fn new(lengths: &[usize], mtu: usize) -> Self {
        let mut flight = ReliableFlight::new(INTERVAL, Some(3));
        for (sequence, length) in lengths.iter().enumerate() {
            let body = (0..*length).map(|at| at as u8).collect();
            flight
                .push(2, sequence as u16, HandshakeType::Certificate, body)
                .unwrap();
        }
        Self {
            flight,
            now: Instant::now(),
            mtu,
            next: 0,
        }
    }

    fn transmit(&mut self) -> Sent {
        let mut sink = Sink {
            mtu: self.mtu,
            next: self.next,
            datagrams: vec![],
        };
        self.flight.transmit(self.now, &mut sink).unwrap();
        self.next = sink.next;
        sink.datagrams.concat()
    }

    /// Waits for the next deadline and gives how long that took.
    fn wait(&mut self) -> Duration {
        let deadline = self.flight.poll_timeout().unwrap();
        let waited = deadline.saturating_duration_since(self.now);
        self.now = deadline;
        self.flight.handle_timeout(self.now).unwrap();
        waited
    }

    fn ack(&mut self, records: &[&(RecordNumber, Vec<u8>)]) {
        let numbers: Vec<RecordNumber> = records.iter().map(|(number, _)| *number).collect();
        self.flight.handle_ack(self.now, &numbers);
    }
}

fn contents(sent: &[(RecordNumber, Vec<u8>)]) -> Vec<&[u8]> {
    sent.iter().map(|(_, content)| content.as_slice()).collect()
}

/// The bodies that a receiver gets.
fn reassemble<'a>(sent: impl IntoIterator<Item = &'a (RecordNumber, Vec<u8>)>) -> Vec<Vec<u8>> {
    let mut buffer = FragmentBuffer::with_window();
    for (number, content) in sent {
        assert!(
            buffer
                .push_content(number.epoch, content)
                .unwrap()
                .is_complete
        );
    }
    std::iter::from_fn(|| buffer.pop_message().map(|message| message.body)).collect()
}

#[test]
fn a_flight_is_split_to_fit_the_datagrams() {
    for mtu in [13, 44, 45, 100, 1000] {
        let lengths = [0, 1, 90, 200];
        let mut test = Test::new(&lengths, mtu);
        let mut sent = vec![];
        loop {
            let part = test.transmit();
            assert!(part.len() <= MAX_RECORDS_PER_TRANSMISSION);
            sent.extend(part);
            if !test.flight.has_queued() {
                break;
            }
            assert_eq!(test.wait(), SHORT);
        }
        let bodies = reassemble(&sent);
        assert_eq!(bodies.iter().map(Vec::len).collect::<Vec<_>>(), lengths);
        assert_eq!(bodies[3], (0..200).collect::<Vec<u8>>());
        let largest = sent.iter().map(|(_, content)| content.len()).max().unwrap();
        assert!(largest <= mtu.max(HANDSHAKE_HEADER_LENGTH + MIN_FRAGMENT_LENGTH));
    }
}

#[test]
fn a_short_flight_goes_into_one_datagram() {
    let mut test = Test::new(&[10, 20, 30], 1000);
    let mut sink = Sink {
        mtu: 1000,
        next: 0,
        datagrams: vec![],
    };
    test.flight.transmit(test.now, &mut sink).unwrap();
    assert_eq!(sink.datagrams.len(), 1);
    assert_eq!(sink.datagrams[0].len(), 3);
    // Nothing more until something happens.
    assert!(test.transmit().is_empty());
}

#[test]
fn everything_is_sent_again_with_new_numbers_after_the_interval() {
    let mut test = Test::new(&[10, 20], 1000);
    let first = test.transmit();
    assert_eq!(test.wait(), INTERVAL);
    let second = test.transmit();
    assert_eq!(contents(&first), contents(&second));
    assert_eq!(second[0].0.sequence_number, 2);
    assert_eq!(second[0].0.epoch, 2);
    assert!(test.flight.was_retransmitted());
    assert_eq!(test.wait(), 2 * INTERVAL);
    test.transmit();
    assert_eq!(test.wait(), 4 * INTERVAL);
    test.transmit();

    // That was the last attempt.
    test.now = test.flight.poll_timeout().unwrap();
    assert!(test.flight.handle_timeout(test.now).is_err());
    assert_eq!(test.flight.poll_timeout(), None);
}

#[test]
fn the_interval_grows_up_to_a_minute() {
    let intervals = |first: u64| {
        let mut flight = ReliableFlight::new(Duration::from_secs(first), None);
        flight
            .push(3, 0, HandshakeType::KeyUpdate, vec![0])
            .unwrap();
        let mut test = Test {
            flight,
            now: Instant::now(),
            mtu: 1000,
            next: 0,
        };
        (0..5)
            .map(|_| {
                test.transmit();
                test.wait().as_secs()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(intervals(10), [10, 20, 40, 60, 60]);
    // A longer one was asked for.
    assert_eq!(intervals(90), [90; 5]);
}

#[test]
fn a_complete_ack_ends_the_flight() {
    let mut test = Test::new(&[0, 20], 1000);
    let first = test.transmit();
    test.wait();
    let second = test.transmit();
    assert!(!test.flight.is_acknowledged());
    // It does not matter which transmission arrived.
    test.ack(&[&first[0], &second[1]]);
    assert!(test.flight.is_acknowledged());
    assert_eq!(test.flight.poll_timeout(), None);
    assert!(test.transmit().is_empty());
}

#[test]
fn an_answer_ends_the_flight() {
    let mut test = Test::new(&[0, 20], 1000);
    test.transmit();
    test.flight.acknowledge_all();
    assert!(test.flight.is_acknowledged());
    assert_eq!(test.flight.poll_timeout(), None);
    // Late events change nothing.
    test.flight.handle_ack(test.now, &[]);
    test.flight.handle_repeated_flight(test.now + INTERVAL);
    assert!(test.transmit().is_empty());
}

#[test]
fn only_the_lost_record_is_sent_again() {
    let mut test = Test::new(&[500], 112);
    let sent = test.transmit();
    assert_eq!(sent.len(), 5);
    // The second is lost. The peer sends an ACK for each one after it.
    test.ack(&[&sent[0], &sent[2]]);
    let again = test.transmit();
    assert_eq!(contents(&again), [sent[1].1.as_slice()]);
    test.ack(&[&sent[0], &sent[2], &sent[3]]);
    assert!(test.transmit().is_empty());
    test.ack(&[&sent[0], &sent[2], &sent[3], &sent[4]]);
    assert!(test.transmit().is_empty());
    test.ack(&[&again[0]]);
    assert!(test.flight.is_acknowledged());
}

#[test]
fn a_lost_end_is_sent_again_soon() {
    let mut test = Test::new(&[300], 112);
    let sent = test.transmit();
    // It may still be on its way.
    test.now += Duration::from_millis(10);
    test.ack(&[&sent[0]]);
    assert!(test.transmit().is_empty());
    assert_eq!(test.wait(), SHORT - Duration::from_millis(10));
    assert_eq!(contents(&test.transmit()), contents(&sent[1..]));

    // When the ACK comes later, there is no need to wait.
    let mut test = Test::new(&[300], 112);
    let sent = test.transmit();
    test.now += SHORT;
    test.ack(&[&sent[0]]);
    assert_eq!(contents(&test.transmit()), contents(&sent[1..]));
}

#[test]
fn an_ack_for_a_part_restarts_the_timer_and_the_attempts() {
    let mut test = Test::new(&[300], 112);
    test.transmit();
    test.wait();
    test.transmit();
    test.wait();
    let sent = test.transmit();
    test.now += SHORT;
    test.ack(&[&sent[2]]);
    test.transmit();
    // The interval stays, as the network may be slow.
    assert_eq!(test.wait(), 4 * INTERVAL);
    test.transmit();
    test.wait();
    test.transmit();
    test.wait();
    assert_eq!(test.transmit().len(), 2);

    // The same ACK again is no progress.
    let deadline = test.flight.poll_timeout();
    test.now += Duration::from_millis(1);
    test.ack(&[&sent[2]]);
    assert_eq!(test.flight.poll_timeout(), deadline);
    assert!(test.transmit().is_empty());
}

#[test]
fn a_large_flight_is_sent_in_steps() {
    let mut test = Test::new(&[2500], 112);
    let first = test.transmit();
    assert_eq!(first.len(), 10);
    assert!(test.transmit().is_empty());
    // An ACK brings the next step at once.
    test.ack(&first.iter().collect::<Vec<_>>());
    let second = test.transmit();
    assert_eq!(second.len(), 10);
    // Without one, it comes a little later.
    assert_eq!(test.wait(), SHORT);
    let third = test.transmit();
    assert_eq!(third.len(), 5);
    assert_eq!(
        reassemble(first.iter().chain(&second).chain(&third))[0].len(),
        2500
    );
    assert_eq!(test.wait(), INTERVAL);
    // Only what is missing, in steps as well.
    assert_eq!(contents(&test.transmit()), contents(&second));
    assert_eq!(test.wait(), 2 * INTERVAL / 4);
    assert_eq!(contents(&test.transmit()), contents(&third));
}

#[test]
fn unknown_numbers_are_ignored() {
    let mut test = Test::new(&[300], 112);
    let sent = test.transmit();
    let deadline = test.flight.poll_timeout();
    test.now += SHORT;
    let other_epoch = RecordNumber {
        epoch: 3,
        ..sent[0].0
    };
    let not_sent = RecordNumber {
        epoch: 2,
        sequence_number: 99,
    };
    test.flight.handle_ack(test.now, &[other_epoch, not_sent]);
    assert_eq!(test.flight.poll_timeout(), deadline);
    assert!(test.transmit().is_empty());
}

#[test]
fn an_empty_ack_brings_everything_once() {
    let mut test = Test::new(&[10, 20], 1000);
    let sent = test.transmit();
    test.flight.handle_ack(test.now, &[]);
    assert!(test.transmit().is_empty());
    assert_eq!(test.wait(), SHORT);
    assert_eq!(contents(&test.transmit()), contents(&sent));
    // More of them have no effect until the timer has expired.
    test.now += SHORT;
    test.flight.handle_ack(test.now, &[]);
    assert!(test.transmit().is_empty());
    assert_eq!(test.wait(), INTERVAL - SHORT);
    assert_eq!(contents(&test.transmit()), contents(&sent));
    test.now += 2 * SHORT;
    test.flight.handle_ack(test.now, &[]);
    assert_eq!(contents(&test.transmit()), contents(&sent));
}

#[test]
fn a_repeated_flight_of_the_peer_brings_everything_once() {
    let mut test = Test::new(&[10, 20], 1000);
    let sent = test.transmit();
    // The network has doubled a datagram.
    test.flight.handle_repeated_flight(test.now);
    assert_eq!(test.flight.poll_timeout(), Some(test.now + INTERVAL));

    test.now += SHORT;
    test.flight.handle_repeated_flight(test.now);
    assert_eq!(contents(&test.transmit()), contents(&sent));
    test.now += SHORT;
    test.flight.handle_repeated_flight(test.now);
    assert!(test.transmit().is_empty());

    // Not when the peer has a part (RFC 9147 section 5.8.1).
    let mut test = Test::new(&[10, 20], 1000);
    let sent = test.transmit();
    test.ack(&[&sent[1]]);
    test.transmit();
    test.now += SHORT;
    test.flight.handle_repeated_flight(test.now);
    assert!(test.transmit().is_empty());
}

#[test]
fn only_the_latest_records_are_remembered() {
    let mut test = Test::new(&[100 * 300], 112);
    let mut sent = vec![];
    while sent.len() < 300 {
        sent.extend(test.transmit());
        test.now = test.flight.poll_timeout().unwrap();
        test.flight.handle_timeout(test.now).unwrap();
    }
    assert_eq!(test.flight.sent.len(), MAX_REMEMBERED_RECORDS);
    test.ack(&[&sent[0]]);
    assert_eq!(test.flight.messages[0].missing.first(), Some(0..30000));
    test.ack(&[&sent[299]]);
    assert_eq!(test.flight.messages[0].missing.first(), Some(0..29900));
}

/// With any losses in both directions, the receiver gets everything.
#[test]
fn a_flight_survives_losses() {
    for seed in 0..200_u64 {
        let mut state = seed + 1;
        let mut is_lost = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % 10 < 4
        };
        let lengths = [90, 0, 3000, 1, 130];
        let mut test = Test::new(&lengths, 200);
        test.flight.max_attempts = None;
        let mut buffer = FragmentBuffer::with_window();
        let mut bodies = vec![];
        let mut received = vec![];
        for step in 0.. {
            assert!(step < 1000, "seed {seed} does not end");
            for (number, content) in test.transmit() {
                if !is_lost() {
                    let stored = buffer.push_content(number.epoch, &content).unwrap();
                    assert!(stored.is_complete);
                    received.push(number);
                }
            }
            bodies.extend(std::iter::from_fn(|| buffer.pop_message()).map(|m| m.body.len()));
            if !received.is_empty() && !is_lost() {
                test.flight.handle_ack(test.now, &received);
            }
            if test.flight.is_acknowledged() {
                break;
            }
            if !test.flight.is_ready {
                test.wait();
            }
        }
        assert_eq!(bodies, lengths, "seed {seed}");
    }
}
