use super::*;

fn number(epoch: u64, sequence_number: u64) -> RecordNumber {
    RecordNumber {
        epoch,
        sequence_number,
    }
}

#[test]
fn an_ack_is_read_back() {
    let numbers = [number(0, 1), number(2, 0), number(2, 0x0102_0304_0506_0708)];
    let content = encode(&numbers);
    assert_eq!(content.len(), 2 + 3 * 16);
    assert_eq!(content[..2], [0, 48]);
    assert_eq!(
        content[2..18],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    );
    assert_eq!(
        content[34..],
        [0, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert_eq!(decode(&content).unwrap(), numbers);
}

#[test]
fn an_empty_ack_has_a_length() {
    assert_eq!(encode(&[]), [0, 0]);
    assert_eq!(decode(&[0, 0]).unwrap(), []);
}

#[test]
fn malformed_acks_are_a_decode_error() {
    let mut long = encode(&[number(3, 4)]);
    long.push(0);
    let short = encode(&[number(3, 4)])[..17].to_vec();
    for content in [
        vec![],
        vec![0],
        vec![0, 1],
        vec![0, 0, 0],
        vec![0, 1, 0],
        long,
        short,
    ] {
        assert_eq!(
            decode(&content).unwrap_err().description,
            AlertDescription::DecodeError,
            "{content:?}"
        );
    }
}

#[test]
fn an_ack_holds_what_fits() {
    assert_eq!(capacity(0), 0);
    assert_eq!(capacity(17), 0);
    assert_eq!(capacity(18), 1);
    assert_eq!(capacity(2 + 64 * 16 + 15), 64);
    let many = vec![number(3, 0); 5000];
    let content = encode(&many);
    assert_eq!(decode(&content).unwrap().len(), capacity(usize::MAX));
}
