use super::*;

#[test]
fn vectors_are_read_back() -> Result<()> {
    let mut out = vec![];
    put_vector(&mut out, Prefix::U8, &[1, 2])?;
    put_vector(&mut out, Prefix::U16, &[])?;
    put_vector(&mut out, Prefix::U24, &[3])?;
    put_code_points(&mut out, Prefix::U16, [0x0102, 0x0304])?;
    assert_eq!(out, [2, 1, 2, 0, 0, 0, 0, 1, 3, 0, 4, 1, 2, 3, 4]);

    let mut reader = Reader::new(&out);
    assert_eq!(reader.vector(Prefix::U8)?, [1, 2]);
    assert!(reader.vector(Prefix::U16)?.is_empty());
    assert_eq!(reader.nonempty_vector(Prefix::U24)?, [3]);
    assert_eq!(reader.code_points(Prefix::U16)?, [0x0102, 0x0304]);
    reader.finish()?;
    Ok(())
}

#[test]
fn a_vector_too_long_for_its_length_is_refused() {
    let mut out = vec![];
    assert!(put_vector(&mut out, Prefix::U8, &[0; 255]).is_ok());
    assert!(put_vector(&mut out, Prefix::U8, &[0; 256]).is_err());
    assert!(put_vector(&mut out, Prefix::U16, &[0; 65536]).is_err());
}

#[test]
fn malformed_input_is_a_decode_error() {
    let is_decode_error = |error: ProtocolError| {
        assert_eq!(error.description, AlertDescription::DecodeError);
    };
    is_decode_error(Reader::new(&[]).u8().unwrap_err());
    is_decode_error(Reader::new(&[1]).u16().unwrap_err());
    is_decode_error(Reader::new(&[2, 1]).vector(Prefix::U8).unwrap_err());
    is_decode_error(Reader::new(&[0]).nonempty_vector(Prefix::U8).unwrap_err());
    is_decode_error(Reader::new(&[0]).code_points(Prefix::U8).unwrap_err());
    is_decode_error(
        Reader::new(&[3, 1, 2, 3])
            .code_points(Prefix::U8)
            .unwrap_err(),
    );
    is_decode_error(Reader::new(&[0]).finish().unwrap_err());
}
