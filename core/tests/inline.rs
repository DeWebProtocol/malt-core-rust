use malt_core::Cid;

#[test]
fn bounded_raw_identity_map_terminal() {
    for size in 0..=64 {
        let body = vec![0xff; size];
        let target = Cid::inline_raw(&body).unwrap();
        let mut wire = vec![1, 0x55, 0, size as u8];
        wire.extend_from_slice(&body);
        assert_eq!(target.bytes(), wire);
        let decoded: Cid = target.to_string().parse().unwrap();
        assert_eq!(decoded.inline_bytes(), Some(body.as_slice()));
    }
    assert_eq!(
        Cid::inline_raw(b"abc").unwrap().bytes(),
        b"\x01\x55\0\x03abc"
    );
    assert!(Cid::inline_raw(&[0; 65]).is_err());
    let mut over = vec![1, 0x55, 0, 65];
    over.extend([0; 65]);
    assert_eq!(Cid::from_bytes(&over).unwrap().inline_bytes(), None);
    assert_eq!(Cid::raw(b"abc").inline_bytes(), None);
    assert!(Cid::from_bytes(&[1, 0x55, 0, 0x80, 0]).is_err());
    assert!(Cid::from_bytes(&[1, 0x55, 0, 0, 0]).is_err());
    assert_eq!(
        Cid::from_bytes(&[1, 0x70, 0, 0]).unwrap().inline_bytes(),
        None
    );
}
