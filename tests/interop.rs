use esp_prov::{Client, Error};
fn frames() -> Vec<Vec<u8>> {
    let v: Vec<String> = serde_json::from_str(include_str!("../fixture.json")).unwrap();
    v.iter()
        .map(|s| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        })
        .collect()
}
#[test]
fn idf_fixture() {
    let f = frames();
    let mut c = Client::default();
    let seed: Vec<_> = (1..=32).collect();
    assert_eq!(c.start(b"test", b"test-only", &seed).unwrap(), f[0]);
    assert_eq!(c.challenge(&f[1]).unwrap(), f[2]);
    c.finish(&f[3]).unwrap();
    assert_eq!(c.seal(&[0x52, 2, 32, 120]).unwrap(), f[4]);
    assert_eq!(c.open(&f[5]).unwrap(), [8, 1, 0x5a, 0]);
    assert_eq!(c.open(&f[5]), Err(Error::State));
}
#[test]
fn rejects_invalid_state() {
    let mut c = Client::default();
    assert_eq!(c.start(b"a", b"b", &[0; 32]), Err(Error::Input));
    assert_eq!(c.seal(b"test"), Err(Error::State));
    c.start(b"a", b"b", &[7; 32]).unwrap();
    assert_eq!(c.challenge(&[0xff]), Err(Error::Frame));
    assert_eq!(c.finish(&[]), Err(Error::State));
}
