use base64::{engine::general_purpose::STANDARD, Engine};
use malt_core::{json::Bytes, query::*, tree::*, *};
use serde::Deserialize;

#[derive(Deserialize)]
struct Row {
    id: String,
    verification: Verification,
    valid: bool,
}
#[derive(Deserialize)]
struct Corpus {
    vectors: Vec<Row>,
}

#[test]
fn go_corpus() {
    let corpus: Corpus =
        serde_json::from_slice(include_bytes!("../../tests/vectors/authentication-v1.json"))
            .unwrap();
    let interop: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/interop.json")).unwrap();
    let mut wires = interop["prooflists"].as_array().unwrap().iter();
    assert_eq!(corpus.vectors.len(), 36);
    let mut nodes = Nodes::default();
    for p in [Profile::Kzg4096, Profile::Ipa256] {
        let target: Cid = "bafkqaaa".parse().unwrap();
        let mut state = State::new(Descriptor::map(p));
        let mut direct = State::new(Descriptor::direct_map(p));
        for label in [&b"a/b"[..], b"@payload", &[0]] {
            state.insert(label, target.clone());
            let Coordinate::Key(k) = state.descriptor.coordinate(label).unwrap() else {
                unreachable!()
            };
            direct.insert(k, target.clone());
        }
        state.build(&mut nodes).unwrap();
        direct.build(&mut nodes).unwrap();
        let mut list = State::new(Descriptor::list(p));
        list.payload_cid = Some(target.clone());
        list.insert(0u64.to_be_bytes(), target.clone());
        list.build(&mut nodes).unwrap();
        list.insert((2 * p.slots() as u64).to_be_bytes(), target);
        list.build(&mut nodes).unwrap();
    }
    for row in corpus.vectors {
        let Verification {
            request: q,
            result: r,
        } = row.verification;
        let ok = verify(&q, &r);
        assert_eq!(
            host::verify(&json::encode(&q).unwrap(), &json::encode(&r).unwrap()).is_ok(),
            row.valid
        );
        assert_eq!(ok.is_ok(), row.valid, "{} {:?}", row.id, ok);
        if !row.valid {
            continue;
        }
        assert_eq!(execute(&q, &nodes).unwrap(), r, "{}", row.id);
        let wire = STANDARD
            .decode(wires.next().unwrap().as_str().unwrap())
            .unwrap();
        assert_eq!(wire::encode(&q, &r).unwrap(), wire);
        assert_eq!(wire::decode(&q, &wire).unwrap(), r);
        wire::verify(&q, &wire[..]).unwrap();
        assert!(wire::decode(&q, &wire[..wire.len() - 1]).is_err());
        let mut bad = wire.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(wire::verify(&q, &bad[..]).is_err());
    }
    assert!(wires.next().is_none());
}
#[test]
fn browser_paths() {
    let rows: Vec<serde_json::Value> =
        serde_json::from_slice(include_bytes!("../../tests/vectors/map-paths.json")).unwrap();
    assert_eq!(rows.len(), 48);
    for row in rows {
        let field = |name: &str| STANDARD.decode(row[name].as_str().unwrap()).unwrap();
        let root = Cid::from_bytes(&field("Root")).unwrap();
        let mut q = Request::resolve(&root);
        q.steps = field("Labels")
            .chunks_exact(16)
            .map(|s| Bytes(s.to_vec()))
            .collect();
        let data = field("Wire");
        let answer = wire::verify(&q, &data[..]).unwrap();
        assert_eq!(answer.resolved.unwrap().bytes(), field("Target"));
        q.steps[0].0[0] ^= 1;
        assert!(wire::verify(&q, &data[..]).is_err())
    }
}

#[test]
fn identity_and_routes() {
    for p in [Profile::Kzg4096, Profile::Ipa256] {
        let d = Descriptor::direct_map(p);
        let root = d.root(&vec![0; p.width()]).unwrap();
        let (_, node) = root.root().unwrap();
        assert_eq!(NodeRef::from_bytes(&node.bytes().unwrap()).unwrap(), node);
        assert!(Cid::from_bytes(&node.bytes().unwrap()).is_err());
        let mut bytes = root.bytes().to_vec();
        bytes[2] |= 0x20;
        assert!(Cid::from_bytes(&bytes).unwrap().root().is_err());
        let mut noncanonical = root.bytes().to_vec();
        noncanonical.splice(0..1, [0x81, 0]);
        assert!(Cid::from_bytes(&noncanonical).is_err());
        let mut v0 = vec![18, 32];
        v0.extend([1; 32]);
        let cid = Cid::from_bytes(&v0).unwrap();
        assert_eq!(cid.to_string().parse::<Cid>().unwrap(), cid);
        let mut state = State::new(d);
        state.insert([0; 32], cid);
        let mut nodes = Nodes::default();
        let root = state.build(&mut nodes).unwrap();
        let mut foreign = [0; 32];
        foreign[31] = 1;
        let q = Request::binding(&root, foreign);
        let r = execute(&q, &nodes).unwrap();
        assert!(!r.binding.as_ref().unwrap().present);
        verify(&q, &r).unwrap();
        let wire = wire::encode(&q, &r).unwrap();
        assert!(wire::verify(&Request::binding(&root, [0; 32]), &wire[..]).is_err());
        assert!(wire::verify(&q, &wire[..]).unwrap().binding.is_none());
    }
}

#[test]
fn cid_text_defaults_and_go_input_encodings() {
    use multibase::Base::*;
    let cid = Cid::raw(b"1");
    let canonical = "bafkreidlq2zhh7zu7tqz224aj37vup2xi6w2j2vcf4outqa6klo3pb23jm";
    assert_eq!(cid.to_string(), canonical);
    for base in [
        Base32Lower,
        Base32Upper,
        Base58Btc,
        Base16Lower,
        Base256Emoji,
    ] {
        let alternative = multibase::encode(base, cid.bytes());
        let parsed = alternative.parse::<Cid>().unwrap();
        assert_eq!(parsed.to_string(), canonical);
        assert_eq!(
            json::encode(&parsed).unwrap(),
            format!(r#"{{"/":"{canonical}"}}"#).as_bytes()
        );
    }
    for base in [Base8, Base10, Base32Z, Base45] {
        assert!(multibase::encode(base, cid.bytes()).parse::<Cid>().is_err());
    }
    let v0 = Cid::from_bytes(&cid.bytes()[2..]).unwrap();
    assert!(v0.to_string().starts_with("Qm"));
    assert_eq!(v0.to_string().parse::<Cid>().unwrap(), v0);
}
