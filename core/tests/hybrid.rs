use base64::{engine::general_purpose::STANDARD, Engine};
use malt_core::{hybrid::*, query::Request, tree::*, *};
#[test]
fn go_hybrid() {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/interop.json")).unwrap();
    for (i, p) in [Profile::Kzg4096, Profile::Ipa256].into_iter().enumerate() {
        let mut state = State::new(Descriptor::list(p));
        let target: Cid = "bafkqaaa".parse().unwrap();
        for j in [0, 2, 2 * p.slots() as u64] {
            state.insert(j.to_be_bytes(), target.clone())
        }
        let mut src = Nodes::default();
        let root = state.build(&mut src).unwrap();
        let q = Request::range(&root, 1, Some(4));
        let public = Policy::default();
        let full = Policy {
            can_commit: true,
            commit_at: 1,
            max_extra_positions: 10000,
            ..public
        };
        let policies = [
            public,
            full,
            Policy {
                whole_list: true,
                ..full
            },
            Policy {
                reuse_page: true,
                ..public
            },
        ];
        let mut anchor = None;
        for (j, policy) in policies.into_iter().enumerate() {
            let bytes = prove(&q, &src, policy).unwrap();
            let expected = STANDARD
                .decode(data["batches"][i]["hybrid"][j].as_str().unwrap())
                .unwrap();
            assert_eq!(bytes, expected);
            let result = verify(&q, &bytes[..], policy, anchor.as_ref()).unwrap();
            assert_eq!(
                result.answer.segments,
                vec![None, Some(target.clone()), None]
            );
            if j == 0 {
                anchor = Some(result.anchors[0].clone())
            } else {
                assert!(verify(&q, &bytes[..], public, None).is_err())
            }
            let mut bad = bytes.clone();
            bad.push(0);
            assert!(verify(&q, &bad[..], policy, anchor.as_ref()).is_err());
        }
    }
}

#[test]
fn competing_pages() {
    let mut state = State::new(Descriptor::list(Profile::Ipa256));
    for i in [0u64, 255, 256, 511] {
        state.insert(i.to_be_bytes(), Cid::raw(b"leaf"))
    }
    let mut nodes = Nodes::default();
    let root = state.build(&mut nodes).unwrap();
    let q = Request::range(&root, 255, Some(260));
    let policy = Policy {
        can_commit: true,
        commit_at: 1,
        max_extra_positions: 255,
        ..Default::default()
    };
    let data = prove(&q, &nodes, policy).unwrap();
    let result = verify(&q, &data[..], policy, None).unwrap();
    assert_eq!(result.committed_pages, 1);
    assert_eq!(result.opened_positions, 1);
    let q = Request::range(&root, 256, Some(260));
    let reuse = Policy {
        reuse_page: true,
        ..Default::default()
    };
    let data = prove(&q, &nodes, reuse).unwrap();
    assert!(verify(&q, &data[..], reuse, Some(&result.anchors[0])).is_err());
    verify(&q, &data[..], reuse, Some(&result.anchors[1])).unwrap();
}
