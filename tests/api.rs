#[test]
fn scans_a_stripe_token_via_public_api() {
    let token = "rk_live_HUOlkIKhNEYOPS0oDSwGwJHbg4xGaXNeJZ2CdvDGeVZQHljoq5TuFwQHgME3W";
    let text = format!("stripe token = '{token}'");
    let hits = trufflepig::scan(text.as_bytes());
    assert!(
        hits.iter()
            .any(|hit| hit.detector == "stripe" && hit.secret() == token.as_bytes()),
        "hits = {:?}",
        hits.iter().map(|h| h.detector).collect::<Vec<_>>()
    );
    assert!(trufflepig::contains(text.as_bytes()));
    assert!(!trufflepig::contains(b"nothing secret here"));
    let info = trufflepig::detector("stripe").expect("stripe should be present");
    assert_eq!(info.name, "Stripe");
    assert!(trufflepig::detector("does_not_exist").is_none());
}

#[test]
fn finds_aws_key_pair_with_named_parts() {
    let id = "AKIAZAVB57H55F3T4BKH";
    let secret = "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";
    let text = format!("aws credentials: {id} {secret} end");
    let hits = trufflepig::scan(text.as_bytes());
    let aws = hits
        .iter()
        .find(|hit| hit.detector == "aws_access_keys")
        .expect("aws pair finding");
    assert_eq!(aws.parts.len(), 2);
    assert_eq!(aws.parts[0].role, "access_key_id");
    assert_eq!(aws.parts[0].bytes, id.as_bytes());
    assert_eq!(aws.parts[1].role, "secret_access_key");
    assert_eq!(aws.parts[1].bytes, secret.as_bytes());
    assert_eq!(aws.secret(), id.as_bytes());
    assert!(trufflepig::contains(text.as_bytes()));
}
