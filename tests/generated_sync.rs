#[test]
fn generated_file_matches_rules_json() {
    let json = include_str!("../rules/rules.json");
    let expected = xtask::generate(json).expect("rules.json generates");
    assert_eq!(expected, include_str!("../src/generated/rules.rs"));
}
