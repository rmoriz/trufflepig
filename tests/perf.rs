#[test]
#[ignore = "performance smoke, run with: cargo test --release --test perf -- --ignored --nocapture"]
fn scans_one_mebibyte_quickly() {
    let mut data = vec![0u8; 1024 * 1024];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for byte in data.iter_mut() {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *byte = (state >> 33) as u8;
    }
    let start = std::time::Instant::now();
    let hits = trufflepig::scan(&data);
    let found = trufflepig::contains(&data);
    let random_elapsed = start.elapsed();
    assert_eq!(hits.is_empty(), !found);
    println!("1 MiB pseudorandom: {random_elapsed:?}");

    let line = "default['cookbook']['token'] = 'not a secret'\n";
    let count = (1024 * 1024 / line.len()) + 1;
    let text = line.repeat(count);
    let start = std::time::Instant::now();
    let hits = trufflepig::scan(text.as_bytes());
    let text_elapsed = start.elapsed();
    println!(
        "1 MiB cookbook text: {text_elapsed:?}, findings={}",
        hits.len()
    );

    assert!(random_elapsed < std::time::Duration::from_secs(30));
    assert!(text_elapsed < std::time::Duration::from_secs(30));
}
