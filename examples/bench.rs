//! Scan files or directories with trufflepig and print timing and finding
//! locations. Secrets are never printed.

use std::path::Path;
use std::time::Instant;

fn scan_file(path: &Path, total: &mut usize) {
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            return;
        }
    };
    let start = Instant::now();
    let findings = trufflepig::scan(&data);
    let elapsed = start.elapsed();
    *total += findings.len();
    println!(
        "{}: {} bytes, {} findings, {:?}",
        path.display(),
        data.len(),
        findings.len(),
        elapsed
    );
    for finding in &findings {
        let span = finding.span();
        println!(
            "  {} [{:?}] at {}..{}",
            finding.detector,
            finding.parts.iter().map(|p| p.role).collect::<Vec<_>>(),
            span.start,
            span.end
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: bench <file-or-directory>...");
        std::process::exit(2);
    }
    let mut total = 0usize;
    for arg in args {
        let path = Path::new(&arg);
        if path.is_dir() {
            let entries = match std::fs::read_dir(path) {
                Ok(entries) => entries,
                Err(error) => {
                    eprintln!("{}: {error}", path.display());
                    continue;
                }
            };
            for entry in entries.flatten() {
                let child = entry.path();
                if child.is_file() {
                    scan_file(&child, &mut total);
                }
            }
        } else {
            scan_file(path, &mut total);
        }
    }
    println!("total findings: {total}");
}
