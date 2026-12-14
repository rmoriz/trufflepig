use std::path::{Path, PathBuf};
use std::process::exit;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives inside the repository")
        .to_path_buf()
}

fn fail(message: impl std::fmt::Display) -> ! {
    eprintln!("error: {message}");
    exit(1);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let root = root();
    let rules_path = root.join("rules/rules.json");
    let generated_path = root.join("src/generated/rules.rs");
    match args.get(1).map(String::as_str) {
        Some("gen") => {
            let json = std::fs::read_to_string(&rules_path)
                .unwrap_or_else(|e| fail(format!("read {}: {e}", rules_path.display())));
            let generated = xtask::generate(&json).unwrap_or_else(|e| fail(e));
            if let Some(parent) = generated_path.parent() {
                std::fs::create_dir_all(parent)
                    .unwrap_or_else(|e| fail(format!("create {}: {e}", parent.display())));
            }
            std::fs::write(&generated_path, generated)
                .unwrap_or_else(|e| fail(format!("write {}: {e}", generated_path.display())));
        }
        Some("check") => {
            let json = std::fs::read_to_string(&rules_path)
                .unwrap_or_else(|e| fail(format!("read {}: {e}", rules_path.display())));
            let generated = xtask::generate(&json).unwrap_or_else(|e| fail(e));
            let current = std::fs::read_to_string(&generated_path).unwrap_or_default();
            if generated != current {
                fail("src/generated/rules.rs is out of sync with rules/rules.json; run `cargo run -p xtask -- gen`");
            }
            let samples = xtask::samples::generate_samples(&json).unwrap_or_else(|e| fail(e));
            let samples_current =
                std::fs::read_to_string(root.join("rules/samples.json")).unwrap_or_default();
            if samples != samples_current {
                fail("rules/samples.json is out of sync with rules/rules.json; run `cargo run -p xtask -- samples`");
            }
        }
        Some("validate") => {
            let json = std::fs::read_to_string(&rules_path)
                .unwrap_or_else(|e| fail(format!("read {}: {e}", rules_path.display())));
            let invalid = xtask::invalid_auto_rules(&json).unwrap_or_else(|e| fail(e));
            if !invalid.is_empty() {
                for (id, error) in &invalid {
                    eprintln!("{id}: {error}");
                }
                fail(format!(
                    "{} auto rules do not translate to Rust",
                    invalid.len()
                ));
            }
            println!("all auto rules translate and compile");
        }
        Some("samples") => {
            let json = std::fs::read_to_string(&rules_path)
                .unwrap_or_else(|e| fail(format!("read {}: {e}", rules_path.display())));
            let samples = xtask::samples::generate_samples(&json).unwrap_or_else(|e| fail(e));
            let samples_path = root.join("rules/samples.json");
            std::fs::write(&samples_path, samples)
                .unwrap_or_else(|e| fail(format!("write {}: {e}", samples_path.display())));
        }
        Some("report") => {
            let json = std::fs::read_to_string(&rules_path)
                .unwrap_or_else(|e| fail(format!("read {}: {e}", rules_path.display())));
            let text = xtask::report(&json).unwrap_or_else(|e| fail(e));
            print!("{text}");
        }
        _ => {
            eprintln!("usage: cargo run -p xtask -- <gen|samples|validate|check|report>");
            exit(2);
        }
    }
}
