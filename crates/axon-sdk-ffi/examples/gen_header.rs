use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let check_only = args.iter().any(|a| a == "--check");

    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = crate_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let config_path = crate_dir.join("cbindgen.toml");
    let header_path = workspace_root.join("sdk").join("include").join("axon.h");

    let config = cbindgen::Config::from_file(&config_path)
        .expect("failed to load crates/axon-sdk-ffi/cbindgen.toml");

    let bindings = cbindgen::Builder::new()
        .with_crate(&crate_dir)
        .with_config(config)
        .generate()
        .expect("cbindgen failed to generate sdk/include/axon.h");

    let mut generated = Vec::new();
    bindings.write(&mut generated);
    let mut generated_str =
        String::from_utf8(generated).expect("generated header is not valid UTF-8");
    generated_str = strip_cbindgen_guard_comments(&generated_str);

    if generated_str.contains("//") || generated_str.contains("/*") {
        for (idx, line) in generated_str.lines().enumerate() {
            if line.contains("//") || line.contains("/*") {
                eprintln!("forbidden comment line {}: {}", idx + 1, line);
            }
        }
        eprintln!("Generated sdk/include/axon.h contains forbidden comments.");
        return ExitCode::FAILURE;
    }

    if check_only {
        match fs::read_to_string(&header_path) {
            Ok(existing) if existing == generated_str => {
                println!(
                    "Header consistency check passed: {} is up to date.",
                    header_path.display()
                );
                ExitCode::SUCCESS
            }
            Ok(_) => {
                eprintln!(
                    "Header drift detected: {} differs from cbindgen output. Run `./scripts/gen-sdk-header.sh`.",
                    header_path.display()
                );
                ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("Missing header {}: {e}", header_path.display());
                ExitCode::FAILURE
            }
        }
    } else {
        if let Some(parent) = header_path.parent() {
            fs::create_dir_all(parent).expect("create sdk/include");
        }
        fs::write(&header_path, &generated_str).expect("write sdk/include/axon.h");
        println!("Generated {}", header_path.display());
        ExitCode::SUCCESS
    }
}

fn strip_cbindgen_guard_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for line in input.lines() {
        let trimmed = line.trim();
        let cleaned = if trimmed.starts_with("#endif") {
            "#endif"
        } else if trimmed.starts_with('}') && trimmed.contains("extern \"C\"") {
            "}"
        } else {
            line
        };
        out.push_str(cleaned);
        out.push('\n');
    }
    out
}
