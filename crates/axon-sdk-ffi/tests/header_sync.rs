use std::fs;
use std::path::PathBuf;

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

#[test]
fn committed_axon_h_matches_cbindgen_output() {
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = crate_dir.parent().and_then(|p| p.parent()).unwrap();
    let config_path = crate_dir.join("cbindgen.toml");
    let header_path = workspace_root.join("sdk").join("include").join("axon.h");

    let config = cbindgen::Config::from_file(&config_path).unwrap();
    let bindings = cbindgen::Builder::new()
        .with_crate(&crate_dir)
        .with_config(config)
        .generate()
        .unwrap();

    let mut generated = Vec::new();
    bindings.write(&mut generated);
    let generated_str = strip_cbindgen_guard_comments(&String::from_utf8(generated).unwrap());

    assert!(!generated_str.contains("//"));
    assert!(!generated_str.contains("/*"));

    let existing = fs::read_to_string(&header_path).expect("sdk/include/axon.h must exist");
    assert_eq!(
        existing, generated_str,
        "sdk/include/axon.h is out of sync; run ./scripts/gen-sdk-header.sh"
    );
}
