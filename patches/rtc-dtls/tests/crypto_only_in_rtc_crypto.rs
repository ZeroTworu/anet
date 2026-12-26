//! `rtc-crypto` is the only place that implements cryptography. This crate calls it through the
//! crypto provider, and uses rcgen, rustls and webpki for certificate formats and rules only.

use std::{
    fs,
    path::{Path, PathBuf},
};

/// Crates that implement cryptography, as a manifest names them.
const IMPLEMENTATIONS: [&str; 25] = [
    "aes",
    "aes-gcm",
    "aws-lc-rs",
    "cbc",
    "ccm",
    "ml-kem",
    "chacha20",
    "chacha20poly1305",
    "ctr",
    "curve25519-dalek",
    "ecdsa",
    "ed25519-dalek",
    "elliptic-curve",
    "hkdf",
    "hmac",
    "md-5",
    "openssl",
    "p256",
    "p384",
    "ring",
    "rsa",
    "sha1",
    "sha2",
    "subtle",
    "x25519-dalek",
];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The lines of the sections of the manifest whose name `wanted` accepts.
fn manifest_lines(wanted: impl Fn(&str) -> bool) -> Vec<String> {
    let manifest = fs::read_to_string(root().join("Cargo.toml")).unwrap();
    let mut in_section = false;
    let mut lines = vec![];
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_section = wanted(line.trim_matches(['[', ']']));
            // `[dependencies.name]`, as in a published manifest.
            if in_section && line.contains('.') {
                lines.push(line.rsplit('.').next().unwrap().replace(']', ""));
            }
        } else if in_section && !line.is_empty() && !line.starts_with('#') {
            lines.push(line.to_owned());
        }
    }
    lines
}

fn source_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            source_files(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && !path.to_string_lossy().ends_with("_test.rs")
        {
            files.push(path);
        }
    }
}

/// The code of a file without its comments and without the tests at its end.
fn code(path: &Path) -> String {
    let source = fs::read_to_string(path).unwrap();
    let mut code = String::new();
    let mut lines = source.lines().peekable();
    while let Some(line) = lines.next() {
        let is_test = line.starts_with("#[cfg(") && line.contains("test");
        if is_test && lines.peek().is_some_and(|next| next.ends_with('{')) {
            break;
        }
        code.push_str(line.split("//").next().unwrap());
        code.push('\n');
    }
    code
}

#[test]
fn no_dependency_implements_cryptography() {
    let dependencies = manifest_lines(|section| {
        section.contains("dependencies") && !section.contains("dev-dependencies")
    });
    assert!(dependencies.iter().any(|line| line.starts_with("crypto")));
    for line in &dependencies {
        let name = line.split([' ', '.', '=']).next().unwrap();
        assert!(!IMPLEMENTATIONS.contains(&name), "{line}");
    }
}

#[test]
fn features_only_choose_the_built_in_provider() {
    let features = manifest_lines(|section| section == "features");
    let mut values: Vec<&str> = features
        .iter()
        .flat_map(|line| line.split('"').skip(1).step_by(2))
        .collect();
    values.sort_unstable();
    assert_eq!(
        values,
        [
            "crypto-ring",
            "crypto/crypto-aws-lc-rs",
            "crypto/crypto-ring"
        ],
        "a feature of rcgen, rustls or webpki would bring in cryptography"
    );
}

#[test]
fn the_sources_call_no_cryptography_of_their_own() {
    let mut files = vec![];
    source_files(&root().join("src"), &mut files);
    assert!(files.len() > 50);
    for file in files {
        for line in code(&file).lines() {
            let line = line.trim();
            for name in IMPLEMENTATIONS {
                let path = format!("{}::", name.replace('-', "_"));
                let used = line.match_indices(&path).any(|(at, _)| {
                    !line[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_')
                });
                assert!(!used, "{}: {line}", file.display());
            }
            // A mask, a nonce, a comparison in constant time.
            assert!(!line.contains("^="), "{}: {line}", file.display());
        }
    }
}
