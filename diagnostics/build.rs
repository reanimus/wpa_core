//! Decode the project's public fixtures on the build host. Only the byte
//! arrays selected by the tests are included in the target binary.
use std::{collections::BTreeSet, env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=../tests/vectors.txt");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut names = BTreeSet::new();
    for line in include_str!("../tests/vectors.txt").lines() {
        let (name, value) = line.split_once(' ').expect("vector name and hex");
        assert!(!name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        assert!(names.insert(name), "duplicate test vector {name}");
        let path = out.join(name);
        fs::write(&path, hex::decode(value).expect("valid vector hex")).unwrap();
        // Removing a fixture must break any test that still needs it, even
        // when a previous build left its decoded file in OUT_DIR.
        println!("cargo:rustc-env=WPA_TEST_{name}={}", path.display());
    }
}
