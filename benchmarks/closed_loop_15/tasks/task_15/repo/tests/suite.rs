#[path = "../src/lib.rs"]
mod dut;

use std::path::Path;
use dut::lex::is_within_root;

#[test]
fn rejects_sibling_prefix_traversal_and_nul() {
    let root = Path::new("/workspace/repo");
    assert!(!is_within_root(root, Path::new("/workspace/repo-evil/.env")));
    assert!(!is_within_root(root, Path::new("/workspace/repo/../secret.txt")));
    assert!(!is_within_root(root, Path::new("/workspace/repo/file\0.txt")));
}

#[test]
fn allows_normalized_subpaths_inside_root() {
    let root = Path::new("/workspace/repo");
    assert!(is_within_root(root, Path::new("/workspace/repo")));
    assert!(is_within_root(root, Path::new("/workspace/repo/src/./main.rs")));
    assert!(is_within_root(root, Path::new("/workspace/repo/a/b/../c.rs")));
}
