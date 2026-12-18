use std::path::{Component, Path, PathBuf};

pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                // BUG 1: skips popping previous component cleanly on absolute paths and pushes raw `..`
                out.push("..");
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn is_within_root(root: &Path, candidate: &Path) -> bool {
    let norm_root = normalize_lexical(root);
    let norm_cand = normalize_lexical(candidate);
    // BUG 2: string prefix check allows `/workspace-evil/secret` inside `/workspace` and ignores `\0`
    norm_cand.to_string_lossy().starts_with(&*norm_root.to_string_lossy())
}
