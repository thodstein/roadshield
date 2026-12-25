//! Faithful port of scripts/check-actions-pinned.mjs (GitHub Actions SHA pinning guard).

use crate::util::{js_re, split_lines_js, Ctx};
use std::fs;
use std::path::Path;

fn list_workflow_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let re_yaml = js_re(r"(?i)\.ya?ml$");
    let mut files: Vec<std::path::PathBuf> = rd
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .map(|n| re_yaml.is_match(&n.to_string_lossy()))
                .unwrap_or(false)
        })
        .collect();
    files.sort_by_key(|p| p.to_string_lossy().into_owned());
    files
}

fn strip_comment(value: &str) -> String {
    let mut t = value.trim();
    if t.starts_with('"') || t.starts_with('\'') {
        t = &t[1..];
    }
    if t.ends_with('"') || t.ends_with('\'') {
        t = &t[..t.len().saturating_sub(1)];
    }
    t.to_string()
}

pub fn run(root: &Path) -> i32 {
    let mut ctx = Ctx::new(root.to_path_buf());
    let workflows_dir = root.join(".github").join("workflows");
    let files = list_workflow_files(&workflows_dir);
    let re_uses = js_re(r"^\s*(?:-\s*)?uses:\s*(\S.*)$");
    let re_trailing_comment = js_re(r"\s+#.*$");
    let re_sha = js_re(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$");
    let mut checked = 0usize;

    for file in &files {
        let text = fs::read(file)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let lines = split_lines_js(&text);
        for (index, line) in lines.iter().enumerate() {
            let Some(cap) = re_uses.captures(line) else {
                continue;
            };
            let group = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let raw = re_trailing_comment.replace(group.trim(), "");
            let value = strip_comment(&raw);
            if value.is_empty() {
                continue;
            }
            if value.starts_with("./") {
                continue;
            }
            checked += 1;
            if !re_sha.is_match(&value) {
                let rel = file
                    .strip_prefix(root)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| file.to_string_lossy().into_owned());
                ctx.fail(format!(
                    "{rel}:{}: action is not pinned to a 40-hex commit SHA: {value}",
                    index + 1
                ));
            }
        }
    }

    if !ctx.fails.is_empty() {
        eprintln!("[check-actions-pinned] FAIL");
        for e in &ctx.fails {
            eprintln!("{e}");
        }
        return 1;
    }
    println!(
        "[check-actions-pinned] PASS — {} workflow files, {} external actions pinned to commit SHA",
        files.len(),
        checked
    );
    0
}
