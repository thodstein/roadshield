//! Faithful port of scripts/check-android-platform-apis.mjs (minSdk 29 API compatibility guard).

use crate::util::{js_re, Ctx};
use regex::Regex;
use std::fs;
use std::path::{Path, PathBuf};

const SOURCE_ROOTS: &[&str] = &[
    "app/src/main",
    "core-network/src/main",
    "core-warp/src/main",
    "core-health/src/main",
    "core-storage/src/main",
];

const PATTERNS: &[(&str, &str)] = &[
    (
        "BigInteger.TWO (Android API 33+)",
        r"\bBigInteger\s*\.\s*TWO\b",
    ),
    (
        "BigInteger.sqrt (Android API 33+)",
        r"\bBigInteger\s*\.\s*sqrt\b",
    ),
    (
        "Java 9 collection factories",
        r"\b(?:List|Set|Map)\s*\.\s*(?:of|copyOf|entry)\s*\(",
    ),
    (
        "Java 9 InputStream.readAllBytes/transferTo",
        r"\b(?:readAllBytes|transferTo)\s*\(",
    ),
    (
        "Java 9 Objects.requireNonNullElse",
        r"\bObjects\s*\.\s*requireNonNullElse(?:Get)?\s*\(",
    ),
    ("Java 9 ProcessHandle", r"\bProcessHandle\b"),
    (
        "Java 9 Matcher.replaceAll(Function)",
        r"\breplaceAll\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*\s*\.\s*[A-Za-z_][A-Za-z0-9_]*\s*\)",
    ),
    (
        "Java 11 Files.readString/writeString",
        r"\bFiles\s*\.\s*(?:readString|writeString)\s*\(",
    ),
    ("Java 11 Path.of", r"\bPath\s*\.\s*of\s*\("),
    (
        "Java 11 String.strip",
        r"\b(?:String\s*\.\s*)?(?:strip|stripLeading|stripTrailing)\s*\(",
    ),
    (
        "Java 11 Optional.isEmpty",
        r"\bOptional\b[\s\S]{0,80}\.isEmpty\s*\(",
    ),
    ("Java 11 java.net.http", r"\bjava\.net\.http\b"),
    ("Java 17 HexFormat", r"\bHexFormat\b"),
];

fn list_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let re_ext = js_re(r"(?i)\.(?:kt|java)$");
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            list_sources(&p, out);
        } else if ft.is_file() {
            let name = entry.file_name();
            if re_ext.is_match(&name.to_string_lossy()) {
                out.push(p);
            }
        }
    }
}

fn strip_comments(text: &str) -> String {
    // Block comments -> spaces preserving newlines.
    let re_block = js_re(r"/\*[\s\S]*?\*/");
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for m in re_block.find_iter(text) {
        out.push_str(&text[last..m.start()]);
        for ch in m.as_str().chars() {
            if ch == '\n' {
                out.push('\n');
            } else {
                out.push(' ');
            }
        }
        last = m.end();
    }
    out.push_str(&text[last..]);
    // Line comments -> spaces.
    let re_line = js_re(r"//[^\n]*");
    let mut cleaned = String::with_capacity(out.len());
    let mut last = 0usize;
    for m in re_line.find_iter(&out) {
        cleaned.push_str(&out[last..m.start()]);
        for _ in m.as_str().chars() {
            cleaned.push(' ');
        }
        last = m.end();
    }
    cleaned.push_str(&out[last..]);
    cleaned
}

struct Pattern {
    name: &'static str,
    re: Regex,
}

pub fn run(root: &Path) -> i32 {
    let mut ctx = Ctx::new(root.to_path_buf());
    let patterns: Vec<Pattern> = PATTERNS
        .iter()
        .map(|(name, re)| Pattern {
            name,
            re: js_re(re),
        })
        .collect();
    let mut scanned_files = 0usize;

    for rel_root in SOURCE_ROOTS {
        let mut files = Vec::new();
        list_sources(&root.join(rel_root), &mut files);
        files.sort_by_key(|p| p.to_string_lossy().into_owned());
        for file in files {
            let raw = fs::read(&file)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            scanned_files += 1;
            let text = strip_comments(&raw);
            let rel = file
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| file.to_string_lossy().replace('\\', "/"));
            for pat in &patterns {
                for m in pat.re.find_iter(&text) {
                    let line = text[..m.start()].matches('\n').count() + 1;
                    ctx.fail(format!("{rel}:{line}: {} (minSdk 29)", pat.name));
                }
            }
        }
    }

    if !ctx.fails.is_empty() {
        eprintln!("[check-android-platform-apis] FAIL");
        for e in &ctx.fails {
            eprintln!("{e}");
        }
        return 1;
    }
    println!(
        "[check-android-platform-apis] PASS — {scanned_files} Kotlin/Java source files checked against minSdk 29 API constraints"
    );
    0
}
