use regex::Regex;
use std::path::PathBuf;

pub struct Ctx {
    pub root: PathBuf,
    pub fails: Vec<String>,
}

impl Ctx {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            fails: Vec::new(),
        }
    }

    #[allow(dead_code)]
    pub fn join(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    pub fn fail(&mut self, msg: impl Into<String>) {
        self.fails.push(msg.into());
    }
}

pub fn js_re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap_or_else(|e| panic!("invalid regex {pattern:?}: {e}"))
}

pub fn split_lines_js(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            out.push(&s[start..i]);
            i += 2;
            start = i;
        } else if bytes[i] == b'\n' {
            out.push(&s[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    out.push(&s[start..]);
    out
}
