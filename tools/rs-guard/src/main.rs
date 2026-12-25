mod actions_pinned;
mod android_apis;
mod util;

use std::path::PathBuf;

fn usage() -> ! {
    eprintln!("usage: rs-guard <check-actions-pinned|check-android-platform-apis> [--root <dir>]");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cmd: Option<String> = None;
    let mut root: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--root" {
            i += 1;
            if i >= args.len() {
                usage();
            }
            root = Some(args[i].clone());
        } else if let Some(rest) = a.strip_prefix("--root=") {
            root = Some(rest.to_string());
        } else if a == "-h" || a == "--help" {
            usage();
        } else if cmd.is_none() {
            cmd = Some(a.to_string());
        } else {
            usage();
        }
        i += 1;
    }
    let base = match root {
        Some(r) => PathBuf::from(r),
        None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    let base = base.canonicalize().unwrap_or(base);
    let Some(cmd) = cmd else { usage() };
    let code = match cmd.as_str() {
        "check-actions-pinned" => actions_pinned::run(&base),
        "check-android-platform-apis" => android_apis::run(&base),
        _ => usage(),
    };
    std::process::exit(code);
}
