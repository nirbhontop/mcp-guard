use crate::rules::{audit_mcp_json, audit_text_file};
use crate::types::{AuditReport, Finding, Severity};
use rayon::prelude::*;
use regex::Regex;
use std::fs;
use std::path::{Component, Path, PathBuf, MAIN_SEPARATOR};

const IGNORED_DIRS: [&str; 7] = ["node_modules", ".git", "dist", "build", ".next", "__pycache__", ".venv"];
const MCP_FILENAMES: [&str; 4] = ["mcp.json", ".mcp.json", "claude_desktop_config.json", "cline_mcp_settings.json"];
const RULE_FILENAMES: [&str; 7] = [
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    "copilot-instructions.md",
];

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Mcp,
    Rule,
    Env,
}

struct Candidate {
    path: PathBuf,
    kind: Kind,
}

#[derive(Default)]
struct Walk {
    candidates: Vec<Candidate>,
    has_env: bool,
}

/// Lexical equivalent of Node's `path.resolve` (no symlink resolution, `..` folded).
fn resolve(p: &Path) -> PathBuf {
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn walk(dir: &Path) -> Walk {
    let mut out = Walk::default();
    let Ok(rd) = fs::read_dir(dir) else { return out };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_cached_key(|e| e.file_name());

    // Original semantics: the `.cursor/rules/` check runs on the *absolute* path, so it is
    // true for every file below a directory whose path (plus separator) contains the segment.
    let marker = format!("{s}.cursor{s}rules{s}", s = MAIN_SEPARATOR);
    let in_cursor_rules = {
        let mut d = dir.to_string_lossy().into_owned();
        d.push(MAIN_SEPARATOR);
        d.contains(&marker)
    };

    // Each slot is either a finished file result or a subdirectory to walk. Subdirectories are
    // walked in parallel; results are merged back in sorted-entry order so output is deterministic.
    enum Slot {
        File(Option<Candidate>),
        Dir(PathBuf),
    }
    let mut slots: Vec<Slot> = Vec::with_capacity(entries.len());
    for entry in entries {
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        if IGNORED_DIRS.contains(&name.as_ref()) {
            continue;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            slots.push(Slot::Dir(entry.path()));
        } else if ft.is_file() {
            if name == ".env" {
                out.has_env = true;
            }
            let kind = if MCP_FILENAMES.contains(&name.as_ref()) {
                Some(Kind::Mcp)
            } else if RULE_FILENAMES.contains(&name.as_ref()) || in_cursor_rules {
                Some(Kind::Rule)
            } else if name.starts_with(".env") && name != ".env.example" {
                Some(Kind::Env)
            } else {
                None
            };
            slots.push(Slot::File(kind.map(|kind| Candidate { path: entry.path(), kind })));
        }
    }

    let merged: Vec<Walk> = slots
        .into_par_iter()
        .map(|slot| match slot {
            Slot::File(c) => Walk { candidates: c.into_iter().collect(), has_env: false },
            Slot::Dir(p) => walk(&p),
        })
        .collect();
    for m in merged {
        out.candidates.extend(m.candidates);
        out.has_env |= m.has_env;
    }
    out
}

pub fn scan_directory(target_dir: &str) -> AuditReport {
    let resolved = resolve(Path::new(target_dir));
    let w = walk(&resolved);

    let mut findings: Vec<Finding> = Vec::new();
    let mut files_checked = 0usize;

    if w.has_env {
        let gitignore = fs::read(resolved.join(".gitignore"))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let re = Regex::new(r"(?m)^[\s\x{FEFF}]*\.env(?-u:\b)").expect("gitignore re");
        if !re.is_match(&gitignore) {
            findings.push(Finding {
                rule_id: "ENV-001".into(),
                severity: Severity::High,
                file: ".env".into(),
                line: None,
                title: "Unignored .env File Detected".into(),
                detail: "A .env file exists in the workspace, but .env is not listed in .gitignore.".into(),
                remediation: "Add .env to your .gitignore file before committing.".into(),
            });
        }
    }

    let per_file: Vec<Option<Vec<Finding>>> = w
        .candidates
        .par_iter()
        .map(|c| {
            let bytes = fs::read(&c.path).ok()?;
            let content = String::from_utf8_lossy(&bytes);
            let rel = c.path.strip_prefix(&resolved).unwrap_or(&c.path).to_string_lossy().into_owned();
            Some(match c.kind {
                Kind::Mcp => {
                    let mut f = audit_mcp_json(&rel, &content);
                    f.extend(audit_text_file(&rel, &content, false));
                    f
                }
                Kind::Rule => audit_text_file(&rel, &content, true),
                Kind::Env => audit_text_file(&rel, &content, false),
            })
        })
        .collect();
    for f in per_file.into_iter().flatten() {
        files_checked += 1;
        findings.extend(f);
    }

    let penalty: i64 = findings.iter().map(|f| f.severity.weight()).sum();
    AuditReport {
        scanned_path: resolved.to_string_lossy().into_owned(),
        files_checked,
        findings,
        score: (100 - penalty).max(0),
    }
}
