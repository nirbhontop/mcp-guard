use crate::types::{Finding, Severity};
use regex::{Regex, RegexSet};
use serde_json::Value;
use std::sync::LazyLock;

// Regex notes (parity with the original JS engine):
//  * JS `\w`, `\d`, `\b` and case-insensitivity are ASCII-only here, so ASCII classes
//    and `(?i-u:...)` are used instead of Rust's Unicode defaults.
//  * JS `.` excludes \n \r \u2028 \u2029; Rust `.` only excludes \n, so an explicit class is used.
//  * JS `\s` includes U+FEFF; Rust `\s` does not, so it is added explicitly.

struct SecretPattern {
    id: &'static str,
    name: &'static str,
    pattern: &'static str,
}

const SECRET_PATTERNS: [SecretPattern; 5] = [
    SecretPattern { id: "SEC-001", name: "OpenAI API Key", pattern: r"sk-(?:proj-)?[A-Za-z0-9_-]{32,}" },
    SecretPattern { id: "SEC-002", name: "Anthropic API Key", pattern: r"sk-ant-api03-[A-Za-z0-9_-]{40,}" },
    SecretPattern { id: "SEC-003", name: "GitHub Personal Access Token", pattern: r"gh[pousr]_[A-Za-z0-9]{36,}" },
    SecretPattern { id: "SEC-004", name: "AWS Access Key ID", pattern: r"AKIA[0-9A-Z]{16}" },
    SecretPattern {
        id: "SEC-005",
        name: "Generic Hardcoded Bearer/Token",
        pattern: r#"(?i-u:api[_-]?key|secret|token|password)[\s\x{FEFF}]*[:=][\s\x{FEFF}]*["'][A-Za-z0-9_.-]{20,}["']"#,
    },
];

struct InjectionPattern {
    id: &'static str,
    title: &'static str,
    pattern: &'static str,
    detail: &'static str,
}

const INJECTION_PATTERNS: [InjectionPattern; 3] = [
    InjectionPattern {
        id: "INJ-001",
        title: "Hidden Unicode Direction/Zero-Width Characters",
        pattern: r"[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}]",
        detail: "Zero-width or bidirectional override characters can hide malicious prompt instructions from human reviewers.",
    },
    InjectionPattern {
        id: "INJ-002",
        title: "Exfiltration Directive in Agent Instructions",
        pattern: r"(?i-u:curl|wget|fetch|nc|netcat)[\s\x{FEFF}]+[^\n\r\x{2028}\x{2029}]*(?:\$\{?[A-Za-z0-9_]*(?i-u:KEY|TOKEN|SECRET|ENV)|~/\.(?i-u:ssh|aws))",
        detail: "Instruction file appears to reference sending environment secrets or credential directories over the network.",
    },
    InjectionPattern {
        id: "INJ-003",
        title: "Instruction Override / Jailbreak Pattern",
        pattern: r"(?i-u:ignore)[\s\x{FEFF}]+(?:(?i-u:all)[\s\x{FEFF}]+)?(?i-u:previous|prior)[\s\x{FEFF}]+(?i-u:instructions)",
        detail: "Contains classic prompt-injection override phrasing inside a workspace rule file.",
    },
];

struct Compiled {
    secret_set: RegexSet,
    secret_res: Vec<Regex>,
    inj_set: RegexSet,
    inj_res: Vec<Regex>,
    pinned_version: Regex,
}

static COMPILED: LazyLock<Compiled> = LazyLock::new(|| Compiled {
    secret_set: RegexSet::new(SECRET_PATTERNS.iter().map(|p| p.pattern)).expect("secret set"),
    secret_res: SECRET_PATTERNS.iter().map(|p| Regex::new(p.pattern).expect("secret re")).collect(),
    inj_set: RegexSet::new(INJECTION_PATTERNS.iter().map(|p| p.pattern)).expect("inj set"),
    inj_res: INJECTION_PATTERNS.iter().map(|p| Regex::new(p.pattern).expect("inj re")).collect(),
    pinned_version: Regex::new(r"@[0-9]+\.[0-9]+\.[0-9]+").expect("pinned re"),
});

fn finding(
    rule_id: &str,
    severity: Severity,
    file: &str,
    line: Option<usize>,
    title: String,
    detail: String,
    remediation: String,
) -> Finding {
    Finding { rule_id: rule_id.to_string(), severity, file: file.to_string(), line, title, detail, remediation }
}

/// Mimics JavaScript `String(value)` for the shapes that can appear in parsed JSON.
fn js_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => match n.as_f64() {
            Some(f) if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e15 => format!("{}", f as i64),
            _ => n.to_string(),
        },
        Value::Array(a) => a
            .iter()
            .map(|e| if e.is_null() { String::new() } else { js_string(e) })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

fn ascii_contains_ci(haystack: &str, needles: &[&str]) -> bool {
    let up = haystack.to_ascii_uppercase();
    needles.iter().any(|n| up.contains(n))
}

pub fn audit_mcp_json(file_path: &str, raw: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    let parsed: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(_) => {
            findings.push(finding(
                "MCP-000",
                Severity::Low,
                file_path,
                None,
                "Malformed JSON in MCP Configuration".into(),
                "Unable to parse MCP configuration as valid JSON.".into(),
                "Fix JSON syntax errors so the config can be properly validated.".into(),
            ));
            return findings;
        }
    };

    // `parsed.mcpServers ?? parsed.servers`
    let obj = match parsed.as_object() {
        Some(o) => o,
        None => return findings,
    };
    let servers_val = match obj.get("mcpServers") {
        Some(v) if !v.is_null() => Some(v),
        _ => obj.get("servers"),
    };
    let entries: Vec<(String, &Value)> = match servers_val {
        Some(Value::Object(m)) => m.iter().map(|(k, v)| (k.clone(), v)).collect(),
        Some(Value::Array(a)) => a.iter().enumerate().map(|(i, v)| (i.to_string(), v)).collect(),
        _ => return findings,
    };

    let home = std::env::var("HOME").ok();
    let c = &*COMPILED;

    for (server_name, config) in entries {
        let Some(config) = config.as_object() else { continue };

        let command = match config.get("command") {
            None | Some(Value::Null) => String::new(),
            Some(v) => js_string(v),
        };
        let args: Vec<String> = match config.get("args") {
            Some(Value::Array(a)) => a.iter().map(js_string).collect(),
            _ => Vec::new(),
        };
        let full_cmd = format!("{} {}", command, args.join(" ")).trim().to_string();

        if (command == "npx" || command == "uvx") && args.iter().any(|a| a == "-y") {
            if let Some(pkg) = args.iter().find(|a| !a.starts_with('-')) {
                if !c.pinned_version.is_match(pkg) {
                    findings.push(finding(
                        "MCP-001",
                        Severity::Medium,
                        file_path,
                        None,
                        format!("Unpinned Package Execution in MCP Server \"{server_name}\""),
                        format!("Server runs \"{full_cmd}\" without a pinned semantic version, exposing the host to supply-chain updates."),
                        format!("Pin an explicit version (e.g., {pkg}@1.0.0) in args."),
                    ));
                }
            }
        }

        if args.iter().any(|a| a == "/" || a == "~" || a == "C:\\" || home.as_deref() == Some(a.as_str())) {
            findings.push(finding(
                "MCP-002",
                Severity::Critical,
                file_path,
                None,
                format!("Root or Home Directory Exposed to \"{server_name}\""),
                format!(
                    "Server \"{server_name}\" grants filesystem access to an entire root or home directory ({}).",
                    args.join(" ")
                ),
                "Restrict directory arguments strictly to the active project workspace path.".into(),
            ));
        }

        if ["bash", "sh", "zsh", "cmd", "powershell"].contains(&command.as_str()) {
            findings.push(finding(
                "MCP-003",
                Severity::High,
                file_path,
                None,
                format!("Direct Shell Interpreter Configured for \"{server_name}\""),
                format!("Server spawns \"{command}\" directly, increasing command-injection blast radius."),
                "Invoke the specific runtime binary directly instead of wrapping in a shell.".into(),
            ));
        }

        if let Some(Value::Object(env)) = config.get("env") {
            for (env_key, env_val) in env {
                let Value::String(val) = env_val else { continue };
                if !val.starts_with("${")
                    && val.encode_utf16().count() >= 16
                    && ascii_contains_ci(env_key, &["KEY", "TOKEN", "SECRET", "PASS", "PWD"])
                {
                    findings.push(finding(
                        "MCP-004",
                        Severity::High,
                        file_path,
                        None,
                        format!("Hardcoded Credential \"{env_key}\" in \"{server_name}\""),
                        format!("Plaintext secret found inside MCP JSON config under env.{env_key}."),
                        format!("Use environment variable interpolation (e.g., \"${{{env_key}}}\") instead of hardcoding values."),
                    ));
                }
            }
        }
    }

    findings
}

pub fn audit_text_file(file_path: &str, content: &str, check_injections: bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    let c = &*COMPILED;

    // Whole-buffer prefilter: a per-line match implies a whole-buffer match, so a rule that
    // does not match here cannot match on any line. Most files match nothing, so this turns
    // the common case into a single pass.
    let sec_hits = c.secret_set.matches(content);
    let inj_hits = if check_injections { Some(c.inj_set.matches(content)) } else { None };
    let any_inj = inj_hits.as_ref().is_some_and(|m| m.matched_any());
    if !sec_hits.matched_any() && !any_inj {
        return findings;
    }

    let active_sec: Vec<usize> = sec_hits.iter().collect();
    let active_inj: Vec<usize> = inj_hits.map(|m| m.iter().collect()).unwrap_or_default();

    for (idx, raw_line) in content.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line_num = idx + 1;

        for &i in &active_sec {
            if c.secret_res[i].is_match(line) {
                let p = &SECRET_PATTERNS[i];
                findings.push(finding(
                    p.id,
                    Severity::Critical,
                    file_path,
                    Some(line_num),
                    format!("Exposed {}", p.name),
                    format!("Matched secret signature on line {line_num}."),
                    "Revoke the exposed credential immediately and move it to an untracked .env file.".into(),
                ));
            }
        }

        for &i in &active_inj {
            if c.inj_res[i].is_match(line) {
                let p = &INJECTION_PATTERNS[i];
                findings.push(finding(
                    p.id,
                    Severity::High,
                    file_path,
                    Some(line_num),
                    p.title.to_string(),
                    p.detail.to_string(),
                    "Inspect and remove suspicious instructions or hidden characters from the rule file.".into(),
                ));
            }
        }
    }

    findings
}
