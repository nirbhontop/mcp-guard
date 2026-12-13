use mcp_guard::{scan_directory, Severity};
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[31m";
const YELLOW: &str = "\x1b[33m";
const CYAN: &str = "\x1b[36m";
const GREEN: &str = "\x1b[32m";
const ORANGE: &str = "\x1b[38;5;208m";

fn color_severity(s: Severity) -> String {
    match s {
        Severity::Critical => format!("{BOLD}{RED}[CRITICAL]{RESET}"),
        Severity::High => format!("{ORANGE}[HIGH]{RESET}"),
        Severity::Medium => format!("{YELLOW}[MEDIUM]{RESET}"),
        Severity::Low => format!("{CYAN}[LOW]{RESET}"),
    }
}

fn run() -> io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out = &mut BufWriter::new(io::stdout().lock());

    if args.iter().any(|a| a == "--help" || a == "-h") {
        writeln!(
            out,
            "\n{BOLD}mcp-guard{RESET} — Security auditor for MCP servers & AI agent configs\n\nUsage:\n  mcp-guard [path] [--json] [--strict]\n\nOptions:\n  --json     Output machine-readable JSON report\n  --strict   Exit with code 1 if any findings are detected\n  -h, --help Show this help message\n"
        )?;
        out.flush()?;
        return Ok(ExitCode::SUCCESS);
    }

    let json_mode = args.iter().any(|a| a == "--json");
    let strict = args.iter().any(|a| a == "--strict");
    let target = args.iter().find(|a| !a.starts_with('-')).map(String::as_str).unwrap_or(".");

    let report = scan_directory(target);

    if json_mode {
        serde_json::to_writer_pretty(&mut *out, &report).map_err(io::Error::other)?;
        writeln!(out)?;
    } else {
        writeln!(out, "\n{BOLD}{ORANGE}■ MCP-GUARD SECURITY AUDIT{RESET}")?;
        writeln!(out, "{DIM}Target: {}{RESET}", report.scanned_path)?;
        writeln!(out, "{DIM}Config/Rule files inspected: {}{RESET}\n", report.files_checked)?;

        if report.findings.is_empty() {
            writeln!(out, "{GREEN}✔ No security issues detected.{RESET}")?;
        } else {
            for f in &report.findings {
                let loc = match f.line {
                    Some(l) => format!("{}:{}", f.file, l),
                    None => f.file.clone(),
                };
                writeln!(out, "{} {BOLD}{}{RESET} ({})", color_severity(f.severity), f.title, f.rule_id)?;
                writeln!(out, "  {DIM}Location:{RESET} {loc}")?;
                writeln!(out, "  {DIM}Detail:{RESET}   {}", f.detail)?;
                writeln!(out, "  {DIM}Fix:{RESET}      {}\n", f.remediation)?;
            }
        }

        let sc = if report.score >= 80 { GREEN } else if report.score >= 50 { YELLOW } else { RED };
        writeln!(out, "{BOLD}Security Score:{RESET} {sc}{}/100{RESET}\n", report.score)?;
    }
    out.flush()?;

    let crit_high = report.findings.iter().any(|f| matches!(f.severity, Severity::Critical | Severity::High));
    Ok(if crit_high || (strict && !report.findings.is_empty()) { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn main() -> ExitCode {
    match run() {
        Ok(c) => c,
        // A closed pipe (e.g. `| head`) is not an error worth reporting.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mcp-guard: {e}");
            ExitCode::from(2)
        }
    }
}
