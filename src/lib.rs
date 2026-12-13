//! mcp-guard: security auditor for MCP server configs, AI agent rule files and `.env` leaks.

pub mod rules;
pub mod scanner;
pub mod types;

pub use scanner::scan_directory;
pub use types::{AuditReport, Finding, Severity};
