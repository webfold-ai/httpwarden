//! The bounded, hand-written detection rule set. **This is explicitly not OWASP CRS** — CRS is a
//! ~15,000-line SecLang rule language interpreter with hundreds of rules per category, tunable
//! paranoia levels, anomaly-score correlation across phases, and a decade of adversarial
//! hardening. Porting that is a project of its own, not a sitting's work. What's here is a
//! bounded set of the highest-signal, most-cited patterns from CRS's own public rule categories
//! (930xxx path traversal, 932xxx command injection, 941xxx XSS, 942xxx SQLi) — real detection
//! coverage for the textbook cases, not parity with a mature WAF's rule corpus.
//!
//! Scoring follows CRS's own anomaly-score shape: every matched rule adds its `severity` to a
//! running total; the caller (`Engine::inspect`) blocks once the total clears a threshold, rather
//! than blocking on the first match — the same "many weak signals corroborate" idea CRS's
//! paranoia levels encode, at one fixed level rather than four tunable ones.

use crate::regex_lite::{compile, Regex};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    SqlInjection,
    Xss,
    PathTraversal,
    CommandInjection,
}

impl Category {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Category::SqlInjection => "sqli",
            Category::Xss => "xss",
            Category::PathTraversal => "path_traversal",
            Category::CommandInjection => "command_injection",
        }
    }
}

pub struct Rule {
    pub id: &'static str,
    pub category: Category,
    pub severity: u32,
    pub pattern: Regex,
}

/// One compiled rule per pattern string. `expect`s on compile failure: every pattern here is a
/// fixed literal in this file, so a compile failure can only mean a typo introduced by an edit —
/// a real bug to catch at construction, not a runtime input to handle gracefully.
fn rule(id: &'static str, category: Category, severity: u32, pattern: &str) -> Rule {
    Rule {
        id,
        category,
        severity,
        pattern: compile(pattern).unwrap_or_else(|| {
            panic!("wardenfold rule {id:?}: pattern failed to compile: {pattern:?}")
        }),
    }
}

/// The default rule set. Grouped by category; see the module doc for what's deliberately NOT
/// covered.
#[must_use]
pub fn default_rules() -> Vec<Rule> {
    vec![
        // ── SQL injection (CRS 942xxx territory) ──────────────────────────────────────────────
        rule(
            "sqli-union-select",
            Category::SqlInjection,
            5,
            r"(?i)union(?: +all)? +select",
        ),
        rule(
            "sqli-or-tautology-numeric",
            Category::SqlInjection,
            5,
            r"(?i)or +[0-9]+ *= *[0-9]+",
        ),
        rule(
            "sqli-or-tautology-quoted",
            Category::SqlInjection,
            5,
            r"(?i)or +'[^']*' *= *'[^']*'",
        ),
        rule("sqli-comment-terminator", Category::SqlInjection, 3, r"--"),
        rule("sqli-inline-comment", Category::SqlInjection, 2, r"/\*"),
        rule(
            "sqli-stacked-drop-table",
            Category::SqlInjection,
            5,
            r"(?i); *drop +table",
        ),
        rule(
            "sqli-time-based-sleep",
            Category::SqlInjection,
            4,
            r"(?i)sleep\([0-9]+\)",
        ),
        rule(
            "sqli-time-based-benchmark",
            Category::SqlInjection,
            4,
            r"(?i)benchmark\(",
        ),
        rule(
            "sqli-mssql-xp-cmdshell",
            Category::SqlInjection,
            5,
            r"(?i)xp_cmdshell",
        ),
        rule(
            "sqli-information-schema",
            Category::SqlInjection,
            3,
            r"(?i)information_schema",
        ),
        rule(
            "sqli-classic-quote-or",
            Category::SqlInjection,
            4,
            r"' +or +",
        ),
        // ── Cross-site scripting (CRS 941xxx territory) ───────────────────────────────────────
        rule("xss-script-tag-open", Category::Xss, 5, r"(?i)<script"),
        rule("xss-onerror-handler", Category::Xss, 4, r"(?i)onerror *="),
        rule("xss-onload-handler", Category::Xss, 4, r"(?i)onload *="),
        rule("xss-onclick-handler", Category::Xss, 3, r"(?i)onclick *="),
        rule("xss-javascript-uri", Category::Xss, 4, r"(?i)javascript:"),
        rule("xss-svg-tag", Category::Xss, 3, r"(?i)<svg"),
        rule("xss-iframe-tag", Category::Xss, 3, r"(?i)<iframe"),
        rule(
            "xss-document-cookie",
            Category::Xss,
            3,
            r"(?i)document\.cookie",
        ),
        rule("xss-img-tag", Category::Xss, 2, r"(?i)<img"),
        // ── Path traversal (CRS 930xxx territory) ─────────────────────────────────────────────
        rule(
            "traversal-dotdot-slash",
            Category::PathTraversal,
            5,
            r"\.\./",
        ),
        rule(
            "traversal-dotdot-backslash",
            Category::PathTraversal,
            5,
            r"\.\.\\",
        ),
        rule(
            "traversal-encoded-dotdot",
            Category::PathTraversal,
            5,
            r"(?i)%2e%2e(?:%2f|/)",
        ),
        rule(
            "traversal-etc-passwd",
            Category::PathTraversal,
            5,
            r"(?i)/etc/passwd",
        ),
        rule(
            "traversal-etc-shadow",
            Category::PathTraversal,
            5,
            r"(?i)/etc/shadow",
        ),
        rule(
            "traversal-windows-ini",
            Category::PathTraversal,
            4,
            r"(?i)win\.ini",
        ),
        rule("traversal-null-byte", Category::PathTraversal, 4, r"%00"),
        // ── Command injection (CRS 932xxx territory) ──────────────────────────────────────────
        rule(
            "cmdi-semicolon-cat",
            Category::CommandInjection,
            5,
            r"(?i); *cat +/",
        ),
        rule(
            "cmdi-pipe-netcat",
            Category::CommandInjection,
            5,
            r"(?i)\| *nc ",
        ),
        rule(
            "cmdi-command-substitution-dollar",
            Category::CommandInjection,
            5,
            r"\$\(",
        ),
        rule(
            "cmdi-backtick-substitution",
            Category::CommandInjection,
            5,
            "`",
        ),
        rule(
            "cmdi-chained-wget",
            Category::CommandInjection,
            4,
            r"(?i)(?:&&|;) *wget ",
        ),
        rule(
            "cmdi-chained-curl",
            Category::CommandInjection,
            3,
            r"(?i)\| *curl ",
        ),
        rule(
            "cmdi-etc-passwd-read",
            Category::CommandInjection,
            3,
            r"(?i)cat +/etc/passwd",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_default_rule_compiles() {
        // `default_rules()` itself panics on a bad pattern, so calling it is the test.
        let rules = default_rules();
        assert!(
            rules.len() > 20,
            "expected a real rule set, got {}",
            rules.len()
        );
    }

    #[test]
    fn rule_ids_are_unique() {
        let rules = default_rules();
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        let mut deduped = ids.clone();
        deduped.dedup();
        assert_eq!(ids.len(), deduped.len(), "duplicate rule id found");
    }
}
