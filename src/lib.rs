//! `wardenfold` — a bounded, real, pure-Rust HTTP request-inspection engine (SQLi/XSS/path-
//! traversal/command-injection), filling the gap identified researching github.com/zentinelproxy:
//! we had zero HTTP-layer WAF anywhere in the stack. `sangsec` is host/EDR log-and-process
//! detection (Sigma/Wazuh/YARA-shaped rules over system events), not web-request inspection —
//! a genuinely different domain despite both being "security rule engines". bedrock's own
//! `native_lib.rs` feature-parity table cites "WAF / `guard` — `sang guard` (separate tool,
//! SangNet)" as covered; no such repo exists anywhere in this org — that citation is stale or
//! aspirational, not a real, checkable capability. This crate is the real one.
//!
//! **Precisely what this is NOT**: OWASP CRS itself (a ~15,000-line SecLang interpreter with
//! hundreds of rules, four paranoia levels, and a decade of adversarial hardening — see
//! `rules.rs`'s own doc for the honest scope of what's ported here instead: ~30 hand-written,
//! high-signal patterns across the same four categories CRS's own rule-ID ranges cover).
//!
//! # Shape
//! [`Engine::new()`] holds a rule set (default: [`rules::default_rules()`]) and a block
//! threshold. [`Engine::inspect`] scores a [`Request`] against every rule, sums matched
//! severities, and returns a [`Verdict`] — `blocked` once the score clears the threshold, mirroring
//! CRS's own anomaly-scoring model (many weak signals corroborate) rather than one-strike-blocks.
//!
//! # `agent` feature
//! With the `agent` feature, [`WardenAgent`] implements `relayfold_agents::Agent` directly —
//! wardenfold runs as a real out-of-process agent behind `relayfold-agents`' UDS protocol,
//! dogfooding that crate for its very first real consumer.

pub mod regex_lite;
pub mod rules;

pub use rules::Category;

/// The minimal request shape this engine inspects — independent of any specific HTTP framework
/// or the `relayfold_agents` wire protocol (that mapping lives in the `agent` feature below), so
/// the core engine has zero dependency on either.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    /// Inspected as UTF-8 (lossy) text. A disclosed scope limit: binary bodies (uploads,
    /// protobuf, etc.) are not meaningfully inspectable by a text-pattern engine like this one,
    /// and are not specifically excluded — they're just very unlikely to match anything.
    pub body: Vec<u8>,
}

/// One rule that matched, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedRule {
    pub id: &'static str,
    pub category: Category,
    pub severity: u32,
    /// Which part of the request matched — `"path"`, `"query"`, `"body"`, or `"header:<name>"`.
    pub field: String,
}

/// The result of inspecting one [`Request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub score: u32,
    pub matched: Vec<MatchedRule>,
    pub blocked: bool,
}

impl Verdict {
    #[must_use]
    pub fn categories(&self) -> Vec<Category> {
        let mut cats: Vec<Category> = Vec::new();
        for m in &self.matched {
            if !cats.contains(&m.category) {
                cats.push(m.category);
            }
        }
        cats
    }
}

/// Holds the compiled rule set and the block threshold. Cheap to construct (rule compilation is
/// the only real cost, and the default set is ~30 small patterns); a real deployment builds one
/// `Engine` and reuses it across every request rather than rebuilding per-call.
pub struct Engine {
    rules: Vec<rules::Rule>,
    threshold: u32,
}

impl Engine {
    /// The default rule set, threshold 5 — CRS's own default paranoia-level-1 inbound anomaly
    /// threshold, kept here as a familiar starting point rather than an arbitrary number.
    #[must_use]
    pub fn new() -> Self {
        Engine {
            rules: rules::default_rules(),
            threshold: 5,
        }
    }

    #[must_use]
    pub fn with_rules(rules: Vec<rules::Rule>) -> Self {
        Engine {
            rules,
            threshold: 5,
        }
    }

    #[must_use]
    pub fn threshold(mut self, threshold: u32) -> Self {
        self.threshold = threshold;
        self
    }

    /// Score `req` against every rule. Every field is checked against every rule (no early exit
    /// on first match) so `Verdict::matched` is always the complete signal set, not just enough
    /// to cross the threshold — a real deployment logging `matched` for triage needs the whole
    /// picture, not the first hit that happened to trip the block.
    #[must_use]
    pub fn inspect(&self, req: &Request) -> Verdict {
        let body_text = String::from_utf8_lossy(&req.body);
        let mut fields: Vec<(&str, &str)> = vec![
            ("path", req.path.as_str()),
            ("query", req.query.as_str()),
            ("body", body_text.as_ref()),
        ];
        let header_field_names: Vec<String> = req
            .headers
            .iter()
            .map(|(k, _)| format!("header:{k}"))
            .collect();
        for (name, (_, v)) in header_field_names.iter().zip(req.headers.iter()) {
            fields.push((name.as_str(), v.as_str()));
        }

        let mut matched = Vec::new();
        let mut score = 0u32;
        for rule in &self.rules {
            for (field_name, value) in &fields {
                if rule.pattern.is_match(value) {
                    score += rule.severity;
                    matched.push(MatchedRule {
                        id: rule.id,
                        category: rule.category,
                        severity: rule.severity,
                        field: (*field_name).to_string(),
                    });
                }
            }
        }

        Verdict {
            score,
            blocked: score >= self.threshold,
            matched,
        }
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "agent")]
mod agent {
    use crate::{Engine, Request};
    use relayfold_agents::{Agent, AgentRequest, Decision};

    /// [`relayfold_agents::Agent`] wrapping an [`Engine`] — a real out-of-process WAF agent.
    /// Blocks with `403` and a fixed body (never the matched-rule detail — echoing a `Verdict`'s
    /// contents back to the caller who triggered it would just be a reconnaissance oracle for
    /// tuning around the rule set) when `Engine::inspect` blocks; allows otherwise. Only the
    /// `RequestHeaders`/`RequestBody` phases are meaningful for a WAF (nothing to inspect on the
    /// way back out) — the two response phases always allow.
    pub struct WardenAgent {
        engine: Engine,
    }

    impl WardenAgent {
        #[must_use]
        pub fn new(engine: Engine) -> Self {
            WardenAgent { engine }
        }
    }

    impl Clone for WardenAgent {
        fn clone(&self) -> Self {
            // `Engine` isn't `Clone` (its `Rule`s hold a compiled `regex_lite::Regex`, which is
            // `Clone` — but there's no value in cloning per connection when `AgentRunner::serve`
            // clones the agent once per accepted connection). Sharing is the correct shape here;
            // `Engine` behind an `Arc` is the real fix if per-connection cloning cost ever
            // matters, deliberately not added speculatively before it's measured.
            WardenAgent {
                engine: Engine::with_rules(
                    self.engine
                        .rules
                        .iter()
                        .map(|r| crate::rules::Rule {
                            id: r.id,
                            category: r.category,
                            severity: r.severity,
                            pattern: r.pattern.clone(),
                        })
                        .collect(),
                )
                .threshold(self.engine.threshold),
            }
        }
    }

    fn to_request(req: &AgentRequest) -> Request {
        let (path, query) = req
            .path
            .split_once('?')
            .map_or_else(|| (req.path.as_str(), ""), |(p, q)| (p, q));
        Request {
            method: req.method.clone(),
            path: path.to_string(),
            query: query.to_string(),
            headers: req.headers.clone(),
            body: req.body.clone(),
        }
    }

    impl Agent for WardenAgent {
        async fn on_call(&self, request: &AgentRequest) -> Decision {
            match request.phase {
                relayfold_agents::Phase::RequestHeaders | relayfold_agents::Phase::RequestBody => {
                    let verdict = self.engine.inspect(&to_request(request));
                    if verdict.blocked {
                        Decision::deny()
                            .with_status(403)
                            .with_body("request blocked by wardenfold".to_string())
                            .build()
                    } else {
                        Decision::Allow
                    }
                }
                relayfold_agents::Phase::ResponseHeaders
                | relayfold_agents::Phase::ResponseBody => Decision::Allow,
            }
        }
    }
}

#[cfg(feature = "agent")]
pub use agent::WardenAgent;

#[cfg(test)]
mod tests {
    use super::*;

    fn req(path: &str, query: &str, body: &str) -> Request {
        Request {
            method: "GET".into(),
            path: path.into(),
            query: query.into(),
            headers: vec![],
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn a_clean_benign_request_is_never_blocked() {
        let engine = Engine::new();
        let v = engine.inspect(&req("/api/users/42", "sort=name&order=asc", ""));
        assert_eq!(v.score, 0);
        assert!(!v.blocked);
        assert!(v.matched.is_empty());
    }

    #[test]
    fn a_second_clean_request_with_realistic_json_body_is_never_blocked() {
        let engine = Engine::new();
        let v = engine.inspect(&req(
            "/api/comments",
            "",
            r#"{"text":"great post, thanks for sharing!"}"#,
        ));
        assert!(!v.blocked, "matched: {:?}", v.matched);
    }

    #[test]
    fn classic_union_select_sqli_is_blocked() {
        let engine = Engine::new();
        let v = engine.inspect(&req(
            "/products",
            "id=1 UNION SELECT username,password FROM users",
            "",
        ));
        assert!(v.blocked, "score {} matched {:?}", v.score, v.matched);
        assert!(v.categories().contains(&Category::SqlInjection));
    }

    #[test]
    fn classic_or_1_equals_1_sqli_is_blocked() {
        let engine = Engine::new();
        let v = engine.inspect(&req("/login", "user=admin' or 1=1 --", ""));
        assert!(v.blocked, "score {} matched {:?}", v.score, v.matched);
    }

    #[test]
    fn sleep_based_blind_sqli_is_blocked() {
        let engine = Engine::new();
        let v = engine.inspect(&req("/search", "q=1' AND SLEEP(5)--", ""));
        assert!(v.blocked, "score {} matched {:?}", v.score, v.matched);
    }

    #[test]
    fn script_tag_xss_is_blocked() {
        let engine = Engine::new();
        let v = engine.inspect(&req("/comment", "", "<script>document.cookie</script>"));
        assert!(v.blocked, "score {} matched {:?}", v.score, v.matched);
        assert!(v.categories().contains(&Category::Xss));
    }

    #[test]
    fn img_onerror_xss_payload_is_blocked() {
        let engine = Engine::new();
        let v = engine.inspect(&req("/profile", "name=<img src=x onerror=alert(1)>", ""));
        assert!(v.blocked, "score {} matched {:?}", v.score, v.matched);
    }

    #[test]
    fn dotdot_slash_path_traversal_is_blocked() {
        let engine = Engine::new();
        let v = engine.inspect(&req("/files/../../../../etc/passwd", "", ""));
        assert!(v.blocked, "score {} matched {:?}", v.score, v.matched);
        assert!(v.categories().contains(&Category::PathTraversal));
    }

    #[test]
    fn encoded_traversal_is_blocked() {
        let engine = Engine::new();
        let v = engine.inspect(&req("/download", "file=%2e%2e%2f%2e%2e%2fetc%2fpasswd", ""));
        assert!(v.blocked, "score {} matched {:?}", v.score, v.matched);
    }

    #[test]
    fn semicolon_cat_command_injection_is_blocked() {
        let engine = Engine::new();
        let v = engine.inspect(&req("/ping", "host=127.0.0.1; cat /etc/passwd", ""));
        assert!(v.blocked, "score {} matched {:?}", v.score, v.matched);
        assert!(v.categories().contains(&Category::CommandInjection));
    }

    #[test]
    fn command_substitution_injection_is_blocked() {
        let engine = Engine::new();
        let v = engine.inspect(&req("/run", "cmd=$(whoami)", ""));
        assert!(v.blocked, "score {} matched {:?}", v.score, v.matched);
    }

    #[test]
    fn a_single_weak_signal_below_threshold_is_not_blocked() {
        // A bare `/*` matches only `sqli-inline-comment` (severity 2) — below the default
        // threshold of 5. Proves scoring accumulates rather than one-strike-blocking on a
        // low-severity rule.
        let engine = Engine::new();
        let v = engine.inspect(&req("/notes", "", "see /* the docs */ for details"));
        assert!(!v.blocked, "score {} matched {:?}", v.score, v.matched);
        assert_eq!(v.score, 2);
    }

    #[test]
    fn a_custom_threshold_is_honored() {
        let engine = Engine::new().threshold(1);
        let v = engine.inspect(&req("/notes", "", "see /* the docs */ for details"));
        assert!(
            v.blocked,
            "score {} should have cleared threshold 1",
            v.score
        );
    }

    #[test]
    fn header_values_are_inspected_too() {
        let engine = Engine::new();
        let mut r = req("/api/data", "", "");
        r.headers
            .push(("x-forwarded-host".into(), "'; DROP TABLE users; --".into()));
        let v = engine.inspect(&r);
        assert!(v.blocked, "score {} matched {:?}", v.score, v.matched);
        assert!(v
            .matched
            .iter()
            .any(|m| m.field == "header:x-forwarded-host"));
    }

    #[test]
    fn matched_rules_report_which_field_and_category() {
        let engine = Engine::new();
        let v = engine.inspect(&req("/x", "id=1 UNION SELECT 1", ""));
        let hit = v
            .matched
            .iter()
            .find(|m| m.id == "sqli-union-select")
            .expect("union-select rule must fire");
        assert_eq!(hit.field, "query");
        assert_eq!(hit.category, Category::SqlInjection);
    }
}
