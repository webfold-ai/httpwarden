//! Real end-to-end proof `WardenAgent` works as an actual `relayfold_agents::Agent`: binds a
//! real Unix socket via `AgentRunner`, connects with a real `AgentClient`, and round-trips both
//! a malicious and a benign request over that real socket — not a unit test calling `on_call`
//! directly, which would prove the detection logic but not the wiring into the protocol crate
//! this whole gap was about (an out-of-process agent, not an in-process function call).

#![cfg(feature = "agent")]

use relayfold_agents::{AgentClient, AgentRequest, AgentRunner, Decision, Phase};
use wardenfold::{Engine, WardenAgent};

fn socket_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "wardenfold-agent-test-{name}-{}.sock",
        std::process::id()
    ))
}

#[tokio::test]
async fn a_real_uds_round_trip_blocks_sqli_and_allows_a_benign_request() {
    let socket = socket_path("sqli");
    let agent = WardenAgent::new(Engine::new());
    let runner = AgentRunner::new(agent).with_socket(&socket);
    let server = tokio::spawn(runner.serve());

    // A real, observable startup race (the listener needs a moment to actually bind) — the
    // same pattern relayfold-agents' own tests use, not papered over here either.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let client = AgentClient::new(&socket);

    let malicious = AgentRequest {
        phase: Phase::RequestHeaders,
        method: "GET".into(),
        path: "/products".into(),
        headers: vec![],
        body: b"".to_vec(),
    };
    let mut malicious_with_query = malicious.clone();
    malicious_with_query.path = "/products?id=1 UNION SELECT username,password FROM users".into();
    let decision = client
        .evaluate(&malicious_with_query)
        .await
        .expect("a live agent must answer");
    assert!(
        matches!(decision, Decision::Deny { status: 403, .. }),
        "SQLi payload must be denied, got {decision:?}"
    );

    let benign = AgentRequest {
        phase: Phase::RequestHeaders,
        method: "GET".into(),
        path: "/products?category=electronics".into(),
        headers: vec![],
        body: b"".to_vec(),
    };
    let decision = client
        .evaluate(&benign)
        .await
        .expect("a live agent must answer");
    assert_eq!(
        decision,
        Decision::Allow,
        "a benign request must be allowed, got {decision:?}"
    );

    server.abort();
    let _ = std::fs::remove_file(&socket);
}

#[tokio::test]
async fn response_phases_are_always_allowed_regardless_of_content() {
    let socket = socket_path("response-phase");
    let agent = WardenAgent::new(Engine::new());
    let runner = AgentRunner::new(agent).with_socket(&socket);
    let server = tokio::spawn(runner.serve());
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let client = AgentClient::new(&socket);
    let req = AgentRequest {
        phase: Phase::ResponseBody,
        method: "GET".into(),
        path: "/".into(),
        headers: vec![],
        body: b"<script>document.cookie</script>".to_vec(),
    };
    let decision = client
        .evaluate(&req)
        .await
        .expect("a live agent must answer");
    assert_eq!(
        decision,
        Decision::Allow,
        "response phases have nothing to inspect and must always allow"
    );

    server.abort();
    let _ = std::fs::remove_file(&socket);
}
