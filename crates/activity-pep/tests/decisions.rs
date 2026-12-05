#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::http::StatusCode;
use common::DecisionServer;
use serde_json::json;
use std::sync::atomic::Ordering;

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|&i| i.to_owned()).collect()
}

#[tokio::test]
async fn asks_once_per_distinct_set() {
    let server = DecisionServer::start().await;
    let (a, b, c, x) = ("https://a", "https://b", "https://c", "https://x");
    let parts = [list(&[a, b]), list(&[c]), list(&[a, b])];
    let decisions = server.decisions();
    let allowed = decisions.may_read(&list(&[b, x]), &parts).await;
    assert_eq!(allowed.unwrap(), [true, false, true]);

    let expected = json!({
        "subject": {"type": "identity", "id": b, "properties": {
            "iss": server.url,
            "arkavo_entitlements": [b, x],
        }},
        "action": {"name": "read"},
        "evaluations": [
            {"resource": {"type": "activity", "id": "0", "properties": {"attribute_value_fqns": [a, b]}}},
            {"resource": {"type": "activity", "id": "1", "properties": {"attribute_value_fqns": [c]}}},
        ],
        "options": {"evaluations_semantic": "execute_all"},
    });
    assert_eq!(*server.requests.lock().unwrap(), [expected]);
}

#[tokio::test]
async fn asks_nothing_when_there_are_no_parts() {
    let server = DecisionServer::start().await;
    let allowed = server.decisions().may_read(&list(&["a"]), &[]).await;
    assert!(allowed.unwrap().is_empty());
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn asks_nothing_when_there_are_no_pseudonyms() {
    let server = DecisionServer::start().await;
    let parts = [list(&["https://a"]), list(&["https://b"])];
    let allowed = server.decisions().may_read(&[], &parts).await;
    assert_eq!(allowed.unwrap(), [false, false]);
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn handles_trailing_slashes_on_urls() {
    use activity_pep::decisions::{Decisions, DecisionsConfig};

    let server = DecisionServer::start().await;
    let decisions = Decisions::new(DecisionsConfig {
        url: format!("{}/", server.url),
        issuer: format!("{}/", server.url),
        client_id: "activity".into(),
        client_secret: "secret".into(),
    })
    .unwrap();
    let allowed = decisions
        .may_read(&list(&["https://a"]), &[list(&["https://a"])])
        .await;
    assert_eq!(allowed.unwrap(), [true]);
}

#[tokio::test]
async fn refuses_when_unsure() {
    let server = DecisionServer::start().await;
    let decisions = server.decisions();
    let parts = [list(&["a"]), list(&["b"])];
    let yes = json!({"decision": true});
    // How the gateway answers when the platform didn't decide.
    let missing = json!({"decision": false, "context": {"error": {"message": "no decision"}}});
    for (status, answer) in [
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"evaluations": [yes, yes]}),
        ),
        (StatusCode::OK, json!({"evaluations": [yes]})),
        (StatusCode::OK, json!({"evaluations": [yes, yes, yes]})),
        (
            StatusCode::OK,
            json!({"evaluations": [yes, {"decision": "true"}]}),
        ),
        (StatusCode::OK, json!({"evaluations": [yes, {}]})),
        (StatusCode::OK, json!({"evaluations": [yes, missing]})),
        (StatusCode::OK, json!({})),
    ] {
        server.answer_with(status, answer.clone());
        let result = decisions.may_read(&list(&["a"]), &parts).await;
        assert!(result.is_err(), "{status} {answer}");
    }
}

#[tokio::test]
async fn reuses_its_token_until_its_refused() {
    let server = DecisionServer::start().await;
    let decisions = server.decisions();
    let (person, parts) = (list(&["https://a"]), [list(&["https://a"])]);
    let tokens = || server.token_requests.load(Ordering::SeqCst);
    decisions.may_read(&person, &parts).await.unwrap();
    decisions.may_read(&person, &parts).await.unwrap();
    assert_eq!(tokens(), 1);
    server.answer_with(StatusCode::UNAUTHORIZED, json!({}));
    assert!(decisions.may_read(&person, &parts).await.is_err());
    *server.answer.lock().unwrap() = None;
    decisions.may_read(&person, &parts).await.unwrap();
    assert_eq!(tokens(), 2);
}
