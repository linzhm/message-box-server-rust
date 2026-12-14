#[path = "support/synthetic_request_wallet.rs"]
mod synthetic_request_wallet;

use http::{HeaderMap, StatusCode};
use k256::SecretKey;
use message_box_server_rust::{
    Decision, DeliveryPolicy, Identity, Limits, MessageBox, PolicyError,
    payment_challenge::{PaymentDecision, evaluate_header_payment},
    payment_replay::{ReplayRetention, SqlitePaymentReplayStore},
};
use serde_json::{Value, json};
use std::sync::Arc;
use synthetic_request_wallet::FixtureWallet;

struct Policy;
impl DeliveryPolicy for Policy {
    fn evaluate(&self, _: &Identity, _: &str, _: &str) -> Result<Decision, PolicyError> {
        Ok(Decision::Free)
    }
}

#[tokio::test]
async fn header_challenge_receipt_and_replay_match_pinned_ts() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/brc105-header-v1.json")).unwrap();
    assert_eq!(
        fixture["upstream"],
        "0eb7779e792bfe724a8ec5c7076c59704eccc414"
    );
    let sender = Identity::from_verified_key(fixture["sender"].as_str().unwrap()).unwrap();
    let mut key = [0u8; 32];
    key[31] = 11;
    let key = SecretKey::from_slice(&key).unwrap();
    let wallet = FixtureWallet::new(key, sender.clone());
    let directory = tempfile::tempdir().unwrap();
    let app = MessageBox::open(
        directory.path().join("messages.sqlite"),
        Arc::new(Policy),
        Limits::default(),
    )
    .await
    .unwrap();
    let price = fixture["price"].as_u64().unwrap();
    let billing = directory.path().join("payments.sqlite");
    let replay = SqlitePaymentReplayStore::open(&billing, ReplayRetention::Forever)
        .await
        .unwrap();
    let empty = HeaderMap::new();
    let PaymentDecision::Rejected {
        status,
        headers,
        body,
    } = evaluate_header_payment(&wallet, &replay, &sender, price, &empty).await
    else {
        panic!("expected 402 challenge");
    };
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(body, fixture["challenge"]["body"]);
    assert_eq!(wallet.calls(), 0);
    for header in [
        "x-bsv-payment-version",
        "x-bsv-payment-satoshis-required",
        "x-bsv-payment-transports",
    ] {
        assert_eq!(
            headers[header].to_str().unwrap(),
            fixture["challenge"]["headers"][header].as_str().unwrap()
        );
    }
    if let Some(path) = std::env::var_os("MESSAGEBOX_BRC105_RUST_CHALLENGE") {
        let mut exchange = fixture.clone();
        exchange.as_object_mut().unwrap().remove("rawHeader");
        exchange.as_object_mut().unwrap().remove("txid");
        exchange["challenge"]["headers"]["x-bsv-payment-derivation-prefix"] =
            json!(headers["x-bsv-payment-derivation-prefix"].to_str().unwrap());
        std::fs::write(path, serde_json::to_vec_pretty(&exchange).unwrap()).unwrap();
    }
    assert!(matches!(
        evaluate_header_payment(&wallet, &replay, &sender, 0, &empty).await,
        PaymentDecision::Free
    ));
    drop(replay);

    let external_wires = [
        std::env::var_os("MESSAGEBOX_BRC105_TS_RUST_CHALLENGE"),
        std::env::var_os("MESSAGEBOX_BRC105_RUST_PAYMENT"),
    ]
    .into_iter()
    .flatten()
    .map(|path| serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap());
    for wire in std::iter::once(fixture.clone()).chain(external_wires) {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-bsv-payment",
            wire["rawHeader"].as_str().unwrap().parse().unwrap(),
        );
        let replay = SqlitePaymentReplayStore::open(&billing, ReplayRetention::Forever)
            .await
            .unwrap();
        let admitted = evaluate_header_payment(&wallet, &replay, &sender, price, &headers).await;
        let PaymentDecision::Paid(ref paid) = admitted else {
            match &admitted {
                PaymentDecision::Rejected { status, body, .. } => {
                    panic!("expected newly accepted payment, got {status}: {body}")
                }
                _ => panic!("expected newly accepted payment"),
            }
        };
        assert_eq!(paid.transaction_id, wire["txid"].as_str().unwrap());
        assert_eq!(paid.satoshis_paid, 55);
        assert_eq!(
            admitted.receipt_headers()["x-bsv-payment-satoshis-paid"],
            "55"
        );
        let response = app
            .dispatch_http(
                "POST",
                fixture["path"].as_str().unwrap(),
                Some(&sender),
                &json!({}),
                &fixture["body"],
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body["messages"], json!([]));
        if let Some(path) = std::env::var_os("MESSAGEBOX_BRC105_RUST_RECEIPT") {
            let headers = admitted.receipt_headers();
            let receipt = json!({
                "operator":fixture["operator"],
                "paid":headers["x-bsv-payment-satoshis-paid"].to_str().unwrap(),
            });
            std::fs::write(path, serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();
        }
        drop(replay);

        let replay = SqlitePaymentReplayStore::open(&billing, ReplayRetention::Forever)
            .await
            .unwrap();
        let PaymentDecision::Rejected {
            status,
            headers,
            body,
        } = evaluate_header_payment(&wallet, &replay, &sender, price, &headers).await
        else {
            panic!("expected 409 from persisted replay claim");
        };
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["code"], "ERR_PAYMENT_REPLAYED");
        assert!(!headers.contains_key("x-bsv-payment-satoshis-paid"));
    }
}
