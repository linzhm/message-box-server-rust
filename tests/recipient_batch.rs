use message_box_server_rust::{
    Decision, DeliveryPolicy, Identity, Limits, MessageBox, PolicyError,
    legacy_delivery_amount::inspect_legacy_delivery_output,
    operator_payment::{OperatorPaymentWallet, OperatorWalletError, OperatorWalletRequest},
    recipient_payment::{RecipientPaymentVerifier, RecipientVerificationError},
};
use serde_json::{Value, json};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

struct FixtureVerifier {
    beef: Vec<u8>,
    calls: AtomicUsize,
}

impl RecipientPaymentVerifier for FixtureVerifier {
    fn verify<'a>(
        &'a self,
        atomic_beef: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<bool, RecipientVerificationError>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(atomic_beef == self.beef)
        })
    }
}

struct Pricing {
    box_name: String,
    delivery_fee: i64,
}

impl DeliveryPolicy for Pricing {
    fn evaluate(&self, _: &Identity, _: &str, _: &str) -> Result<Decision, PolicyError> {
        Ok(Decision::Free)
    }
    fn delivery_fee(&self, name: &str) -> Result<i64, PolicyError> {
        Ok(if name == self.box_name {
            self.delivery_fee
        } else {
            0
        })
    }
}

struct FixtureOperator {
    payment: Value,
    fee: u64,
    calls: AtomicUsize,
}

impl OperatorPaymentWallet for FixtureOperator {
    fn internalize<'a>(
        &'a self,
        request: OperatorWalletRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, OperatorWalletError>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            assert_eq!(json!(request.transaction), self.payment["tx"]);
            assert_eq!(request.output, &self.payment["outputs"][0]);
            assert_eq!(request.description, "MessageBox delivery payment (batch)");
            assert_eq!(
                inspect_legacy_delivery_output(request.transaction, request.output, self.fee),
                Some(true)
            );
            Ok(json!({"accepted":true,"isMerge":false}))
        })
    }
}

async fn compare_batch(fixture: &Value, request: &Value, recover: bool) {
    let message = &request["message"];
    assert_eq!(message, &fixture["request"]["message"]);
    let message_box = message["messageBox"].as_str().unwrap();
    let recipient_keys = message["recipients"].as_array().unwrap();
    let message_ids = message["messageId"].as_array().unwrap();
    let recipient_fees = fixture["fees"].as_array().unwrap();
    let sender = Identity::from_verified_key(fixture["sender"].as_str().unwrap()).unwrap();
    let payment = &request["payment"];
    let verifier = Arc::new(FixtureVerifier {
        beef: serde_json::from_value(payment["tx"].clone()).unwrap(),
        calls: AtomicUsize::new(0),
    });
    let free_box = "free-batch-regression";
    let operator_fee = fixture["operatorFee"].as_u64().unwrap_or(0);
    let offset = usize::from(operator_fee > 0);
    let wallet = Arc::new(FixtureOperator {
        payment: payment.clone(),
        fee: operator_fee * recipient_keys.len() as u64,
        calls: AtomicUsize::new(0),
    });
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("messages.sqlite");
    let app = MessageBox::open(
        &path,
        Arc::new(Pricing {
            box_name: message_box.to_owned(),
            delivery_fee: operator_fee as i64,
        }),
        Limits::default(),
    )
    .await
    .unwrap()
    .with_recipient_payment_verifier(verifier.clone());
    let app = if operator_fee > 0 {
        app.with_operator_payment_wallet(wallet.clone())
    } else {
        app
    };

    let recipients = recipient_keys
        .iter()
        .map(|key| Identity::from_verified_key(key.as_str().unwrap()).unwrap())
        .collect::<Vec<_>>();
    for (recipient, fee) in recipients.iter().zip(recipient_fees) {
        let set = app
            .handle(
                "/permissions/set",
                Some(recipient),
                &json!({"messageBox":message_box,"recipientFee":fee}),
            )
            .await;
        assert_eq!(set.status, 200);
    }
    let blocked = fixture["blocked"].as_array().cloned().unwrap_or_default();
    for key in &blocked {
        let recipient = Identity::from_verified_key(key.as_str().unwrap()).unwrap();
        let set = app
            .handle(
                "/permissions/set",
                Some(&recipient),
                &json!({
                    "messageBox":message_box, "recipientFee":-1,
                }),
            )
            .await;
        assert_eq!(set.status, 200);
    }
    let quoted = fixture
        .get("quotedRecipients")
        .unwrap_or(&message["recipients"]);
    if !blocked.is_empty() {
        let mut raw = request.clone();
        raw["message"]["recipients"] = quoted.clone();
        raw["message"]["messageId"] = json!([message_ids[0], message_ids[1], "raw-blocked-row"]);
        let refused = app.handle("/sendMessage", Some(&sender), &raw).await;
        assert_eq!(refused.status, 403);
        assert_eq!(refused.body["blockedRecipients"], json!(blocked));
        assert_eq!(wallet.calls.load(Ordering::Relaxed), 0);
    }
    let quote = app
        .dispatch_http(
            "GET",
            "/permissions/quote",
            Some(&sender),
            &json!({"messageBox":message_box,"recipient":quoted}),
            &json!({}),
        )
        .await
        .unwrap();
    assert_eq!(
        json!({"status":quote.status,"body":quote.body}),
        fixture["quote"]
    );
    if recover {
        assert!(operator_fee > 0);
        let pool = sqlx::SqlitePool::connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(&path),
        )
        .await
        .unwrap();
        sqlx::query("CREATE TRIGGER fail_claim BEFORE INSERT ON brc105_replay_claims BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END")
            .execute(&pool).await.unwrap();
        let first = app.handle("/sendMessage", Some(&sender), request).await;
        assert_eq!(first.status, 503);
        assert_eq!(first.body["code"], "ERR_PAYMENT_UNAVAILABLE");
        assert_eq!(wallet.calls.load(Ordering::Relaxed), 1);
        for recipient in &recipients {
            let list = app
                .handle(
                    "/listMessages",
                    Some(recipient),
                    &json!({"messageBox":message_box}),
                )
                .await;
            assert_eq!(list.body["messages"], json!([]));
        }
        sqlx::query("DROP TRIGGER fail_claim")
            .execute(&pool)
            .await
            .unwrap();
    }
    let sent = app.handle("/sendMessage", Some(&sender), request).await;
    assert_eq!(
        json!({"status":sent.status,"body":sent.body}),
        fixture["sent"]
    );
    let verifies_recipients = recipient_fees.iter().any(|fee| fee.as_u64().unwrap() > 0);
    let verification_count = if verifies_recipients {
        1 + usize::from(recover)
    } else {
        0
    };
    assert_eq!(verifier.calls.load(Ordering::Relaxed), verification_count);
    assert_eq!(wallet.calls.load(Ordering::Relaxed), offset);

    let poll = json!({"messageBox":message_box});
    for (index, recipient) in recipients.iter().enumerate() {
        let listed = app.handle("/listMessages", Some(recipient), &poll).await;
        assert_eq!(listed.status, 200);
        let [row] = listed.body["messages"].as_array().unwrap().as_slice() else {
            panic!("expected one isolated recipient message");
        };
        assert_eq!(row["messageId"], message_ids[index]);
        assert_eq!(row["sender"], sender.as_str());
        let stored: Value = serde_json::from_str(row["body"].as_str().unwrap()).unwrap();
        let mut expected = json!({"message":message["body"]});
        if recipient_fees[index].as_u64().unwrap() > 0 {
            let mut remittance = payment.clone();
            remittance["outputs"] = json!([payment["outputs"][index + offset]]);
            expected["payment"] = remittance;
        }
        assert_eq!(stored, expected);
        let ack = app
            .handle(
                "/acknowledgeMessage",
                Some(recipient),
                &json!({"messageIds":[message_ids[index]]}),
            )
            .await;
        assert_eq!(
            json!({"status":ack.status,"body":ack.body}),
            fixture["acknowledged"][index]
        );
    }

    let exact_replay = app.handle("/sendMessage", Some(&sender), request).await;
    assert_eq!(exact_replay.status, 409);
    assert_eq!(exact_replay.body["code"], "ERR_PAYMENT_REPLAYED");
    let mut replay = request.clone();
    replay["message"]["messageId"] = json!(["batch-replay-a", "batch-replay-b"]);
    let replayed = app.handle("/sendMessage", Some(&sender), &replay).await;
    assert_eq!(replayed.status, 409);
    assert_eq!(replayed.body["code"], "ERR_PAYMENT_REPLAYED");
    assert_eq!(wallet.calls.load(Ordering::Relaxed), offset);
    for recipient in &recipients {
        assert_eq!(
            app.handle("/listMessages", Some(recipient), &poll)
                .await
                .body["messages"],
            json!([])
        );
    }

    let free = app
        .handle(
            "/sendMessage",
            Some(&sender),
            &json!({"message":{
                "recipients":recipient_keys,
                "messageBox":free_box,
                "messageId":message_ids,
                "body":message["body"]
            }}),
        )
        .await;
    assert_eq!(free.status, 200);
    for (index, recipient) in recipients.iter().enumerate() {
        let list = app
            .handle(
                "/listMessages",
                Some(recipient),
                &json!({"messageBox":free_box}),
            )
            .await;
        let [row] = list.body["messages"].as_array().unwrap().as_slice() else {
            panic!("expected one free message per recipient");
        };
        assert_eq!(row["messageId"], message_ids[index]);
        assert_eq!(
            serde_json::from_str::<Value>(row["body"].as_str().unwrap()).unwrap(),
            json!({"message":message["body"]})
        );
    }
}

#[tokio::test]
async fn recipient_batch_matches_pinned_ts() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/recipient-paid-batch-v1.json")).unwrap();
    assert_eq!(
        fixture["upstream"],
        "0eb7779e792bfe724a8ec5c7076c59704eccc414"
    );
    compare_batch(&fixture, &fixture["request"], false).await;
    println!("TS client wire → Rust server: scoped paid batch, ack, replay refusal, free batch");
    if let Some(path) = std::env::var_os("MESSAGEBOX_PAID_BATCH_RUST_REQUEST") {
        let rust: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(rust["upstream"], fixture["upstream"]);
        compare_batch(&fixture, &rust["request"], false).await;
        println!(
            "Rust client wire → Rust server: scoped paid batch, ack, replay refusal, free batch"
        );
    }
}

#[tokio::test]
async fn legacy_operator_batches_match_pinned_ts() {
    for (source, rust_request) in [
        (
            include_str!("fixtures/combined-paid-batch-v1.json"),
            "MESSAGEBOX_COMBINED_BATCH_RUST_REQUEST",
        ),
        (
            include_str!("fixtures/operator-paid-batch-v1.json"),
            "MESSAGEBOX_OPERATOR_BATCH_RUST_REQUEST",
        ),
    ] {
        let fixture: Value = serde_json::from_str(source).unwrap();
        assert_eq!(
            fixture["upstream"],
            "0eb7779e792bfe724a8ec5c7076c59704eccc414"
        );
        compare_batch(&fixture, &fixture["request"], false).await;
        println!(
            "TS client wire → Rust server: {}",
            fixture["request"]["message"]["messageBox"]
        );
        if let Some(path) = std::env::var_os(rust_request) {
            let rust: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(rust["upstream"], fixture["upstream"]);
            compare_batch(&fixture, &rust["request"], false).await;
            println!(
                "Rust client wire → Rust server: {}",
                fixture["request"]["message"]["messageBox"]
            );
        }
    }
}

#[tokio::test]
async fn combined_batch_reuses_wallet_acceptance_after_replay_write_failure() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/combined-paid-batch-v1.json")).unwrap();
    compare_batch(&fixture, &fixture["request"], true).await;
}
