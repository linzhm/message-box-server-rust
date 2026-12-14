use message_box_server_rust::{
    Identity, Limits, MessageBox,
    recipient_payment::{RecipientPaymentVerifier, RecipientVerificationError},
    runtime_config::FreeBoxPolicy,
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

async fn compare_batch(fixture: &Value, request: &Value) {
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
    let app = MessageBox::memory(
        Arc::new(FreeBoxPolicy::new([
            message_box.to_owned(),
            free_box.to_owned(),
        ])),
        Limits::default(),
    )
    .await
    .unwrap()
    .with_recipient_payment_verifier(verifier.clone());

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
    let quote = app
        .dispatch_http(
            "GET",
            "/permissions/quote",
            Some(&sender),
            &json!({"messageBox":message_box,"recipient":recipient_keys}),
            &json!({}),
        )
        .await
        .unwrap();
    assert_eq!(
        json!({"status":quote.status,"body":quote.body}),
        fixture["quote"]
    );
    let sent = app.handle("/sendMessage", Some(&sender), request).await;
    assert_eq!(
        json!({"status":sent.status,"body":sent.body}),
        fixture["sent"]
    );
    assert_eq!(verifier.calls.load(Ordering::Relaxed), 1);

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
        let mut expected = payment.clone();
        expected["outputs"] = json!([payment["outputs"][index]]);
        assert_eq!(
            stored,
            json!({"message":message["body"],"payment":expected})
        );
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

    let mut replay = request.clone();
    replay["message"]["messageId"] = json!(["batch-replay-a", "batch-replay-b"]);
    let replayed = app.handle("/sendMessage", Some(&sender), &replay).await;
    assert_eq!(replayed.status, 409);
    assert_eq!(replayed.body["code"], "ERR_PAYMENT_REPLAYED");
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
    compare_batch(&fixture, &fixture["request"]).await;
    println!("TS client wire → Rust server: scoped paid batch, ack, replay refusal, free batch");
    if let Some(path) = std::env::var_os("MESSAGEBOX_PAID_BATCH_RUST_REQUEST") {
        let rust: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(rust["upstream"], fixture["upstream"]);
        compare_batch(&fixture, &rust["request"]).await;
        println!(
            "Rust client wire → Rust server: scoped paid batch, ack, replay refusal, free batch"
        );
    }
}
