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

struct Pricing(String);
impl DeliveryPolicy for Pricing {
    fn evaluate(&self, _: &Identity, _: &str, _: &str) -> Result<Decision, PolicyError> {
        Ok(Decision::Free)
    }
    fn delivery_fee(&self, name: &str) -> Result<i64, PolicyError> {
        Ok(if name == self.0 { 37 } else { 0 })
    }
}

struct PaymentFixture {
    payment: Value,
    approvals: AtomicUsize,
}

impl RecipientPaymentVerifier for PaymentFixture {
    fn verify<'a>(
        &'a self,
        tx: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<bool, RecipientVerificationError>> + Send + 'a>> {
        Box::pin(async move { Ok(json!(tx) == self.payment["tx"]) })
    }
}

impl OperatorPaymentWallet for PaymentFixture {
    fn internalize<'a>(
        &'a self,
        request: OperatorWalletRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, OperatorWalletError>> + Send + 'a>> {
        Box::pin(async move {
            self.approvals.fetch_add(1, Ordering::Relaxed);
            assert_eq!(request.description, "MessageBox delivery payment");
            assert_eq!(request.output, &self.payment["outputs"][0]);
            assert_eq!(json!(request.transaction), self.payment["tx"]);
            assert_eq!(
                inspect_legacy_delivery_output(request.transaction, request.output, 37),
                Some(true)
            );
            Ok(json!({"accepted":true,"isMerge":false}))
        })
    }
}

async fn exercise(fixture: &Value, request: &Value, recover: bool) {
    let message = &request["message"];
    assert_eq!(message, &fixture["request"]["message"]);
    let sender = Identity::from_verified_key(fixture["sender"].as_str().unwrap()).unwrap();
    let recipient = Identity::from_verified_key(message["recipient"].as_str().unwrap()).unwrap();
    let message_box = message["messageBox"].as_str().unwrap();
    let recipient_fee = fixture["recipientFee"].as_u64().unwrap();
    let wallet = Arc::new(PaymentFixture {
        payment: request["payment"].clone(),
        approvals: AtomicUsize::new(0),
    });
    let tmp = tempfile::tempdir().unwrap();
    let database = tmp.path().join("messagebox.sqlite");
    let app = MessageBox::open(
        &database,
        Arc::new(Pricing(message_box.into())),
        Limits::default(),
    )
    .await
    .unwrap()
    .with_operator_payment_wallet(wallet.clone())
    .with_recipient_payment_verifier(wallet.clone());
    let set = app
        .handle(
            "/permissions/set",
            Some(&recipient),
            &json!({
                "messageBox":message_box,"recipientFee":recipient_fee,
            }),
        )
        .await;
    assert_eq!(set.status, 200);
    let quote = app
        .dispatch_http(
            "GET",
            "/permissions/quote",
            Some(&sender),
            &json!({"messageBox":message_box,"recipient":recipient.as_str()}),
            &json!({}),
        )
        .await
        .unwrap();
    assert_eq!(
        json!({"status":quote.status,"body":quote.body}),
        fixture["quote"]
    );
    let poll = json!({"messageBox":message_box});

    if recover {
        let pool = sqlx::SqlitePool::connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(&database),
        )
        .await
        .unwrap();
        sqlx::query("CREATE TRIGGER fail_claim BEFORE INSERT ON brc105_replay_claims BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END")
            .execute(&pool).await.unwrap();
        let failed = app.handle("/sendMessage", Some(&sender), request).await;
        assert_eq!(failed.status, 503);
        assert_eq!(wallet.approvals.load(Ordering::Relaxed), 1);
        assert_eq!(
            app.handle("/listMessages", Some(&recipient), &poll)
                .await
                .body["messages"],
            json!([])
        );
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
    assert_eq!(wallet.approvals.load(Ordering::Relaxed), 1);

    let listed = app.handle("/listMessages", Some(&recipient), &poll).await;
    let [row] = listed.body["messages"].as_array().unwrap().as_slice() else {
        panic!("expected one single-send receipt");
    };
    assert_eq!(row["messageId"], message["messageId"]);
    assert_eq!(row["sender"], sender.as_str());
    let stored: Value = serde_json::from_str(row["body"].as_str().unwrap()).unwrap();
    let mut expected = json!({"message":message["body"]});
    if recipient_fee > 0 {
        let mut remittance = request["payment"].clone();
        remittance["outputs"] = json!(&request["payment"]["outputs"].as_array().unwrap()[1..]);
        expected["payment"] = remittance;
    }
    assert_eq!(stored, expected);

    let ack = app
        .handle(
            "/acknowledgeMessage",
            Some(&recipient),
            &json!({"messageIds":[message["messageId"]]}),
        )
        .await;
    assert_eq!(
        json!({"status":ack.status,"body":ack.body}),
        fixture["acknowledged"]
    );
    let replay = app.handle("/sendMessage", Some(&sender), request).await;
    assert_eq!(replay.status, 409);
    assert_eq!(replay.body["code"], "ERR_PAYMENT_REPLAYED");
    assert_eq!(
        app.handle("/listMessages", Some(&recipient), &poll)
            .await
            .body["messages"],
        json!([])
    );

    let free = app.handle("/sendMessage", Some(&sender), &json!({
        "message":{"recipient":recipient.as_str(),"messageBox":"inbox","messageId":"free-single","body":message["body"]}
    })).await;
    assert_eq!(free.status, 200);
    assert_eq!(wallet.approvals.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn operator_singles_match_pinned_ts_and_recover() {
    for (source, rust_capture) in [
        (
            include_str!("fixtures/legacy-single-operator-only.json"),
            "MESSAGEBOX_OPERATOR_SINGLE_RUST_REQUEST",
        ),
        (
            include_str!("fixtures/legacy-single-combined.json"),
            "MESSAGEBOX_COMBINED_SINGLE_RUST_REQUEST",
        ),
        (include_str!("fixtures/legacy-single-split.json"), ""),
    ] {
        let fixture: Value = serde_json::from_str(source).unwrap();
        assert_eq!(
            fixture["upstream"],
            "0eb7779e792bfe724a8ec5c7076c59704eccc414"
        );
        exercise(&fixture, &fixture["request"], fixture["mode"] == "combined").await;
        println!("TS → Rust single: {}", fixture["mode"]);
        if let Some(path) = std::env::var_os(rust_capture).filter(|_| !rust_capture.is_empty()) {
            let rust: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(rust["upstream"], fixture["upstream"]);
            exercise(&fixture, &rust["request"], false).await;
            println!("Rust → Rust single: {}", fixture["mode"]);
        }
    }
}
