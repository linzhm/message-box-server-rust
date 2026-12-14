use message_box_server_rust::{
    Identity, Limits, MessageBox,
    recipient_payment::{RecipientPaymentVerifier, RecipientVerificationError},
    runtime_config::FreeBoxPolicy,
};
use serde_json::{Value, json};
use std::{future::Future, pin::Pin, sync::Arc};

const RECIPIENT_FEE: u64 = 19;

#[tokio::test]
async fn recipient_only_matches_pinned_ts_without_operator_wallet() {
    struct VerifyFixture(Vec<u8>);
    impl RecipientPaymentVerifier for VerifyFixture {
        fn verify<'a>(
            &'a self,
            atomic_beef: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<bool, RecipientVerificationError>> + Send + 'a>>
        {
            Box::pin(async move { Ok(atomic_beef == self.0) })
        }
    }

    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/recipient-only-v1.json")).unwrap();
    assert_eq!(
        fixture["upstream"],
        "0eb7779e792bfe724a8ec5c7076c59704eccc414"
    );
    let request = &fixture["request"];
    let sender = Identity::from_verified_key(fixture["sender"].as_str().unwrap()).unwrap();
    let recipient =
        Identity::from_verified_key(request["message"]["recipient"].as_str().unwrap()).unwrap();
    let message_box = request["message"]["messageBox"].as_str().unwrap();
    let message_id = &request["message"]["messageId"];
    let beef: Vec<u8> = serde_json::from_value(request["payment"]["tx"].clone()).unwrap();

    let app = MessageBox::memory(
        Arc::new(FreeBoxPolicy::new([message_box.to_owned()])),
        Limits::default(),
    )
    .await
    .unwrap()
    .with_recipient_payment_verifier(Arc::new(VerifyFixture(beef)));
    let set = app
        .handle(
            "/permissions/set",
            Some(&recipient),
            &json!({"messageBox":message_box,"recipientFee":RECIPIENT_FEE}),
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
    let sent = app.handle("/sendMessage", Some(&sender), request).await;
    assert_eq!(
        json!({"status":sent.status,"body":sent.body}),
        fixture["sent"]
    );

    let poll = json!({"messageBox":message_box});
    let listed = app.handle("/listMessages", Some(&recipient), &poll).await;
    assert_eq!(listed.status, 200);
    let [row] = listed.body["messages"].as_array().unwrap().as_slice() else {
        panic!("expected one recipient message");
    };
    let expected = &fixture["listed"]["body"]["messages"][0];
    assert_eq!(row["messageId"], expected["messageId"]);
    assert_eq!(row["sender"], expected["sender"]);
    let body: Value = serde_json::from_str(row["body"].as_str().unwrap()).unwrap();
    let expected_body: Value = serde_json::from_str(expected["body"].as_str().unwrap()).unwrap();
    assert_eq!(body, expected_body);
    assert_eq!(body["payment"], request["payment"]);

    let ack = app
        .handle(
            "/acknowledgeMessage",
            Some(&recipient),
            &json!({"messageIds":[message_id]}),
        )
        .await;
    assert_eq!(
        json!({"status":ack.status,"body":ack.body}),
        fixture["acknowledged"]
    );

    let mut replay = request.clone();
    replay["message"]["messageId"] = json!("recipient-only-replay");
    let replayed = app.handle("/sendMessage", Some(&sender), &replay).await;
    assert_eq!(replayed.status, 409);
    assert_eq!(replayed.body["code"], "ERR_PAYMENT_REPLAYED");
    assert_eq!(
        app.handle("/listMessages", Some(&recipient), &poll)
            .await
            .body["messages"],
        json!([])
    );
}
