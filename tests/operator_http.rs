//! Signed loopback HTTP. Synthetic transaction and receipt, no funds.
use base64::{Engine, engine::general_purpose::STANDARD};
use http::Request;
use message_box_server_rust::{
    auth_frame::{PreparedRequestFrame, encode_request_frame},
    auth_responder::AuthWallet,
    auth_store::SqliteAuthSessionStore,
    http_auth::HttpAuthAdapter,
    local_auth_wallet::LocalAuthWallet,
    operator_payment::*,
    *,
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

struct Pricing;
impl DeliveryPolicy for Pricing {
    fn evaluate(&self, _: &Identity, _: &str, _: &str) -> Result<Decision, PolicyError> {
        Ok(Decision::Free)
    }
    fn delivery_fee(&self, name: &str) -> Result<i64, PolicyError> {
        Ok(if name == "payment_inbox" { 10 } else { 0 })
    }
}
struct Synthetic(AtomicUsize, bool);
impl OperatorPaymentWallet for Synthetic {
    fn internalize<'a>(
        &'a self,
        r: OperatorWalletRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Receipt, OperatorWalletError>> + Send + 'a>> {
        Box::pin(async move {
            assert_eq!(r.satoshis, 37);
            assert_eq!(r.args.outputs.len(), 1);
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Receipt {
                txid: hex::encode(r.args.tx[4..36].iter().rev().copied().collect::<Vec<_>>()),
                satoshis: 37,
                accepted: true,
                is_merge: self.1,
            })
        })
    }
}
fn key(n: u8) -> LocalAuthWallet {
    LocalAuthWallet::new(k256::SecretKey::from_slice(&[n; 32]).unwrap())
}
type Adapter<'a> = HttpAuthAdapter<'a, LocalAuthWallet, SqliteAuthSessionStore>;
async fn exchange(a: &Adapter<'_>, r: Request<Vec<u8>>) -> http::Response<Vec<u8>> {
    use hyper::{server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}{}", listener.local_addr().unwrap(), r.uri());
    let serve = async {
        let (stream, _) = listener.accept().await.unwrap();
        http1::Builder::new()
            .keep_alive(false)
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|req| async {
                    let response = http_stream::handle_http_stream(a, req).await;
                    Ok::<_, std::convert::Infallible>(
                        response.map(|body| http_body_util::Full::new(bytes::Bytes::from(body))),
                    )
                }),
            )
            .await
            .unwrap();
    };
    let send = async {
        let reply = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .post(url)
            .headers(r.headers().clone())
            .body(r.into_body())
            .send()
            .await
            .unwrap();
        http::Response::builder()
            .status(reply.status())
            .body(reply.bytes().await.unwrap().to_vec())
            .unwrap()
    };
    tokio::join!(serve, send).1
}
async fn post(
    a: &Adapter<'_>,
    peer: &LocalAuthWallet,
    path: &str,
    body: Value,
    status: u16,
) -> Value {
    let request = |p: &str| {
        Request::post(p)
            .header("host", "localhost")
            .header("content-type", "application/json")
    };
    let identity = peer.identity_key().await.unwrap();
    let initial = auth_nonce::create_nonce(peer, "self", None).await.unwrap();
    let hello = json!({"version":"0.1","messageType":"initialRequest","identityKey":identity,"initialNonce":initial});
    let reply = exchange(
        a,
        request("/.well-known/auth")
            .body(hello.to_string().into_bytes())
            .unwrap(),
    )
    .await;
    let session: Value = serde_json::from_slice(reply.body()).unwrap();
    assert_eq!(reply.status(), 200, "{session}");
    let your = session["initialNonce"].as_str().unwrap();
    let nonce = STANDARD.encode([1; 32]);
    let body = body.to_string().into_bytes();
    let frame = encode_request_frame(&PreparedRequestFrame {
        request_id: [3; 32],
        method: "POST",
        path: Some(path),
        query: None,
        headers: &[("content-type", "application/json")],
        body: Some(&body),
    })
    .unwrap();
    let sig = peer
        .sign_auth(
            session["identityKey"].as_str().unwrap(),
            &format!("{nonce} {your}"),
            &frame,
        )
        .await
        .unwrap();
    let r = request(path)
        .header("x-bsv-auth-version", "0.1")
        .header("x-bsv-auth-identity-key", identity)
        .header("x-bsv-auth-nonce", nonce)
        .header("x-bsv-auth-your-nonce", your)
        .header("x-bsv-auth-request-id", STANDARD.encode([3; 32]))
        .header("x-bsv-auth-signature", hex::encode(sig))
        .body(body)
        .unwrap();
    let response = exchange(a, r).await;
    let result: Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(response.status(), status, "{path} {result}");
    result
}
#[tokio::test]
async fn signed_operator_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let sessions = SqliteAuthSessionStore::open(dir.path().join("auth"), Default::default())
        .await
        .unwrap();
    let receiver = Arc::new(Synthetic(AtomicUsize::new(0), false));
    let app = MessageBox::open(dir.path().join("db"), Arc::new(Pricing), Limits::default())
        .await
        .unwrap()
        .with_operator_payment_wallet(receiver.clone());
    let server = key(3);
    let sender = key(1);
    let recipient = key(2);
    let a = HttpAuthAdapter::new(&app, &server, &sessions);
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/legacy-single-operator-only.json")).unwrap();
    let mut body = fixture["request"].clone();
    body["message"]["messageBox"] = json!("payment_inbox");
    body["message"]["recipient"] = json!(recipient.identity_key().await.unwrap());
    body["payment"]["outputs"][0]["paymentRemittance"]["senderIdentityKey"] =
        json!(sender.identity_key().await.unwrap());
    let list = json!({"messageBox":"payment_inbox"});
    let send = "/sendMessage";
    post(&a, &sender, send, json!({"message":body["message"]}), 400).await;
    post(&a, &recipient, send, body.clone(), 400).await;
    assert_eq!(receiver.0.load(Ordering::SeqCst), 0);
    assert_eq!(
        post(&a, &recipient, "/listMessages", list.clone(), 200).await["messages"],
        json!([])
    );
    let merged = Arc::new(Synthetic(AtomicUsize::new(0), true));
    let other = MessageBox::open(
        dir.path().join("merged"),
        Arc::new(Pricing),
        Limits::default(),
    )
    .await
    .unwrap()
    .with_operator_payment_wallet(merged.clone());
    let rejected = HttpAuthAdapter::new(&other, &server, &sessions);
    post(&rejected, &sender, send, body.clone(), 409).await;
    post(&rejected, &sender, send, body.clone(), 409).await;
    assert_eq!(merged.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        post(&rejected, &recipient, "/listMessages", list.clone(), 200).await["messages"],
        json!([])
    );
    post(&a, &sender, send, body.clone(), 200).await;
    let inbox = post(&a, &recipient, "/listMessages", list.clone(), 200).await;
    assert_eq!(inbox["messages"].as_array().unwrap().len(), 1);
    post(
        &a,
        &recipient,
        "/acknowledgeMessage",
        json!({"messageIds":[body["message"]["messageId"]],"messageBox":"payment_inbox"}),
        200,
    )
    .await;
    let reopened = MessageBox::open(dir.path().join("db"), Arc::new(Pricing), Limits::default())
        .await
        .unwrap()
        .with_operator_payment_wallet(receiver.clone());
    let a = HttpAuthAdapter::new(&reopened, &server, &sessions);
    post(&a, &sender, send, body.clone(), 409).await;
    let mut changed = body.clone();
    changed["message"]["messageId"] = json!("another-order");
    post(&a, &sender, send, changed, 409).await;
    // Replace the synthetic subject's locktime and recompute its atomic txid.
    use sha2::{Digest, Sha256};
    let mut tx: Vec<u8> = serde_json::from_value(body["payment"]["tx"].clone()).unwrap();
    let start = tx.len() - 5;
    tx[start] = 1;
    let id = Sha256::digest(Sha256::digest(&tx[63..158]));
    tx[4..36].copy_from_slice(&id);
    body["payment"]["tx"] = json!(tx);
    post(&a, &sender, send, body.clone(), 409).await;
    assert_eq!(receiver.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        post(&a, &recipient, "/listMessages", list, 200).await["messages"],
        json!([])
    );
    body["message"]["messageBox"] = json!("free");
    post(&a, &sender, send, json!({"message":body["message"]}), 200).await;
}
