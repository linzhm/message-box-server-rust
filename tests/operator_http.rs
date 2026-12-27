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
    fn quote_script<'a>(&'a self, sender: &'a Identity, p: &'a str, s: &'a str) -> QuoteScript<'a> {
        Box::pin(async move {
            assert_eq!(sender.as_str(), key(1).identity_key().await.unwrap());
            assert_eq!(STANDARD.decode(p).unwrap().len(), 16);
            assert_eq!(STANDARD.decode(s).unwrap().len(), 16);
            let mut script = [0; 25];
            if !self.1 {
                script[..3].copy_from_slice(&[0x76, 0xa9, 0x14]);
                script[23..].copy_from_slice(&[0x88, 0xac]);
            }
            Ok(script)
        })
    }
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
            .request(r.method().clone(), url)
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
async fn signed_request(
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
    let (route, query) = path.split_at(path.find('?').unwrap_or(path.len()));
    let get = route == "/permissions/quote";
    let body = if get {
        vec![]
    } else {
        body.to_string().into_bytes()
    };
    let frame = encode_request_frame(&PreparedRequestFrame {
        request_id: [3; 32],
        method: if get { "GET" } else { "POST" },
        path: Some(route),
        query: get.then_some(query),
        headers: &[("content-type", "application/json")],
        body: (!get).then_some(body.as_slice()),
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
    let r = if get {
        Request::get(path)
            .header("host", "localhost")
            .header("content-type", "application/json")
    } else {
        request(path)
    }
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
    signed_request(&a, &sender, send, json!({"message":body["message"]}), 400).await;
    signed_request(&a, &recipient, send, body.clone(), 400).await;
    assert_eq!(receiver.0.load(Ordering::SeqCst), 0);
    assert_eq!(
        signed_request(&a, &recipient, "/listMessages", list.clone(), 200).await["messages"],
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
    signed_request(&rejected, &sender, send, body.clone(), 409).await;
    signed_request(&rejected, &sender, send, body.clone(), 409).await;
    assert_eq!(merged.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        signed_request(&rejected, &recipient, "/listMessages", list.clone(), 200).await["messages"],
        json!([])
    );
    signed_request(&a, &sender, send, body.clone(), 200).await;
    let inbox = signed_request(&a, &recipient, "/listMessages", list.clone(), 200).await;
    assert_eq!(inbox["messages"].as_array().unwrap().len(), 1);
    signed_request(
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
    signed_request(&a, &sender, send, body.clone(), 409).await;
    let mut changed = body.clone();
    changed["message"]["messageId"] = json!("another-order");
    signed_request(&a, &sender, send, changed, 409).await;
    // Replace the synthetic subject's locktime and recompute its atomic txid.
    use sha2::{Digest, Sha256};
    let mut tx: Vec<u8> = serde_json::from_value(body["payment"]["tx"].clone()).unwrap();
    let start = tx.len() - 5;
    tx[start] = 1;
    let id = Sha256::digest(Sha256::digest(&tx[63..158]));
    tx[4..36].copy_from_slice(&id);
    body["payment"]["tx"] = json!(tx);
    signed_request(&a, &sender, send, body.clone(), 409).await;
    assert_eq!(receiver.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        signed_request(&a, &recipient, "/listMessages", list, 200).await["messages"],
        json!([])
    );
    body["message"]["messageBox"] = json!("free");
    signed_request(&a, &sender, send, json!({"message":body["message"]}), 200).await;
}

#[tokio::test]
async fn authenticated_target_is_optional_and_does_not_charge() {
    let dir = tempfile::tempdir().unwrap();
    let sessions = SqliteAuthSessionStore::open(dir.path().join("auth"), Default::default())
        .await
        .unwrap();
    let server = key(3);
    let sender = key(1);
    let recipient = key(2).identity_key().await.unwrap();
    let base = format!("/permissions/quote?messageBox=payment_inbox&recipient={recipient}");
    let path = format!("{base}&operatorTarget=1&senderIdentityKey={recipient}");
    let app = MessageBox::open(dir.path().join("db"), Arc::new(Pricing), Limits::default())
        .await
        .unwrap();
    signed_request(
        &HttpAuthAdapter::new(&app, &server, &sessions),
        &sender,
        &path,
        json!({}),
        503,
    )
    .await;
    let app = app.with_operator_payment_wallet(Arc::new(Synthetic(AtomicUsize::new(0), true)));
    signed_request(
        &HttpAuthAdapter::new(&app, &server, &sessions),
        &sender,
        &path,
        json!({}),
        503,
    )
    .await;
    let receiver = Arc::new(Synthetic(AtomicUsize::new(0), false));
    let app = app.with_operator_payment_wallet(receiver.clone());
    let a = HttpAuthAdapter::new(&app, &server, &sessions);
    assert_eq!(
        signed_request(&a, &sender, &base, json!({}), 200).await["quote"],
        json!({"deliveryFee":10,"recipientFee":0})
    );
    assert_eq!(
        signed_request(
            &a,
            &sender,
            &path.replace("payment_inbox", "free"),
            json!({}),
            200
        )
        .await["quote"],
        json!({"deliveryFee":0,"recipientFee":0})
    );
    let q = signed_request(&a, &sender, &path, json!({}), 200).await;
    let t = &q["quote"]["operatorTarget"];
    assert_eq!(t["satoshis"], 10);
    assert_eq!(t["lockingScript"], format!("76a914{}88ac", "00".repeat(20)));
    assert_eq!(t["protocol"], "wallet payment");
    let rem = &t["paymentRemittance"];
    assert_eq!(
        rem["senderIdentityKey"],
        sender.identity_key().await.unwrap()
    );
    let other = signed_request(&a, &sender, &path, json!({}), 200).await;
    for field in ["derivationPrefix", "derivationSuffix"] {
        assert_eq!(
            STANDARD.decode(rem[field].as_str().unwrap()).unwrap().len(),
            16
        );
        assert_ne!(
            rem[field],
            other["quote"]["operatorTarget"]["paymentRemittance"][field]
        );
    }
    assert_eq!(receiver.0.load(Ordering::SeqCst), 0);
}
