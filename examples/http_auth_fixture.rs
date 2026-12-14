//! Test-only loopback HTTP harness with public test keys. Never deploy.
#![allow(dead_code)]
#[path = "../tests/support/synthetic_request_wallet.rs"]
mod synthetic_request_wallet;
mod fixture {
    #![allow(dead_code, unused_imports)]
    include!("../tests/auth_responder.rs");
    use crate::synthetic_request_wallet::FixtureWallet;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use message_box_server_rust::{
        Decision, DeliveryPolicy, Identity, Limits, MessageBox, PolicyError,
        auth_store::{AuthStoreOptions, SqliteAuthSessionStore},
        http_auth::HttpAuthAdapter,
        http_stream::handle_http_stream,
        local_auth_wallet::LocalAuthWallet,
        payment_challenge::{AuthenticatedRequestPayments, RequestPaymentGate},
        payment_replay::{ReplayRetention, SqlitePaymentReplayStore},
        recipient_payment::{RecipientPaymentVerifier, RecipientVerificationError},
        resource_config::{EnvironmentSnapshot, ResourceConfig},
        runtime_config::RuntimeConfig,
        runtime_resources::RuntimeResources,
    };
    use std::{convert::Infallible, future::Future, pin::Pin, sync::Arc};
    struct Free;
    impl DeliveryPolicy for Free {
        fn evaluate(&self, _: &Identity, _: &str, _: &str) -> Result<Decision, PolicyError> {
            Ok(Decision::Free)
        }
        fn delivery_fee(&self, message_box: &str) -> Result<i64, PolicyError> {
            Ok(if message_box == "paidbox" { 7 } else { 0 })
        }
    }
    struct SyntheticRecipient;
    impl RecipientPaymentVerifier for SyntheticRecipient {
        fn verify<'a>(
            &'a self,
            bytes: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<bool, RecipientVerificationError>> + Send + 'a>>
        {
            Box::pin(async move {
                Ok(message_box_server_rust::beef_subset::parse_atomic_beef_subset(bytes).is_some())
            })
        }
    }
    fn fixture_price(_: &str, path: &str, fields: &Value) -> u64 {
        if path == "/sendMessage"
            || (path == "/listMessages" && fields["messageBox"] == "request-payment")
        {
            55
        } else {
            0
        }
    }

    struct State {
        app: MessageBox,
        wallet: LocalAuthWallet,
        store: SqliteAuthSessionStore,
        payments: Option<Box<dyn AuthenticatedRequestPayments + Send>>,
    }
    async fn handle(
        req: Request<Incoming>,
        state: Arc<State>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let mut adapter = HttpAuthAdapter::new(&state.app, &state.wallet, &state.store);
        if let Some(payments) = &state.payments {
            adapter = adapter.with_request_payments(payments.as_ref());
        }
        let result = handle_http_stream(&adapter, req).await;
        let (parts, body) = result.into_parts();
        // Delay only after payment admission, the route and response signing.
        if std::env::var_os("AUTH_TEST_DELAY_PAID_RECEIPT").is_some()
            && parts.status.is_success()
            && parts.headers.contains_key("x-bsv-payment-satoshis-paid")
        {
            tokio::time::sleep(std::time::Duration::from_secs(6)).await;
        }
        Ok(Response::from_parts(parts, Full::new(Bytes::from(body))))
    }
    pub async fn run() {
        let path = std::env::var("AUTH_TEST_DB").expect("test database path");
        let route_prices = std::env::var_os("AUTH_TEST_ROUTE_PRICES").is_some();
        let mut app = MessageBox::open(&path, Arc::new(Free), Limits::default())
            .await
            .unwrap();
        let owner = Identity::from_verified_key(&key(&secret(2))).unwrap();
        let other = Identity::from_verified_key(&key(&secret(4))).unwrap();
        if !route_prices {
            assert_eq!(
                app.handle(
                    "/registerDevice",
                    Some(&owner),
                    &json!({"fcmToken":"client-secret-token","platform":"web"})
                )
                .await
                .status,
                200
            );
            assert_eq!(
                app.handle(
                    "/registerDevice",
                    Some(&other),
                    &json!({"fcmToken":"other-secret-token"})
                )
                .await
                .status,
                200
            );
            assert_eq!(app.handle("/sendMessage",Some(&other),&json!({"message":{"recipient":key(&secret(2)),"messageBox":"inbox","messageId":"sdk-message-1","body":"hello from test"}})).await.status,200);
        }
        let store = SqliteAuthSessionStore::open(&path, AuthStoreOptions::default())
            .await
            .unwrap();
        let payments: Option<Box<dyn AuthenticatedRequestPayments + Send>> =
            match std::env::var("AUTH_TEST_REQUEST_PAYMENT").ok().as_deref() {
                Some(mode @ ("header" | "multipart" | "runtime-header" | "runtime-multipart")) => {
                    app = app.with_recipient_payment_verifier(Arc::new(SyntheticRecipient));
                    let result = app
                        .handle(
                            "/permissions/set",
                            Some(&other),
                            &json!({"messageBox":"paidbox","recipientFee":19}),
                        )
                        .await;
                    assert_eq!(result.status, 200);
                    let wallet = FixtureWallet::new(secret(3), owner.clone());
                    let wallet = if route_prices {
                        wallet.with_route_prices()
                    } else {
                        wallet
                    };
                    let replay = SqlitePaymentReplayStore::open(&path, ReplayRetention::Forever)
                        .await
                        .unwrap();
                    if mode.starts_with("runtime-") {
                        let env = EnvironmentSnapshot::from([
                            ("MESSAGE_BOX_MONETIZATION_ENABLED".into(), "true".into()),
                            (
                                "MESSAGE_BOX_ENABLE_PAYMENT_MULTIPART".into(),
                                mode.ends_with("multipart").to_string(),
                            ),
                        ]);
                        let resources =
                            RuntimeResources::new(ResourceConfig::from_snapshot(&env).unwrap())
                                .unwrap();
                        let config = RuntimeConfig::parse_with_environment(
                            &json!({
                                "bind": "127.0.0.1:0", "dataDir": "/unused",
                                "identityKeyFile": "/unused/no-auth-identity-file",
                                "pricingMode": "ts-table",
                            }),
                            &env,
                        )
                        .unwrap();
                        config
                            .bind_request_payment_wallet(Some(wallet), replay, resources)
                            .unwrap()
                            .map(|gate| {
                                Box::new(gate) as Box<dyn AuthenticatedRequestPayments + Send>
                            })
                    } else {
                        let gate = RequestPaymentGate::new(
                            wallet,
                            replay,
                            fixture_price as fn(&str, &str, &Value) -> u64,
                        );
                        Some(Box::new(if mode == "multipart" {
                            gate.with_multipart()
                        } else {
                            gate
                        }))
                    }
                }
                Some(_) => panic!("expected a paid test mode"),
                None => None,
            };
        let state = Arc::new(State {
            app,
            wallet: LocalAuthWallet::new(secret(3)),
            store,
            payments,
        });
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        println!("{}", listener.local_addr().unwrap().port());
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let state = state.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req| handle(req, state.clone()));
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    }
}
#[tokio::main]
async fn main() {
    fixture::run().await;
}
