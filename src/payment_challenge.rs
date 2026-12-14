//! Header-mode BRC-105 gate for an already-authenticated, priced request.
use crate::{
    Identity,
    auth_nonce::create_nonce,
    payment_stage::{
        PaymentStageError, PaymentWallet, ReplayClaims, WalletAcceptedAndClaimed,
        process_supplied_payment,
    },
};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::{Value, json};
use std::{future::Future, pin::Pin};

const MAX_SAFE_PRICE: u64 = 9_007_199_254_740_991;

pub enum PaymentDecision {
    Free,
    Paid(WalletAcceptedAndClaimed),
    Rejected {
        status: StatusCode,
        headers: HeaderMap,
        body: Value,
    },
}

impl PaymentDecision {
    /// Header to attach to the downstream response after a new acceptance.
    pub fn receipt_headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Self::Paid(payment) = self {
            headers.insert(
                "x-bsv-payment-satoshis-paid",
                HeaderValue::from(payment.satoshis_paid),
            );
        }
        headers
    }
}

/// Evaluate the fixed header flow before dispatch. The embedding transport
/// verifies the sender, enforces header-size budgets and prices the route.
/// The host dispatches only on `Free` or `Paid`, and attaches the receipt to
/// its authenticated downstream response.
pub async fn evaluate_header_payment(
    wallet: &impl PaymentWallet,
    replay: &impl ReplayClaims,
    sender: &Identity,
    price: u64,
    headers: &HeaderMap,
) -> PaymentDecision {
    evaluate_payment(
        wallet,
        replay,
        sender,
        price,
        single_payment_header(headers),
        false,
    )
    .await
}

fn single_payment_header(headers: &HeaderMap) -> Result<Option<&str>, ()> {
    let mut supplied = headers.get_all("x-bsv-payment").iter();
    let Some(value) = supplied.next() else {
        return Ok(None);
    };
    if supplied.next().is_some() {
        return Err(());
    }
    value.to_str().map(Some).map_err(|_| ())
}

/// Inputs from a verified HTTP request, after restoring an optional multipart body.
pub struct PricedRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub fields: &'a Value,
    pub headers: &'a HeaderMap,
    pub multipart_payment: Option<&'a str>,
}

pub trait AuthenticatedRequestPayments: Sync {
    fn supports_multipart(&self) -> bool;
    fn decide<'a>(
        &'a self,
        sender: &'a Identity,
        request: PricedRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = PaymentDecision> + Send + 'a>>;
}

/// Explicit policy and trusted wallet for the authenticated HTTP adapter.
pub struct RequestPaymentGate<W, R, P> {
    wallet: W,
    replay: R,
    price: P,
    multipart: bool,
}

impl<W, R, P> RequestPaymentGate<W, R, P> {
    pub fn new(wallet: W, replay: R, price: P) -> Self {
        Self {
            wallet,
            replay,
            price,
            multipart: false,
        }
    }

    /// Opt in to authenticated raw multipart requests and advertise the transport.
    pub fn with_multipart(mut self) -> Self {
        self.multipart = true;
        self
    }
}

impl<W, R, P> AuthenticatedRequestPayments for RequestPaymentGate<W, R, P>
where
    W: PaymentWallet + Sync,
    R: ReplayClaims + Sync,
    P: Fn(&str, &str, &Value) -> u64 + Sync,
{
    fn supports_multipart(&self) -> bool {
        self.multipart
    }

    fn decide<'a>(
        &'a self,
        sender: &'a Identity,
        request: PricedRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = PaymentDecision> + Send + 'a>> {
        Box::pin(async move {
            let price = (self.price)(request.method, request.path, request.fields);
            let supplied = match request.multipart_payment {
                Some(raw) => Ok(Some(raw)),
                None => single_payment_header(request.headers),
            };
            evaluate_payment(
                &self.wallet,
                &self.replay,
                sender,
                price,
                supplied,
                self.multipart,
            )
            .await
        })
    }
}

async fn evaluate_payment(
    wallet: &impl PaymentWallet,
    replay: &impl ReplayClaims,
    sender: &Identity,
    price: u64,
    supplied: Result<Option<&str>, ()>,
    multipart: bool,
) -> PaymentDecision {
    if price == 0 {
        return PaymentDecision::Free;
    }
    if price > MAX_SAFE_PRICE {
        return stage_error(PaymentStageError::InvalidPrice);
    }
    match supplied {
        Err(()) => return stage_error(PaymentStageError::Malformed),
        Ok(Some(raw)) => {
            return match process_supplied_payment(wallet, replay, sender, raw, price).await {
                Ok(payment) => PaymentDecision::Paid(payment),
                Err(error) => stage_error(error),
            };
        }
        Ok(None) => {}
    }

    let Ok(nonce) = create_nonce(wallet, "self", None).await else {
        return stage_error(PaymentStageError::ReplayUnavailable);
    };
    let mut headers = HeaderMap::new();
    headers.insert("x-bsv-payment-version", HeaderValue::from_static("1.0"));
    headers.insert("x-bsv-payment-satoshis-required", HeaderValue::from(price));
    headers.insert(
        "x-bsv-payment-derivation-prefix",
        nonce
            .parse()
            .expect("Base64 nonce is valid HTTP header text"),
    );
    headers.insert(
        "x-bsv-payment-transports",
        HeaderValue::from_static(if multipart {
            "header,multipart"
        } else {
            "header"
        }),
    );
    PaymentDecision::Rejected {
        status: StatusCode::PAYMENT_REQUIRED,
        headers,
        body: json!({
            "status":"error",
            "code":"ERR_PAYMENT_REQUIRED",
            "satoshisRequired":price,
            "description":"A BSV payment is required. Provide the X-BSV-Payment header."
        }),
    }
}

fn stage_error(error: PaymentStageError) -> PaymentDecision {
    let description = match error {
        PaymentStageError::InvalidPrice => "The configured payment price is invalid.",
        PaymentStageError::Malformed => "The X-BSV-Payment header is malformed.",
        PaymentStageError::InvalidPrefix => "The payment derivation prefix is invalid.",
        PaymentStageError::InvalidPayment => {
            "The payment transaction is invalid or does not cover the required amount."
        }
        PaymentStageError::WalletNotNew => "This payment was not newly accepted.",
        PaymentStageError::AlreadyClaimed => "This payment was already used.",
        PaymentStageError::WalletFailed => "The payment could not be accepted.",
        PaymentStageError::ReplayUnavailable => "Payment processing is temporarily unavailable.",
    };
    PaymentDecision::Rejected {
        status: StatusCode::from_u16(error.status()).expect("known HTTP status"),
        headers: HeaderMap::new(),
        body: json!({"status":"error","code":error.code(),"description":description}),
    }
}
