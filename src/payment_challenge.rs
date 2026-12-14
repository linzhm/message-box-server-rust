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
    if price == 0 {
        return PaymentDecision::Free;
    }
    if price > MAX_SAFE_PRICE {
        return stage_error(PaymentStageError::InvalidPrice);
    }
    let mut supplied = headers.get_all("x-bsv-payment").iter();
    if let Some(value) = supplied.next() {
        let Ok(raw) = value.to_str() else {
            return stage_error(PaymentStageError::Malformed);
        };
        if supplied.next().is_some() {
            return stage_error(PaymentStageError::Malformed);
        }
        return match process_supplied_payment(wallet, replay, sender, raw, price).await {
            Ok(payment) => PaymentDecision::Paid(payment),
            Err(error) => stage_error(error),
        };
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
        HeaderValue::from_static("header"),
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
