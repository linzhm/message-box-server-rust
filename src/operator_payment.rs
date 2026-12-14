//! Trusted operator-wallet acceptance for legacy MessageBox body payments.
use crate::{
    ApiResponse, ApiResult, Identity, Message,
    payment_intent_digest::compute_digest,
    payment_intents::{
        Binding, IntentError, IntentStatus, PreparedIntent, SqlitePaymentIntentStore,
    },
    payment_stage::is_newly_accepted_result,
};
use serde_json::{Value, json};
use std::{future::Future, pin::Pin};

pub struct OperatorWalletRequest<'a> {
    pub transaction: &'a [u8],
    pub output: &'a Value,
    pub description: &'a str,
}

/// A trusted embedding supplies operator transaction and output acceptance.
/// The callback runs in a reserved message write transaction, so the wallet
/// must use separate storage and return promptly. Acceptance must be new.
pub trait OperatorPaymentWallet: Send + Sync {
    fn internalize<'a>(
        &'a self,
        request: OperatorWalletRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, OperatorWalletError>> + Send + 'a>>;
}

#[derive(Debug)]
pub struct OperatorWalletError;

pub(crate) struct OperatorPayment<'a> {
    wallet: &'a dyn OperatorPaymentWallet,
    output: Value,
    description: String,
    intent: PreparedIntent,
    attempted: bool,
    accepted: bool,
}

impl<'a> OperatorPayment<'a> {
    pub(crate) async fn prepare(
        wallet: &'a dyn OperatorPaymentWallet,
        store: &SqlitePaymentIntentStore,
        sender: &Identity,
        message: &Message,
        normalized_payment: &Value,
        transaction_id: &str,
    ) -> ApiResult<Self> {
        let mut payment = normalized_payment.clone();
        payment["transactionId"] = json!(transaction_id);
        let digest = compute_digest(&json!({
            "sender": sender.as_str(),
            "message": {
                "boxType": message.message_box,
                "recipients": message.recipients,
                "messageIds": message.ids,
                "body": message.body
            },
            "payment": &payment
        }))
        .map_err(|_| {
            ApiResponse::error(400, "ERR_INVALID_REQUEST_DATA", "Invalid payment fields.")
        })?;
        let unavailable = || {
            ApiResponse::error(
                503,
                "ERR_PAYMENT_UNAVAILABLE",
                "Unable to prepare durable payment recovery.",
            )
        };
        let mut token = [0_u8; 32];
        getrandom::fill(&mut token).map_err(|_| unavailable())?;
        let intent = store
            .prepare(&Binding {
                transaction_id: transaction_id.to_owned(),
                request_digest: digest.sha256_hex,
                attempt_token: hex::encode(token),
            })
            .await
            .map_err(|error| match error {
                IntentError::DifferentRequest => ApiResponse::error(
                    409,
                    "ERR_PAYMENT_REPLAYED",
                    "This payment is already bound to a different message request.",
                ),
                IntentError::InProgress => ApiResponse::error(
                    409,
                    "ERR_PAYMENT_IN_PROGRESS",
                    "An identical payment request is already being processed.",
                ),
                _ => unavailable(),
            })?;
        let accepted = intent.status != IntentStatus::Prepared;
        Ok(Self {
            wallet,
            output: normalized_payment["outputs"][0].clone(),
            description: normalized_payment["description"]
                .as_str()
                .unwrap_or("MessageBox delivery payment (batch)")
                .to_owned(),
            intent,
            attempted: false,
            accepted,
        })
    }

    pub(crate) async fn internalize(&mut self, tx: &[u8]) -> ApiResult<()> {
        if self.accepted {
            return Ok(());
        }
        self.attempted = true;
        let result = self
            .wallet
            .internalize(OperatorWalletRequest {
                transaction: tx,
                output: &self.output,
                description: &self.description,
            })
            .await
            .map_err(|_| {
                ApiResponse::error(
                    500,
                    "ERR_INTERNALIZE_FAILED",
                    "Failed to internalize payment.",
                )
            })?;
        if !is_newly_accepted_result(&result) {
            return Err(ApiResponse::error(
                409,
                "ERR_PAYMENT_REPLAYED",
                "Payment was not newly accepted by the server.",
            ));
        }
        self.accepted = true;
        Ok(())
    }

    pub(crate) async fn finish(
        &self,
        store: &SqlitePaymentIntentStore,
        committed: bool,
    ) -> ApiResult<()> {
        let binding = &self.intent.binding;
        if committed {
            // The messages and replay claim are already durable.
            let _ = store.mark_completed(binding).await;
        } else if self.accepted {
            if !store.mark_wallet_accepted(binding).await.unwrap_or(false) {
                return Err(ApiResponse::error(
                    503,
                    "ERR_PAYMENT_RECOVERY_UNAVAILABLE",
                    "The accepted payment could not be durably recorded for recovery.",
                ));
            }
        } else if !self.attempted {
            let _ = store.release_prepared(binding).await;
        }
        Ok(())
    }
}
