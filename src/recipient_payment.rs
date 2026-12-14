//! Embedded single-recipient legacy body payments at zero operator fee.
use crate::{
    ApiResponse, ApiResult, Identity,
    legacy_delivery_amount::ordinary_payment_subject,
    payment_replay::SqlitePaymentReplayStore,
    recipient_allocation::allocate_recipient_outputs,
    recipient_output_check::{RecipientGroup, inspect_recipient_outputs},
};
use serde_json::{Value, json};
use sqlx::{Sqlite, Transaction};
use std::{future::Future, pin::Pin};

/// Trusted verifier of the original recipient payment against applicable chain
/// state. Script and fee checks are also required and run in the MessageBox core.
pub trait RecipientPaymentVerifier: Send + Sync {
    fn verify<'a>(
        &'a self,
        atomic_beef: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<bool, RecipientVerificationError>> + Send + 'a>>;
}

#[derive(Debug)]
pub struct RecipientVerificationError;

pub(crate) struct RecipientPayment {
    transaction_id: String,
    pub envelope: Value,
}

impl RecipientPayment {
    pub(crate) async fn prepare(
        payment: Option<&Value>,
        recipients: &[String],
        fee: u64,
        verifier: &dyn RecipientPaymentVerifier,
    ) -> ApiResult<Self> {
        let payment = payment.ok_or_else(|| {
            ApiResponse::error(
                400,
                "ERR_MISSING_PAYMENT_TX",
                "Payment transaction data is required for payable delivery.",
            )
        })?;
        let invalid_data = || {
            ApiResponse::error(
                400,
                "ERR_INVALID_REQUEST_DATA",
                "Request fields must be own JSON data.",
            )
        };
        let bytes = payment["tx"].as_array().ok_or_else(invalid_data)?;
        let outputs = payment["outputs"].as_array().ok_or_else(invalid_data)?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(invalid_data());
        }
        if outputs.len() > 1 {
            return Err(crate::unsupported_payment(
                "Only one output per fee is supported.",
            ));
        }
        let tx = bytes
            .iter()
            .map(|byte| {
                byte.as_f64()
                    .filter(|n| n.fract() == 0.0 && (0.0..=255.0).contains(n))
                    .map(|n| n as u8)
                    .ok_or_else(invalid_data)
            })
            .collect::<ApiResult<Vec<_>>>()?;
        let subject = ordinary_payment_subject(&tx).ok_or_else(|| {
            ApiResponse::error(
                400,
                "ERR_INVALID_PAYMENT",
                "Payment must contain a valid Atomic BEEF.",
            )
        })?;

        let mut outputs = outputs.clone();
        for output in &mut outputs {
            // Signed HTTP JSON carries binary64 numbers. Preserve exact indices.
            if let Some(index) = output["outputIndex"].as_f64().filter(|n| {
                n.fract() == 0.0 && (0.0..=crate::payment_index::MAX_SAFE_INDEX as f64).contains(n)
            }) {
                output["outputIndex"] = json!(index as u64);
            }
        }
        allocate_recipient_outputs(&outputs, recipients).map_err(|error| {
            ApiResponse::error(
                400,
                error.code().unwrap_or("ERR_INVALID_RECIPIENT_PAYMENT"),
                "Expected one recipient payment output.",
            )
        })?;
        let recipient = Identity::from_verified_key(&recipients[0]).map_err(|_| invalid_data())?;
        inspect_recipient_outputs(
            &subject.outputs,
            &[RecipientGroup {
                recipient: &recipient,
                fee,
                outputs: &outputs,
            }],
            None,
        )
        .map_err(|error| {
            ApiResponse::error(
                400,
                error.code().unwrap_or("ERR_INVALID_RECIPIENT_PAYMENT"),
                format!("Invalid payment output for {}.", recipient.as_str()),
            )
        })?;
        let verified = verifier.verify(&tx).await.map_err(|_| {
            ApiResponse::error(
                503,
                "ERR_PAYMENT_VALIDATION_UNAVAILABLE",
                "Unable to validate the recipient payment transaction.",
            )
        })?;
        if !verified {
            return Err(ApiResponse::error(
                400,
                "ERR_INVALID_RECIPIENT_PAYMENT",
                "The recipient payment transaction is not valid.",
            ));
        }
        let mut envelope = payment.clone();
        if let Some(fields) = envelope.as_object_mut() {
            fields.remove("transactionId");
        }
        envelope["tx"] = json!(tx);
        envelope["outputs"] = json!(outputs);
        Ok(Self {
            transaction_id: subject.txid,
            envelope,
        })
    }

    pub(crate) async fn claim(&self, transaction: &mut Transaction<'_, Sqlite>) -> ApiResult<()> {
        let claimed = SqlitePaymentReplayStore::claim_permanent_in_transaction(
            transaction,
            &self.transaction_id,
        )
        .await
        .map_err(|_| {
            ApiResponse::error(503, "ERR_PAYMENT_UNAVAILABLE", "Unable to claim payment.")
        })?;
        if !claimed {
            return Err(ApiResponse::error(
                409,
                "ERR_PAYMENT_REPLAYED",
                "This payment was already used.",
            ));
        }
        Ok(())
    }
}
