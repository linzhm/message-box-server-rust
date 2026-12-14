//! Embedded legacy MessageBox body payments.
use crate::{
    ApiResponse, ApiResult, Identity, Message,
    delivery_remittance::has_canonical_delivery_remittance,
    legacy_delivery_amount::{ordinary_payment_subject, output_covers_fee},
    operator_payment::{OperatorPayment, OperatorPaymentWallet},
    payment_intents::SqlitePaymentIntentStore,
    payment_replay::SqlitePaymentReplayStore,
    recipient_allocation::allocate_recipient_outputs,
    recipient_output_check::{RecipientGroup, inspect_recipient_outputs},
};
use serde_json::{Value, json};
use sqlx::{Sqlite, Transaction};
use std::{collections::HashMap, future::Future, pin::Pin};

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

pub(crate) struct PaymentAdapters<'a> {
    pub delivery_fee: u64,
    pub wallet: Option<&'a dyn OperatorPaymentWallet>,
    pub verifier: Option<&'a dyn RecipientPaymentVerifier>,
}

pub(crate) struct PreparedPayment<'a> {
    tx: Vec<u8>,
    operator: Option<OperatorPayment<'a>>,
    transaction_id: String,
    envelope: Value,
    outputs_by_recipient: HashMap<String, [Value; 1]>,
}

impl<'a> PreparedPayment<'a> {
    pub(crate) async fn prepare(
        payment: Option<&Value>,
        fees: &[(String, u64)],
        adapters: PaymentAdapters<'a>,
        store: &SqlitePaymentIntentStore,
        sender: &Identity,
        message: &Message,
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
        if outputs.len() > fees.len() + usize::from(adapters.delivery_fee > 0) {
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
        let operator_output = if adapters.delivery_fee > 0 {
            let output = outputs.first().ok_or_else(|| {
                ApiResponse::error(
                    400,
                    "ERR_MISSING_DELIVERY_OUTPUT",
                    "Delivery fee required but no outputs were provided.",
                )
            })?;
            if has_canonical_delivery_remittance(output, sender) != Some(true) {
                return Err(ApiResponse::error(
                    400,
                    "ERR_INVALID_PAYMENT",
                    "The delivery payment remittance is invalid for the authenticated sender.",
                ));
            }
            if output_covers_fee(&subject, output, adapters.delivery_fee) != Some(true) {
                return Err(ApiResponse::error(
                    400,
                    "ERR_INSUFFICIENT_PAYMENT",
                    "The server delivery output does not pay the required amount.",
                ));
            }
            Some(output)
        } else {
            None
        };
        let recipient_outputs = &outputs[usize::from(operator_output.is_some())..];
        let recipients = fees
            .iter()
            .map(|(recipient, _)| recipient.clone())
            .collect::<Vec<_>>();
        let allocation =
            allocate_recipient_outputs(recipient_outputs, &recipients).map_err(|error| {
                ApiResponse::error(
                    400,
                    error.code().unwrap_or("ERR_INVALID_RECIPIENT_PAYMENT"),
                    "Expected one payment output for each paid recipient.",
                )
            })?;
        let allocated_outputs = allocation
            .into_iter()
            .map(|indices| match indices.as_slice() {
                [index] => Ok([recipient_outputs[*index].clone()]),
                _ => Err(crate::unsupported_payment(
                    "Only one output per fee is supported.",
                )),
            })
            .collect::<ApiResult<Vec<_>>>()?;
        let identities = recipients
            .iter()
            .map(|recipient| Identity::from_verified_key(recipient).map_err(|_| invalid_data()))
            .collect::<ApiResult<Vec<_>>>()?;
        let groups = identities
            .iter()
            .zip(fees)
            .zip(&allocated_outputs)
            .map(|((recipient, (_, fee)), outputs)| RecipientGroup {
                recipient,
                fee: *fee,
                outputs,
            })
            .collect::<Vec<_>>();
        inspect_recipient_outputs(
            &subject.outputs,
            &groups,
            operator_output.and_then(|output| output["outputIndex"].as_u64()),
        )
        .map_err(|error| {
            ApiResponse::error(
                400,
                error.code().unwrap_or("ERR_INVALID_RECIPIENT_PAYMENT"),
                "Invalid recipient payment output.",
            )
        })?;
        if !fees.is_empty() {
            let unavailable = || {
                ApiResponse::error(
                    503,
                    "ERR_PAYMENT_VALIDATION_UNAVAILABLE",
                    "Unable to validate the recipient payment transaction.",
                )
            };
            let verifier = adapters.verifier.ok_or_else(unavailable)?;
            if !verifier.verify(&tx).await.map_err(|_| unavailable())? {
                return Err(ApiResponse::error(
                    400,
                    "ERR_INVALID_RECIPIENT_PAYMENT",
                    "The recipient payment transaction is not valid.",
                ));
            }
        }
        let mut normalized = payment.clone();
        normalized["tx"] = json!(tx);
        normalized["outputs"] = json!(outputs);
        let operator = if operator_output.is_some() {
            let wallet = adapters.wallet.ok_or_else(|| {
                ApiResponse::error(
                    503,
                    "ERR_PAYMENT_UNAVAILABLE",
                    "The delivery payment wallet is unavailable.",
                )
            })?;
            Some(
                OperatorPayment::prepare(
                    wallet,
                    store,
                    sender,
                    message,
                    &normalized,
                    &subject.txid,
                )
                .await?,
            )
        } else {
            None
        };
        let mut envelope = normalized;
        if let Some(fields) = envelope.as_object_mut() {
            fields.remove("transactionId");
            fields.remove("outputs");
        }
        Ok(Self {
            tx,
            operator,
            transaction_id: subject.txid,
            envelope,
            outputs_by_recipient: recipients.into_iter().zip(allocated_outputs).collect(),
        })
    }

    pub(crate) fn envelope_for(&self, recipient: &str) -> Option<Value> {
        let outputs = self.outputs_by_recipient.get(recipient)?;
        let mut envelope = self.envelope.clone();
        envelope["outputs"] = json!(outputs);
        Some(envelope)
    }

    pub(crate) async fn finalize(
        &mut self,
        transaction: &mut Transaction<'_, Sqlite>,
    ) -> ApiResult<()> {
        if let Some(operator) = &mut self.operator {
            operator.internalize(&self.tx).await?;
        }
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
    pub(crate) async fn finish(
        &self,
        store: &SqlitePaymentIntentStore,
        committed: bool,
    ) -> ApiResult<()> {
        if let Some(operator) = &self.operator {
            operator.finish(store, committed).await?;
        }
        Ok(())
    }
}
