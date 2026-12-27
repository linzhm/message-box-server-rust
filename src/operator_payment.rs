//! Trusted operator-wallet acceptance for legacy MessageBox body payments.
use crate::{
    ApiResponse, ApiResult, Identity, Message,
    payment_intent_digest::compute_digest,
    payment_intents::{
        Binding, IntentError, IntentStatus, PreparedIntent, SqlitePaymentIntentStore,
    },
    payment_replay::SqlitePaymentReplayStore,
};
use serde_json::{Value, json};
use std::{future::Future, pin::Pin};

use base64::{Engine, engine::general_purpose::STANDARD};
use bsv::{
    primitives::public_key::PublicKey,
    wallet::interfaces::{InternalizeActionArgs, InternalizeOutput, Payment},
};

pub struct OperatorWalletRequest {
    pub satoshis: u64,
    pub args: InternalizeActionArgs,
}

pub struct Receipt {
    pub txid: String,
    pub satoshis: i64,
    pub accepted: bool,
    pub is_merge: bool,
}

/// Public, standard P2PKH output from the operator's receive-only interface.
pub type QuoteScript<'a> =
    Pin<Box<dyn Future<Output = Result<[u8; 25], OperatorWalletError>> + Send + 'a>>;

/// A trusted embedding supplies operator transaction and output acceptance.
/// The callback runs in a reserved message write transaction, so the wallet
/// must use separate storage and return promptly. Acceptance must be new.
pub trait OperatorPaymentWallet: Send + Sync {
    /// Optional legacy quote. Use the same receiver as internalize. Never sign,
    /// reserve funds or record a payment here. Tokens are standard Base64.
    fn quote_script<'a>(
        &'a self,
        _sender: &'a Identity,
        _prefix: &'a str,
        _suffix: &'a str,
    ) -> QuoteScript<'a> {
        Box::pin(async { Err(OperatorWalletError) })
    }

    fn internalize<'a>(
        &'a self,
        request: OperatorWalletRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Receipt, OperatorWalletError>> + Send + 'a>>;
}

#[derive(Debug)]
pub struct OperatorWalletError;

pub(crate) struct OperatorPayment<'a> {
    wallet: &'a dyn OperatorPaymentWallet,
    request: Option<OperatorWalletRequest>,
    intent: PreparedIntent,
    satoshis: u64,
    attempted: bool,
    accepted: bool,
}

impl<'a> OperatorPayment<'a> {
    pub(crate) async fn prepare(
        wallet: &'a dyn OperatorPaymentWallet,
        store: &SqlitePaymentIntentStore,
        sender: &Identity,
        message: &Message,
        supplied: Option<&Value>,
        fee: u64,
    ) -> ApiResult<Self> {
        let invalid =
            || ApiResponse::error(400, "ERR_INVALID_PAYMENT", "Invalid operator payment.");
        let mut payment = supplied
            .filter(|v| !v["tx"].is_null() && v["outputs"].is_array())
            .cloned()
            .ok_or_else(|| {
                ApiResponse::error(
                    400,
                    "ERR_MISSING_PAYMENT_TX",
                    "Payment transaction data is required for payable delivery.",
                )
            })?;
        if payment["outputs"].as_array().is_some_and(Vec::is_empty) {
            return Err(ApiResponse::error(
                400,
                "ERR_MISSING_DELIVERY_OUTPUT",
                "Delivery fee required but no outputs were provided.",
            ));
        }
        let bytes = payment["tx"]
            .as_array()
            .filter(|v| v.len() <= 1_048_576)
            .ok_or_else(invalid)?;
        let tx = bytes
            .iter()
            .map(|v| {
                v.as_f64()
                    .filter(|n| n.fract() == 0. && (0.0..=255.).contains(n))
                    .map(|n| n as u8)
                    .ok_or_else(invalid)
            })
            .collect::<ApiResult<Vec<_>>>()?;
        let subject =
            crate::legacy_delivery_amount::ordinary_payment_subject(&tx).ok_or_else(invalid)?;
        payment["tx"] = json!(tx);
        let output = &mut payment["outputs"]
            .as_array_mut()
            .filter(|v| v.len() == 1)
            .ok_or_else(invalid)?[0];
        let index = output["outputIndex"]
            .as_f64()
            .filter(|n| n.fract() == 0. && (0.0..=u32::MAX as f64).contains(n))
            .ok_or_else(invalid)? as u32;
        output["outputIndex"] = json!(index);
        if crate::delivery_remittance::has_canonical_delivery_remittance(output, sender)
            != Some(true)
        {
            return Err(invalid());
        }
        if crate::legacy_delivery_amount::output_covers_fee(&subject, output, fee) != Some(true) {
            return Err(ApiResponse::error(
                400,
                "ERR_INSUFFICIENT_PAYMENT",
                "The server delivery output does not pay the required amount.",
            ));
        }
        let rem = &output["paymentRemittance"];
        let decode = |key: &str| {
            STANDARD
                .decode(rem[key].as_str().ok_or_else(invalid)?)
                .map_err(|_| invalid())
        };
        let payment_output = InternalizeOutput::WalletPayment {
            output_index: index,
            payment: Payment {
                derivation_prefix: decode("derivationPrefix")?,
                derivation_suffix: decode("derivationSuffix")?,
                sender_identity_key: PublicKey::from_string(sender.as_str())
                    .map_err(|_| invalid())?,
            },
        };
        let request = OperatorWalletRequest {
            satoshis: subject.outputs[index as usize].satoshis,
            args: InternalizeActionArgs {
                tx,
                description: "MessageBox delivery payment".into(),
                labels: None,
                seek_permission: Default::default(),
                outputs: vec![payment_output],
            },
        };
        let transaction_id = subject.txid;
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
        if intent.status == IntentStatus::Completed {
            return Err(replay());
        }
        if !store
            .reserve_order(&intent.binding, sender.as_str(), &message.ids[0])
            .await
            .map_err(|_| unavailable())?
        {
            if intent.status == IntentStatus::Prepared {
                let _ = store.release_prepared(&intent.binding).await;
            }
            return Err(replay());
        }
        let accepted = intent.status == IntentStatus::WalletAccepted;
        Ok(Self {
            wallet,
            satoshis: request.satoshis,
            request: Some(request),
            intent,
            attempted: false,
            accepted,
        })
    }

    pub(crate) async fn finalize(
        &mut self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    ) -> ApiResult<()> {
        if !SqlitePaymentReplayStore::claim_permanent_in_transaction(
            tx,
            &self.intent.binding.transaction_id,
        )
        .await
        .map_err(|_| {
            ApiResponse::error(503, "ERR_PAYMENT_UNAVAILABLE", "Unable to claim payment.")
        })? {
            return Err(replay());
        }

        if self.accepted {
            return Ok(());
        }
        self.attempted = true;
        let result = self
            .wallet
            .internalize(self.request.take().expect("once per attempt"))
            .await
            .map_err(|_| {
                ApiResponse::error(
                    500,
                    "ERR_INTERNALIZE_FAILED",
                    "Failed to internalize payment.",
                )
            })?;
        if !result.accepted || result.is_merge {
            return Err(ApiResponse::error(
                409,
                "ERR_PAYMENT_REPLAYED",
                "Payment was not newly accepted by the server.",
            ));
        }
        if result.txid != self.intent.binding.transaction_id
            || u64::try_from(result.satoshis) != Ok(self.satoshis)
        {
            return Err(ApiResponse::error(
                503,
                "ERR_PAYMENT_UNAVAILABLE",
                "Receipt does not match payment.",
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

fn replay() -> ApiResponse {
    ApiResponse::error(
        409,
        "ERR_PAYMENT_REPLAYED",
        "Payment or message already used.",
    )
}

pub(crate) async fn quote_target(
    wallet: Option<&dyn OperatorPaymentWallet>,
    sender: &Identity,
    satoshis: i64,
) -> ApiResult<Value> {
    let unavailable = || {
        ApiResponse::error(
            503,
            "ERR_OPERATOR_TARGET_UNAVAILABLE",
            "Operator payment target unavailable.",
        )
    };
    let wallet = wallet.ok_or_else(unavailable)?;
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(|_| unavailable())?;
    let prefix = STANDARD.encode(&random[..16]);
    let suffix = STANDARD.encode(&random[16..]);
    let script = wallet
        .quote_script(sender, &prefix, &suffix)
        .await
        .map_err(|_| unavailable())?;
    if script[..3] != [0x76, 0xa9, 0x14] || script[23..] != [0x88, 0xac] {
        return Err(unavailable());
    }
    Ok(json!({
        "satoshis": satoshis, "lockingScript": hex::encode(script),
        "protocol":"wallet payment",
        "paymentRemittance":{"senderIdentityKey":sender.as_str(),"derivationPrefix":prefix,"derivationSuffix":suffix}
    }))
}
