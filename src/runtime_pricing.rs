//! Fixed TypeScript MessageBox pricing, captured once at startup.
use crate::{
    payment_challenge::{AuthenticatedRequestPayments, RequestPaymentGate},
    payment_stage::{PaymentWallet, ReplayClaims},
    resource_config::{EnvironmentSnapshot, ResourceLimit},
    runtime_resources::RuntimeResources,
};
use serde_json::Value;
use std::{collections::HashMap, error::Error, fmt};

const MAX_SATOSHIS: u64 = 9_007_199_254_740_991;
const KIB: u128 = 1024;
const MIB: u128 = KIB * KIB;

#[derive(Clone, Debug)]
pub struct RuntimeRequestPricing {
    base: u64,
    recipient: u64,
    kibibyte: u64,
    storage: u64,
    unlimited_months: u64,
    list_page: u64,
    overrides: HashMap<String, u64>,
    multipart: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RequestPricingError {
    Setting(&'static str),
    WalletRequired,
}

impl fmt::Display for RequestPricingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setting(key) => write!(f, "invalid request pricing setting {key}"),
            Self::WalletRequired => {
                f.write_str("BRC-105 pricing requires an injected payment wallet")
            }
        }
    }
}

impl Error for RequestPricingError {}

impl RuntimeRequestPricing {
    pub fn from_snapshot(env: &EnvironmentSnapshot) -> Result<Option<Self>, RequestPricingError> {
        if !flag(env, "MESSAGE_BOX_MONETIZATION_ENABLED")? {
            return Ok(None);
        }
        let overrides_key = "MESSAGE_BOX_ROUTE_PRICES_JSON";
        let overrides = if let Some(raw) = setting(env, overrides_key) {
            let value: Value = serde_json::from_str(raw)
                .map_err(|_| RequestPricingError::Setting(overrides_key))?;
            let fields = value
                .as_object()
                .ok_or(RequestPricingError::Setting(overrides_key))?;
            let mut overrides = HashMap::with_capacity(fields.len());
            for (path, amount) in fields {
                let amount = amount
                    .as_f64()
                    .and_then(whole_satoshis)
                    .ok_or(RequestPricingError::Setting(overrides_key))?;
                if !path.starts_with('/') || path.contains(['?', '#']) {
                    return Err(RequestPricingError::Setting(overrides_key));
                }
                overrides.insert(path.to_owned(), amount);
            }
            overrides
        } else {
            HashMap::new()
        };
        Ok(Some(Self {
            base: sats(env, "MESSAGE_BOX_PRICE_BASE_SATOSHIS", 50)?,
            recipient: sats(env, "MESSAGE_BOX_PRICE_PER_RECIPIENT_SATOSHIS", 5)?,
            kibibyte: sats(env, "MESSAGE_BOX_PRICE_PER_KIB_SATOSHIS", 5)?,
            storage: sats(env, "MESSAGE_BOX_PRICE_STORAGE_MIB_MONTH_SATOSHIS", 1000)?,
            unlimited_months: sats(env, "MESSAGE_BOX_PRICE_UNLIMITED_RETENTION_MONTHS", 12)?,
            list_page: sats(env, "MESSAGE_BOX_PRICE_LIST_PAGE_SATOSHIS", 5)?,
            overrides,
            multipart: flag(env, "MESSAGE_BOX_ENABLE_PAYMENT_MULTIPART")?,
        }))
    }

    /// Apply route overrides and the pinned calculator to parsed application fields.
    /// Oversized totals fail closed before a challenge or wallet acceptance.
    pub fn price(&self, path: &str, fields: &Value, resources: &RuntimeResources) -> Option<u64> {
        if let Some(amount) = self.overrides.get(path) {
            return Some(*amount);
        }
        let base = u128::from(self.base);
        let total = match path.rsplit('/').next().unwrap_or_default() {
            "sendMessage" => {
                let message = &fields["message"];
                let recipients = message
                    .get("recipients")
                    .filter(|value| !value.is_null())
                    .unwrap_or(&message["recipient"]);
                let recipients = recipients
                    .as_array()
                    .map_or(1, |values| values.len().max(1))
                    as u128;
                let bytes = message["body"].as_str().map_or(0, str::len) as u128;
                let (duration, denominator) = match resources.config.retention_days {
                    ResourceLimit::Finite(days) => (u128::from(days), MIB * 30),
                    ResourceLimit::Unlimited => (u128::from(self.unlimited_months), MIB),
                };
                let storage = bytes
                    .checked_mul(duration)?
                    .checked_mul(u128::from(self.storage))?
                    .div_ceil(denominator);
                base + recipients * u128::from(self.recipient)
                    + bytes.div_ceil(KIB) * u128::from(self.kibibyte)
                    + storage
            }
            "listMessages" => {
                let limit = match &fields["limit"] {
                    Value::Null => resources.limits.default_list_limit as u64,
                    Value::Number(number) => number.as_f64().and_then(whole_satoshis).unwrap_or(0),
                    Value::String(text) => text
                        .trim()
                        .parse::<f64>()
                        .ok()
                        .and_then(whole_satoshis)
                        .unwrap_or(0),
                    _ => 0,
                };
                let pages = if (1..=MAX_SATOSHIS).contains(&limit) {
                    u128::from(limit.div_ceil(1000))
                } else {
                    1
                };
                base + pages * u128::from(self.list_page)
            }
            _ => base,
        };
        u64::try_from(total)
            .ok()
            .filter(|amount| *amount <= MAX_SATOSHIS)
    }

    /// Assemble the opt-in runtime adapter with the host's authoritative wallet
    /// and replay store. A local BRC-103 identity signer is independent of this wallet.
    pub fn bind<W, R>(
        self,
        wallet: W,
        replay: R,
        resources: RuntimeResources,
        routing_prefix: String,
    ) -> impl AuthenticatedRequestPayments + Send
    where
        W: PaymentWallet + Send + Sync,
        R: ReplayClaims + Send + Sync,
    {
        let multipart = self.multipart;
        let gate = RequestPaymentGate::new(
            wallet,
            replay,
            move |_: &str, path: &str, fields: &Value| {
                let configured_path = format!("{routing_prefix}{path}");
                self.price(&configured_path, fields, &resources)
                    .unwrap_or(u64::MAX)
            },
        );
        if multipart {
            gate.with_multipart()
        } else {
            gate
        }
    }
}

fn whole_satoshis(value: f64) -> Option<u64> {
    ((0.0..=MAX_SATOSHIS as f64).contains(&value) && value.fract() == 0.0).then_some(value as u64)
}

fn setting<'a>(env: &'a EnvironmentSnapshot, key: &str) -> Option<&'a str> {
    env.get(key)
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty())
}

fn flag(env: &EnvironmentSnapshot, key: &'static str) -> Result<bool, RequestPricingError> {
    match setting(env, key) {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        _ => Err(RequestPricingError::Setting(key)),
    }
}

fn sats(
    env: &EnvironmentSnapshot,
    key: &'static str,
    default: u64,
) -> Result<u64, RequestPricingError> {
    let Some(value) = setting(env, key) else {
        return Ok(default);
    };
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RequestPricingError::Setting(key));
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|n| *n <= MAX_SATOSHIS)
        .ok_or(RequestPricingError::Setting(key))
}
