use message_box_server_rust::{
    resource_config::{EnvironmentSnapshot, ResourceConfig},
    runtime_config::RuntimeConfig,
    runtime_pricing::{RequestPricingError, RuntimeRequestPricing},
    runtime_resources::RuntimeResources,
};
use serde_json::json;

fn environment(pairs: &[(&str, &str)]) -> EnvironmentSnapshot {
    pairs
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

#[test]
fn prices_pinned_routes_and_bounds_explicit_totals() {
    let env = environment(&[
        ("MESSAGE_BOX_MONETIZATION_ENABLED", "true"),
        ("RETENTION_DAYS", "30"),
        (
            "MESSAGE_BOX_ROUTE_PRICES_JSON",
            r#"{"/messagebox/permissions/quote":0}"#,
        ),
    ]);
    let resources = RuntimeResources::new(ResourceConfig::from_snapshot(&env).unwrap()).unwrap();
    let pricing = RuntimeRequestPricing::from_snapshot(&env).unwrap().unwrap();
    assert_eq!(pricing.price("/devices", &json!({}), &resources), Some(50));
    assert_eq!(
        pricing.price("/messagebox/permissions/quote", &json!({}), &resources),
        Some(0)
    );
    assert_eq!(
        pricing.price("/listMessages", &json!({"limit":1000}), &resources),
        Some(55)
    );
    assert_eq!(
        pricing.price("/listMessages", &json!({"limit":"1001"}), &resources),
        Some(60)
    );
    let body = "é".repeat(513);
    let fields = json!({"message":{"recipients":["a","b"],"body":body}});
    assert_eq!(
        pricing.price("/messagebox/sendMessage", &fields, &resources),
        Some(71)
    );

    let mut env = env;
    env.insert(
        "MESSAGE_BOX_PRICE_BASE_SATOSHIS".into(),
        "9007199254740991".into(),
    );
    let bounded = RuntimeRequestPricing::from_snapshot(&env).unwrap().unwrap();
    assert_eq!(bounded.price("/listMessages", &json!({}), &resources), None);
    env.insert(
        "MESSAGE_BOX_PRICE_BASE_SATOSHIS".into(),
        "9007199254740992".into(),
    );
    assert!(matches!(
        RuntimeRequestPricing::from_snapshot(&env),
        Err(RequestPricingError::Setting(
            "MESSAGE_BOX_PRICE_BASE_SATOSHIS"
        ))
    ));
}

#[test]
fn standalone_fails_before_data_or_key_access_when_wallet_is_missing() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("config.json");
    let absent_key = directory.path().join("no-identity");
    let absent_data = directory.path().join("no-data");
    let settings = json!({
        "bind": "127.0.0.1:0", "dataDir": absent_data,
        "identityKeyFile": absent_key, "pricingMode": "ts-table",
    });
    let ordinary = RuntimeConfig::parse(&settings).unwrap();
    assert!(ordinary.request_pricing.is_none());
    ordinary.validate_request_payment_wallet(false).unwrap();
    let env = environment(&[("MESSAGE_BOX_MONETIZATION_ENABLED", "true")]);
    let priced = RuntimeConfig::parse_with_environment(&settings, &env).unwrap();
    assert_eq!(
        priced.validate_request_payment_wallet(false),
        Err(RequestPricingError::WalletRequired)
    );
    priced.validate_request_payment_wallet(true).unwrap();

    std::fs::write(&config_path, settings.to_string()).unwrap();
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_message-box-server"))
        .arg(config_path)
        .env_clear()
        .env("MESSAGE_BOX_MONETIZATION_ENABLED", "true")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains("BRC-105 pricing requires an injected payment wallet")
    );
    assert!(!absent_data.exists());
    assert!(!absent_key.exists());
}
