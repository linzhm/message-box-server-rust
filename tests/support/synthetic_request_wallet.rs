use k256::{PublicKey, SecretKey, elliptic_curve::sec1::ToEncodedPoint};
use message_box_server_rust::{
    Identity,
    auth_nonce::{HmacCheckError, NonceHmacRequest, NonceWallet},
    beef_subset::{BeefEntry, parse_atomic_beef_subset},
    brc42::derive_private_child,
    local_auth_wallet::{LocalAuthError, LocalAuthWallet},
    payment_stage::{InternalizeRequest, PaymentWallet},
};
use ripemd::Ripemd160;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct FixtureWallet {
    hmac: LocalAuthWallet,
    key: SecretKey,
    sender: Identity,
    calls: AtomicUsize,
    route_prices: bool,
}

impl FixtureWallet {
    pub fn new(key: SecretKey, sender: Identity) -> Self {
        Self {
            hmac: LocalAuthWallet::new(key.clone()),
            key,
            sender,
            calls: AtomicUsize::new(0),
            route_prices: false,
        }
    }

    #[allow(dead_code)]
    pub fn with_route_prices(mut self) -> Self {
        self.route_prices = true;
        self
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl NonceWallet for FixtureWallet {
    type Error = LocalAuthError;
    async fn create_hmac(&self, request: &NonceHmacRequest) -> Result<[u8; 32], Self::Error> {
        self.hmac.create_hmac(request).await
    }
    async fn verify_hmac(
        &self,
        request: &NonceHmacRequest,
        mac: &[u8; 32],
    ) -> Result<bool, HmacCheckError<Self::Error>> {
        self.hmac.verify_hmac(request, mac).await
    }
}

impl PaymentWallet for FixtureWallet {
    async fn internalize(&self, request: &InternalizeRequest<'_>) -> Result<Value, Self::Error> {
        assert_eq!(request.description, "Payment for request");
        assert_eq!(request.protocol, "wallet payment");
        assert_eq!(request.output_index, 0);
        assert_eq!(request.sender_identity, self.sender.as_str());
        let peer =
            PublicKey::from_sec1_bytes(&hex::decode(request.sender_identity).unwrap()).unwrap();
        let invoice = format!(
            "2-3241645161d8-{} {}",
            request.derivation_prefix, request.derivation_suffix
        );
        let recipient = derive_private_child(&self.key, &peer, &invoice)
            .unwrap()
            .public_key();
        let hash = Ripemd160::digest(Sha256::digest(recipient.to_encoded_point(true).as_bytes()));
        let beef = parse_atomic_beef_subset(request.transaction).unwrap();
        let output = beef
            .entries
            .iter()
            .find_map(|entry| match entry {
                BeefEntry::Raw(tx) if tx.txid == beef.atomic_txid => tx.outputs.first(),
                _ => None,
            })
            .unwrap();
        if self.route_prices {
            assert!(matches!(output.satoshis, 50 | 55 | 61));
        } else {
            assert_eq!(output.satoshis, 55);
        }
        assert_eq!(
            hex::encode(&output.script),
            format!("76a914{}88ac", hex::encode(hash))
        );
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(json!({"accepted": true, "isMerge": false}))
    }
}
