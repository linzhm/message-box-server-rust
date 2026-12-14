# Embedded recipient-only payment

The single-recipient body-payment reference is [TS Server 1.1.63 and Client 2.8.0](https://github.com/bsv-blockchain/ts-stack/tree/0eb7779e792bfe724a8ec5c7076c59704eccc414).
At zero operator fee and a positive recipient fee, the ordinary TS request
places the recipient remittance at output index zero.

An embedding host enables this path with
`MessageBox::with_recipient_payment_verifier`. The core checks the
authoritative fee and the BRC-29 recipient script. The verifier must check
the original Atomic BEEF against trusted transaction state. SQLite commits
the message and its permanent replay claim together. The authenticated
recipient reads back the original BEEF and its single remittance and can
acknowledge the message after wallet acceptance.

The opt-in covers one recipient on the supported Atomic BEEF subset. The
standalone binary uses its authentication-only wallet. Production settlement,
funded chain data, Testnet, paid fanout and priced HTTP remain outside this
evidence.

The versioned fixture comes from the pinned TS client and actual TS post-auth
handlers using in-memory SQLite. It carries a fabricated previous output and
a synthetic verifier verdict. The comparison exercises ordinary routes with
already-authenticated test identities and opens no listener.

```sh
cargo test --locked --offline --test recipient_only -- --exact recipient_only_matches_pinned_ts_without_operator_wallet
```
