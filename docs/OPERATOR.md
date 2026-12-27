# Single-recipient operator delivery

This opt-in library path follows [sendMessage at TS 0eb7779e](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/infra/message-box-server/src/routes/sendMessage.ts#L1707-L1751).
It adapts the operator intent, BEEF inspection and fixture from
[the legacy candidate](https://github.com/linzhm/message-box-server-rust/pull/4)
at 7751cb1. This increment covers one recipient, a positive delivery fee
and zero recipient fee.

| Surface | Evidence and limits |
| --- | --- |
| Price | Use the existing authenticated permissions quote and authoritative server fee. Missing payment returns HTTP 400 with ERR_MISSING_PAYMENT_TX. |
| Transport | Signed HTTP POST /sendMessage with message and payment in the JSON body. The first and only remittance is a wallet payment. |
| Request pricing | Out of scope. TS enables BRC-105 separately and suppresses the legacy delivery fee in that mode. A header payment still fails closed here. |
| Free route | No payment field. Existing policy, resources and recipient permissions apply. |
| Deployment | A host must install a trusted receiver. The standalone binary has none. No client, provider or app rollout is implied. |

## Embedding

Use a durable MessageBox database and install the receiver with
`MessageBox::with_operator_payment_wallet` before constructing the HTTP adapter.
Bind the receiver to the same operator as the authenticated server. Keep its
storage separate. The host owns identity selection, chain policy and custody.
The SDK revision is 99d2313f2ede48a465aa8be1907d26d098aac8fd.
A host using a vendored SDK must resolve both crates to one SDK type.

Implement `OperatorPaymentWallet::internalize` with the wallet's ordinary
receive operation. Pass the original Atomic BEEF and typed InternalizeActionArgs
unchanged. Construct the expected funding request from the trusted operator
identity, the selected output amount and the standard Base64 encoding of the
two derivation byte strings in the wallet payment. The wallet must independently
validate ownership, the transaction and the selected output. Return its actual
txid, net satoshis, accepted and is_merge fields. A bare acceptance flag cannot
establish novelty or chain confirmation. The server compares the receipt with
the selected transaction and amount. Overpayment is possible under the upstream
minimum-fee rule.

A durable intent binds txid to the authenticated request digest. A separate
unique sender and message ID pair blocks a replacement transaction even after
ACK. The SQLite writer reserves message rows and the permanent replay claim
before calling the wallet. A failed receive rolls back both. An attempted
receive with uncertain outcome stays reserved for reconciliation. If wallet
acceptance is recorded after a failed commit, an identical retry skips the
wallet. There is no distributed transaction. A crash before recording a known
outcome can require manual reconciliation. Never retry with a fresh transaction
to resolve an uncertain result.

## Verification

Run `cargo test --locked --test operator_http` for signed loopback HTTP with
fresh keys, SQLite, a synthetic fixture and a synthetic typed receipt. It covers
missing payment, wrong sender, merge rejection, delivery, list, ACK, reopened
replay protection, replacement payment and the free route.

A separate host integration run used a fresh network-disabled Bitcoin SV
Regtest node, a test signer and an independent SQLite wallet. An external
test payer submitted a signed transaction. The node mined a block before
the signed HTTP send. The receiver reported a new 10 sat credit at output 1
of `0b16bc8ee8006e96fc19e6a24cca8cffb897533c8b89643d5cff5e48ca264ba9`.
Inventory matched that output. A separate gettxout observation showed one
confirmation at height 102. The recipient listed one message, acknowledged
it and listed an empty inbox. A newly authenticated retry returned 409 with
one wallet invocation overall. This external run requires host dependencies
outside this repository. It used the library HTTP stream handler on loopback.
It did not exercise the standalone executable or a live TS client.

## Optional receiver-provided output

Add `operatorTarget=1` to the signed GET
`/permissions/quote?messageBox=payment_inbox&recipient=<recipient>&operatorTarget=1`.
Verify the response signature and expected operator identity for this request.
The existing authenticated peer identifies the operator. The caller cannot
select the operator or sender with a query field.

For one recipient, positive delivery fee and zero recipient fee, the response
adds `quote.operatorTarget` alongside the two existing fees.

| Field | Meaning |
| --- | --- |
| `satoshis` | Required output amount, equal to `quote.deliveryFee` |
| `lockingScript` | Lowercase hexadecimal P2PKH script, 25 bytes |
| `protocol` | `wallet payment` |
| `paymentRemittance` | Authenticated `senderIdentityKey` and fresh standard Base64 `derivationPrefix` and `derivationSuffix` |

Check the price against the caller's budget and the sender against the authenticated
identity. Construct the exact output and put its actual zero-based `outputIndex`,
`protocol` and unchanged `paymentRemittance` in the sole entry of `payment.outputs`.
Send the signed Atomic BEEF in `payment.tx` as usual. A quote reserves nothing.
The send route rechecks pricing, ownership through the receiver, and replay.
Retain the original transaction and remittance for recovery.

Without the flag, or for free, blocked, recipient-priced or multi-recipient
quotes, the existing response is unchanged. A requested eligible target fails
with HTTP 503 `ERR_OPERATOR_TARGET_UNAVAILABLE` if the receiver is missing,
does not implement this extension, fails or returns a malformed script.
Older servers may ignore the flag. A caller requiring a target must stop if absent.

Implement `OperatorPaymentWallet::quote_script` using the same operator's
existing public BRC-29 receive script operation with the supplied sender and
tokens. Keep that operation bounded and restrict its use to this external
legacy adapter. The receiver is trusted for ownership at quote time. The server
checks script shape only. No payer derivation permission or change to internal
MWKD identity and economic roles is required.
