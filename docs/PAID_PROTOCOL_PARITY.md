# Paid MessageBox protocol parity

At review time `refs/heads/main` resolved to `0eb7779e792bfe724a8ec5c7076c59704eccc414`, the exact pin. Git reported an empty source diff for both directories. The server tree was `5feb194db93a27404eb1b29e08001eac067b5c6b` and the client tree was `0d1755f399feda5a1b1bf053b5e159187fc73c11`. The package versions at this commit are server 1.1.63 and client 2.8.0. [Server tree](https://github.com/bsv-blockchain/ts-stack/tree/0eb7779e792bfe724a8ec5c7076c59704eccc414/infra/message-box-server) · [Client tree](https://github.com/bsv-blockchain/ts-stack/tree/0eb7779e792bfe724a8ec5c7076c59704eccc414/packages/messaging/message-box-client)

| TS entry and layer | Actual contract at the pin | Rust review status |
| --- | --- | --- |
| `GET /permissions/quote`, `GET /permissions/get` and `/list`, `POST /permissions/set` | Quote supports one recipient or repeated `recipient` values. Sender-specific overrides precede box-wide permissions. The single response has `quote`; the batch response has per-recipient fee and status, blocked recipients and totals. Recipient fees are independent of the server fee. | Server routes and single quote exist at the base. New client validates the paid-batch quote's exact recipient and box scope, positive recipient fee and zero delivery fee, then checks one total cap. Full blocked and mixed-fee planning remains open. |
| Legacy `POST /sendMessage`, TS `sendMessage` | Combinations are free, operator-only, recipient-only and both. One Atomic BEEF carries wallet-payment remittances. The optional first operator remittance is bound to the authenticated sender. The recipient remittance uses the public BRC-29 anyone identity. For a positive delivery fee the server calls operator `internalizeAction`; recipient output amounts/scripts and the original BEEF are verified. | Four client/server combinations cover the canonical operator-only and combined single-send layouts. The paid Rust client accepts a single quote and the server shares operator acceptance and recovery with batches. A tagged split of one recipient fee is covered separately. |
| Legacy batch `POST /sendMessage`, `sendMessageToRecipients` and its alias | One shared body with parallel recipients and IDs. Clients filter blocked recipients and bind response results to submitted pairs. For its selected rows the TS client requires one consistent per-recipient delivery fee; a positive fee is summed into the single operator output at index 0. One recipient output follows for each positively priced recipient in recipient order, starting at index 0 when delivery is free. The server supports tagged/positional allocation, validates distinct output indexes and checks fee totals per recipient. | This draft exercises two paying recipients and zero operator fee. Client plans only that class of batches. Server checks one output per fee and isolates per-recipient receipts. The aggregate operator-only and combined cases below cover blocked filtering and partial-result interpretation. All tag/multiple-output layouts and broader combinations still need separate cases. |
| Legacy `POST /listMessages` and `POST /acknowledgeMessage` | Each paid recipient reads the original Atomic BEEF and only its allocated remittance(s). `listMessages` may call `internalizeAction` and records the outcome. `listMessagesLite` skips the wallet. Failed or skipped acceptance retains payment data. Acknowledgement is separate and owner-scoped. | Rust exposes explicit acceptance then ack. The batch fixture verifies both recipients and each output. The single split fixture covers explicit acceptance of both remittances in one wallet call. Automatic high-level handling remains open. |
| Legacy replay and wallet recovery | Stored deliveries and permanent body-payment replay claim share a transaction. Positive operator fees also use an exact-request payment intent around wallet acceptance and recovery. A non-new operator acceptance is refused. Recipient-only batches claim permanently without an operator intent. | This draft checks replay after both acknowledgements and no delivered replay rows. The combined batch also tests exact retry after a rollback following wallet acceptance. |
| BRC-105 request pricing on post-auth routes | Middleware runs before all nine authenticated handlers: send/list/ack, four permission endpoints and device register/list. With pricing enabled, defaults price send by recipient count, body KiB and retention/storage; list by requested page size; other routes use a base price. Route overrides may change these. The 402 carries version, satoshis, derivation prefix and supported header/multipart transports. Header or multipart `x-bsv-payment` carries evidence. Nonce, wallet acceptance and atomic replay precede a paid response. Per-request pricing suppresses the legacy operator delivery fee on send. The quote still reports the stored legacy fee and recipient fees still apply. | A typed Rust Client consumes one explicitly granted request charge. Header and BRC-118 JSON and form multipart pass against both ordinary handlers. Startup pricing is bounded and requires an injected wallet. The mixed-fee send suppresses the legacy output. Broader SDK retry behavior and funded settlement remain open. [Middleware](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/packages/middleware/payment-express-middleware/src/index.ts) · [Pricing](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/infra/message-box-server/src/config/pricing.ts) |
| Live delivery and push | WS send carries room, message ID, recipient and body. TS client can fall back to HTTP. HTTP sends with body payment are excluded from the body-only live event; paid recipient acceptance follows the list flow. | This slice is a post-auth HTTP comparison. It adds no wallet acceptance on push and makes no hosted real-time claim. [Live-delivery source](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/infra/message-box-server/src/security/liveDelivery.ts) |
| `PeerPayClient` and `RemittanceAdapter` | Application messages go to `payment_inbox`, `payment_requests` and `payment_request_responses` over the ordinary routes. Payment token construction and sending, scoped incoming lookup/accept/reject, portable Atomic BEEF evidence, request permissions, HMAC request/cancel proof and fulfillment/decline/responses are separate from delivery fees. | Pending in the Rust client. Server has no dedicated PeerPay route. [PeerPayClient](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/packages/messaging/message-box-client/src/PeerPayClient.ts) |
| `PeerTokenClient` and `TokenSettlementAdapter` | Application tokens use `token_inbox`, `token_requests` and `token_request_responses`. Token creation, send/list/live receipt, adapter settlement and request lifecycle with proof have their own semantics. | Pending in the Rust client. Server has no dedicated PeerToken route. [PeerTokenClient](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/packages/messaging/message-box-client/src/PeerTokenClient.ts) |

Application-specific accounting, resource sales and authorization are separate
integration concerns. This comparison uses the two upstream packages and
does not infer additional paid protocols or routing from downstream projects.

## First batch acceptance

The public fixture is versioned at the fixed TS commit. It prices the delivery
at 0/42 sats, with recipient fees of 19 and 23 at output indexes 0 and 1 and a
fabricated 1,000-sat previous output. Each client generates ordinary wire.
The same case runs against the pinned TS post-auth routes and the Rust routes.
Both check exactly two result pairs, scoped receipt bytes, acknowledgement,
permanent replay refusal and a free batch regression. The TS receipt calls
the synthetic wallet; the Rust client consumes the captured receipt through
its explicit wallet callback.

From this checkout, the TS fixture is checked in. Set `capture` to the Rust
client's generated request for the fourth comparison.

```sh
MESSAGEBOX_PAID_BATCH_RUST_REQUEST="$capture" cargo test --locked --offline --test recipient_batch -- --nocapture
```

All comparisons run in process with synthetic identities, unsigned BEEF,
a fabricated balance and trusted test verifier. Production authentication for
this path, real wallets, chain settlement and Testnet remain unverified.

## Aggregate operator output and mixed remittances

The operator-fee slice uses the same source pin and adds two ordinary accepted
batches. A 37-sat operator quote covers each selected recipient. Two selected
recipients therefore share one operator output of 74 sats at index zero.
The combined case adds 19 and 23 sats at indexes 1 and 2. The operator-only
case has one output and stores no recipient remittance.

The fixture quotes a third identity whose recipient fee is blocked. In the
current TS quote response, the delivery subtotal still includes all three
quotes (111 sats). The client filters the blocked row before payment planning.
The actual operator amount is 74 sats. A raw request that submits the blocked
row fails before wallet acceptance. The client reports success when both
selected recipient/ID pairs are returned. Injecting a success envelope that
reports just one matching pair produces TS and Rust `partial` with the same
reported pair and blocked list. This is a result interpretation. The ordinary
TS storage handler inserts the submitted rows and claims payment in one DB
transaction. It does not report a partial commit in these cases.

The embedded Rust host supplies `OperatorPaymentWallet`. The core checks the
canonical sender remittance and aggregate fee before admission and invokes
that wallet for the first remittance only. Recipient outputs are checked against
their own fees and scripts and verified with `RecipientPaymentVerifier`.
Operator-only and free receipts contain no wallet-payment envelope. A recipient
with a fee reads the original BEEF and only its own output. Use the application
wallet's acceptance verdict before acknowledgement.

An injected replay-store failure after a synthetic new operator acceptance rolls
back both messages. An exact retry in both pinned TS and Rust reuses the
accepted payment and commits without another wallet callback. A changed request
or an exact replay after acknowledgement fails. These observations cover the
normal persisted-intent recovery path. Crash recovery while the external
wallet verdict is unknown remains outside this evidence.

The new Rust handler preserves the baseline free, recipient-only single and
recipient-only batch paths. The public Client exposes `prepare_legacy_batch`
and `send_legacy_batch`. It validates the paid quote's authenticated operator,
the payment bound and each observed result pair. The caller checks the
intended operator, owns approval and supplies Atomic BEEF. All-blocked and transport error result shape parity and the remaining
multiple-recipient-output variants are still open.

```sh
MESSAGEBOX_COMBINED_BATCH_RUST_REQUEST="$combined_capture" MESSAGEBOX_OPERATOR_BATCH_RUST_REQUEST="$operator_capture" cargo test --locked --offline --test recipient_batch -- --nocapture
```

## Legacy operator-fee single send

The same pin exercises a 37-sat operator-only send and a 37/19-sat combined
send through all four source client/route pairs. In the combined send the
operator uses index 0, the recipient uses index 1, and trailing unassigned
change is preserved in the original Atomic BEEF. A TS handler fixture also
splits the recipient fee into tagged 9- and 10-sat outputs. The recipient sees
both remittances in one callback before acknowledgement. Free and recipient-only
sends retain their existing entry points.

In both post-auth handlers an injected replay-write failure after synthetic
operator acceptance rolls back delivery. An identical retry delivers using
the stored acceptance, and a replay after completion is refused. The wallet,
transaction inputs and identities are synthetic. This verifies the named
wire layouts and recovery in the handlers.

```sh
cargo test --locked --offline --test legacy_single -- --nocapture
MESSAGEBOX_COMBINED_SINGLE_RUST_REQUEST="$combined_capture" MESSAGEBOX_OPERATOR_SINGLE_RUST_REQUEST="$operator_capture" cargo test --locked --offline --test legacy_single -- --nocapture
```

## BRC-105 request header and receipt

The fixed TS price for the fixture's single-page `POST /listMessages` is 55 sats.
TS `AuthFetch` uses an injected post-auth peer and the pinned middleware and list
handler. The Rust gate wraps the existing nonce, normalized subject BEEF,
operator wallet callback and SQLite replay claim. Both runtimes pass only a
newly accepted payment to the list handler, which returns the paid header.
Exact replay returns 409, including after Rust reopens its replay database.
The Rust client's separate plan checks the explicit signed operator and cap,
and binds output zero and the original request before emitting an exact header.

```sh
cargo test --locked --offline --test brc105_header -- --nocapture
```

The client harness also exchanges freshly issued challenges and payments
across both sources. The inputs use empty mailboxes, fabricated funds and
synthetic wallet callback results.

### Signed HTTP and recipient fees

An embedding host opts into pricing with `HttpAuthAdapter::with_request_payments`.
Its request pricing callback and wallet determine admission. The adapter signs
the challenge and receipt headers and dispatches only after a free decision or
a new paid decision. In the pinned TS MessageBox mount, auth and payment
middleware use their defaults. Multipart is a separate middleware opt-in
that authenticates the raw body and full boundary before restoring the inner
JSON. The Rust fixture also opts in explicitly and retains its 4 MiB HTTP
body limit.

The loopback uses the TS SDK in both modes against Rust, and sends the
Rust SDK's prepared header and multipart requests against TS. Both reject an exact payment replay
with 409. In the mixed case each implementation quotes the same stored
7-sat operator fee and 19-sat recipient fee. The priced send uses a 55-sat
request payment and one 19-sat recipient remittance at index zero. The
recipient reads the original BEEF, accepts synthetically and acknowledges
the delivery. The test uses disposable SQLite databases and public identities.

```sh
cargo build --locked --offline --example http_auth_fixture
cargo test --locked --offline --test brc105_header --test http_auth --test server_delivery_fee --test recipient_only
```

The standalone server does not install a funded wallet. Use the companion client harness for the
loopback comparison. The Rust multipart fixture uses the SDK Peer and HTTP
transport with the exact BRC-104 frame, since its high-level AuthFetch
strips the multipart boundary from Content-Type. Funded settlement and the
standalone runtime integration require separate acceptance.

### Startup pricing and wallet injection

The runtime reads `MESSAGE_BOX_MONETIZATION_ENABLED` from its immutable
startup environment snapshot and defaults to false. It reads the fixed TS
base, per-recipient, per-KiB, retention/storage, list-page and route override
settings when pricing is enabled. Totals above the TS safe-integer amount
fail before a challenge. `MESSAGE_BOX_ENABLE_PAYMENT_MULTIPART` explicitly
enables the Rust JSON and URL-encoded form multipart profile. Request pricing does not replace
recipient permission fees, and quotes continue to expose stored legacy
delivery fees.

An embedding host calls `RuntimeConfig::bind_request_payment_wallet` with
its authoritative `PaymentWallet` and durable replay store, and passes
the resulting gate to `HttpAuthAdapter::with_request_payments`.
The packaged loopback binary has an authentication identity signer only.
If pricing is enabled without an injected request wallet, startup fails
before accessing identity or data files. The fixture uses the same pricing
snapshot, assembly and ordinary authenticated HTTP route with a synthetic
wallet. It checks the default 55-sat list price. The mixed-fee fixture
compares both servers using a 55-sat send and a 19-sat recipient output.

```sh
cargo test --locked --offline --test runtime_request_pricing
cargo build --locked --offline --example http_auth_fixture
```

The enabled-default loopback below covers all nine authenticated routes.

### Authenticated form and retry coverage

The companion [typed client harness](https://github.com/linzhm/message-box-client-rust/pull/5)
runs a TS SDK form list against Rust and a Rust form list against both
receivers. The raw-body option preserves the signed bytes. After verification,
both the initial form and the multipart body use the same UTF-8 field decoder
before pricing. Repeated fields retain order. Rust rejects forms above 1,000
pairs. Use JSON for numeric pagination. Text and opaque binary bodies remain
outside this MessageBox profile.

The pinned app requests no application certificates and emits no known-ID
hint. The TS test host separately adds a signed hint and repeats the same
challenge twice. Rust reuses one synthetic submission, obtains a 55-sat
receipt and observes 409 on explicit replay. A separate changed-price
challenge stops the client. Configured certificate exchange and funded
settlement remain unverified.

### Lost receipt after admission

Set `MESSAGEBOX_LOST_RECEIPT=1` on the companion typed client loopback
command after rebuilding both fixtures. The Rust fixture holds back the
signed 55-sat list response past the TS SDK deadline. The TS fixture
withholds the completed 200 past the Rust deadline. Both senders submit
once, repeat identical payment evidence and encounter 409 without a
receipt. The TS replay table contains one claim. Rust keeps the original
transaction ID for reconciliation. In both implementations the receiving
wallet may be called before the replay claim. A funded wallet must itself
handle repeated internalization of the same transaction.

### Application and SDK boundaries at 0eb7779e

The [application](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/infra/message-box-server/src/app.ts#L233)
passes wallet, session manager and logger to authentication. It requests
no certificates or raw capture. The [payment mount](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/infra/message-box-server/src/compose.ts#L262)
leaves multipart disabled. The [generic decoder](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/packages/middleware/payment-express-middleware/src/receiverPaymentPayload.ts#L9)
also supports text and bytes. Those payloads and optional certificate
disclosure have no corresponding typed MessageBox route in this snapshot.
The extra JSON and form multipart tests use opt-in middleware.

### Request pricing and restart evidence

The pinned [route registry](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/infra/message-box-server/src/routes/index.ts)
places health endpoints before the payment mount. The [price function](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/infra/message-box-server/src/config/pricing.ts#L74)
returns zero on all nine authenticated routes by default. With only
`MESSAGE_BOX_MONETIZATION_ENABLED=true`, each route charges without an override.
The earlier 55-sat mixed send used an explicit override. Body fees remain separate.

| HTTP or ledger case | Evidence at 0eb7779e |
| --- | --- |
| GET /health, /healthz, /ready | Outside payment middleware by registration |
| POST /sendMessage | Both directions, 61 sat for one recipient and one byte, including 1 sat storage |
| POST /listMessages | Both directions, 55 sat for limit 1 |
| POST /acknowledgeMessage, /registerDevice, /permissions/set | Both directions, 50 sat each |
| GET /devices, /permissions/get, /permissions/list, /permissions/quote | Both directions, 50 sat each. The quote separately reports 19 sat recipient fee |
| Rust restart | Same SQLite file, fresh authenticated session, original acknowledgement payment rejected with 409 |
| Body payment intent store | Reopen preserves prepared, wallet accepted and completed. A new attempt cannot take over an unresolved intent |
| BRC-105 settlement | Open. A replay claim cannot reconstruct a lost receipt or resolve a wallet effect before the claim. Client submission state is in memory |

Both directions use synthetic wallets, the pinned TS AuthFetch against Rust
and the typed Rust Client against TS middleware and route handlers. Each
direction checked nine signed receipts and nine submissions. The TS fixture
uses in-memory SQLite. Only the Rust process was restarted. No funded wallet,
chain, Testnet or production deployment was exercised.

Rebuild the HTTP example and run the companion client harness with
`MESSAGEBOX_ALL_ROUTES=1`. Leave pricing variables unset for the initial
zero-price check. Run the body intent test separately with
`cargo test --locked --offline --test payment_intents reopened_body_ledger`.

### Acceptance still open

- Payments. Verify funded settlement, durable client reconciliation and hosted deployment.
  The local timeout case covers list, with no proof of real funds.
- Messaging. Verify typed live connection, room membership, reconnect, encrypted
  delivery, notification lifecycle, signed host discovery and multi-host routing.
  Real push delivery and deployment dependencies require separate evidence.
- Applications. Track PeerPay and PeerToken independently of HTTP payment
  admission and message delivery.
