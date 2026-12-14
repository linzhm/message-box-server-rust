# Paid MessageBox protocol parity

At review time `refs/heads/main` resolved to `0eb7779e792bfe724a8ec5c7076c59704eccc414`, the exact pin. Git reported an empty source diff for both directories. The server tree was `5feb194db93a27404eb1b29e08001eac067b5c6b` and the client tree was `0d1755f399feda5a1b1bf053b5e159187fc73c11`. The package versions at this commit are server 1.1.63 and client 2.8.0. [Server tree](https://github.com/bsv-blockchain/ts-stack/tree/0eb7779e792bfe724a8ec5c7076c59704eccc414/infra/message-box-server) · [Client tree](https://github.com/bsv-blockchain/ts-stack/tree/0eb7779e792bfe724a8ec5c7076c59704eccc414/packages/messaging/message-box-client)

| TS entry and layer | Actual contract at the pin | Rust review status |
| --- | --- | --- |
| `GET /permissions/quote`, `GET /permissions/get` and `/list`, `POST /permissions/set` | Quote supports one recipient or repeated `recipient` values. Sender-specific overrides precede box-wide permissions. The single response has `quote`; the batch response has per-recipient fee and status, blocked recipients and totals. Recipient fees are independent of the server fee. | Server routes and single quote exist at the base. New client validates the paid-batch quote's exact recipient and box scope, positive recipient fee and zero delivery fee, then checks one total cap. Full blocked and mixed-fee planning remains open. |
| Legacy `POST /sendMessage`, TS `sendMessage` | Combinations are free, operator-only, recipient-only and both. One Atomic BEEF carries wallet-payment remittances. The optional first operator remittance is bound to the authenticated sender. The recipient remittance uses the public BRC-29 anyone identity. For a positive delivery fee the server calls operator `internalizeAction`; recipient output amounts/scripts and the original BEEF are verified. | The public parent drafts cover the recipient-only single send. Operator-only and combined operator/recipient cases are pending in the public stack. |
| Legacy batch `POST /sendMessage`, `sendMessageToRecipients` and its alias | One shared body with parallel recipients and IDs. Clients filter blocked recipients and bind response results to submitted pairs. For its selected rows the TS client requires one consistent per-recipient delivery fee; a positive fee is summed into the single operator output at index 0. One recipient output follows for each positively priced recipient in recipient order, starting at index 0 when delivery is free. The server supports tagged/positional allocation, validates distinct output indexes and checks fee totals per recipient. | This draft exercises two paying recipients and zero operator fee. Client plans only that class of batches. Server checks one output per fee and isolates per-recipient receipts. Aggregate operator fees, all tag/multiple-output layouts, client blocked or mixed-fee planning and TS partial-result behavior still need separate cases. |
| Legacy `POST /listMessages` and `POST /acknowledgeMessage` | Each paid recipient reads the original Atomic BEEF and only its allocated remittance(s). `listMessages` may call `internalizeAction` and records the outcome. `listMessagesLite` skips the wallet. Failed or skipped acceptance retains payment data. Acknowledgement is separate and owner-scoped. | In these single and batch cases Rust exposes explicit acceptance then ack. The batch fixture verifies both recipients and each output. Automatic high-level handling and multiple remittances in one receipt remain open. |
| Legacy replay and wallet recovery | Stored deliveries and permanent body-payment replay claim share a transaction. Positive operator fees also use an exact-request payment intent around wallet acceptance and recovery. A non-new operator acceptance is refused. Recipient-only batches claim permanently without an operator intent. | This draft checks replay after both acknowledgements and no delivered replay rows. Operator intent persistence/recovery is outside the public batch slice. |
| BRC-105 request pricing on post-auth routes | Middleware runs before all nine authenticated handlers: send/list/ack, four permission endpoints and device register/list. With pricing enabled, defaults price send by recipient count, body KiB and retention/storage; list by requested page size; other routes use a base price. Route overrides may change these. The 402 carries version, satoshis, derivation prefix and supported header/multipart transports. Header or multipart `x-bsv-payment` carries evidence. Nonce, wallet acceptance and atomic replay precede a paid response. Per-request pricing sets the legacy operator delivery fee to zero; recipient body fees still apply. | Rust has offline parsing/replay primitives. Mounted priced HTTP, challenge/receipt handling, SDK wallet authorization and interaction with recipient body fees are pending. [Middleware](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/packages/middleware/payment-express-middleware/src/index.ts) · [Pricing](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/infra/message-box-server/src/config/pricing.ts) |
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
