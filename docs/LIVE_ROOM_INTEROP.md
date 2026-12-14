# Encrypted room delivery and reconnect

This slice exercises the Rust server executable with two official
[MessageBoxClient instances](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/packages/messaging/message-box-client/src/MessageBoxClient.ts#L1951).
The application and SDK come from the same TS checkout. Both peers pin the
server identity and use the default MessageBox encryption. Only synthetic
free messages are sent over a disposable IPv4 loopback connection.

| Path | Verified on loopback with TS 0eb7779e |
| --- | --- |
| Native Rust clients → TS server | Direct WebSocket, HTTP polling → WebSocket, HTTPS polling → WSS. Eight encrypted deliveries per mode. TS independently decrypted all 24 stored rows |
| TS clients → Rust runtime | Direct WebSocket and HTTPS polling → WSS via a local TLS front end. Eight encrypted deliveries per mode. The Rust listener itself serves cleartext loopback |
| Room restoration | Two rooms share each connection. B reconnects once and restores both subscriptions. Both directions deliver in each room before and after the drop |
| Upgrade evidence | Each upgraded run observes three distinct Engine.IO session IDs shared between polling and WebSocket, for A, B and the replacement connection |
| Missed messages | The [TS client](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/packages/messaging/message-box-client/src/MessageBoxClient.ts#L1193) requires explicit list polling. [Reauthentication](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/packages/messaging/message-box-client/src/MessageBoxClient.ts#L1504) restores requested rooms. No automatic catch-up is assumed or added |

[Client #6](https://github.com/linzhm/message-box-client-rust/pull/6) contains
the native Rust client harness. The TLS front end in this fixture terminates
TLS only on the local test process and passes bytes to the unchanged Rust
listener. A temporary certificate with a loopback IP subject alternative
name is trusted only by these Socket.IO clients. No system roots change.

The test observes room acknowledgements via the public testSocket getter.
It uses the pinned wrapper's internal Socket.IO handle only to close the
transport and compare connection IDs. It never manually rejoins a room.
The application makes no HTTP send fallback or wallet payment call. Native
listener TLS, multi-host delivery and paid push are outside this test.

## Reproduction

Use a clean ts-stack checkout at `0eb7779e792bfe724a8ec5c7076c59704eccc414`.
Set `TS_ROOT` to its absolute path, `TYPESCRIPT_LIB` to the absolute path of
TypeScript's lib/typescript.js and `SOCKETIO_UMD` to socket.io-client's
dist/socket.io.js. The existing fixture shim checks the UMD digest.
Tested with Node 26.15.0, TypeScript 5.0.2 and socket.io-client 4.8.3.

```sh
cargo build --locked --offline --bin message-box-server
fixtures=tests/fixtures/sdk4
env -i PATH="$PATH" CLIENT_SOURCE_DIR="$TS_ROOT" SDK_SOURCE_DIR="$TS_ROOT/packages/sdk" \
  TYPESCRIPT_LIB="$TYPESCRIPT_LIB" SOCKETIO_UMD="$SOCKETIO_UMD" \
  MESSAGEBOX_SERVER="${CARGO_TARGET_DIR:-target}/debug/message-box-server" \
  node --experimental-loader "./$fixtures/authsocket-loader.mjs" "$fixtures/runtime_encrypted_reconnect.mjs"
```


For the TLS and polling upgrade run, add `ROOM_UPGRADE=tls` after `env -i`
in that command. Use OpenSSL with req -addext support and install the official
socket.io-client 4.8.3 under the isolated checkout’s node_modules. This mode
uses the Node distribution with its normal polling-first transport selection.
The fixture verifies matching session IDs on polling and upgrade requests
and checks WebSocket state before sending.
