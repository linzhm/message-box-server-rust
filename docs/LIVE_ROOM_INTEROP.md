# Encrypted room delivery and reconnect

This slice exercises the Rust server executable with two official
[MessageBoxClient instances](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/packages/messaging/message-box-client/src/MessageBoxClient.ts#L1951).
The application and SDK come from the same TS checkout. Both peers pin the
server identity and use the default MessageBox encryption. Only synthetic
free messages are sent over a disposable IPv4 loopback connection.

| Participant or transition | Evidence |
| --- | --- |
| TS clients A and B → Rust server | Both authenticate, subscribe once to their own inbox, and receive a joinedRoom acknowledgement |
| A → B and B → A | Each sendLiveMessage returns the expected message ID and the recipient decrypts the expected sender, body and ID |
| B loses the WebSocket transport | onLiveStatus reports reconnecting then live, a new socket authenticates, and the server confirms the original room again |
| A → B and B → A after reconnect | Both original callbacks deliver again. Four acknowledgements, four decryptions, no HTTP fallback and no wallet payment preparation |
| Native Rust client → TS server | Open. The current Rust typed client exposes HTTP. Its SDK raw WebSocket transport serializes AuthMessage directly. The [pinned AuthSocket transport](https://github.com/bsv-blockchain/ts-stack/blob/0eb7779e792bfe724a8ec5c7076c59704eccc414/packages/messaging/authsocket-client/src/SocketClientTransport.ts#L48) carries authMessage as a Socket.IO event. A compatible client binding and a TS Socket.IO server fixture are still needed |

The test observes room acknowledgements via the public testSocket getter.
It uses the pinned wrapper's internal Socket.IO handle only to close the
transport and compare connection IDs. It never manually rejoins a room.
This covers direct WebSocket on one server. Polling upgrade, missed messages
during disconnection, multi-host delivery and paid push are outside this test.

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
