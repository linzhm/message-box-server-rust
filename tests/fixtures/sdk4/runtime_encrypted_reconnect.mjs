// Pinned MessageBoxClient and AuthSocketClient against the normal Rust binary.
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { pathToFileURL } from 'node:url'
import { setTimeout as wait } from 'node:timers/promises'

const root = process.env.CLIENT_SOURCE_DIR
assert.equal(execFileSync('git', ['-C', root, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
  '0eb7779e792bfe724a8ec5c7076c59704eccc414')
assert.equal(process.env.SDK_SOURCE_DIR, join(root, 'packages/sdk'))
const { MessageBoxClient } = await import(pathToFileURL(
  join(root, 'packages/messaging/message-box-client/src/MessageBoxClient.ts')
))
const { ProtoWallet, PrivateKey } = await import('@bsv/sdk')
const dir = await mkdtemp(join(tmpdir(), 'mb-room-'))
const clients = []
let child, exited
let httpCalls = 0
globalThis.fetch = async () => { httpCalls++; throw Error('HTTP fallback unavailable') }

async function until(check, label) {
  const end = Date.now() + 10000
  while (!check()) {
    assert(Date.now() < end, label)
    await wait(20)
  }
}

try {
  const key = join(dir, 'identity.key')
  const config = join(dir, 'config.json')
  await writeFile(key, '0'.repeat(63) + '3\n', { mode: 0o600 })
  await writeFile(config, JSON.stringify({
    bind: '127.0.0.1:0', dataDir: dir, identityKeyFile: key,
    freeBoxes: ['inbox'], enableWebSockets: true,
  }))
  child = spawn(process.env.MESSAGEBOX_SERVER, [config], { stdio: ['ignore', 'pipe', 'inherit'] })
  exited = once(child, 'exit')
  const lines = createInterface({ input: child.stdout })
  const [ready] = await Promise.race([once(lines, 'line'), exited.then(() => { throw Error('runtime exited') })])
  const { address, identityKey } = JSON.parse(ready)
  assert.match(address, /^127\.0\.0\.1:\d+$/)
  assert.equal(identityKey, new PrivateKey(3).toPublicKey().toString())
  const host = 'http://' + address
  const payments = []
  function participant(n) {
    const key = new PrivateKey(n)
    const identity = key.toPublicKey().toString()
    const wallet = new ProtoWallet(key)
    wallet.createAction = async () => { payments.push(n); throw Error('Payments disabled') }
    const client = new MessageBoxClient({
      host, serverIdentityKeysByHost: { [host]: identityKey }, walletClient: wallet,
      socketOptions: { managerOptions: { transports: ['websocket'], forceNew: true,
        reconnection: true, reconnectionDelay: 100, reconnectionDelayMax: 200 } },
    })
    clients.push(client)
    const peer = { client, identity, received: [], states: [], decryptions: 0, joins: 0 }
    const decrypt = wallet.decrypt.bind(wallet)
    wallet.decrypt = async (args, ...rest) => {
      assert.deepEqual(args.protocolID, [1, 'messagebox'])
      const result = await decrypt(args, ...rest)
      peer.decryptions++
      return result
    }
    client.onLiveStatus(({ state }) => peer.states.push(state))
    return peer
  }

  const a = participant(2), b = participant(4)
  for (const peer of [a, b]) {
    await peer.client.initializeConnection(host)
    peer.client.testSocket.on('joinedRoom', ({ roomId }) => {
      if (roomId === peer.identity + '-inbox') peer.joins++
    })
    await peer.client.listenForLiveMessages({
      messageBox: 'inbox', overrideHost: host,
      onMessage: message => peer.received.push([message.messageId, message.sender, message.body]),
    })
    await until(() => peer.joins === 1, 'initial room acknowledgement')
  }

  async function deliver(from, to, id) {
    const body = 'synthetic-' + id
    const index = to.received.length
    const ack = await from.client.sendLiveMessage({
      recipient: to.identity, messageBox: 'inbox', messageId: id, body,
    }, host)
    assert.equal(ack.messageId, id)
    await until(() => to.received.length > index, 'encrypted room delivery')
    assert.deepEqual(to.received[index], [id, from.identity, body])
    assert.equal(to.decryptions, index + 1)
  }
  await deliver(a, b, 'before-ab')
  await deliver(b, a, 'before-ba')
  // Drop just the transport. Do not manually rejoin or register another listener.
  // The pinned AuthSocket wrapper exposes no transport-drop method.
  // Use its underlying Socket.IO handle solely for this fault and ID check.
  const raw = b.client.testSocket.ioSocket
  const transitions = b.states.length
  let reauthenticated = false
  b.client.testSocket.on('authenticationSuccess', () => { reauthenticated = true })
  const oldId = raw.id
  raw.io.engine.transport.ws.close()
  await until(() => b.joins === 2, 'automatic room restoration')
  assert.notEqual(raw.id, oldId)
  assert(reauthenticated)
  const states = b.states.slice(transitions)
  assert(states.includes('reconnecting'))
  assert(states.lastIndexOf('live') > states.indexOf('reconnecting'))
  assert.equal(b.client.liveStatus.state, 'live')
  assert.deepEqual(b.client.liveStatus.rooms, [b.identity + '-inbox'])
  await deliver(a, b, 'after-ab')
  await deliver(b, a, 'after-ba')
  assert.deepEqual([a.received.length, b.received.length], [2, 2])
  assert.deepEqual([a.joins, b.joins], [1, 2])
  assert.equal(httpCalls, 0)
  assert.deepEqual(payments, [])
  console.log('PASS encrypted A ↔ B before and after automatic rejoin, four WS acknowledgements and decryptions')
} finally {
  for (const client of clients) await client.disconnectWebSocket()
  if (child && child.exitCode == null && child.signalCode == null) {
    child.kill('SIGINT')
    const [code] = await exited
    assert.equal(code, 0)
  }
  await rm(dir, { recursive: true, force: true })
}
