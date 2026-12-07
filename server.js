'use strict';
// HopeSole Connect relay server (for Render.com or any Node.js host). No dependencies.
//
// PCs connect here over a secure WebSocket (wss://, port 443 on Render).
// - A PC that wants to be reachable sends Register(id, secret) and stays connected.
// - A viewer sends ConnectTo(id). The server tells the target PC "Incoming(key)".
// - The target PC opens a new connection and sends Join(key). The server pairs the two
//   connections and from then on only forwards bytes. Sessions are end-to-end encrypted
//   by the apps, so this server cannot see screens or keystrokes.

const http = require('http');
const crypto = require('crypto');

const PORT = process.env.PORT || 10000;
const MSG = {
  Ping: 40, Register: 50, Registered: 51, RegisterFail: 52, ConnectTo: 53,
  Incoming: 54, Join: 55, Paired: 56, Offline: 57, Pong: 58,
};
const MAX_FRAME = 40 * 1024 * 1024;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

const online = new Map();   // id -> WsConn
const pending = new Map();  // key -> { conn, timer }
const registry = new Map(); // id -> sha256(secret); kept in memory

function log(text) {
  console.log(new Date().toISOString().replace('T', ' ').slice(0, 19) + '  ' + text);
}

// Wire message: [1 byte type][int32 little-endian length][payload]
function frame(type, payload) {
  const p = payload ? Buffer.from(payload) : Buffer.alloc(0);
  const h = Buffer.alloc(5);
  h[0] = type;
  h.writeInt32LE(p.length, 1);
  return Buffer.concat([h, p]);
}

// ---------------- minimal WebSocket connection (server side) ----------------
class WsConn {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.frags = [];
    this.closed = false;
    this.onmessage = null;
    this.onclose = null;
    this.lastSeen = Date.now();
    socket.setNoDelay(true);
    socket.on('data', (d) => this.data(d));
    socket.on('close', () => this.ended());
    socket.on('error', () => this.ended());
  }

  data(d) {
    this.lastSeen = Date.now();
    this.buf = this.buf.length ? Buffer.concat([this.buf, d]) : d;
    while (!this.closed) {
      const b = this.buf;
      if (b.length < 2) return;
      const fin = (b[0] & 0x80) !== 0;
      const op = b[0] & 0x0f;
      const masked = (b[1] & 0x80) !== 0;
      let len = b[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (b.length < 4) return;
        len = b.readUInt16BE(2); off = 4;
      } else if (len === 127) {
        if (b.length < 10) return;
        if (b.readUInt32BE(2) !== 0) { this.close(); return; }
        len = b.readUInt32BE(6); off = 10;
      }
      if (len > MAX_FRAME || !masked) { this.close(); return; }
      if (b.length < off + 4 + len) return;

      const mask = b.subarray(off, off + 4);
      const payload = Buffer.from(b.subarray(off + 4, off + 4 + len));
      for (let i = 0; i < len; i++) payload[i] ^= mask[i & 3];
      this.buf = b.subarray(off + 4 + len);

      if (op === 0x8) { this.close(); return; }          // close
      if (op === 0x9) { this.sendFrame(0xA, payload); continue; } // ping -> pong
      if (op === 0xA) continue;                            // pong
      this.frags.push(payload);
      if (fin) {
        const msg = this.frags.length === 1 ? this.frags[0] : Buffer.concat(this.frags);
        this.frags = [];
        if (this.onmessage) this.onmessage(msg);
      }
    }
  }

  sendFrame(op, payload) {
    if (this.closed) return true;
    const len = payload.length;
    let h;
    if (len < 126) { h = Buffer.alloc(2); h[1] = len; }
    else if (len < 65536) { h = Buffer.alloc(4); h[1] = 126; h.writeUInt16BE(len, 2); }
    else { h = Buffer.alloc(10); h[1] = 127; h.writeUInt32BE(0, 2); h.writeUInt32BE(len, 6); }
    h[0] = 0x80 | op;
    this.socket.write(h);
    return this.socket.write(payload);
  }

  // Returns false when the outgoing buffer is full (caller should wait for 'drain').
  send(buf) {
    return this.sendFrame(0x2, buf);
  }

  close() {
    if (this.closed) return;
    try { this.sendFrame(0x8, Buffer.alloc(0)); } catch (e) { /* ignore */ }
    this.closed = true;
    try { this.socket.end(); } catch (e) { /* ignore */ }
    setTimeout(() => this.socket.destroy(), 2000);
    if (this.onclose) this.onclose();
  }

  ended() {
    if (this.closed) return;
    this.closed = true;
    try { this.socket.destroy(); } catch (e) { /* ignore */ }
    if (this.onclose) this.onclose();
  }
}

// ---------------- HopeSole protocol ----------------
function handle(conn, ip) {
  let acc = Buffer.alloc(0);
  let role = null;
  const firstTimer = setTimeout(() => { if (role === null) conn.close(); }, 15000);

  conn.onmessage = (data) => {
    acc = Buffer.concat([acc, data]);
    while (acc.length >= 5) {
      const len = acc.readInt32LE(1);
      if (len < 0 || len > 4096) { conn.close(); return; }
      if (acc.length < 5 + len) return;
      const type = acc[0];
      const text = acc.subarray(5, 5 + len).toString('utf8');
      acc = acc.subarray(5 + len);

      if (role === null) {
        clearTimeout(firstTimer);
        if (type === MSG.Register) { role = 'host'; onRegister(conn, text, ip); }
        else if (type === MSG.ConnectTo) { role = 'viewer'; onConnectTo(conn, text.trim(), ip); return; }
        else if (type === MSG.Join) { role = 'join'; onJoin(conn, text.trim()); return; }
        else { conn.close(); return; }
      } else if (role === 'host' && type === MSG.Ping) {
        conn.send(frame(MSG.Pong));
      }
    }
  };
}

function hash(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

function onRegister(conn, text, ip) {
  const parts = text.split('\n');
  const id = (parts[0] || '').trim();
  const secret = (parts[1] || '').trim();
  if (!/^\d{9}$/.test(id) || secret.length < 16) {
    conn.send(frame(MSG.RegisterFail, 'invalid ID'));
    conn.close();
    return;
  }
  const h = hash(secret);
  const known = registry.get(id);
  if (known && known !== h) {
    conn.send(frame(MSG.RegisterFail, 'ID belongs to another PC'));
    conn.close();
    log('Rejected ID ' + id + ' from ' + ip + ' (wrong secret)');
    return;
  }
  registry.set(id, h);

  const old = online.get(id);
  online.set(id, conn);
  if (old && old !== conn) old.close();
  conn.onclose = () => {
    if (online.get(id) === conn) { online.delete(id); log('Offline: ' + id); }
  };
  conn.send(frame(MSG.Registered));
  log('Online:  ' + id + '  (' + ip + ')  total ' + online.size);
}

function onConnectTo(conn, id, ip) {
  const target = online.get(id);
  if (!target) {
    conn.send(frame(MSG.Offline, 'not online'));
    conn.close();
    log('Request for ' + id + ' from ' + ip + ': not online');
    return;
  }
  const key = crypto.randomBytes(16).toString('hex');
  const timer = setTimeout(() => {
    if (pending.delete(key)) {
      conn.send(frame(MSG.Offline, 'no answer'));
      conn.close();
      log('Request for ' + id + ': no answer');
    }
  }, 20000);
  pending.set(key, { conn, timer });
  conn.onmessage = null;
  conn.onclose = () => {
    const p = pending.get(key);
    if (p && p.conn === conn) { clearTimeout(p.timer); pending.delete(key); }
  };
  target.send(frame(MSG.Incoming, key));
  log('Request for ' + id + ' from ' + ip);
}

function onJoin(conn, key) {
  const p = pending.get(key);
  if (!p) { conn.close(); return; }
  pending.delete(key);
  clearTimeout(p.timer);
  const viewer = p.conn;
  viewer.send(frame(MSG.Paired));
  conn.send(frame(MSG.Paired));
  pipe(viewer, conn);
  pipe(conn, viewer);
  log('Session started (' + key.slice(0, 6) + ')');
  let ended = false;
  const done = () => { if (!ended) { ended = true; log('Session ended (' + key.slice(0, 6) + ')'); } };
  viewer.onclose = () => { conn.close(); done(); };
  conn.onclose = () => { viewer.close(); done(); };
}

// Forward every message from a to b, pausing a if b cannot keep up.
function pipe(a, b) {
  a.onmessage = (data) => {
    if (b.closed) return;
    if (!b.send(data)) {
      a.socket.pause();
      b.socket.once('drain', () => a.socket.resume());
    }
  };
}

// Drop registered PCs that stopped pinging (they ping every 25 s).
setInterval(() => {
  const now = Date.now();
  for (const [, conn] of online) if (now - conn.lastSeen > 70000) conn.close();
}, 30000);

// ---------------- HTTP + WebSocket upgrade ----------------
const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('HopeSole Connect server is running.\nPCs online: ' + online.size + '\n');
});

server.on('upgrade', (req, socket, head) => {
  const key = req.headers['sec-websocket-key'];
  if (!key || String(req.headers.upgrade || '').toLowerCase() !== 'websocket') {
    socket.destroy();
    return;
  }
  const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  const ip = String(req.headers['x-forwarded-for'] || socket.remoteAddress || '').split(',')[0].trim();
  const conn = new WsConn(socket);
  handle(conn, ip);
  if (head && head.length) conn.data(head);
});

server.listen(PORT, () => log('HopeSole Connect server listening on port ' + PORT));
