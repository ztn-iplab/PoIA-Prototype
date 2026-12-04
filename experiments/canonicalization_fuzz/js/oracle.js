'use strict';
// Independent oracle: RFC 8785 serialization by Samuel Erdtman (RFC co-author),
// package "canonicalize" 2.0.0, and Unicode NFC from V8/ICU.
// Reads one JSON request per line: {"op": "jcs" | "nfc_jcs", "text": "<JSON text>"}.
// Writes one line per request: {"ok": true, "b64": "<UTF-8 bytes, base64>"} or {"ok": false, "error": "..."}.
const canonicalize = require('canonicalize');
const readline = require('readline');

function nfc(value) {
  if (typeof value === 'string') return value.normalize('NFC');
  if (Array.isArray(value)) return value.map(nfc);
  if (value !== null && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value)) {
      const k = key.normalize('NFC');
      if (Object.prototype.hasOwnProperty.call(out, k)) throw new Error('key collision after NFC');
      out[k] = nfc(value[key]);
    }
    return out;
  }
  return value;
}

const rl = readline.createInterface({ input: process.stdin, terminal: false });
rl.on('line', (line) => {
  let reply;
  try {
    const req = JSON.parse(line);
    let value = JSON.parse(req.text);
    if (req.op === 'nfc_jcs') value = nfc(value);
    else if (req.op !== 'jcs') throw new Error('unknown op');
    reply = { ok: true, b64: Buffer.from(canonicalize(value), 'utf8').toString('base64') };
  } catch (err) {
    reply = { ok: false, error: String(err.message || err) };
  }
  process.stdout.write(JSON.stringify(reply) + '\n');
});
