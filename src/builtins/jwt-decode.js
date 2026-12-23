// L088-jwt-decode: io.jwt.decode. Its row is in DESIGN.md "Leaves".
//
// OPA's topdown/tokens.go: the token is three base64url sections split on periods, each decoded the way
// base64url.decode decodes (padding added when the section ends in none, a length one past a multiple of four
// refused as an illegal base64url string, Go's corrupt-input offsets otherwise). The header is JSON and must be
// an object: a header carrying `enc` is a JWE object, which is not supported, and a header whose `cty` is "JWT"
// makes the payload section a nested token (its bytes trimmed of surrounding quotes) decoded in its place, the
// outer signature never read. Otherwise the payload is JSON and must be an object too, and the answer is
// [header, payload, signature] with the signature in lowercase hex. Header failures are named "bad JWT header",
// payload failures are not. The JSON reading is L067's `unmarshal`, trailing null and all.

import { keptBytes } from '../core/kept-bytes.js';
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { RegoObject, arrayOf } from '../core/value.js';
import { URL, decode } from './base64-hex/base64.js';
import { fromBytes, utf8Bytes } from './base64-hex/bytes.js';
import { unmarshal } from './json-unmarshal.js';

const NAME = 'io.jwt.decode';
const PERIOD = 46;
const PAD = 61;

const fail = (message) => {
  throw builtinError(NAME, message);
};

// The bytes a string operand stands for: the bytes it was decoded from when it keeps them (core/kept-bytes.js),
// else its characters in UTF-8, a lone surrogate reading as U+FFFD as Go holds it.
function tokenBytes(bctx, text) {
  const kept = keptBytes(bctx, text);
  if (kept !== undefined) return [...kept];
  let wellFormed = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    wellFormed += cp >= 0xd800 && cp <= 0xdfff ? '�' : ch;
  }
  return utf8Bytes(wellFormed);
}

// The sections of the token `bytes`, split on its periods.
function sections(bytes) {
  const parts = [[]];
  for (const b of bytes) {
    if (b === PERIOD) parts.push([]);
    else parts[parts.length - 1].push(b);
  }
  return parts;
}

// The bytes of one section: base64url, padded first when it ends in no padding, as L070's base64url.decode does.
function sectionBytes(part, section) {
  let bytes = section;
  if (bytes[bytes.length - 1] !== PAD) {
    const rest = bytes.length % 4;
    if (rest === 1) fail(`JWT ${part} had invalid encoding: illegal base64url string: ${fromBytes(section)}`);
    bytes = [...bytes, ...Array((4 - rest) % 4).fill(PAD)];
  }
  try {
    return decode(bytes, URL);
  } catch (err) {
    if (err.at === undefined) throw err;
    return fail(`JWT ${part} had invalid encoding: ${err.message}`);
  }
}

// The JSON object of `bytes`, L067's reading; `where` names a header failure and is empty for the payload.
function jsonObject(where, bytes) {
  let value;
  try {
    value = unmarshal(NAME, fromBytes(bytes));
  } catch (err) {
    fail(`${where}invalid JSON: ${err.message.slice(NAME.length + 2)}`);
  }
  if (!(value instanceof RegoObject)) fail(`${where}decoded JSON type was not an Object`);
  return value;
}

// The nested token in a payload's bytes, trimmed of the quotes around it (Go's strings.Trim with `"'`).
function nested(bytes) {
  let start = 0;
  let end = bytes.length;
  while (start < end && (bytes[start] === 34 || bytes[start] === 39)) start++;
  while (end > start && (bytes[end - 1] === 34 || bytes[end - 1] === 39)) end--;
  return bytes.slice(start, end);
}

const hexOf = (bytes) => bytes.map((b) => b.toString(16).padStart(2, '0')).join('');

function decodeToken(bytes) {
  if (!bytes.includes(PERIOD)) fail('encoded JWT had no period separators');
  const parts = sections(bytes);
  if (parts.length !== 3) fail(`encoded JWT must have 3 sections, found ${parts.length}`);
  const header = jsonObject('bad JWT header: ', sectionBytes('header', parts[0]));
  if (header.has('enc')) fail('JWT is a JWE object, which is not supported');
  const payloadBytes = sectionBytes('payload', parts[1]);
  if (header.get('cty') === 'JWT') return decodeToken(nested(payloadBytes));
  const payload = jsonObject('', payloadBytes);
  return arrayOf([header, payload, hexOf(sectionBytes('signature', parts[2]))]);
}

defineBuiltin(NAME, {
  fn: ([token], bctx) => decodeToken(tokenBytes(bctx, operandOf(NAME, 1, token, 'string'))),
});
