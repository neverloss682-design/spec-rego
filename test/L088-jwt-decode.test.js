// L088-jwt-decode: io.jwt.decode. Expected outcomes are OPA v1.23.0's.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const value = (expr, strict = true) => {
  const rows = JSON.parse(rego({ query: `x := ${expr}`, strict }));
  return rows.length === 0 ? undefined : rows[0].bindings.x;
};

const decode = (token) => value(`io.jwt.decode(${JSON.stringify(token)})`);

const SIMPLE =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIwIiwiaXNzIjoib3BhIn0.XmVoLoHI3pxMtMO_WRONMSJzGUDP9pDjy8Jp0_tdRXY';

test('a token decodes to its header, payload and signature in hex', () => {
  assert.deepEqual(decode(SIMPLE), [
    { alg: 'HS256', typ: 'JWT' },
    { iss: 'opa', sub: '0' },
    '5e65682e81c8de9c4cb4c3bf59138d3122731940cff690e3cbc269d3fb5d4576',
  ]);
  assert.deepEqual(decode('e30.e30.'), [{}, {}, '']);
  assert.deepEqual(decode('e30=.e30.YQ=='), [{}, {}, '61']);
});

test('a nested token (cty JWT) decodes in place of the outer one', () => {
  const nested =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImN0eSI6IkpXVCJ9.ImV5SmhiR2NpT2lKSVV6STFOaUlzSW5SNWNDSTZJa3BYVkNKOS5leUp6ZFdJaU9pSXdJaXdpYVhOeklqb2liM0JoSW4wLlhtVm9Mb0hJM3B4TXRNT19XUk9OTVNKekdVRFA5cERqeThKcDBfdGRSWFki.8W0qx4mLxslmZl7wEMUWBxH7tST3XsEuWXxesXqFnRI';
  assert.deepEqual(decode(nested), decode(SIMPLE));
});

test('section count and encoding failures carry OPA\'s words', () => {
  assert.throws(() => decode(''), /encoded JWT had no period separators/);
  assert.throws(() => decode('a.b'), /encoded JWT must have 3 sections, found 2/);
  assert.throws(() => decode('a.b.c.d'), /encoded JWT must have 3 sections, found 4/);
  assert.throws(() => decode('a.e30.YQ'), /JWT header had invalid encoding: illegal base64url string: a/);
  assert.throws(
    () => decode('eyJhbGciOiJIU^%zI1NiI+sInR5cCI6IkpXVCJ9.e30.YQ'),
    /JWT header had invalid encoding: illegal base64 data at input byte 13/,
  );
  assert.throws(() => decode('e30.e30.YQ='), /JWT signature had invalid encoding: illegal base64 data at input byte 3/);
});

test('header and payload must be JSON objects, and a JWE header is refused', () => {
  assert.throws(() => decode('..'), /bad JWT header: invalid JSON: EOF/);
  assert.throws(() => decode('WzFd.e30.YQ'), /bad JWT header: decoded JSON type was not an Object/);
  assert.throws(() => decode('e30.WzFd.YQ'), /io\.jwt\.decode: decoded JSON type was not an Object/);
  assert.throws(() => decode('eyJlbmMiOiJ4In0.e30.YQ'), /JWT is a JWE object, which is not supported/);
  assert.throws(() => decode('e30.eyJ4IjoxZTEwMDAwMH0.YQ'), /invalid JSON: invalid number: number too big/);
});

test('a non-string operand is an operand type error, strict or undefined', () => {
  assert.throws(
    () => rego({ query: 'x := io.jwt.decode(input.t)', input: '{"t":5}', strict: true }),
    /io\.jwt\.decode: operand 1 must be string but got number/,
  );
  const rows = JSON.parse(rego({ query: 'x := io.jwt.decode(input.t)', input: '{"t":5}', strict: false }));
  assert.equal(rows.length, 0);
});
