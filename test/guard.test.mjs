// Decision-logic tests. Network sources are stubbed via opts.deps, so these run offline.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { guardApprove, UNLIMITED_THRESHOLD } from '../index.mjs';
import { maxUint256 } from 'viem';

const TOKEN = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const OWNER = '0x1111111111111111111111111111111111111111';
const SPENDER = '0x2222222222222222222222222222222222222222';

let paidCalls = 0;
const stub = ({ isContract = true, allowance = 0n, risk = { verdict: 'allow', risk_level: 'LOW' }, fail } = {}) => ({
  readSpenderCode: async () => { if (fail === 'rpc') throw new Error('rpc down'); return { isContract }; },
  readAllowance: async () => ({ allowance, decimals: 6, symbol: 'USDC' }),
  fetchSpenderRisk: async () => { paidCalls++; if (fail === 'x402') throw new Error('402 settle failed'); return risk; },
});
const run = (o = {}, s = {}) => guardApprove({ token: TOKEN, owner: OWNER, spender: SPENDER, amount: 1_000_000n, payerKey: '0xabc', deps: stub(s), ...o });

test('bounded amount to a LOW-risk contract is allowed', async () => {
  const r = await run();
  assert.equal(r.allow, true, r.reasons.join());
  assert.equal(r.checks.spenderRisk.verdict, 'allow');
});

test('unlimited amount (max uint256) is blocked before paying', async () => {
  paidCalls = 0;
  const r = await run({ amount: 'max' });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /UNLIMITED/);
  assert.equal(paidCalls, 0, 'must not spend on the x402 check once already blocked');
});

test('threshold boundary: 2^128 - 1 passes, 2^128 blocks', async () => {
  assert.equal((await run({ amount: UNLIMITED_THRESHOLD - 1n })).allow, true);
  assert.equal((await run({ amount: UNLIMITED_THRESHOLD })).allow, false);
});

test('policy.allowUnlimited opts out of the unlimited rule', async () => {
  assert.equal((await run({ amount: maxUint256, policy: { allowUnlimited: true } })).allow, true);
});

test('policy.maxAmount caps the approval', async () => {
  const r = await run({ amount: 5_000_000n, policy: { maxAmount: 1_000_000n } });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /maxAmount/);
});

test('EOA spender is blocked', async () => {
  const r = await run({}, { isContract: false });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /EOA/);
});

test('contract-guard verdict avoid is blocked', async () => {
  const r = await run({}, { risk: { verdict: 'avoid', risk_level: 'HIGH', action: 'Do not interact.' } });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /avoid/);
});

test('caution warns by default, blocks with blockOnCaution', async () => {
  const risk = { verdict: 'caution', risk_level: 'MEDIUM', action: 'Single-key upgradeable.' };
  const a = await run({}, { risk });
  assert.equal(a.allow, true);
  assert.match(a.warnings.join(), /caution/);
  assert.equal((await run({ policy: { blockOnCaution: true } }, { risk })).allow, false);
});

test('fails closed when the RPC read errors', async () => {
  const r = await run({}, { fail: 'rpc' });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /on-chain read failed/);
});

test('fails closed when the x402 payment / check errors', async () => {
  const r = await run({}, { fail: 'x402' });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /fail closed/);
});

test('fails closed on an empty contract-guard response', async () => {
  assert.equal((await run({}, { risk: {} })).allow, false);
});

test('no payerKey blocks by default, local-only mode allows', async () => {
  assert.equal((await run({ payerKey: undefined })).allow, false);
  const r = await run({ payerKey: undefined, policy: { requireSpenderCheck: false } });
  assert.equal(r.allow, true);
  assert.match(r.warnings.join(), /skipped/);
});

test('existing unlimited allowance is reported, not used to block a smaller re-approve', async () => {
  const r = await run({}, { allowance: maxUint256 });
  assert.equal(r.allow, true);
  assert.match(r.warnings.join(), /already holds an UNLIMITED/);
});

test('amount 0 (revoke) is always allowed', async () => {
  paidCalls = 0;
  const r = await run({ amount: 0n }, { isContract: false });
  assert.equal(r.allow, true);
  assert.equal(paidCalls, 0);
});

test('invalid input is blocked, never thrown', async () => {
  assert.equal((await run({ spender: 'not-an-address' })).allow, false);
  assert.equal((await run({ amount: '-5' })).allow, false);
  assert.equal((await run({ amount: 1.5 })).allow, false);
});
