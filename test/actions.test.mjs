// Tests for the trusted-spender default path, increaseAllowance, setApprovalForAll, Permit2,
// and permit signatures. Network sources are stubbed via opts.deps, so these run offline.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encodeFunctionData, parseAbi, maxUint256 } from 'viem';
import { guardApprove, guardTransaction, guardTypedData, PERMIT2, UNLIMITED_THRESHOLD } from '../index.mjs';

const TOKEN = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const NFT = '0x3333333333333333333333333333333333333333';
const OWNER = '0x1111111111111111111111111111111111111111';
const SPENDER = '0x2222222222222222222222222222222222222222';
const NOW = 1_800_000_000;

let paidCalls = 0;
const stub = ({ isContract = true, allowance = 0n, risk = { verdict: 'allow', risk_level: 'LOW' }, allowanceFails } = {}) => ({
  readSpenderCode: async () => ({ isContract }),
  readAllowance: async () => { if (allowanceFails) throw new Error('execution reverted'); return { allowance, decimals: 6, symbol: 'USDC' }; },
  fetchSpenderRisk: async () => { paidCalls++; return risk; },
  now: () => NOW,
});

const abi = parseAbi([
  'function approve(address spender, uint256 amount)',
  'function increaseAllowance(address spender, uint256 addedValue)',
  'function decreaseAllowance(address spender, uint256 subtractedValue)',
  'function setApprovalForAll(address operator, bool approved)',
  'function approve(address token, address spender, uint160 amount, uint48 expiration)',
  'function transfer(address to, uint256 amount)',
]);
const data = (functionName, args) => encodeFunctionData({ abi, functionName, args });
const tx = (to, d, o = {}, s = {}) => guardTransaction({ to, data: d, from: OWNER, deps: stub(s), ...o });

// ------------------------------------------------------------- free default path (no payerKey)

test('trusted spender (Permit2) passes with no payerKey and no paid call', async () => {
  paidCalls = 0;
  const r = await guardApprove({ token: TOKEN, owner: OWNER, spender: PERMIT2, amount: 100_000000n, deps: stub() });
  assert.equal(r.allow, true, r.reasons.join());
  assert.equal(r.checks.trustedSpender, 'Uniswap Permit2');
  assert.equal(paidCalls, 0);
});

test('policy.trustedSpenders extends the list; amount rules still apply to trusted spenders', async () => {
  const policy = { trustedSpenders: { [SPENDER]: 'my router' } };
  assert.equal((await guardApprove({ token: TOKEN, owner: OWNER, spender: SPENDER, amount: 5n, policy, deps: stub() })).allow, true);
  const r = await guardApprove({ token: TOKEN, owner: OWNER, spender: SPENDER, amount: 'max', policy, deps: stub() });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /UNLIMITED/);
});

test('untrusted spender with no payerKey is refused, and the reason says how to proceed', async () => {
  const r = await guardApprove({ token: TOKEN, owner: OWNER, spender: SPENDER, amount: 5n, deps: stub() });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /trusted-spender list/);
});

test('useDefaultTrustedSpenders:false removes the built-in list', async () => {
  const r = await guardApprove({ token: TOKEN, owner: OWNER, spender: PERMIT2, amount: 5n, policy: { useDefaultTrustedSpenders: false }, deps: stub() });
  assert.equal(r.allow, false);
});

// ---------------------------------------------------------------------------- transactions

test('tx: ERC20 approve calldata is decoded and gated like guardApprove', async () => {
  assert.equal((await tx(TOKEN, data('approve', [PERMIT2, 10n]))).allow, true);
  const r = await tx(TOKEN, data('approve', [PERMIT2, maxUint256]));
  assert.equal(r.allow, false);
  assert.equal(r.checks.kind, 'erc20.approve');
});

test('tx: increaseAllowance caps the RESULTING allowance, not the increment', async () => {
  const policy = { maxAmount: 100n };
  assert.equal((await tx(TOKEN, data('increaseAllowance', [PERMIT2, 50n]), { policy }, { allowance: 40n })).allow, true);
  const r = await tx(TOKEN, data('increaseAllowance', [PERMIT2, 50n]), { policy }, { allowance: 60n });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /resulting allowance 110/);
});

test('tx: increaseAllowance that crosses the unlimited threshold is refused', async () => {
  const r = await tx(TOKEN, data('increaseAllowance', [PERMIT2, 1n]), {}, { allowance: UNLIMITED_THRESHOLD - 1n });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /UNLIMITED/);
});

test('tx: increaseAllowance fails closed when the current allowance cannot be read', async () => {
  const r = await tx(TOKEN, data('increaseAllowance', [PERMIT2, 1n]), {}, { allowanceFails: true });
  assert.equal(r.allow, false);
});

test('tx: setApprovalForAll(true) is unlimited and refused; (false) is a revoke', async () => {
  const r = await tx(NFT, data('setApprovalForAll', [PERMIT2, true]));
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /EVERY token/);
  assert.equal((await tx(NFT, data('setApprovalForAll', [SPENDER, false]))).allow, true);
});

test('tx: ERC721 approve(to, tokenId) is refused because the ERC20 allowance read reverts', async () => {
  const r = await tx(NFT, data('approve', [PERMIT2, 42n]), {}, { allowanceFails: true });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /on-chain read failed/);
});

test('tx: decreaseAllowance passes without checks', async () => {
  assert.equal((await tx(TOKEN, data('decreaseAllowance', [SPENDER, 5n]), {}, { isContract: false })).allow, true);
});

test('tx: Permit2 approve enforces amount and expiration; expiration 0 means this block only', async () => {
  const p = (amount, exp, policy) => tx(PERMIT2, data('approve', [TOKEN, SPENDER, amount, exp]), { policy: { trustedSpenders: { [SPENDER]: 'r' }, ...policy } });
  assert.equal((await p(10n, NOW + 3600)).allow, true);
  assert.equal((await p(10n, 0)).allow, true);
  const long = await p(10n, NOW + 365 * 86400);
  assert.equal(long.allow, false);
  assert.match(long.reasons[0], /maxExpirySeconds/);
  assert.equal((await p(2n ** 160n - 1n, NOW + 3600)).allow, false);
});

test('tx: 4-arg approve to a contract that is not Permit2 is refused', async () => {
  assert.equal((await tx(TOKEN, data('approve', [TOKEN, SPENDER, 10n, NOW + 60]))).allow, false);
});

test('tx: unknown calls are refused unless policy.allowUnknownCalls', async () => {
  const d = data('transfer', [SPENDER, 1n]);
  assert.equal((await tx(TOKEN, d)).allow, false);
  assert.equal((await tx(TOKEN, '0x')).allow, false);
  assert.equal((await tx(TOKEN, d, { policy: { allowUnknownCalls: true } })).allow, true);
});

// ------------------------------------------------------------------------------ signatures

const sig = (typedData, o = {}, s = {}) => guardTypedData({ typedData, owner: OWNER, chain: 'base', deps: stub(s), ...o });
const trusted = { trustedSpenders: { [SPENDER]: 'r' } };

test('sig: EIP-2612 permit is gated on value and deadline', async () => {
  const td = (value, deadline) => ({
    primaryType: 'Permit', domain: { chainId: 8453, verifyingContract: TOKEN },
    message: { owner: OWNER, spender: SPENDER, value, nonce: 0, deadline },
  });
  assert.equal((await sig(td('1000', NOW + 600), { policy: trusted })).allow, true);
  assert.equal((await sig(td(maxUint256.toString(), NOW + 600), { policy: trusted })).allow, false);
  const r = await sig(td('1000', NOW + 30 * 86400), { policy: trusted });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /maxSignatureSeconds/);
});

test('sig: DAI-style permit with allowed=true is unlimited; expiry 0 never lapses', async () => {
  const td = (allowed, expiry) => ({
    primaryType: 'Permit', domain: { chainId: 8453, verifyingContract: TOKEN },
    message: { holder: OWNER, spender: SPENDER, nonce: 0, expiry, allowed },
  });
  assert.equal((await sig(td(true, NOW + 60), { policy: trusted })).allow, false);
  assert.equal((await sig(td(false, 0), { policy: trusted })).allow, true);
});

test('sig: wrong chainId is refused', async () => {
  const r = await sig({ primaryType: 'Permit', domain: { chainId: 1, verifyingContract: TOKEN }, message: { owner: OWNER, spender: SPENDER, value: 1, deadline: NOW } });
  assert.equal(r.allow, false);
  assert.match(r.reasons[0], /chainId/);
});

test('sig: Permit2 PermitBatch refuses when any one entry fails, and names it', async () => {
  const td = {
    primaryType: 'PermitBatch', domain: { chainId: 8453, verifyingContract: PERMIT2 },
    message: {
      spender: SPENDER, sigDeadline: NOW + 600,
      details: [
        { token: TOKEN, amount: '1000', expiration: NOW + 3600, nonce: 0 },
        { token: NFT, amount: (2n ** 160n - 1n).toString(), expiration: NOW + 3600, nonce: 0 },
      ],
    },
  };
  const r = await sig(td, { policy: trusted });
  assert.equal(r.allow, false);
  assert.equal(r.reasons.length, 1);
  assert.match(r.reasons[0], /^details\[1\]: UNLIMITED/);
});

test('sig: Permit2 SignatureTransfer (witness variant) is gated on amount', async () => {
  const td = (amount) => ({
    primaryType: 'PermitWitnessTransferFrom', domain: { chainId: 8453, verifyingContract: PERMIT2 },
    message: { permitted: { token: TOKEN, amount }, spender: SPENDER, nonce: 1, deadline: NOW + 60, witness: {} },
  });
  assert.equal((await sig(td('500'), { policy: { ...trusted, maxAmount: 1000n } })).allow, true);
  assert.equal((await sig(td('5000'), { policy: { ...trusted, maxAmount: 1000n } })).allow, false);
});

test('sig: Permit2-shaped types from another verifyingContract, and unknown types, are refused', async () => {
  const msg = { details: { token: TOKEN, amount: '1', expiration: NOW + 60 }, spender: SPENDER, sigDeadline: NOW + 60 };
  assert.equal((await sig({ primaryType: 'PermitSingle', domain: { chainId: 8453, verifyingContract: TOKEN }, message: msg })).allow, false);
  assert.equal((await sig({ primaryType: 'Order', domain: { chainId: 8453 }, message: {} })).allow, false);
});
