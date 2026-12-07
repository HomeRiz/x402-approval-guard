#!/usr/bin/env node
// x402-approval-guard: a pre-signing gate for the approvals an AI agent is about to sign.
//
// An approval is irreversible in practice: once signed, the spender can move up to the granted
// amount at any time, without asking again. This module sits in front of that signature and
// returns { allow: false } unless every check passes.
//
// Entry points (all reduce to guardGrant):
//   guardApprove      ERC20 approve(spender, amount)
//   guardTransaction  raw calldata: approve, increaseAllowance, setApprovalForAll, Permit2 approve,
//                     permit submission; revokes pass; anything unrecognised is refused
//   guardTypedData    EIP-712 signatures: EIP-2612 / DAI permit, Permit2 PermitSingle/Batch,
//                     Permit2 SignatureTransfer (incl. witness variants)
//
// Checks, in order (cheapest first, any error => BLOCK):
//   1. amount policy          local, free   unlimited / over-cap amounts are refused
//   2. time limits            local, free   long-lived Permit2 expirations / permit deadlines refused
//   3. spender bytecode       on-chain read approving an EOA (no code) is refused
//   4. current allowance      on-chain read reported; for increaseAllowance the resulting total is capped
//   5. spender trust          free if the spender is in the trusted list (Permit2 by default, plus
//                             policy.trustedSpenders); otherwise contract-guard over x402 ($0.005)
//
// Library:  import { guardApprove, guardTransaction, guardTypedData } from 'x402-approval-guard'
// CLI:      [X402_PAYER_KEY=0x..] approval-guard <token> <owner> <spender> <amount|max> [base|ethereum]

import { createPublicClient, http, erc20Abi, getAddress, isAddress, maxUint256, parseAbi, decodeFunctionData } from 'viem';
import { base, mainnet } from 'viem/chains';

export const CONTRACT_GUARD_URL =
  process.env.CONTRACT_GUARD_URL || 'https://eltociear-contract-guard.hf.space/check';

/** Amounts at or above this are treated as "unlimited". No real token supply gets near 2^128. */
export const UNLIMITED_THRESHOLD = 2n ** 128n;

const CHAINS = { base, ethereum: mainnet };

// ---------------------------------------------------------------------------- data sources
// Each one is injectable (opts.deps) so the decision logic is testable without network.

function publicClient(chain, rpcUrl) {
  const c = CHAINS[chain];
  if (!c) throw new Error(`unsupported chain "${chain}" (use base | ethereum)`);
  return createPublicClient({ chain: c, transport: http(rpcUrl || process.env.RPC_URL) });
}

/** Free: allowance(owner, spender) plus token decimals/symbol. */
export async function readAllowance({ token, owner, spender, chain = 'base', rpcUrl }) {
  const client = publicClient(chain, rpcUrl);
  const [allowance, decimals, symbol] = await Promise.all([
    client.readContract({ address: token, abi: erc20Abi, functionName: 'allowance', args: [owner, spender] }),
    client.readContract({ address: token, abi: erc20Abi, functionName: 'decimals' }).catch(() => null),
    client.readContract({ address: token, abi: erc20Abi, functionName: 'symbol' }).catch(() => null),
  ]);
  return { allowance, decimals, symbol };
}

/** Free: does the spender have bytecode? (EOA spenders are the classic phishing pattern.) */
export async function readSpenderCode({ spender, chain = 'base', rpcUrl }) {
  const code = await publicClient(chain, rpcUrl).getCode({ address: spender });
  return { isContract: !!code && code !== '0x' };
}

/** Paid ($0.005 USDC on Base via x402 v2): contract-guard risk report for the spender. */
export async function fetchSpenderRisk({ spender, chain = 'base', payerKey }) {
  const [{ wrapFetchWithPaymentFromConfig }, { ExactEvmScheme }, { privateKeyToAccount }] =
    await Promise.all([import('@x402/fetch'), import('@x402/evm'), import('viem/accounts')]);
  const account = privateKeyToAccount(payerKey.startsWith('0x') ? payerKey : `0x${payerKey}`);
  const fetchWithPay = wrapFetchWithPaymentFromConfig(fetch, {
    schemes: [{ network: 'eip155:8453', client: new ExactEvmScheme(account) }],
  });
  const res = await fetchWithPay(CONTRACT_GUARD_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ address: spender, chain }),
  });
  if (!res.ok) throw new Error(`contract-guard HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
  return res.json();
}

// --------------------------------------------------------------------------------- policy

/**
 * Spenders the guard trusts without the paid check (amount rules still apply to them).
 * Permit2 is deployed at the same address on every EVM chain:
 * https://github.com/Uniswap/permit2#deployment-addresses
 */
export const DEFAULT_TRUSTED_SPENDERS = Object.freeze({
  '0x000000000022D473030F116dDEE9F6B43aC78BA3': 'Uniswap Permit2',
});

export const DEFAULT_POLICY = Object.freeze({
  allowUnlimited: false,        // permit amounts >= UNLIMITED_THRESHOLD (and setApprovalForAll)
  allowEoaSpender: false,       // permit spenders without bytecode
  requireSpenderCheck: true,    // an untrusted spender needs the paid contract-guard check to pass
  blockOnCaution: false,        // also refuse contract-guard verdict 'caution' / MEDIUM
  trustedSpenders: {},          // { address: label } added to DEFAULT_TRUSTED_SPENDERS
  useDefaultTrustedSpenders: true,
  maxExpirySeconds: 30 * 86400, // Permit2 allowances may not outlive this
  maxSignatureSeconds: 86400,   // permit signatures may not stay submittable longer than this
  allowUnknownCalls: false,     // guardTransaction: let calls it cannot classify through
});

function resolvePolicy(p = {}) {
  const policy = { ...DEFAULT_POLICY, ...p };
  const trusted = {};
  const add = (m) => { for (const [a, label] of Object.entries(m || {})) if (isAddress(a)) trusted[getAddress(a)] = label; };
  if (policy.useDefaultTrustedSpenders) add(DEFAULT_TRUSTED_SPENDERS);
  add(policy.trustedSpenders);
  policy.trusted = trusted;
  return policy;
}

// ------------------------------------------------------------------------------- decision

function toBigInt(amount) {
  if (amount === 'max' || amount === 'unlimited') return maxUint256;
  if (typeof amount === 'bigint') return amount;
  if (typeof amount === 'number' && Number.isSafeInteger(amount) && amount >= 0) return BigInt(amount);
  if (typeof amount === 'string' && /^(\d+|0x[0-9a-fA-F]+)$/.test(amount)) return BigInt(amount);
  throw new Error(`amount must be a non-negative integer in base units (or "max"), got ${amount}`);
}

const nowSeconds = () => Math.floor(Date.now() / 1000);

/**
 * The core decision: may `spender` be given the right to move `amount` of `token` from `owner`?
 * Every entry point (approve, increaseAllowance, setApprovalForAll, Permit2, permit signatures)
 * reduces to one or more of these grants.
 *
 * @param {object} g
 * @param {string} g.token, g.owner, g.spender
 * @param {bigint|string|number} g.amount  base units ("max" = 2^256-1)
 * @param {string} [g.kind]                 label for reports, e.g. 'erc20.approve'
 * @param {'erc20'|'none'} [g.allowanceSource='erc20']  read ERC20 allowance(owner, spender)?
 * @param {boolean} [g.increase]            amount is ADDED to the current allowance
 * @param {bigint|number} [g.expiresAt]     unix seconds the allowance lapses (Permit2)
 * @param {bigint|number} [g.signatureDeadline] unix seconds the signature stops being submittable
 * @param {string} [g.unlimitedReason]      message used when the grant is unlimited by nature
 * @returns {Promise<{allow:boolean, reasons:string[], warnings:string[], checks:object}>}
 *   Never throws for a check failure: any error becomes allow=false (fail closed).
 */
export async function guardGrant(g) {
  const policy = resolvePolicy(g.policy);
  const deps = { readAllowance, readSpenderCode, fetchSpenderRisk, now: nowSeconds, ...g.deps };
  const chain = g.chain || 'base';
  const reasons = [];
  const warnings = [];
  const checks = { kind: g.kind || 'erc20.approve' };
  const block = (r) => reasons.push(r);
  const done = () => ({ allow: reasons.length === 0, reasons, warnings, checks });

  // 0. input validation
  for (const k of ['token', 'owner', 'spender']) {
    if (!isAddress(g[k] || '')) block(`invalid ${k} address: ${g[k]}`);
  }
  let amount;
  try { amount = toBigInt(g.amount); } catch (e) { block(e.message); }
  if (reasons.length) return done();
  const token = getAddress(g.token), owner = getAddress(g.owner), spender = getAddress(g.spender);
  const source = g.allowanceSource || 'erc20';
  checks.amount = amount.toString();

  // Setting an allowance to 0 only removes rights; adding 0 changes nothing. Always safe.
  if (amount === 0n) {
    warnings.push(g.increase ? 'adds 0: no change, allowed' : 'amount is 0: this is a revoke, allowed without further checks');
    return done();
  }

  const amountRules = (total, label) => {
    checks.unlimited = total >= UNLIMITED_THRESHOLD;
    if (checks.unlimited && !policy.allowUnlimited) {
      block(g.unlimitedReason || `UNLIMITED ${label} requested: the spender could move the owner's entire balance, now and in the future. Approve only the amount this action needs.`);
    }
    if (policy.maxAmount !== undefined && total > BigInt(policy.maxAmount)) {
      block(`${label} ${total} exceeds policy.maxAmount ${policy.maxAmount}`);
    }
  };

  // 1. amount policy (local). For increaseAllowance the total is only known after the read.
  if (!g.increase) amountRules(amount, 'approval');

  // 2. time limits (local): a long-lived grant or signature is a standing risk.
  const now = BigInt(deps.now());
  if (g.expiresAt !== undefined) {
    const exp = BigInt(g.expiresAt);
    checks.expiresAt = exp.toString();
    if (exp - now > BigInt(policy.maxExpirySeconds)) {
      block(`allowance expires ${exp - now}s from now, beyond policy.maxExpirySeconds ${policy.maxExpirySeconds}`);
    }
  }
  if (g.signatureDeadline !== undefined) {
    const dl = BigInt(g.signatureDeadline);
    checks.signatureDeadline = dl.toString();
    if (dl - now > BigInt(policy.maxSignatureSeconds)) {
      block(`signature stays submittable ${dl - now}s from now, beyond policy.maxSignatureSeconds ${policy.maxSignatureSeconds}`);
    } else if (dl < now) {
      warnings.push('signature deadline is already in the past: it cannot be submitted');
    }
  }

  // 3 + 4. on-chain reads (free)
  try {
    const [code, al] = await Promise.all([
      deps.readSpenderCode({ spender, chain, rpcUrl: g.rpcUrl }),
      source === 'erc20' ? deps.readAllowance({ token, owner, spender, chain, rpcUrl: g.rpcUrl }) : null,
    ]);
    checks.spenderIsContract = code.isContract;
    if (!code.isContract && !policy.allowEoaSpender) {
      block(`spender ${spender} has no bytecode (EOA). Legitimate spenders are contracts; approving an EOA is the common phishing pattern.`);
    }
    if (al) {
      checks.currentAllowance = al.allowance.toString();
      checks.symbol = al.symbol;
      checks.decimals = al.decimals;
      if (g.increase) {
        const total = al.allowance + amount;
        checks.resultingAllowance = total.toString();
        amountRules(total, 'resulting allowance');
      } else if (al.allowance >= UNLIMITED_THRESHOLD) {
        warnings.push(`spender already holds an UNLIMITED allowance on ${al.symbol || 'this token'}; this approve() will replace it with ${amount}.`);
      } else if (al.allowance > 0n) {
        warnings.push(`spender already holds an allowance of ${al.allowance} base units; approve() overwrites it (it does not add).`);
      }
    } else if (g.increase) {
      block('increase requested but the current allowance cannot be read; refusing (fail closed)');
    }
  } catch (e) {
    block(`on-chain read failed, refusing to approve blind: ${e.shortMessage || e.message}`);
  }

  // 5. spender trust. Skip if already blocked: no point paying.
  if (reasons.length) return done();
  if (policy.trusted[spender]) {
    checks.trustedSpender = policy.trusted[spender];
    return done();
  }
  if (!g.payerKey) {
    if (policy.requireSpenderCheck) {
      block(`spender ${spender} is not in the trusted-spender list and no payerKey was given for the contract-guard check. Add it to policy.trustedSpenders if you know it, pass payerKey, or set policy.requireSpenderCheck=false to accept local checks only.`);
    } else {
      warnings.push('contract-guard spender check skipped (no payerKey); decision is based on local checks only');
    }
    return done();
  }
  try {
    const r = await deps.fetchSpenderRisk({ spender, chain, payerKey: g.payerKey });
    const verdict = String(r.verdict || '').toLowerCase();
    const level = String(r.risk_level || '').toUpperCase();
    checks.spenderRisk = { verdict, risk_level: level, action: r.action, flags: r.flags };
    if (verdict === 'avoid' || ['HIGH', 'CRITICAL'].includes(level)) {
      block(`contract-guard rates spender ${verdict || level}: ${r.action || (r.flags || []).join('; ')}`);
    } else if (verdict === 'caution' || level === 'MEDIUM') {
      if (policy.blockOnCaution) block(`contract-guard rates spender caution: ${r.action || ''}`);
      else warnings.push(`contract-guard rates spender caution: ${r.action || ''}`);
    } else if (!verdict && !level) {
      block('contract-guard response had no verdict; refusing (fail closed)');
    }
  } catch (e) {
    block(`contract-guard check failed, refusing (fail closed): ${e.message}`);
  }
  return done();
}

/** Decide whether ERC20 `approve(spender, amount)` may be signed. See guardGrant for options. */
export function guardApprove(o) {
  return guardGrant({ ...o, kind: 'erc20.approve', allowanceSource: 'erc20' });
}

function merge(parts) {
  const out = { allow: parts.length > 0, reasons: [], warnings: [], checks: { grants: [] } };
  parts.forEach(({ label, res }) => {
    out.allow = out.allow && res.allow;
    const p = parts.length > 1 ? `${label}: ` : '';
    out.reasons.push(...res.reasons.map((r) => p + r));
    out.warnings.push(...res.warnings.map((w) => p + w));
    out.checks.grants.push({ label, ...res.checks });
  });
  if (parts.length === 1) out.checks = parts[0].res.checks;
  return out;
}

const refuse = (reason, checks = {}) => ({ allow: false, reasons: [reason], warnings: [], checks });

// ----------------------------------------------------------------- transactions (calldata)

export const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';

const APPROVAL_ABI = parseAbi([
  'function approve(address spender, uint256 amount)',
  'function increaseAllowance(address spender, uint256 addedValue)',
  'function decreaseAllowance(address spender, uint256 subtractedValue)',
  'function setApprovalForAll(address operator, bool approved)',
  'function approve(address token, address spender, uint160 amount, uint48 expiration)',
  'function lockdown((address token, address spender)[] approvals)',
  'function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)',
]);

/**
 * Gate a raw transaction the agent is about to sign: { to, data } from `from`.
 * Recognises ERC20 approve / increaseAllowance / decreaseAllowance, ERC721/1155
 * setApprovalForAll, Permit2 approve / lockdown, and EIP-2612 permit submission.
 * Anything else is refused unless policy.allowUnknownCalls (fail closed).
 *
 * Note: ERC721 approve(to, tokenId) shares its selector with ERC20 approve. It is read as
 * ERC20; the allowance read then reverts on an NFT contract, so it is refused, not passed.
 */
export async function guardTransaction(o) {
  const { to, data, from } = o;
  if (!isAddress(to || '')) return refuse(`invalid to address: ${to}`);
  if (!isAddress(from || '')) return refuse(`invalid from address: ${from}`);
  let call;
  try { call = decodeFunctionData({ abi: APPROVAL_ABI, data }); } catch { call = null; }
  const base = { chain: o.chain, payerKey: o.payerKey, policy: o.policy, deps: o.deps, rpcUrl: o.rpcUrl, owner: from };
  const fn = call?.functionName;
  const a = call?.args || [];

  if (fn === 'approve' && a.length === 2) {
    return guardGrant({ ...base, kind: 'erc20.approve', token: to, spender: a[0], amount: a[1] });
  }
  if (fn === 'increaseAllowance') {
    return guardGrant({ ...base, kind: 'erc20.increaseAllowance', token: to, spender: a[0], amount: a[1], increase: true });
  }
  if (fn === 'decreaseAllowance' || fn === 'lockdown') {
    return { allow: true, reasons: [], warnings: [`${fn} only removes rights; allowed`], checks: { kind: fn } };
  }
  if (fn === 'setApprovalForAll') {
    if (!a[1]) return { allow: true, reasons: [], warnings: ['setApprovalForAll(false) is a revoke; allowed'], checks: { kind: 'nft.setApprovalForAll' } };
    return guardGrant({
      ...base, kind: 'nft.setApprovalForAll', token: to, spender: a[0], amount: maxUint256, allowanceSource: 'none',
      unlimitedReason: `setApprovalForAll(${a[0]}, true) lets the operator move EVERY token in this collection, now and in the future.`,
    });
  }
  if (fn === 'approve' && a.length === 4) {
    if (getAddress(to) !== PERMIT2) return refuse(`4-argument approve() sent to ${to}, which is not Permit2; refusing an unknown allowance scheme`);
    // Permit2: expiration 0 means "this block only".
    const expiresAt = a[3] === 0 ? undefined : a[3];
    return guardGrant({ ...base, kind: 'permit2.approve', token: a[0], spender: a[1], amount: a[2], expiresAt, allowanceSource: 'none' });
  }
  if (fn === 'permit') { // submitting an EIP-2612 permit grants exactly what signing it would
    return guardGrant({ ...base, kind: 'erc2612.permit', token: to, owner: a[0], spender: a[1], amount: a[2], signatureDeadline: a[3] });
  }
  if (o.policy?.allowUnknownCalls) {
    return { allow: true, reasons: [], warnings: ['call is not an approval this guard recognises; passed through by policy.allowUnknownCalls'], checks: { kind: 'unknown' } };
  }
  return refuse('call is not an approval this guard recognises; refusing (set policy.allowUnknownCalls to pass non-approval calls through)', { kind: 'unknown' });
}

// -------------------------------------------------------------- signatures (EIP-712 typed data)

/**
 * Gate an EIP-712 signature the agent is about to produce. Off-chain permits grant
 * allowances without any transaction, so they get the same rules as approve():
 *   EIP-2612 Permit, DAI-style Permit (allowed: bool), Permit2 PermitSingle / PermitBatch
 *   (AllowanceTransfer), and Permit2 PermitTransferFrom / PermitBatchTransferFrom
 *   including witness variants (SignatureTransfer).
 * Unrecognised primary types are refused (fail closed).
 *
 * @param {object} o  { typedData: {domain, types, primaryType, message}, owner, chain, payerKey, policy, deps }
 */
export async function guardTypedData(o) {
  const td = o.typedData || {};
  const m = td.message || {};
  const d = td.domain || {};
  const pt = String(td.primaryType || '');
  const chain = o.chain || 'base';
  const base = { chain, payerKey: o.payerKey, policy: o.policy, deps: o.deps, rpcUrl: o.rpcUrl, owner: o.owner };

  if (d.chainId !== undefined && CHAINS[chain] && BigInt(d.chainId) !== BigInt(CHAINS[chain].id)) {
    return refuse(`typed data is for chainId ${d.chainId}, not ${chain} (${CHAINS[chain].id})`);
  }
  const isPermit2 = isAddress(d.verifyingContract || '') && getAddress(d.verifyingContract) === PERMIT2;

  if (pt === 'Permit' && 'allowed' in m) { // DAI-style: allowed=true is unlimited, expiry 0 = never
    const expiry = BigInt(m.expiry ?? 0);
    return guardGrant({
      ...base, kind: 'dai.permit', token: d.verifyingContract, owner: m.holder, spender: m.spender,
      amount: m.allowed ? maxUint256 : 0n,
      signatureDeadline: expiry === 0n ? maxUint256 : expiry,
      unlimitedReason: 'DAI-style permit with allowed=true grants an UNLIMITED allowance.',
    });
  }
  if (pt === 'Permit' && 'value' in m) {
    return guardGrant({
      ...base, kind: 'erc2612.permit', token: d.verifyingContract, owner: m.owner, spender: m.spender,
      amount: m.value, signatureDeadline: m.deadline,
    });
  }
  if (!isPermit2 && /^Permit/.test(pt)) return refuse(`${pt} typed data whose verifyingContract is not Permit2; refusing an unknown permit scheme`);

  if (pt === 'PermitSingle' || pt === 'PermitBatch') {
    const list = pt === 'PermitSingle' ? [m.details] : (m.details || []);
    if (!list.length) return refuse(`${pt} has no details`);
    const parts = [];
    for (const [i, det] of list.entries()) {
      const exp = BigInt(det?.expiration ?? 0);
      parts.push({ label: `details[${i}]`, res: await guardGrant({
        ...base, kind: `permit2.${pt}`, token: det?.token, spender: m.spender, amount: det?.amount,
        expiresAt: exp === 0n ? undefined : exp, signatureDeadline: m.sigDeadline, allowanceSource: 'none',
      }) });
    }
    return merge(parts);
  }
  if (/^Permit(Batch)?(Witness)?TransferFrom$/.test(pt)) {
    const list = Array.isArray(m.permitted) ? m.permitted : [m.permitted];
    if (!list.length || !list[0]) return refuse(`${pt} has no permitted tokens`);
    const parts = [];
    for (const [i, p] of list.entries()) {
      parts.push({ label: `permitted[${i}]`, res: await guardGrant({
        ...base, kind: `permit2.${pt}`, token: p?.token, spender: m.spender, amount: p?.amount,
        signatureDeadline: m.deadline, allowanceSource: 'none',
      }) });
    }
    return merge(parts);
  }
  return refuse(`unrecognised typed-data primaryType "${pt}"; refusing (fail closed)`);
}

// ------------------------------------------------------------------------------------ CLI
if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('approval-guard')) {
  const [token, owner, spender, amount, chain = 'base'] = process.argv.slice(2);
  if (!token || !owner || !spender || amount === undefined) {
    console.error('usage: [X402_PAYER_KEY=0x..] approval-guard <token> <owner> <spender> <amount|max> [base|ethereum]');
    console.error('       without X402_PAYER_KEY, pass LOCAL_ONLY=1 to run only the free checks');
    process.exit(1);
  }
  const res = await guardApprove({
    token, owner, spender, amount, chain,
    payerKey: process.env.X402_PAYER_KEY,
    policy: { requireSpenderCheck: !process.env.LOCAL_ONLY },
  });
  console.log(JSON.stringify(res, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2));
  console.log(res.allow ? '\nALLOW: approve() may be signed' : '\nBLOCK: do NOT sign approve()');
  process.exit(res.allow ? 0 : 2);
}
