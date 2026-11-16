#!/usr/bin/env node
// x402-approval-guard: a pre-signing gate for ERC20 approve() calls made by AI agents.
//
// approve(spender, amount) is irreversible in practice: once signed, the spender can move
// up to `amount` of the token at any time, without asking again. This module sits in front
// of that call and returns { allow: false } unless every check passes.
//
// Checks, in order (cheapest first, any error => BLOCK):
//   1. amount policy          local, free   unlimited / over-cap amounts are refused
//   2. spender bytecode       on-chain read approving an EOA (no code) is refused
//   3. current allowance      on-chain read reported (approve() overwrites it)
//   4. spender contract risk  x402, $0.005  contract-guard verdict 'avoid' / HIGH is refused
//
// Library:  import { guardApprove } from 'x402-approval-guard'
// CLI:      X402_PAYER_KEY=0x.. approval-guard <token> <owner> <spender> <amount|max> [base|ethereum]

import { createPublicClient, http, erc20Abi, getAddress, isAddress, maxUint256 } from 'viem';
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

// ------------------------------------------------------------------------------- decision

function toBigInt(amount) {
  if (amount === 'max' || amount === 'unlimited') return maxUint256;
  if (typeof amount === 'bigint') return amount;
  if (typeof amount === 'number' && Number.isInteger(amount) && amount >= 0) return BigInt(amount);
  if (typeof amount === 'string' && /^\d+$/.test(amount)) return BigInt(amount);
  throw new Error(`amount must be a non-negative integer in base units (or "max"), got ${amount}`);
}

/**
 * Decide whether `approve(spender, amount)` may be signed.
 *
 * @param {object}  o
 * @param {string}  o.token, o.owner, o.spender   addresses
 * @param {bigint|string|number} o.amount          base units the agent intends to approve ("max" = 2^256-1)
 * @param {string}  [o.chain='base']               base | ethereum
 * @param {string}  [o.payerKey]                   key that pays the $0.005 x402 spender check
 * @param {object}  [o.policy]
 *   maxAmount (bigint)          refuse amounts above this cap
 *   allowUnlimited (false)      permit amounts >= UNLIMITED_THRESHOLD
 *   allowEoaSpender (false)     permit spenders without bytecode
 *   requireSpenderCheck (true)  refuse when the paid contract-guard check cannot run
 *   blockOnCaution (false)      also refuse contract-guard verdict 'caution' / MEDIUM
 * @returns {Promise<{allow:boolean, reasons:string[], warnings:string[], checks:object}>}
 *   Never throws for a check failure: any error becomes allow=false (fail closed).
 */
export async function guardApprove(o) {
  const policy = { allowUnlimited: false, allowEoaSpender: false, requireSpenderCheck: true, blockOnCaution: false, ...o.policy };
  const deps = { readAllowance, readSpenderCode, fetchSpenderRisk, ...o.deps };
  const chain = o.chain || 'base';
  const reasons = [];
  const warnings = [];
  const checks = {};
  const block = (r) => reasons.push(r);
  const done = () => ({ allow: reasons.length === 0, reasons, warnings, checks });

  // 0. input validation
  for (const k of ['token', 'owner', 'spender']) {
    if (!isAddress(o[k] || '')) { block(`invalid ${k} address: ${o[k]}`); }
  }
  let amount;
  try { amount = toBigInt(o.amount); } catch (e) { block(e.message); }
  if (reasons.length) return done();
  const token = getAddress(o.token), owner = getAddress(o.owner), spender = getAddress(o.spender);
  checks.amount = amount.toString();

  // approve(spender, 0) only removes rights; it is always safe to sign.
  if (amount === 0n) {
    warnings.push('amount is 0: this is a revoke, allowed without further checks');
    return done();
  }

  // 1. amount policy (local)
  checks.unlimited = amount >= UNLIMITED_THRESHOLD;
  if (checks.unlimited && !policy.allowUnlimited) {
    block('UNLIMITED approval requested: the spender could move the owner\'s entire balance, now and in the future. Approve only the amount this action needs.');
  }
  if (policy.maxAmount !== undefined && amount > BigInt(policy.maxAmount)) {
    block(`amount ${amount} exceeds policy.maxAmount ${policy.maxAmount}`);
  }

  // 2 + 3. on-chain reads (free)
  try {
    const [code, al] = await Promise.all([
      deps.readSpenderCode({ spender, chain, rpcUrl: o.rpcUrl }),
      deps.readAllowance({ token, owner, spender, chain, rpcUrl: o.rpcUrl }),
    ]);
    checks.spenderIsContract = code.isContract;
    checks.currentAllowance = al.allowance.toString();
    checks.symbol = al.symbol;
    checks.decimals = al.decimals;
    if (!code.isContract && !policy.allowEoaSpender) {
      block(`spender ${spender} has no bytecode (EOA). Legitimate spenders are contracts; approving an EOA is the common phishing pattern.`);
    }
    if (al.allowance >= UNLIMITED_THRESHOLD) {
      warnings.push(`spender already holds an UNLIMITED allowance on ${al.symbol || 'this token'}; this approve() will replace it with ${amount}.`);
    } else if (al.allowance > 0n) {
      warnings.push(`spender already holds an allowance of ${al.allowance} base units; approve() overwrites it (it does not add).`);
    }
  } catch (e) {
    block(`on-chain read failed, refusing to approve blind: ${e.shortMessage || e.message}`);
  }

  // 4. spender contract risk (paid, x402). Skip if already blocked: no point paying.
  if (reasons.length) return done();
  if (!o.payerKey) {
    if (policy.requireSpenderCheck) block('no payerKey: contract-guard spender check could not run (set policy.requireSpenderCheck=false to accept local checks only)');
    else warnings.push('contract-guard spender check skipped (no payerKey); decision is based on local checks only');
    return done();
  }
  try {
    const r = await deps.fetchSpenderRisk({ spender, chain, payerKey: o.payerKey });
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
