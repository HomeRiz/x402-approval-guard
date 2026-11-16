# x402-approval-guard

**A fail-closed gate that sits between an AI agent and the ERC20 `approve()` it is about to sign.**

## Project overview

Autonomous agents that hold a wallet routinely sign `approve(spender, amount)` to use a DEX,
bridge or payment contract. That one signature is the most common way wallets get drained:

- agents (and the SDK snippets they copy) default to **unlimited** approvals (`2^256-1`);
- a prompt-injected or confused agent can be steered into approving an **attacker's address**;
- the approval stays live after the task ends, so a later exploit of the spender drains the wallet.

`x402-approval-guard` is a small library + CLI the agent calls **before** signing. It returns
`{ allow, reasons, warnings, checks }`, and the agent only signs when `allow === true`.

```js
import { guardApprove } from 'x402-approval-guard';

const g = await guardApprove({
  token:   '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', // USDC on Base
  owner:   agentWallet,
  spender: routerAddress,
  amount:  100_000000n,                 // exactly what this action needs (base units)
  chain:   'base',
  payerKey: process.env.X402_PAYER_KEY, // pays $0.005 USDC for the spender risk check
});

if (!g.allow) throw new Error(`refusing approve(): ${g.reasons.join(' | ')}`);
await wallet.writeContract({ /* approve(routerAddress, 100_000000n) */ });
```

```bash
X402_PAYER_KEY=0x... npx github:eltociear/x402-approval-guard <token> <owner> <spender> <amount|max> [base|ethereum]
LOCAL_ONLY=1        npx github:eltociear/x402-approval-guard ...   # free checks only
# exit code 0 = ALLOW, 2 = BLOCK, 1 = usage error
```

## Safety approach

The design goal is that an agent **cannot** sign an irreversible, over-broad approval because
of a bug, a missing signal or a manipulated prompt. Concretely:

| # | Check | Where | Cost | Blocks when |
|---|---|---|---|---|
| 1 | Amount policy | local | free | `amount >= 2^128` (effectively unlimited), or above `policy.maxAmount` |
| 2 | Spender bytecode | on-chain `eth_getCode` | free | spender is an EOA (no code), the classic phishing pattern |
| 3 | Current allowance | on-chain `allowance()` | free | never blocks; reports existing exposure (an existing unlimited allowance is flagged) |
| 4 | Spender contract risk | [`contract-guard`](https://eltociear-contract-guard.hf.space) over [x402](https://x402.org) | $0.005 USDC on Base | verdict `avoid` / `HIGH` / `CRITICAL` (and `caution` if `policy.blockOnCaution`) |

Principles built into the code (`index.mjs`, function `guardApprove`):

- **Fail closed.** An RPC error, x402 payment failure, HTTP error, an empty verdict, a bad
  address or a malformed amount each produce `allow: false` with a reason. `guardApprove` does not
  throw for check failures, so a missing `try/catch` in the agent can't turn an error into
  "signed anyway".
- **Deny by default for the risky cases.** Unlimited amounts, EOA spenders and a skipped
  spender check (no `payerKey`) all block unless the integrator opts out explicitly via
  `policy.allowUnlimited`, `policy.allowEoaSpender` or `policy.requireSpenderCheck: false`.
  An opt-out is a line someone wrote in code, never something the model decides at run time.
- **Cheapest checks first, and no payment once blocked.** If a free check already blocks, the paid
  check is skipped, so a looping agent can't burn money on approvals that were never going to pass.
- **Revokes are always allowed.** `approve(spender, 0)` only removes rights, so it passes even
  when the guard would block any non-zero amount to that spender.
- **Machine-readable reasons.** `reasons[]` and `warnings[]` are plain sentences the agent
  can log, show to a human, or feed back into its plan (e.g. "approve only the amount this
  action needs").

`contract-guard` reports the spender's proxy/upgrade authority (single key vs multisig vs
timelock), EIP-7702 delegation, owner-gated mint/blacklist/pause functions and canonical-asset
recognition, and returns a verdict `allow` / `caution` / `avoid` plus an action line. The same
engine runs as a free, local MCP server:
[`io.github.eltociear/contract-guard-mcp`](https://github.com/eltociear/contract-guard-mcp).

## Supporting evidence

**Unit tests:** 15 tests in `test/guard.test.mjs` (`npm test`, Node's built-in runner, no network).
They cover every block path, the policy opt-outs, the `2^128` boundary, fail-closed behavior on
RPC/x402/empty-response errors, revoke handling, invalid input, and that no payment is attempted
once a free check has already blocked.

```
$ npm test
ℹ tests 15
ℹ pass 15
ℹ fail 0
```

**Live runs on Base mainnet:** the full output is in
[`examples/live-base-mainnet.txt`](examples/live-base-mainnet.txt). Summary:

| Scenario | Result |
|---|---|
| 100 USDC → Permit2, free checks only | **ALLOW**, spender is a contract, current allowance 0 |
| `max` USDC → Permit2 | **BLOCK**: UNLIMITED approval requested |
| 100 USDC → an EOA | **BLOCK**: spender has no bytecode |
| 100 USDC → Permit2, full run with a real $0.005 x402 v2 payment | **ALLOW** with warning: contract-guard verdict `caution` |
| Same, payer wallet holding 0 USDC | **BLOCK**: x402 settle failed (`insufficient_funds`), failed closed |

## Limitations

- **contract-guard is token-centric.** Its engine was built to score tokens. On a non-token
  spender (a router, Permit2) it adds a "no ERC20 metadata" flag and usually returns `caution`,
  which carries little information about whether that spender is trustworthy. That is why
  `caution` only warns by default. A spender allowlist or a dedicated spender-reputation source
  would be the stronger signal.
- **Heuristics, not a proof.** A clean verdict does not mean a contract is safe. A freshly
  deployed malicious contract with no privileged functions can still score `allow`.
- **Covers only `approve()`.** It does not cover `increaseAllowance`, Permit2 / EIP-2612
  `permit` signatures, `setApprovalForAll` (NFTs), or arbitrary calldata. Off-chain permit
  signatures are a growing drain vector and are not checked here.
- **Advisory, not enforced on-chain.** The guard only works if the agent's signing path
  calls it. An agent with raw key access can skip it. For hard enforcement, put the gate
  inside the signer or wallet (a policy module or smart-account hook), not in the agent's code.
- **The `2^128` "unlimited" threshold is a convention.** Large but finite approvals below it pass
  unless the integrator sets `policy.maxAmount`, which is recommended.
- **Trust and availability.** The paid check depends on a single hosted endpoint (a Hugging
  Face Space) and on the x402 facilitator. When either is down, the guard blocks
  (`requireSpenderCheck: true`). That is safe but stops the agent, so run the free MCP server
  yourself if you need it to keep working.
- **Two chains.** Only Base and Ethereum mainnet. The x402 payment itself is always made in
  USDC on Base.

## Install

```bash
npm install github:eltociear/x402-approval-guard
```

Requires Node 18+. Dependencies: `viem`, `@x402/fetch`, `@x402/evm` (x402 protocol v2).
`RPC_URL` overrides the default public RPC; `CONTRACT_GUARD_URL` overrides the endpoint.

MIT licensed. Listed as an example app in
[awesome-agentic-commerce](https://github.com/Merit-Systems/awesome-agentic-commerce)
(formerly awesome-x402).
