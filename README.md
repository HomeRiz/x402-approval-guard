# x402-approval-guard

**A fail-closed gate that sits between an AI agent and the token approval it is about to sign:
ERC20 `approve()` / `increaseAllowance()`, NFT `setApprovalForAll()`, Permit2, and off-chain
`permit` signatures.**

## Project overview

Autonomous agents that hold a wallet routinely sign `approve(spender, amount)` to use a DEX,
bridge or payment contract. That one signature is the most common way wallets get drained:

- agents (and the SDK snippets they copy) default to **unlimited** approvals (`2^256-1`);
- a prompt-injected or confused agent can be steered into approving an **attacker's address**;
- the approval stays live after the task ends, so a later exploit of the spender drains the wallet.

`x402-approval-guard` is a small library + CLI the agent calls **before** signing. It returns
`{ allow, reasons, warnings, checks }`, and the agent only signs when `allow === true`.

It works **without any paid service by default**: spenders on the trusted list (Permit2 built in,
plus your own `policy.trustedSpenders`) are checked locally and on-chain for free. Only an
*unknown* spender needs the optional $0.005 [contract-guard](https://eltociear-contract-guard.hf.space)
risk check, and without it that spender is refused, not waved through.

```js
import { guardApprove } from 'x402-approval-guard';

const g = await guardApprove({
  token:   '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', // USDC on Base
  owner:   agentWallet,
  spender: routerAddress,
  amount:  100_000000n,                 // exactly what this action needs (base units)
  chain:   'base',
  policy:  { maxAmount: 500_000000n, trustedSpenders: { [routerAddress]: 'our DEX router' } },
  // payerKey: process.env.X402_PAYER_KEY, // optional: $0.005 risk check for spenders NOT on the list
});

if (!g.allow) throw new Error(`refusing approve(): ${g.reasons.join(' | ')}`);
await wallet.writeContract({ /* approve(routerAddress, 100_000000n) */ });
```

Gate raw calldata or a signature instead of a single approve():

```js
import { guardTransaction, guardTypedData } from 'x402-approval-guard';

await guardTransaction({ to, data, from: agentWallet, chain: 'base', policy });   // approve, increaseAllowance,
                                                                                // setApprovalForAll, Permit2 approve, permit
await guardTypedData({ typedData, owner: agentWallet, chain: 'base', policy });  // EIP-2612 / DAI permit,
                                                                                // Permit2 PermitSingle/Batch/TransferFrom
```

```bash
npx github:eltociear/x402-approval-guard <token> <owner> <spender> <amount|max> [base|ethereum]   # free: trusted list + on-chain
X402_PAYER_KEY=0x... npx github:eltociear/x402-approval-guard <token> <owner> <spender> <amount|max> [base|ethereum]
LOCAL_ONLY=1        npx github:eltociear/x402-approval-guard ...   # free checks only
# exit code 0 = ALLOW, 2 = BLOCK, 1 = usage error
```

## Safety approach

The design goal is that an agent **cannot** sign an irreversible, over-broad approval because
of a bug, a missing signal or a manipulated prompt. Concretely:

| # | Check | Where | Cost | Blocks when |
|---|---|---|---|---|
| 1 | Amount policy (hard cap) | local | free | `amount >= 2^128` (effectively unlimited), `setApprovalForAll(…, true)`, or above `policy.maxAmount` |
| 2 | Time limits | local | free | a Permit2 allowance expiring later than `policy.maxExpirySeconds` (30 days), or a permit signature submittable for longer than `policy.maxSignatureSeconds` (1 day) |
| 3 | Spender bytecode | on-chain `eth_getCode` | free | spender is an EOA (no code), the classic phishing pattern |
| 4 | Current allowance | on-chain `allowance()` | free | for `increaseAllowance`, the **resulting** total is held to rule 1; otherwise reports existing exposure |
| 5 | Spender trust | trusted list (local) | free | spender is not on the list and no paid check ran |
| 5b | Spender contract risk (optional) | [`contract-guard`](https://eltociear-contract-guard.hf.space) over [x402](https://x402.org) | $0.005 USDC on Base | verdict `avoid` / `HIGH` / `CRITICAL` (and `caution` if `policy.blockOnCaution`) |

What each entry point understands:

| Entry point | Recognised | Treated as |
|---|---|---|
| `guardApprove` | ERC20 `approve(spender, amount)` | grant of `amount` |
| `guardTransaction` | ERC20 `approve`, `increaseAllowance` | grant; increase is capped on the resulting total |
| | ERC721/1155 `setApprovalForAll(op, true)` | unlimited grant (refused unless `allowUnlimited`) |
| | Permit2 `approve(token, spender, amount, expiration)` | grant with expiry (`0` = this block only) |
| | EIP-2612 `permit(...)` submission | grant with signature deadline |
| | `decreaseAllowance`, `setApprovalForAll(op, false)`, Permit2 `lockdown`, `approve(…, 0)` | revoke, always allowed |
| | anything else | **refused** unless `policy.allowUnknownCalls` |
| `guardTypedData` | EIP-2612 `Permit`, DAI `Permit` (`allowed: true` = unlimited, `expiry: 0` = never) | grant with signature deadline |
| | Permit2 `PermitSingle` / `PermitBatch` | one grant per entry, each with expiry; any failing entry refuses the whole signature |
| | Permit2 `PermitTransferFrom` / `PermitBatchTransferFrom` (+ witness variants) | one-time grant per token |
| | wrong `domain.chainId`, Permit2 types from a non-Permit2 contract, any other type | **refused** |

Principles built into the code (`index.mjs`, function `guardApprove`):

- **Fail closed.** An RPC error, x402 payment failure, HTTP error, an empty verdict, a bad
  address or a malformed amount each produce `allow: false` with a reason. `guardApprove` does not
  throw for check failures, so a missing `try/catch` in the agent can't turn an error into
  "signed anyway".
- **Deny by default for the risky cases.** Unlimited amounts, EOA spenders, long-lived
  permits and unknown spenders all block unless the integrator opts out explicitly via
  `policy.allowUnlimited`, `policy.allowEoaSpender`, `policy.maxExpirySeconds`,
  `policy.trustedSpenders` or `policy.requireSpenderCheck: false`.
- **Hard limits bound the loss even when a check misses.** Amount and time rules apply to
  trusted spenders too: trusting a router does not let it hold an unlimited or year-long grant.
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

**Unit tests:** 35 tests (`npm test`, Node's built-in runner, no network), run in CI on
Node 18, 20, 22 and 24.

- `test/guard.test.mjs` (15): every `approve()` block path, the policy opt-outs, the `2^128`
  boundary, fail-closed behavior on RPC/x402/empty-response errors, revoke handling, invalid
  input, and that no payment is attempted once a free check has already blocked.
- `test/actions.test.mjs` (20): the free trusted-spender path, `increaseAllowance` capped on the
  resulting total (and fail-closed when the allowance can't be read), `setApprovalForAll`,
  ERC721 `approve` refused via the reverting allowance read, Permit2 `approve` amount/expiry
  rules, unknown calls refused, EIP-2612 and DAI permits, chainId mismatch, a Permit2 batch
  with one bad entry, and the SignatureTransfer witness variant.

```
$ npm test
ℹ tests 35
ℹ pass 35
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
| v3: 100 USDC → Permit2, no payer key at all | **ALLOW** via the trusted list, no payment made |
| v3: 100 USDC → a router not on the list, no payer key | **BLOCK**: not trusted and no paid check |

## Limitations

- **contract-guard is token-centric.** Its engine was built to score tokens. On a non-token
  spender (a router, Permit2) it adds a "no ERC20 metadata" flag and usually returns `caution`,
  which carries little information about whether that spender is trustworthy. That is why
  `caution` only warns by default. A spender allowlist or a dedicated spender-reputation source
  would be the stronger signal.
- **Heuristics, not a proof.** A clean verdict does not mean a contract is safe. A freshly
  deployed malicious contract with no privileged functions can still score `allow`.
- **Approvals only, and only the shapes listed above.** Other ways to hand over assets
  (a plain `transfer`, a swap with a bad `minOut`, Seaport/marketplace orders, custom
  allowance schemes) are not analysed. `guardTransaction` refuses them by default rather than
  passing them, so an integrator has to route them to another gate explicitly.
- **ERC721 single-token `approve(to, tokenId)`** shares its selector with ERC20 `approve`. The
  guard reads it as ERC20 and the allowance read reverts on an NFT contract, so it is refused,
  not checked on its merits.
- **The trusted list is only as good as what you put in it.** The built-in entry is Permit2,
  which is safe to approve *only because* Permit2 grants themselves go through
  `guardTypedData` / `guardTransaction`. An agent that signs Permit2 messages without the guard
  gets no protection from having approved Permit2.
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

## Versions

| Tag | What it is |
|---|---|
| [`challenge-submission-2026-11-15`](https://github.com/eltociear/x402-approval-guard/tree/challenge-submission-2026-11-15) | the repository as it stood at the Drawerrr *Prevent irreversible autonomous actions* deadline (2026-11-15): the original v1 example, which forwarded the spender to contract-guard and had no amount check |
| [`v2.0.0`](https://github.com/eltociear/x402-approval-guard/tree/v2.0.0) | 2026-11-16, **after** the deadline: the fail-closed `approve()` gate with the amount policy and tests |
| [`v3.0.0`](https://github.com/eltociear/x402-approval-guard/tree/v3.0.0) | free trusted-spender default, `increaseAllowance`, `setApprovalForAll`, Permit2, permit signatures, time limits, Node 18–24 CI |

## Install

```bash
npm install github:eltociear/x402-approval-guard
```

Requires Node 18+. Dependencies: `viem`, `@x402/fetch`, `@x402/evm` (x402 protocol v2).
`RPC_URL` overrides the default public RPC; `CONTRACT_GUARD_URL` overrides the endpoint.

MIT licensed. Listed as an example app in
[awesome-agentic-commerce](https://github.com/Merit-Systems/awesome-agentic-commerce)
(formerly awesome-x402).
