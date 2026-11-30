# signed-approval-gate

A human-in-the-loop approval gate for automated systems, where a "yes" counts only if it carries an **SSH signature from a key that is not on the machine running the automation**. The signature covers the request's identity, the decision, and a hash of the evidence the approver was shown. Stored decisions are re-verified every time they are read, so an edited ledger row can't masquerade as an approval.

> **Provenance.** This repository was extracted and rewritten from a larger production system (an autonomous-agent supervisor). It reimplements one piece of that system and is not the running code itself; the supervisor, its scheduler and its workflows are not included.

## Problem

When AI agents or automation propose risky actions (deploys, deletions, spending), "an approval was recorded" is only meaningful if the agents themselves can't have written it. Names are not authentication: an agent can claim to be `owner`. A database flag is not authentication either: anything with write access can flip it. This gate makes approval depend on possession of a private key that lives elsewhere.

## How it works

```
agent / service                         approver's machine (off-host key)
  propose(title, rationale, evidence)
  └─► ledger row (status=proposed)
        challenge = "approval-gate/v1\n" + canonical_json{ item_id, decision, status,
                      title, risk, source, evidence_sha, created_at }
        ───────────── challenge shown to approver ─────────────►  ssh-keygen -Y sign -n approval-gate
  decide(item, decision, principal, signature) ◄──────────────── base64(signature)
    1. refuse agent identities           5. verify with ssh-keygen -Y verify against allowed_signers
    2. item must still be `proposed`     6. UPDATE ... WHERE status='proposed'   (single use)
    3. refuse stale items (30 days)      7. store the proof (challenge + signature)
    4. recompute the challenge from the
       row as it is NOW
  verified_status(row)  re-verifies the stored proof on every read; otherwise "unverified"
```

- **`auth.py`**: challenge construction and signature verification via `ssh-keygen -Y verify` with a fixed namespace (`approval-gate`), size caps and strict base64. The signer list can be pinned to a root-owned file that nothing can override.
- **`ledger.py`**: SQLite table of requests. Ids are content-derived, so proposing identical content twice is idempotent.
- **`gate.py`**: `decide`, `verified_status`, `trusted_approvals`, `is_approved`, and `supersede` (the gate withdrawing a stale request, which can only ever deny).
- **`cli.py`**: `propose`, `challenge`, `decide`, `status`.
- Standard library only; needs `ssh-keygen` (OpenSSH 8.1+) on the machine that verifies.

## Run it

Requires Python 3.11+ and OpenSSH.

```bash
make setup
make run      # propose -> agent refused -> signed approval -> tamper -> downgrade, in a scratch dir
make test
```

To use it for real, put the approver's *public* key in `config/allowed_signers` (or the pinned system path) as `owner namespaces="approval-gate" ssh-ed25519 AAAA...`, and sign challenges on the approver's machine:

```bash
approval-gate challenge <item_id> --decision approve        # prints the exact text to sign
printf %s "$CHALLENGE" | ssh-keygen -Y sign -f ~/.ssh/approver_key -n approval-gate | base64 | tr -d '\n'
approval-gate decide <item_id> --decision approve --principal owner --signature <base64>
```

## What the tests prove

Each security property has a test that fails if the property is removed (I verified this by mutating the code: dropping the agent check, the single-use condition, the proof re-verification, the challenge binding and the evidence hash each turns tests red):

- **Agent-name refusal**: `chief`, `Claude`, `  CODEX `, `system`... are refused *even when a valid key is enrolled under that name*.
- **Forged signatures**: unenrolled key claiming an enrolled name, garbage and oversize base64, a truncated signature envelope, a signature in another namespace, an approve signature used to reject, a signature over a hand-edited challenge.
- **Replay**: a signature for item A doesn't work on item B; it dies if the item's content changes; it can't be reused after the decision; the write is conditional on the row still being `proposed` even if a competing decider wins the race.
- **Downgrade**: a row flipped to `approved` in SQL, a copied proof, an edited title/rationale/evidence/risk, a flipped decision, a revoked approver key, or an agent principal in the proof all yield `unverified`.
- **Fail closed**: no signers file, or an empty one, means nobody can decide; the shipped file is empty.

## Design decisions

- **Sign what was shown, not just the id.** The challenge includes a hash of title, rationale and evidence, so an item swapped under an approver after they looked invalidates their signature.
- **No new crypto, no new dependency.** `ssh-keygen -Y` already implements well-reviewed signature formats and allowed-signers semantics.
- **Trust is recomputed, not stored.** `approved` in the table is a claim; `verified_status` is the answer. Revoking a key retroactively un-trusts what it approved.
- **Names are a second, independent barrier.** Agent identities are refused by name *and* can't produce signatures; neither check depends on the other.
- **Overrides can't reach production.** A test-only signer override requires an explicit flag and a ledger provably different (by file identity, not path spelling) from the production ledger; a pinned system file beats everything.
- **Limits, stated plainly**: this protects the integrity of decisions, not the host. An attacker who can modify the gate code or the pinned signer file wins; keep both root-owned. It does not hide request contents, and approvers must read the challenge they sign.

## Provenance and authorship

I wrote the requirements, architecture and tests, and directed AI coding agents (Claude Code and Codex) to write the code. This repository is extracted and rewritten from a larger private production system, not the running code itself.

## License

MIT

---

## About this project

This repository is a **public reference implementation**; the larger operational system it was extracted from is private and not published here. Implementation was substantially AI-assisted (Claude Code and Codex) under my requirements, design direction, testing and review; see [authorship and verification notes](https://github.com/cjn119-ui/ai-engineering-portfolio/blob/main/docs/contributions.md). Part of my [AI engineering portfolio](https://github.com/cjn119-ui/ai-engineering-portfolio) ([site](https://cjn119-ui.github.io/ai-engineering-portfolio/)).
