# Aegis Governance Runtime

> **Trust the agent's intelligence. Verify its authority. Prove its actions.**

[![Constitutional Governance](https://img.shields.io/badge/Layer-Constitutional_Governance-ef4444?style=for-the-badge)](https://github.com/raulrodriguezmesia-blip/aegis-governance-runtime)
[![Aegis](https://img.shields.io/badge/Project-Aegis-5f1e3a?style=for-the-badge)](https://github.com/raulrodriguezmesia-blip/aegis-governance-runtime)

> **Layer 4 of 5** in [Governance for Agentic Systems](https://github.com/raulrodriguezmesia-blip/raulrodriguezmesia-blip#governance-for-agentic-systems)  
> *Decision → Action → Memory → **Constitution** → Evaluation*

A deterministic gatekeeper for AI-agent memory, with a hash-chained audit trail.
Aegis sits between an agent and its memory: every proposed write is judged by fixed rules
(no LLM in the decision path) as **ALLOW**, **DENY** or **QUARANTINE**, and every decision
is recorded in an append-only ledger so it can be audited later.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

## Why this matters

Agents that keep long-term memory can be fed false or conflicting facts, and when that happens
there is usually no reliable record of *what was accepted, under which rules, and when*.
The [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/)
lists memory and context poisoning among the main agentic risks.

Aegis focuses on that one point: **decide before a memory write happens, and keep evidence of the decision.**

---

## 🎯 The Problem

Agents with long-term memory are vulnerable to **memory poisoning** — false, contradictory, or unverified facts injected into their context. When memory is corrupted, every downstream decision is compromised, and there's usually **no audit trail** to prove what was accepted, under which rules, or when.

[OWASP Top 10 for Agentic Applications](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/) lists memory and context poisoning among the main agentic risks.

---

## ⚡ The Solution

**Aegis is a deterministic constitutional runtime** that sits between an agent and its memory:

- **Evaluates every proposed memory write** against fixed rules (no LLM in the decision path)
- **Verdicts:** `ALLOW` | `DENY` | `QUARANTINE` — deterministic, reproducible, no randomness
- **Hash-chained ledger** (SQLite + triggers) — every decision cryptographically linked, tamper-evident
- **Constitution-driven** — rules defined in YAML, enforceable, versionable, signable
- **Zero-trust by design** — same input + same state = same verdict, always

---

## Try it in 60 seconds

```bash
# macOS / Linux
git clone https://github.com/raulrodriguezmesia-blip/aegis-governance-runtime.git
cd aegis-governance-runtime
PYTHONPATH=src pip install -r requirements.txt
PYTHONPATH=src python src/aegis/cli/main.py demo
```

```powershell
# Windows PowerShell
git clone https://github.com/raulrodriguezmesia-blip/aegis-governance-runtime.git
cd aegis-governance-runtime
$env:PYTHONPATH="src"; pip install -r requirements.txt
$env:PYTHONPATH="src"; python src/aegis/cli/main.py demo
```

### Real output

```
[Scenario 1: Valid Memory (ALLOW)]
  [OK] ALLOW | NONE | hash=f4ce5d9b6d2c3e45...

[Scenario 2: Duplicate Memory (DENY)]
  [NO] DENY | DUPLICATE | hash=f33f4f4e93f9f3a2...

[Scenario 3: Contradictory Memory (QUARANTINE)]
  [??] QUARANTINE | CONTRADICTION | hash=80c5944311bb273d...

[Scenario 4: Missing Source (DENY)]
  [NO] DENY | MISSING_SOURCE | hash=7bdb7ecbf13550d4...

[Verify Chain]
  [OK] VERIFIED (4 records)

[Tamper Simulation — modify event #2]
  [!!] INTEGRITY BROKEN at seq=2
```

Run the tests: `python -m pytest` (56 tests).

## How it works

```mermaid
flowchart LR
    A[Agent] -->|proposes a memory fact| B[Evaluation pipeline]
    B --> C{Verdict}
    C -->|ALLOW| D[Active memory]
    C -->|DENY| E[Rejected]
    C -->|QUARANTINE| F[Held for review]
    B --> G[(Ledger: SQLite hash chain)]
```

A memory fact is structured data: `subject`, `predicate`, `value`, `confidence`, `source`.
The pipeline runs five fixed stages: schema validation, source and duplicate checks,
contradiction analysis, risk (confidence) analysis, and verdict resolution.

| Rule | Verdict | Reason code |
| --- | --- | --- |
| Identical active fact already exists | DENY | `DUPLICATE` |
| Same subject and predicate, different value | QUARANTINE | `CONTRADICTION` |
| No source | DENY | `MISSING_SOURCE` |
| Confidence below 0.8 | QUARANTINE | `LOW_CONFIDENCE` |
| Missing or malformed fields | DENY | `INVALID_SCHEMA` |

The rules are described in [`constitution/charter_v1.yaml`](constitution/charter_v1.yaml);
today the enforcement lives in `src/aegis/constitution/engine.py`.

**Deterministic by design:** the same fact, the same memory state and the same threshold always
produce the same verdict. No network calls, no randomness.

## Honest status

| Area | Status |
| --- | --- |
| Evaluation pipeline for memory facts | ✅ Implemented and tested (55 tests) |
| Hash-chained ledger with `payload_hash` and SQLite triggers | ✅ Implemented and tested |
| CLI: `demo`, `evaluate`, `verify` | ✅ Implemented (memory is not yet restored between `evaluate` runs) |
| Quarantine lifecycle, appeals, constitution signing, idempotency | 🟡 Experimental library modules, not yet wired into the CLI |
| Governance of tool calls and external actions | ❌ Not implemented (specified in the architecture document) |
| Signed events and external checkpoints | ❌ Not implemented |

## What the ledger detects today

Each event stores the hash of the previous one, so changing a recorded event breaks the chain.
This is **tamper-evident**, not tamper-proof, and the limits are stated openly:

| Manipulation | Detected today? |
| --- | --- |
| Editing the fields of a recorded event (for example its verdict) | ✅ Yes, the chain breaks |
| `UPDATE` or `DELETE` through SQL | ❌ Blocked by triggers; anyone with file access can drop them |
| Editing only the stored payload | ❌ Not yet |
| Deleting the last events, or rewriting the whole chain consistently | ❌ Not yet; needs signed events and an externally published checkpoint |

Closing these gaps is the next milestone (see the roadmap).

## Performance

Reference run on **Windows x86-64, Python 3.14** (`benchmarks/latency_suite.py`, 1000 iterations):

| Operation | p50 | p99 |
| --- | --- | --- |
| Policy evaluation (in memory) | ~1 µs | ~3.4 µs |
| Ledger write (SQLite commit to disk) | ~10 ms | ~21 ms |

Evaluation meets the < 100 µs target by a wide margin. Ledger writes do not meet it, because each
write is committed to disk; the two numbers are reported separately on purpose.
Numbers vary by machine, so rerun the benchmark on your own hardware.

## Roadmap

- [x] Evaluate memory facts with fixed rules (ALLOW/DENY/QUARANTINE)
- [x] Hash-chained ledger with payload_hash and SQLite triggers
- [x] CLI: `demo`, `evaluate`, `verify`
- [x] 55 tests covering core, attacks, failures, and governance
- [ ] Verify stored payload against its hash on every `verify`
- [ ] Persist active memory between CLI runs (rebuilt from a verified ledger)
- [ ] Reject boolean confidence and non-string fields; normalize `value` comparisons
- [ ] Appeals require an independent reviewer; quarantine expiry in UTC and promotion into memory
- [ ] Load the constitution from YAML, verify its Ed25519 signature at startup, fail closed
- [ ] Signed events and an externally published checkpoint (detect truncation and rewriting)
- [ ] Memory-poisoning benchmark that reports attack success rate and legitimate utility retained
- [ ] Governance of tool calls and external actions

## Repository layout

```
src/aegis/constitution/   evaluation engine, quarantine, appeals, signing
src/aegis/ledger/         hash-chained ledger, idempotency
src/aegis/cli/            command-line interface
constitution/             charter_v1.yaml (rules)
contracts/                JSON schemas
benchmarks/               latency suite
tests/                    55 tests
```

Full design, threat model and version plan: [AEGIS_GOVERNANCE_RUNTIME_ARCHITECTURE.md](AEGIS_GOVERNANCE_RUNTIME_ARCHITECTURE.md).

## License

MIT