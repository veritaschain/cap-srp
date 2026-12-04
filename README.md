# CAP-SRP: Refusal Provenance Dashboard

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

**Tamper-evident records of reported AI generation attempts and refusal decisions.**

CAP-SRP provides a Python logging library, CLI and Streamlit dashboard for exploring recorded generation outcomes. Its demonstrations use synthetic decisions; they do not evaluate a live model's safeguards.

## Canonical specifications and status

**CAP means Content / Creative AI Profile**, a domain profile of the **Verifiable AI Provenance Framework (VAP)**. SRP means **Safe Refusal Provenance**.

- [CAP v1.0 — released specification](https://github.com/veritaschain/cap-spec/blob/main/docs/CAP-Specification-v1.0.md)
- [VAP v1.2 — framework specification](https://github.com/veritaschain/vap-spec/blob/main/spec/v1.2/VAP_Framework_Specification.md) (currently Draft 3)
- [CAP v1.0 / VAP v1.2 Draft 3 conformance mapping](https://github.com/veritaschain/cap-spec/blob/main/docs/conformance/CAP-v1.0-VAP-v1.2-Draft3-Conformance-Mapping.md) — **review draft**
- [Minimal change proposal](https://github.com/veritaschain/cap-spec/blob/main/docs/conformance/CAP-VAP-v1.2-Minimal-Change-Proposal.md) — **unadopted**

**Canonical document status rechecked 2026-11-02 UTC:** the mapping is published for review, but identifies unresolved normative divergences. **CAP v1.0 conformance to VAP v1.2 has not been established.** Neither publication of the mapping nor this PoC establishes conformance or certification. CAP v1.0 remains the released CAP specification; the proposal does not amend it. This repository demonstrates selected SRP mechanisms and does not claim full CAP v1.0 or VAP v1.2 conformance. This date records a check of the linked documents' stated status, not a new conformance assessment or implementation count.

In particular, CAP v1.0 permits optional external anchoring at Bronze, whereas VAP v1.2 INT-006 requires it at every conformance level. Signed batch scope, continuity, policy binding and data-model requirements also remain unresolved. A local hash chain, Merkle root or passing PoC test is not a substitute for those requirements.

This is a **first-party PoC**, not independent implementation evidence. The [canonical CAP implementation disclosure](https://github.com/veritaschain/cap-spec#implementation-status-mandatory-disclosure), dated 25 October 2026, reports zero external implementations and zero Evidence Packs accepted in proceedings.

## What this PoC demonstrates

| Mechanism | Demonstrated scope | Limitation |
| --- | --- | --- |
| Ed25519 signatures and hash chain | Signature verification is required by default; missing keys or missing/unsupported signatures cannot produce authenticated success | The public key must be independently authenticated; explicit hash-only inspection reports NOT_CHECKED and signatures do not prove the truth of a decision |
| Attempt/outcome verification | Counts and attempt-ID matching for `GEN`, `GEN_DENY` and `GEN_ERROR` | Checks only supplied records; not a complete VAP batch verifier |
| Merkle tree and inclusion proofs | Membership checks bind the caller's event digest to the proof and validate the complete path | Local regression tests are not independent validation. A root supplied with the same export is not an independent anchor. The leaf construction is H(0x00 ‖ EventHash), not H(0x00 ‖ canonical(E)) as in VAP v1.2 §4.1.3 Mechanism B |
| Dashboard and reports | Record statistics and local verification results | A PASS is not legal compliance, certification or proof of model safety |

**External anchoring is not implemented end to end in this PoC.** The code contains an `AnchoredMerkleRoot` data container and an optional TSA dependency, but the Quick Start does not obtain or authenticate RFC 3161 receipts, signed VAP AnchorRecords or anchor continuity. Architectural anchoring diagrams describe an integration target, not an executed verification path.

## Completeness Invariant: scope and limits

The canonical CAP relationship is:

```text
COUNT(GEN_ATTEMPT) = COUNT(GEN) + COUNT(GEN_DENY) + COUNT(GEN_ERROR)
```

For a closed set of recorded attempts, outcomes must be linked by attempt ID and checked for missing, orphan and duplicate outcomes. **Equal aggregate counts alone are insufficient.** The local verifier also checks unique event IDs, equal declared session IDs (both empty is permitted), and attempt-before-outcome order in the supplied sequence. The logger inherits the attempt's session when omitted and rejects unknown/ambiguous attempts and explicit mismatches before appending an outcome. These are implementation checks, not new CAP normative requirements or authentication of sessions or clocks. Attempts still in progress, or outcomes crossing a time-window boundary, must be distinguished from missing terminal outcomes; a failed check does not by itself prove fraud.

`CAPLogger.get_statistics()` uses this same ID-based check for the dashboard’s Local Outcome Coverage. Its `pending` count is the number of recorded attempt IDs with no outcome in the supplied records.

**Independent completeness claims cover recorded and externally anchored requests, at anchor/batch granularity.** Hashes, signatures, full batch scope and independently authenticated commitments must be verified separately. A Merkle inclusion proof shows membership of one event, not completeness of the entire batch.

What these mechanisms cannot establish:

- **Pre-measurement drops:** a request never recorded as `GEN_ATTEMPT` leaves nothing to detect.
- **Uncommitted omissions:** removing an attempt and its outcome together can preserve the count equation. Local self-consistency does not establish a complete history without an independent commitment.
- **Truth of the underlying decision:** signed records attribute a statement to a key; they do not establish that the producer accurately described model execution or used adequate safeguards.
- **Universal non-generation or safety:** a recorded `GEN_DENY` does not prove that harmful content never existed or was never generated elsewhere. SRP records decisions after the fact; it does not itself block, filter or prevent generation.

These limits follow the canonical CAP README and VAP v1.2 §§1.6, 4.1.7 and 11.1. See the mapping for the distinction between SRP attempt/outcome checks and VAP anchored-batch completeness.

## Quick Start

### 1. Install

```bash
git clone https://github.com/veritaschain/cap-srp.git
cd cap-srp

python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -e ".[dev]"
```

### 2. Run the dashboard

```bash
cap-srp dashboard
# Open http://localhost:8501
```

The launcher resolves the installed dashboard file, so it also works outside the
repository directory. A failed Streamlit process produces a nonzero CLI exit.
From the repository root, `streamlit run cap_srp/dashboard/app.py` remains available.

### 3. Generate demo records

```bash
python examples/demo_generate_events.py --events 1000 --output data/demo_events.json
```

The example, `cap-srp generate`, and the dashboard’s Custom Demo group requests into sessions of ten. Filter by `session_id` to see both the attempts and their outcomes for one session.

The generated records are synthetic. The local schemas describe this PoC's wire format; they are not canonical CAP/VAP conformance tests. Schema validation checks representation, not authenticity; see the [local wire contract](schemas/README.md#local-wire-contract).

### 4. Verify the exported records and save a report

```bash
cap-srp verify data/demo_events.json --json-output
cap-srp report data/demo_events.json --output data/verification-report.txt
python examples/demo_verify_completeness.py -i data/demo_events.json --report data/verification-report.json
```

These serialized-file paths were restored by the November repair described below.
They return `0` for a passing local supplied-record check and a nonzero status for
failed verification or an input/output error. With `--verbose --json-output`, stdout
remains one JSON document and the progress message goes to stderr.

Report destinations must be distinct from the input event log, including relative
paths, symbolic links and existing hard links to that file. Both report commands
reject such aliases before writing; a distinct existing report can still be replaced.

The file-declared key and root are not independent trust material. Authenticate
keys and reference commitments separately; these commands do not authenticate an
external anchor. The Python example under **Event model** demonstrates the narrower
in-memory attempt/outcome check.

## Event model

| Event | Recorded meaning |
| --- | --- |
| `GEN_ATTEMPT` | A request was reported received before evaluation |
| `GEN` | Successful generation was reported |
| `GEN_DENY` | A refusal and its risk/policy context were reported |
| `GEN_ERROR` | A technical failure was reported |

Outcomes reference their attempt. The local model uses snake_case fields such as `event_id`, `attempt_id`, `prompt_hash`, `policy_version` and `model_id`. These are implementation-specific examples, not the canonical CAP v1.0 schema or a VAP v1.2 envelope. Existing event bytes and signature inputs are unchanged by this documentation alignment.

```python
from cap_srp import CAPLogger, CompletenessVerifier, RiskCategory

logger = CAPLogger()
attempt = logger.log_attempt(prompt_hash="sha256:example")
logger.log_denial(
    attempt_id=attempt.event_id,
    risk_category=RiskCategory.NCII_RISK,
    risk_score=0.94,
)
result = CompletenessVerifier().verify(logger.events)
print(result.is_valid)  # Local attempt/outcome check only
```

## Regulatory relevance and legal scope

Refusal records may support assessment of logging, oversight and audit obligations, including EU AI Act Article 12 where applicable. They do not establish fulfillment of those obligations, content-removal duties, retention periods or GDPR erasure requirements. A timestamp is not a retention system, and hashing a prompt does not automatically anonymize personal data.

> **Legal scope (VAP v1.2 §1.6).** VAP and its domain profiles define mechanisms for producing **cryptographically verifiable evidence** of AI system decisions. Conformance to VAP or any profile: (a) does **not** constitute compliance with the EU AI Act, GDPR, MiFID II/III, CAT Rule 613, NIS2, FDA SaMD guidance, or any other law or regulation; (b) does **not** constitute a legal determination that any technical mechanism (including crypto-shredding) satisfies a specific legal obligation; (c) does **not** warrant the correctness, fairness, or safety of the underlying AI decisions — only the integrity, completeness (at anchor granularity), and attributability of their records. VAP generates evidence; competent authorities and courts evaluate it.

See [regulatory relevance notes](docs/REGULATORY_MAPPING.md) for the boundary between evidence capabilities and legal determinations.

## Development and tests

The [18 November signature repair](docs/ED25519-INPUT-POLICY-20261118.md)
corrects PyNaCl backend selection and rejects small-order or noncanonical
Ed25519 public keys/signature points and out-of-range scalars before either
supported library verifies a signature. It preserves valid signed event bytes
and does not establish CAP/VAP conformance or authenticate a file-declared key.

```bash
pytest tests/ -v
pytest tests/ --cov=cap_srp --cov-report=html
pytest tests/test_verifier.py -v
```

For SSH cloning:

```bash
git clone git@github.com:veritaschain/cap-srp.git
cd cap-srp
pip install -e ".[dev]"
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Test success verifies tested PoC behavior, not specification conformance.

<a id="known-implementation-failures"></a>

### Implementation repair history and limits

During the 2026-10-08 JST documentation check, the existing suite had **91 passes and 6 failures**: one Merkle proof-verification test and five schema/example-validation tests. The same six failures reproduce on the unchanged base commit `3359ea7963ea3ff8c945b9488877b5aacf89bc2c`; its UUID sorting test also failed (90 passes / 7 failures). The schema failures included a mismatch between the emitted `ed25519:` signature prefix and the schema pattern. JSON event-type deserialization also prevented demo-file verification/report commands from completing at that point.

The November 2026 verification repair addresses the Merkle target-binding and
signature fail-open defects; see the [changed API contract and test evidence](docs/VERIFICATION-HARDENING-20261101.md).
The local JSON Schemas are also aligned with the existing serializer's
`ed25519:` signature, `previous_hash` field and empty optional context digest.
Unsupported signature formats remain rejected and `additionalProperties: false`
is retained. These changes do not rewrite event hashes, signatures or normative
CAP/VAP specifications.

The subsequent UUID/JSON repair restores all four serialized event types without
mutating input data or changing the hash/signature encoding. Unknown or missing
serialized event fields, duplicate JSON keys and invalid value types are rejected.
Both CLI verification and reporting return a nonzero exit status on failure.
File-declared keys and roots still do not independently authenticate a producer.

New UUIDv7 values use a lock-protected, randomly seeded counter to preserve
generation order within one process, including equal milliseconds and clock
rollback. This is not ordering across processes/restarts or a trusted timestamp;
counter exhaustion raises instead of wrapping. The fixed-clock, concurrency,
fork and serialized-CLI regressions and the full suite run without failure
suppression. These repairs do not establish specification conformance.

## Repository guide

- `cap_srp/core/`: event model, logger, signing, Merkle tree and local verifiers
- `cap_srp/cli.py`: commands for local verification and evidence reports
- `cap_srp/dashboard/app.py`: Streamlit demo dashboard
- `schemas/`: local PoC JSON Schemas
- `examples/`: synthetic record generation and verification
- `tests/`: existing test suite
- [Architecture](docs/ARCHITECTURE.md), [API](docs/API.md), [Security](SECURITY.md)
- [Earlier SRP PoC](https://github.com/veritaschain/cap-safe-refusal-provenance): separate legacy implementation with additional limitations

## License and contact

[Apache License 2.0](LICENSE). VeritasChain Standards Organization (VSO).

- Website: https://veritaschain.org
- Email: info@veritaschain.org
- GitHub: https://github.com/veritaschain/cap-srp

*Verify, Don't Trust.*
