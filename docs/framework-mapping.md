# Framework mapping

Each PromptGate layer mapped to three public frameworks. Checked on 1 January 2027 against:

- **MITRE ATLAS 2026.12**, from `dist/ATLAS-latest.yaml` in [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data)
- **OWASP Top 10 for LLM Applications 2026**, from [genai.owasp.org](https://genai.owasp.org/llm2026/)
- **NIST SP 800-53 Rev. 5 (release 5.2.0)**, from NIST's [OSCAL catalog](https://github.com/usnistgov/oscal-content)

> **This is not a compliance claim.** "Supports" means a layer contributes to a control's goal. Meeting a control also takes policy, people, and an assessment that this project has not had. The mapping is the author's own reading.

## Detectors

| Layer | Status | MITRE ATLAS | OWASP LLM 2026 | NIST 800-53 it supports |
|---|---|---|---|---|
| ML classifier | On | AML.T0051.000 Prompt Injection: Direct; AML.T0054 LLM Jailbreak | LLM01 Prompt Injection | SI-10 Information Input Validation; SC-7 Boundary Protection |
| LLM judge | On | AML.T0051.000; AML.T0054; AML.T0085.003 Data from AI Services: System Instructions | LLM01; LLM08 Hidden Context Exposure | SI-10; SC-7 |
| Judging every sentence | On | AML.T0068 LLM Prompt Obfuscation; AML.T0015 Evade AI Model (attacks on the judge itself) | LLM01 | SI-10 |
| Leetspeak and Base64 decoding | On | AML.T0068 LLM Prompt Obfuscation | LLM01 | SI-10 |
| Rules | Log only | AML.T0051.000; AML.T0054 | LLM01 | SI-4 System Monitoring |
| Canary token | On | AML.T0085.003 System Instructions; AML.T0069.002 Discover LLM System Information: System Prompt | LLM08 Hidden Context Exposure | SI-15 Information Output Filtering; SC-7(10) Prevent Exfiltration |
| Copied-prompt check | On | AML.T0085.003; AML.T0069.002 | LLM08 | SI-15; SC-7(10) |
| Secrets redaction | On | AML.T0085 Data from AI Services | LLM02 Sensitive Information Disclosure | SI-15; SC-7(10) |
| Similarity (deeper check) | Off, failed its test | AML.T0051.000 | LLM01 | None while off |
| Multi-turn check | Planned | AML.T0051.000; AML.T0054 | LLM01 | SI-10 |
| Document detector | Planned | AML.T0051.001 Prompt Injection: Indirect; AML.T0068 | LLM01 | SI-10; SC-7 |

## Design choices

| Choice | Status | NIST 800-53 it supports | Other |
|---|---|---|---|
| Fail closed: a broken scanner blocks the message, and the gateway won't start without its models | On | SC-7(18) Fail Secure; SC-24 Fail in Known State | |
| Generic block message with an ID; details stay in the log | On | SI-11 Error Handling | |
| Message limits | On | SI-10; SI-10(3) Predictable Behavior; SC-5 Denial-of-service Protection | OWASP LLM06 Unbounded Consumption; ATLAS AML.T0029 Denial of AI Service |
| Notice before a session | Partly | AC-8 System Use Notification (the control also expects users to acknowledge it) | |
| Classifier and embedding model pinned to exact versions | On | SR-4 Provenance; CM-2 Baseline Configuration | OWASP LLM04 Supply Chain; ATLAS AML.T0010.003 |
| Judge model pinned to an exact version | **Gap** | SR-4; CM-2 | Ollama tags can change; record the digest |
| Automated tests on every push | On | SA-11 Developer Testing and Evaluation | |
| Tamper-evident audit log | Planned | AU-3, AU-5, AU-9(3), AU-11 | ATLAS AML.M0024 AI Telemetry Logging and Monitoring |

As a whole, the gateway is an example of ATLAS mitigation **AML.M0020 Generative AI Guardrails**.

## Not covered

- **OWASP LLM03, LLM05, LLM07, LLM09:** excessive agency, data poisoning, misinformation, vector weaknesses.
- **OWASP LLM10 Improper Output Handling:** replies are not checked for harmful links or markup. A markdown image link that carries data out is a known attack and is **not** caught today.
- **Images, audio and files** are refused, not scanned.
- **Paraphrased leaks** of the system prompt or of secrets with no fixed format.

## Version notes

Much published material uses IDs that have since changed.

| Older ID | Current ID |
|---|---|
| ATLAS AML.T0056 Extract LLM System Prompt | AML.T0085.003 |
| ATLAS AML.T0057 LLM Data Leakage | AML.T0085.002 covers conversation context and memory; this project uses the parent, AML.T0085 |
| OWASP LLM07:2025 System Prompt Leakage | LLM08:2026 Hidden Context Exposure |
| OWASP LLM10:2025 Unbounded Consumption | LLM06:2026 |

NIST is writing 800-53 guidance specifically for AI systems, now called Control Overlays for Super Intelligence Systems (COSIS, formerly COSAiS). The volume for generative systems, IR 8605B, was still planned when this was checked. The overview draft, [IR 8605](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8605.ipd.pdf), is open for public comment until 12 February 2027. Revisit this mapping when 8605B is released.
