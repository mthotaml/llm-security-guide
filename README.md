# LLM Security & Observability Guide

> Comprehensive guide on securing LLM applications using observability, evaluation, and guardrails.

**Companion repository for the Medium blog:** [LLM Security Needs Observability](https://medium.com/@thota.mohan)

---

## 📖 Contents

| # | Document | Description |
|---|----------|-------------|
| 1 | [Attacks & OWASP Top 10](01-attacks-and-owasp.md) | OWASP Top 10 for LLMs (2025), attack types, real-world incidents, taxonomies |
| 2 | [Security Frameworks](02-security-frameworks.md) | NIST AI RMF, MITRE ATLAS, EU AI Act, ISO 42001, Google SAIF |
| 3 | [Observability & LangSmith](03-observability-langsmith.md) | Using LangSmith for detection, prevention, and analysis of intrusions |
| 4 | [Code Examples & Tools](04-code-examples-tools.md) | Guardrails, red-teaming tools (Garak, PyRIT, LLM Guard), implementations |

---

## 🎯 Quick Links

### Frameworks & Standards
- [OWASP Top 10 for LLM Applications (2025)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [NIST AI Risk Management Framework](https://www.nist.gov/artificial-intelligence/ai-risk-management-framework)
- [NIST SP 800-218A](https://csrc.nist.gov/pubs/sp/800/218/a/final)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [EU AI Act](https://artificialintelligenceact.eu/)
- [Google SAIF](https://safety.google/intl/en_us/cybersecurity-advancements/saif/)

### Tools
- [LangSmith](https://smith.langchain.com/) — LLM Observability
- [Garak](https://github.com/leondz/garak) — LLM Vulnerability Scanner
- [PyRIT (Microsoft)](https://github.com/Azure/PyRIT) — AI Red Team Tool
- [LLM Guard](https://github.com/protectai/llm-guard) — Input/Output Scanning
- [Presidio (Microsoft)](https://github.com/microsoft/presidio) — PII Detection
- [NeMo Guardrails (NVIDIA)](https://github.com/NVIDIA/NeMo-Guardrails)
- [Guardrails AI](https://github.com/guardrails-ai/guardrails)
- [DeepEval](https://github.com/confident-ai/deepeval) — LLM Evaluation

---

## 🖼️ Diagrams

All visual diagrams are in the [`images/`](images/) folder:

| Diagram | Topic |
|---------|-------|
| `diagram-attack-surface.png` | LLM attack surface (OWASP Top 10) |
| `diagram-defense-pipeline.png` | Multi-layer defense pipeline |
| `diagram-observability-architecture.png` | Security observability architecture |
| `diagram-three-pillars.png` | Observe + Evaluate + Guard |
| `diagram-multi-agent-architecture.png` | Secure multi-agent system |
| `diagram-eval-layers.png` | Multi-layer evaluation |
| `diagram-framework-landscape.png` | Framework comparison |
| `diagram-trace-flow.png` | Full request trace flow |
| `diagram-trace-evidence-stack.png` | Trace evidence stack |
| `diagram-vuln-signal-remediation.png` | Vulnerability → Signal → Fix |
| `diagram-agentic-failure-map.png` | Agentic system failure points |
| `diagram-agentic-observability-layers.png` | Agentic observability layers |
| `diagram-agentic-remediation-loop.png` | Incident remediation loop |
| `diagram-agentic-security-dashboard.png` | Security dashboard |
| `diagram-appsec-risk-profiling.png` | AI-powered AppSec risk profiling |

---

## 🏗️ Key Concepts

### The Three Pillars of LLM Security

```
OBSERVABILITY → "What happened?"
EVALUATION    → "Was it correct and safe?"  
GUARDRAILS    → "Should this be allowed to pass?"
```

### Defense-in-Depth Pipeline

```
User Query
  → [Layer 1] Regex Input Guard        (free, <1ms)
  → [Layer 2] Moderation API           (free, ~100ms)
  → [Layer 3] LLM Processing           
  → [Layer 4] Presidio PII Redaction   (local ML, ~50ms)
  → [Layer 5] Guardrails AI Validation (configurable, ~200ms)
  → Clean Response
```

### Design Principles
1. **Defense in depth** — Multiple overlapping security layers
2. **Fail-closed for outputs** — When in doubt, block
3. **Zero trust for inputs** — Every query is potentially adversarial
4. **Observability-first** — If you can't see it, you can't defend it
5. **Continuous evaluation** — Security is measured, not assumed
6. **Cost = Security signal** — Abnormal spend often indicates attacks

---

## 📚 References

- "Agent Observability, Evaluation & Safety" — Jeevendra Singh (Microsoft)
- [fintech-agent-observability-evaluation](https://github.com/jeev1992/fintech-agent-observability-evaluation)
- Anthropic — Many-Shot Jailbreaking (April 2024)
- Google — "Lessons from Defending Gemini Against Indirect Prompt Injections" (2025)
- JFrog — Malicious Models on Hugging Face (2024–2025)

---

## License

This content is for educational and defensive security purposes. Understanding attack techniques is essential for building robust defenses.

---

*Author: [Mohan Thota](https://medium.com/@thota.mohan)*
