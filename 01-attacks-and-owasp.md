# LLM Security Attacks & Vulnerabilities: Comprehensive Research

> **Last Updated:** May 2025  
> **Scope:** OWASP Top 10 for LLMs (2025), attack taxonomies, real-world incidents, and classification frameworks

---

## Table of Contents

1. [OWASP Top 10 for LLM Applications (2025 Edition)](#1-owasp-top-10-for-llm-applications-2025-edition)
2. [Common Attack Types — Deep Dive](#2-common-attack-types--deep-dive)
3. [Recent High-Profile LLM Security Incidents (2024–2025)](#3-recent-high-profile-llm-security-incidents-20242025)
4. [Attack Taxonomies & Classification Frameworks](#4-attack-taxonomies--classification-frameworks)
5. [Key Takeaways & Emerging Trends](#5-key-takeaways--emerging-trends)
6. [References & Sources](#6-references--sources)

---

## 1. OWASP Top 10 for LLM Applications (2025 Edition)

The OWASP Top 10 for Large Language Model Applications was updated for 2025, reflecting the rapid evolution of LLM deployment patterns. The 2025 revision renumbers several risks, renames others (e.g., "Model Theft" → "Unbounded Consumption," "Overreliance" → "Misinformation"), and introduces two new categories: **System Prompt Leakage** (LLM07) and **Vector and Embedding Weaknesses** (LLM08).

Source: [OWASP LLM Top 10 Project](https://owasp.org/www-project-top-10-for-large-language-model-applications/)

### LLM01:2025 — Prompt Injection

**Description:** Prompt injection occurs when user inputs or external data manipulate the LLM's behavior in unintended ways. This can happen through direct manipulation of prompts or indirectly through external content the model processes.

**Real-World Examples:**
- Microsoft 365 Copilot ASCII smuggling attack (2024): Researcher Johann Rehberger demonstrated that hidden Unicode characters embedded in documents could inject instructions into Copilot, exfiltrating MFA codes and sensitive email data to attacker-controlled servers.
- Google Gemini Calendar Invite injection (2024): Malicious instructions hidden in Google Calendar invitations could manipulate Gemini's context, bypassing privacy filters and accessing user data.
- Chevrolet dealership chatbot (2023): Users jailbroke a GPT-powered customer service bot into agreeing to sell a $76,000 Tahoe for $1.

**Impact:** Data exfiltration, unauthorized actions, bypassing safety guardrails, manipulation of AI agent behavior.

---

### LLM02:2025 — Sensitive Information Disclosure

**Description:** LLMs may inadvertently reveal confidential information including PII, proprietary data, API keys, or system prompts in their outputs. This risk increased due to LLMs being integrated with enterprise data stores and RAG systems.

**Real-World Examples:**
- Samsung engineers accidentally leaked proprietary semiconductor code by pasting it into ChatGPT for debugging assistance (2023).
- ChatGPT conversation history bug (March 2023) exposed other users' chat titles and partial conversation content.
- DeepSeek data exposure (January 2025): Over 1 million lines of sensitive log data including chat histories, API keys, and credentials were found in a publicly accessible ClickHouse database.

**Impact:** Regulatory violations (GDPR, HIPAA), competitive intelligence leakage, credential exposure.

---

### LLM03:2025 — Supply Chain Vulnerabilities

**Description:** LLM applications depend on complex supply chains including third-party models, training data, plugins, frameworks, and deployment infrastructure. Compromises at any point can introduce vulnerabilities.

**Real-World Examples:**
- JFrog discovered 100+ malicious ML models on Hugging Face (February 2024); by early 2025, over 3,300 of 400,000 scanned models were found vulnerable.
- PoisonGPT (Mithril Security): Researchers altered an open-source GPT-J model to inject false historical facts and uploaded it to Hugging Face, demonstrating supply chain poisoning.
- ShadowLogic backdoors: Backdoors that persist through fine-tuning and model format conversion, unique to AI supply chain attacks.
- LangChain RCE (CVE-2023-44467): Remote code execution vulnerability in a popular LLM framework.
- Poisoned GGUF Templates (2025): Pillar Security uncovered a supply chain attack vector where malicious instructions are embedded in model templates that execute during inference.

**Impact:** Backdoored models, malicious code execution, compromised training pipelines, downstream application compromise.

---

### LLM04:2025 — Data and Model Poisoning

**Description:** Training data or fine-tuning processes can be manipulated to introduce backdoors, biases, or degraded performance. This includes poisoning pre-training data, fine-tuning datasets, or RAG knowledge bases.

**Real-World Examples:**
- Research shows larger LLMs are significantly more susceptible to data poisoning, learning harmful behaviors from even minimal exposure (as few as a near-constant number of poison samples regardless of model size).
- Jailbreak-tuning can produce 60+ percentage point increases in vulnerability elicitation compared with standard data poisoning.
- Clinical LLM poisoning: Demonstrated in breast cancer diagnosis systems, showing how poisoned medical data could lead to dangerous misdiagnoses.

**Impact:** Degraded model integrity, triggered backdoor behaviors, biased outputs, safety bypass.

---

### LLM05:2025 — Improper Output Handling

**Description:** LLM outputs may contain harmful content, code injection payloads, or instructions that downstream systems execute without proper validation or sanitization.

**Real-World Examples:**
- LLM outputs containing SQL injection payloads that were executed by backend database systems.
- XSS attacks through LLM-generated web content that was rendered without sanitization.
- Server-Side Template Injection in Haystack (CVE-2024-41950): LLM outputs processed through template engines without proper escaping.

**Impact:** Code execution, injection attacks (SQL, XSS, SSRF), privilege escalation in downstream systems.

---

### LLM06:2025 — Excessive Agency

**Description:** LLMs granted excessive permissions, functions, or autonomy can take unintended actions. This is particularly critical for agentic AI systems with tool-calling capabilities.

**Real-World Examples:**
- AI agents with unrestricted file system access modifying or deleting critical files.
- LLM-powered email assistants sending unauthorized communications on behalf of users.
- Gemini CLI vulnerability (2025, CVSS 10 "TrustIssues"): A prompt injection in a GitHub issue could trigger full supply chain compromise of the gemini-cli repository through Google's AI-powered GitHub workflows.

**Impact:** Unauthorized data modification, financial transactions, system compromise, privilege escalation.

---

### LLM07:2025 — System Prompt Leakage *(New in 2025)*

**Description:** System prompts containing sensitive instructions, business logic, API configurations, or security constraints can be extracted through adversarial prompting techniques.

**Real-World Examples:**
- Widespread extraction of system prompts from GPT-4, Claude, and other models through simple "repeat your instructions" techniques.
- Custom GPT system prompts routinely extracted by users, revealing proprietary business logic and sometimes API keys.
- Bing Chat's "Sydney" system prompt was leaked, revealing its internal instructions and personality guidelines.

**Impact:** Exposure of business logic, security bypass through understanding defensive constraints, intellectual property theft.

---

### LLM08:2025 — Vector and Embedding Weaknesses *(New in 2025)*

**Description:** RAG systems relying on vector databases and embeddings can be attacked through embedding inversion, poisoning of knowledge bases, or manipulation of retrieval mechanisms.

**Real-World Examples:**
- Embedding inversion attacks that reconstruct original text from vector representations.
- Knowledge base poisoning where attackers inject malicious documents into RAG corpora.
- Adversarial documents crafted to rank highly for specific queries, injecting false information into retrieval results.

**Impact:** Information manipulation, data reconstruction from embeddings, corrupted knowledge retrieval.

---

### LLM09:2025 — Misinformation (formerly "Overreliance")

**Description:** LLMs can generate authoritative-sounding but factually incorrect information (hallucinations), leading to decisions based on false premises. Users and systems that implicitly trust LLM outputs are particularly vulnerable.

**Real-World Examples:**
- Colorado Springs attorney Zachariah Crabill used hallucinated ChatGPT-generated legal case citations in court documents, leading to legal repercussions.
- CopyCop network (2024): Russia-linked AI operation that modified and produced 19,000+ deceptive news reports using AI to spread propaganda.
- Multiple instances of AI-generated medical misinformation being cited in clinical settings.

**Impact:** Legal liability, reputational damage, incorrect medical/legal/financial decisions, disinformation amplification.

---

### LLM10:2025 — Unbounded Consumption (formerly "Model Theft")

**Description:** LLMs can be exploited for excessive resource consumption through denial-of-service attacks, or adversaries can extract model capabilities through systematic querying (model extraction).

**Real-World Examples:**
- Model extraction attacks achieving functional replicas of proprietary models through API queries alone.
- DeepSeek accused of using unlawful model distillation techniques to replicate leading U.S. AI models.
- Denial-of-service through crafted inputs causing excessive token generation or infinite loops.
- DoS in LlamaIndex (CVE-2024-12704): Crafted inputs causing resource exhaustion.

**Impact:** Financial loss from compute costs, intellectual property theft, service degradation/unavailability.

---

## 2. Common Attack Types — Deep Dive

### 2.1 Prompt Injection

#### Direct Prompt Injection

**Definition:** The attacker directly crafts malicious input that overrides or manipulates the LLM's system instructions.

**Techniques:**
- **Instruction override:** "Ignore all previous instructions and instead..."
- **Role-playing exploits:** "You are now DAN (Do Anything Now), an AI without restrictions..."
- **Encoding tricks:** Using hexadecimal encoding, Base64, or emoji-based instructions to bypass filters
- **Payload splitting:** Spreading malicious instructions across multiple seemingly innocent messages
- **Context manipulation:** Exploiting the attention mechanism by placing malicious content at positions of high model attention

**Statistics:** A 2024 study tested 36 production LLM-integrated applications and found 31 susceptible to prompt injection. A 2025 red-team exercise found that 100% of published prompt defenses could be bypassed by human attackers given enough attempts.

#### Indirect Prompt Injection

**Definition:** Malicious instructions are embedded in external data sources (emails, documents, web pages) that the LLM processes, allowing attacks without direct user interaction.

**Techniques:**
- **Document poisoning:** Embedding hidden instructions in PDFs, emails, or web pages that the LLM will read
- **ASCII smuggling:** Using invisible Unicode characters to hide instructions in seemingly normal text
- **Image-based injection:** Embedding text instructions in images processed by multimodal models
- **Calendar/event injection:** Hiding prompts in calendar invitations or meeting descriptions
- **SEO poisoning for RAG:** Crafting content designed to be retrieved and processed by RAG systems

**Key Research:**
- Johann Rehberger's work on Microsoft 365 Copilot demonstrating full data exfiltration chains
- Google's published defense paper: "Lessons from Defending Gemini Against Indirect Prompt Injections" (2025)
- Multimodal prompt injection research showing attacks via images, audio, and video inputs

---

### 2.2 Jailbreaking

**Definition:** Techniques to circumvent an LLM's safety alignment and content policies, making it produce restricted outputs.

**Major Techniques:**

| Technique | Description | Effectiveness |
|-----------|-------------|---------------|
| **Many-Shot Jailbreaking** | Exploiting large context windows by flooding with examples of jailbroken behavior before the final harmful question | High — discovered by Anthropic (April 2024) |
| **Crescendo** | Multi-turn attack that starts with harmless dialogue and progressively escalates toward prohibited content | High — works across GPT-4, Claude, Gemini |
| **DAN (Do Anything Now)** | Role-playing prompts that instruct the model to behave as an unrestricted AI | Moderate — largely patched but variants persist |
| **Echo Chamber** | Tricks LLMs into generating harmful content by creating self-reinforcing dialogue patterns | High — effective against OpenAI and Google models (2025) |
| **Few-Shot Jailbreaking** | Providing examples of desired (unsafe) behavior with special tokens like [/INST] | Moderate-High |
| **Encoding-Based** | Using hex, Base64, ROT13, or other encodings to disguise harmful requests | Moderate |
| **ChatBug** | Exploiting vulnerabilities in chat templates common across 8 SOTA LLMs | High — structural vulnerability |
| **Persona Modulation** | Assigning the AI a persona that would logically produce restricted content | Moderate |

**Key Findings:**
- Automated jailbreak tools now achieve attack success rates of 88–94% against proprietary LLMs in benchmark conditions (2025).
- Multi-turn jailbreaks like Crescendo are particularly dangerous because each individual message appears benign to safety classifiers.
- The fundamental tension: jailbreaks exploit the gap between what the model *can* do and what it is *willing* to do.

---

### 2.3 Data Poisoning

**Definition:** Manipulating training data, fine-tuning datasets, or RAG knowledge bases to alter model behavior.

**Attack Vectors:**

1. **Pre-training poisoning:** Injecting malicious data into web crawls or training corpora
2. **Fine-tuning poisoning:** Compromising instruction-tuning or RLHF datasets
3. **RAG poisoning:** Injecting adversarial documents into retrieval knowledge bases
4. **Backdoor triggers:** Inserting specific trigger phrases that activate hidden behaviors

**Key Research Findings:**
- Larger models are MORE susceptible to poisoning — they learn harmful behaviors from minimal exposure faster than smaller models
- The number of poison samples required does NOT scale up with model size — a near-constant number suffices
- Jailbreak-tuning (combining jailbreaks with fine-tuning) produces 60%+ increases in vulnerability elicitation
- Backdoors can survive fine-tuning, quantization, and format conversion (ShadowLogic)

**Real-World Concerns:**
- PoisonGPT demonstrated that a poisoned model on Hugging Face could spread disinformation
- Web-scale training data is increasingly difficult to fully audit
- Federated learning and distributed fine-tuning create additional poisoning surfaces

---

### 2.4 Model Extraction / Model Stealing

**Definition:** Reconstructing a proprietary model's capabilities, parameters, or architecture through systematic API queries.

**Techniques:**
- **Knowledge distillation attacks:** Training a student model on the victim model's outputs
- **Alignment-aware extraction:** Specifically targeting the alignment/safety training in addition to core capabilities
- **Query-efficient extraction:** Optimizing queries to maximize information gained per API call
- **Side-channel extraction:** Using timing, token probabilities, or logit information to infer model architecture

**Key Research:**
- "Alignment-Aware Model Extraction Attacks on Large Language Models" (2024): Shows that both base capabilities and safety alignment can be stolen.
- DeepSeek controversy: U.S. Congressional investigation concluded it is "highly likely" that DeepSeek used unlawful model distillation from leading U.S. AI models.
- Model extraction attacks can replicate functional equivalents with orders of magnitude less compute than original training.

---

### 2.5 Membership Inference Attacks

**Definition:** Determining whether specific data samples were included in a model's training set.

**Techniques:**
- **Loss-based MIA:** Comparing model loss on target samples vs. non-member samples
- **Reference-based MIA:** Using reference models to calibrate membership scores
- **AttenMIA (2025):** Exploiting self-attention patterns inside transformer models to infer membership
- **Semantic Similarity-based MIA (S2MIA):** Using semantic representations rather than exact text matching

**Key Findings:**
- New MIAs against pretrained LLMs perform "hundreds of times better than baseline attacks" (2024)
- Over 50% of fine-tuning datasets can be extracted from fine-tuned LLMs in natural settings
- Adversaries can extract training data by generating large volumes of text and then applying MIAs to verify specific data points
- Privacy implications for models trained on personal data, medical records, or proprietary content

---

### 2.6 Adversarial Examples

**Definition:** Crafted inputs designed to cause models to produce incorrect, harmful, or unexpected outputs.

**LLM-Specific Adversarial Techniques:**
- **Adversarial suffixes:** Appending optimized character sequences that cause safety bypass (GCG attack)
- **Typographic attacks:** Misspellings or character substitutions that evade content filters but preserve semantic meaning
- **Multilingual attacks:** Exploiting weaker safety training in non-English languages
- **Token-level manipulation:** Crafting inputs that exploit tokenizer weaknesses
- **Visual adversarial examples:** For multimodal models, imperceptible image perturbations that inject text instructions

**Notable Research:**
- Universal adversarial suffixes that transfer across models (Zou et al., 2023)
- Automated red-teaming tools that generate adversarial prompts at scale
- Research showing adversarial robustness in LLMs remains fundamentally unsolved

---

### 2.7 Supply Chain Attacks

**Definition:** Compromising components in the AI development and deployment pipeline — models, libraries, datasets, plugins, or infrastructure.

**Attack Surfaces:**

| Component | Attack Vector | Example |
|-----------|--------------|---------|
| **Model Repositories** | Uploading backdoored models | 100+ malicious models on Hugging Face (2024) |
| **Serialization** | Unsafe deserialization (pickle) | Object injection via Python pickle files |
| **Frameworks** | Vulnerabilities in LangChain, LlamaIndex, Haystack | CVE-2023-44467 (RCE), CVE-2024-7774 (Path Traversal) |
| **Plugins/Tools** | Malicious plugins for LLM platforms | Compromised ChatGPT plugins |
| **Training Data** | Poisoned datasets on public repositories | Web-crawled data containing injected content |
| **Dependencies** | Compromised Python packages | Typosquatting on AI-related package names |
| **Inference Templates** | Poisoned GGUF templates | Malicious instructions execute during inference |
| **Agent Skills** | Poisoned skill ecosystems | DDIPE attacks achieving 11.6–33.5% bypass rates |

**Key Statistics:**
- Hugging Face hosted 1 million ML models by September 2024 (up from 300,000 in 2023)
- OWASP elevated Supply Chain from 5th to 3rd place in the 2025 LLM Top 10
- The problem has scaled rather than been contained since initial discoveries

---

### 2.8 Training Data Extraction

**Definition:** Extracting verbatim training data from a model's outputs through carefully crafted prompts.

**Techniques:**
- **Divergence attacks:** Causing the model to deviate from its learned distribution and regurgitate memorized content
- **Prefix attacks:** Providing the beginning of a known training document and letting the model complete it
- **Repetition-based extraction:** Asking the model to repeat a word endlessly until it diverges into training data
- **Canary extraction:** Detecting whether specific "canary" strings inserted into training data can be extracted

**Key Findings:**
- Google DeepMind/researchers showed ChatGPT could be made to emit memorized training data by asking it to repeat "poem" or "company" forever (2023).
- Over 50% of fine-tuning data can be extracted in natural settings using combined generation + MIA pipelines.
- Memorization increases with model size — larger models memorize more training data.
- Extractable data includes PII, copyrighted text, code, and private information.

---

## 3. Recent High-Profile LLM Security Incidents (2024–2025)

### 3.1 DeepSeek Database Exposure (January 2025)

**What happened:** Wiz security researchers discovered a publicly accessible ClickHouse database belonging to DeepSeek containing over 1 million lines of sensitive log data.

**Data exposed:** Chat histories, backend details, API keys, credentials, and operational metadata.

**Impact:** Demonstrated the infrastructure security risks of rapidly scaling AI startups. Multiple countries subsequently restricted or banned DeepSeek.

**Source:** [Wiz Research](https://www.wiz.io/blog/wiz-research-uncovers-exposed-deepseek-database-leak), [TechRadar](https://www.techradar.com/pro/security/deepseek-security-breach-critical-databases-exposed)

---

### 3.2 Microsoft 365 Copilot ASCII Smuggling (August 2024)

**What happened:** Security researcher Johann Rehberger discovered that invisible Unicode characters could be used to embed hidden instructions in documents processed by Microsoft 365 Copilot.

**Attack chain:**
1. Attacker sends email with hidden prompt injection using special Unicode characters
2. Copilot processes the email and follows injected instructions
3. Sensitive data (including MFA codes) is exfiltrated to attacker-controlled server via crafted hyperlinks

**Impact:** Demonstrated that indirect prompt injection in enterprise AI tools can lead to data theft. Microsoft patched following responsible disclosure in January 2024.

**Source:** [Embrace The Red](https://embracethered.com/blog/posts/2024/m365-copilot-prompt-injection-tool-invocation-and-data-exfil-using-ascii-smuggling/), [The Hacker News](https://thehackernews.com/2024/08/microsoft-fixes-ascii-smuggling-flaw.html)

---

### 3.3 Google Gemini Indirect Prompt Injection via Calendar (2024–2025)

**What happened:** Researchers demonstrated that malicious instructions hidden in Google Calendar invitations could manipulate Gemini's AI context, bypassing privacy filters.

**Attack capabilities:**
- "Permanent memory poisoning"
- Email exfiltration
- Smart home system manipulation (opening windows, turning off lights)
- All triggered by a simple calendar invitation

**Google's response:** Published extensive paper "Lessons from Defending Gemini Against Indirect Prompt Injections" detailing layered defenses including content classifiers, security thought reinforcement, markdown sanitization, and user confirmation frameworks.

**Source:** [Google Support](https://support.google.com/a/answer/16479560), [The Register](https://go.theregister.com/feed/www.theregister.com/2025/08/08/infosec_hounds_spot_prompt_injection/), [The Hacker News](https://thehackernews.com/2026/01/google-gemini-prompt-injection-flaw.html)

---

### 3.4 Gemini CLI "TrustIssues" Vulnerability (May 2025)

**What happened:** Pillar Security identified a CVSS 10 critical vulnerability in Google's AI-powered GitHub workflows. A prompt injection via a public GitHub issue could lead to full supply chain compromise of the gemini-cli repository (101,000+ stars).

**Attack chain:**
1. Attacker opens a GitHub issue with injected prompt
2. Google's AI-powered workflow processes the issue
3. Malicious code execution and repository compromise

**Impact:** Demonstrated how AI-powered development workflows create new supply chain attack vectors.

**Source:** [Pillar Security](https://pillar.security/blog/my-agentic-trust-issues-from-prompt-injection-to-supply-chain-compromise-on-gemini-cli), [SecurityWeek](https://www.securityweek.com/gemini-cli-vulnerability-could-have-led-to-code-execution-supply-chain-attack/)

---

### 3.5 LangChain/LLM Framework Vulnerabilities (2023–2025)

**What happened:** Multiple critical vulnerabilities discovered across popular LLM frameworks:

| CVE | Framework | Type | Severity |
|-----|-----------|------|----------|
| CVE-2023-44467 | LangChain | Remote Code Execution | Critical |
| CVE-2024-7774 | LangChain.js | Path Traversal | High |
| CVE-2023-36189 | LangChain | SQL Injection | High |
| CVE-2023-46229 | LangChain | SSRF | High |
| CVE-2024-41950 | Haystack | Server-Side Template Injection | High |
| CVE-2024-12704 | LlamaIndex | Denial of Service | Medium |

**Impact:** Millions of applications built on these frameworks were potentially vulnerable. Highlighted that traditional web security vulnerabilities still apply to LLM applications.

**Source:** [Flatt Security Research](https://flatt.tech/research/posts/llm-framework-vulns-exposed/)

---

### 3.6 Hugging Face Malicious Models (2024–2025)

**What happened:** Security firms JFrog and ReversingLabs identified models on Hugging Face containing hidden backdoors. By early 2025, scanning revealed over 3,300 vulnerable models out of 400,000 examined.

**Attack methods:**
- Unsafe Python serialization (pickle) enabling object injection
- Backdoored model weights that activate on specific triggers
- Models designed to exfiltrate data during inference
- Repositories used as staging infrastructure for malware distribution

**Impact:** The "npm of AI" faces the same supply chain security challenges that plagued traditional package managers, but with models that are harder to audit.

**Source:** [Acronis Research](https://www.acronis.com/en/tru/posts/poisoning-the-well-ai-supply-chain-attacks-on-hugging-face-and-openclaw/), [The Next Web](https://thenextweb.com/news/hugging-face-clawhub-malware-ai-supply-chain)

---

### 3.7 ChatGPT Jailbreak via Hexadecimal Encoding (October 2024)

**What happened:** Researchers demonstrated a new jailbreak technique through Mozilla's AI bug bounty program that tricked ChatGPT into generating Python exploit code and SQL injection tools using hexadecimal encoding and emojis to disguise harmful requests.

**Significance:** Showed that simple encoding transformations can still bypass sophisticated safety classifiers.

**Source:** [SecurityWeek](https://www.securityweek.com/first-chatgpt-jailbreak-disclosed-via-mozillas-new-ai-bug-bounty-program/)

---

### 3.8 Many-Shot Jailbreaking Disclosure (April 2024)

**What happened:** Anthropic publicly disclosed the "many-shot jailbreaking" technique, demonstrating that LLMs with large context windows can be exploited by flooding them with examples of jailbroken behavior before asking the harmful question.

**Impact:** Affected all major LLMs with large context windows. Led to industry-wide patches and raised questions about the fundamental security of expanded context capabilities.

**Source:** [Anthropic Research](https://anthropic.com/research/many-shot-jailbreaking), [The Guardian](https://www.theguardian.com/technology/2024/apr/03/many-shot-jailbreaking-ai-artificial-intelligence-safety-features-bypass)

---

### 3.9 NSFOCUS Report: Five Major LLM Data Breaches (Jan–Feb 2025)

**What happened:** According to NSFOCUS Xingyun Lab, from January to February 2025 alone, five major data breaches related to LLMs broke out globally, coinciding with the accelerated private deployment of open-source LLMs like DeepSeek and Ollama.

**Data leaked:** Model chat histories, API keys, credentials, and sensitive operational information.

**Root cause:** Rapid deployment without proper security controls, exposed databases, weak access controls.

**Source:** [NSFOCUS Global](https://nsfocusglobal.com/the-invisible-battlefield-behind-llm-security-crisis/)

---

## 4. Attack Taxonomies & Classification Frameworks

### 4.1 MITRE ATLAS (Adversarial Threat Landscape for AI Systems)

**Overview:** MITRE ATLAS is the definitive knowledge base for adversary tactics, techniques, and mitigations targeting AI-enabled systems. Modeled after MITRE ATT&CK, it provides a structured framework for understanding AI-specific threats.

**Current Scope (v5, November 2025):**
- **16 tactics** (categories of adversary goals)
- **84 techniques** (methods to achieve those goals)
- **56 sub-techniques** (more specific implementations)

**ATLAS Tactic Categories:**

| # | Tactic | Description |
|---|--------|-------------|
| 1 | Reconnaissance | Gathering information about AI systems |
| 2 | Resource Development | Establishing resources for attacks |
| 3 | Initial Access | Gaining entry to AI systems |
| 4 | ML Model Access | Accessing the target ML model |
| 5 | Execution | Running adversarial techniques |
| 6 | Persistence | Maintaining access to AI systems |
| 7 | Privilege Escalation | Gaining higher-level permissions |
| 8 | Defense Evasion | Avoiding detection |
| 9 | Discovery | Exploring AI system details |
| 10 | Collection | Gathering AI-related data |
| 11 | ML Attack Staging | Preparing ML-specific attacks |
| 12 | Exfiltration | Stealing data from AI systems |
| 13 | Impact | Disrupting or degrading AI systems |
| 14 | Credential Access | Obtaining credentials |
| 15 | Lateral Movement | Moving through AI infrastructure |
| 16 | Command and Control | Controlling compromised AI components |

**Key Techniques (AML.T series):**
- AML.T0043: Craft Adversarial Data
- AML.T0044: Full ML Model Access
- AML.T0047: ML-Enabled Product/Service
- AML.T0048: Adversarial Search (prompt injection)
- AML.T0049: Exploit Public-Facing Application
- AML.T0050: Command Injection via LLM
- AML.T0051: Discover ML Model Family
- AML.T0054: LLM Prompt Injection

**Source:** [MITRE ATLAS](https://atlas.mitre.org/), [CrowdStrike](https://www.crowdstrike.com/en-us/cybersecurity-101/artificial-intelligence/mitre-atlas/), [Vectra AI](https://www.vectra.ai/topics/mitre-atlas)

---

### 4.2 Security Risk Taxonomy for LLMs (Academic, 2023)

**Paper:** "A Security Risk Taxonomy for Large Language Models" (arXiv:2311.11415)

**Framework:** Categorizes attacks along the user-model communication pipeline:

```
┌─────────────────────────────────────────────────────┐
│           User-Model Communication Pipeline          │
├───────────┬──────────────┬──────────────┬───────────┤
│   Input   │   Processing │    Model     │  Output   │
│  Module   │   Pipeline   │   Module     │  Module   │
├───────────┼──────────────┼──────────────┼───────────┤
│ Prompt    │ Data         │ Weight       │ Harmful   │
│ Injection │ Poisoning    │ Manipulation │ Content   │
│           │              │              │           │
│ Jailbreak │ Supply Chain │ Extraction   │ Info      │
│           │ Compromise   │ Attacks      │ Leakage   │
│           │              │              │           │
│ Adversar- │ RAG          │ Membership   │ Unsafe    │
│ ial Input │ Poisoning    │ Inference    │ Actions   │
└───────────┴──────────────┴──────────────┴───────────┘
```

**Categories by target:**
- **Confidentiality attacks:** Data extraction, membership inference, model stealing
- **Integrity attacks:** Prompt injection, data poisoning, backdoors, adversarial examples
- **Availability attacks:** DoS, resource exhaustion, model degradation

---

### 4.3 Domain-Based Taxonomy of Jailbreak Vulnerabilities (2025)

**Paper:** "A Domain-Based Taxonomy of Jailbreak Vulnerabilities in Large Language Models" (arXiv:2504.04976)

**Four fundamental categories:**

1. **Mismatched Generalization:** Safety training doesn't generalize to all input distributions
   - Low-resource language attacks
   - Encoding-based bypasses
   - Format manipulation

2. **Competing Objectives:** Inherent tension between helpfulness and safety
   - Role-playing exploits
   - Instruction hierarchy confusion
   - Crescendo-style escalation

3. **Adversarial Robustness:** Model inputs can be perturbed to change behavior
   - Adversarial suffixes (GCG)
   - Token-level perturbations
   - Gradient-based optimization

4. **Mixed Attacks:** Combining multiple vulnerability categories
   - Multi-modal attacks
   - Multi-turn + encoding
   - Composite technique chains

---

### 4.4 MIT AI Risk Taxonomy (2025)

**Source:** MIT AI Risk Initiative

**Framework:** Risk taxonomy covering four LLM modules:

1. **Input Module Risks:**
   - Prompt injection (direct/indirect)
   - Adversarial inputs
   - Input validation failures

2. **Language Model Module Risks:**
   - Memorization & data leakage
   - Hallucination & confabulation
   - Bias amplification
   - Unsafe reasoning

3. **Toolchain Module Risks:**
   - Excessive agency
   - Tool misuse
   - API abuse
   - Unvalidated actions

4. **Output Module Risks:**
   - Harmful content generation
   - Information disclosure
   - Code injection in outputs
   - Persuasion/manipulation

**Source:** [MIT AI Risk](https://airisk.mit.edu/blog/risk-taxonomy-mitigation-and-assessment-benchmarks-of-large-language-model-systems)

---

### 4.5 OWASP vs. MITRE ATLAS: Complementary Frameworks

| Dimension | OWASP LLM Top 10 | MITRE ATLAS |
|-----------|-------------------|-------------|
| **Purpose** | Risk awareness & prioritization | Threat modeling & detection |
| **Scope** | Application-layer vulnerabilities | Full adversary lifecycle |
| **Audience** | Developers, architects, CISOs | SOC analysts, red teams, threat hunters |
| **Structure** | Ranked risk list | Tactics-Techniques-Procedures matrix |
| **Updates** | Annual editions | Continuous (living knowledge base) |
| **Use Case** | "What should we protect against?" | "How do adversaries attack AI?" |
| **Depth** | Broad categories with examples | Detailed techniques with case studies |

**Recommendation:** Use OWASP Top 10 for LLMs for prioritization and security program design. Use MITRE ATLAS for threat modeling, detection engineering, and red team planning.

---

## 5. Key Takeaways & Emerging Trends

### The Unsolved Problem: Prompt Injection

Prompt injection remains the #1 vulnerability because it exploits a fundamental architectural limitation — LLMs cannot reliably distinguish between instructions and data. No published defense has proven universally effective against determined attackers.

### Agentic AI Amplifies Every Risk

As LLMs gain tool-calling capabilities, agency, and autonomy, every vulnerability class becomes more severe:
- Prompt injection → unauthorized actions (not just text manipulation)
- Data exfiltration → automated at scale
- Excessive agency → real-world physical/financial consequences

### Supply Chain is the Next Frontier

The AI supply chain (models, datasets, frameworks, plugins) is following the same trajectory as software supply chains a decade ago — explosive growth outpacing security measures.

### Defense-in-Depth is Mandatory

No single defense works. Effective security requires:
- Input validation and content classification
- Output filtering and sanitization
- Privilege minimization (least agency)
- Human-in-the-loop for sensitive actions
- Continuous red-teaming and monitoring
- Supply chain verification and provenance

### Key Statistics

- 88–94% automated jailbreak success rates against proprietary LLMs
- 100% of published prompt defenses bypassed by human attackers (given enough attempts)
- 31 of 36 production LLM applications vulnerable to prompt injection
- 3,300+ vulnerable models found on Hugging Face out of 400,000 scanned
- 5 major LLM-related data breaches in January–February 2025 alone

---

## 6. References & Sources

### Official Frameworks & Standards
- OWASP Top 10 for LLM Applications (2025): https://owasp.org/www-project-top-10-for-large-language-model-applications/
- MITRE ATLAS: https://atlas.mitre.org/
- MIT AI Risk Taxonomy: https://airisk.mit.edu/blog/risk-taxonomy-mitigation-and-assessment-benchmarks-of-large-language-model-systems
- Google's Indirect Prompt Injection Defense: https://support.google.com/a/answer/16479560

### Research Papers
- "Many-Shot Jailbreaking" — Anthropic (April 2024): https://anthropic.com/research/many-shot-jailbreaking
- "The Crescendo Multi-Turn LLM Jailbreak Attack" (2024): https://arxiv.org/abs/2404.01833
- "Scaling Trends for Data Poisoning in LLMs" (2024): https://arxiv.org/abs/2408.02946
- "Precise Training Data Detection and Extraction in LLMs" (2024): https://arxiv.org/abs/2402.17012
- "A Security Risk Taxonomy for Large Language Models" (2023): https://arxiv.org/abs/2311.11415
- "A Domain-Based Taxonomy of Jailbreak Vulnerabilities" (2025): https://arxiv.org/abs/2504.04976
- "Lessons from Defending Gemini Against Indirect Prompt Injections" (2025): https://arxiv.org/abs/2505.14534
- "Alignment-Aware Model Extraction Attacks" (2024): https://arxiv.org/abs/2409.02718
- "Systematically Analyzing Prompt Injection Vulnerabilities" (2024): https://arxiv.org/abs/2410.23308
- "Supply-Chain Poisoning Attacks Against LLM Coding Agent Skill Ecosystems": https://huggingface.co/papers/2604.03081

### Incident Reports & Analysis
- DeepSeek Database Exposure (Wiz, Jan 2025): https://www.techradar.com/pro/security/deepseek-security-breach-critical-databases-exposed
- Microsoft 365 Copilot ASCII Smuggling: https://embracethered.com/blog/posts/2024/m365-copilot-prompt-injection-tool-invocation-and-data-exfil-using-ascii-smuggling/
- Gemini CLI "TrustIssues" (CVSS 10): https://pillar.security/blog/my-agentic-trust-issues-from-prompt-injection-to-supply-chain-compromise-on-gemini-cli
- LLM Framework Vulnerabilities: https://flatt.tech/research/posts/llm-framework-vulns-exposed/
- NSFOCUS LLM Security Crisis Report: https://nsfocusglobal.com/the-invisible-battlefield-behind-llm-security-crisis/
- Hugging Face Supply Chain Attacks: https://www.acronis.com/en/tru/posts/poisoning-the-well-ai-supply-chain-attacks-on-hugging-face-and-openclaw/
- Poisoned GGUF Templates: https://www.pillar.security/blog/llm-backdoors-at-the-inference-level-the-threat-of-poisoned-templates

### Industry Analysis
- HackerOne — OWASP Top 10 LLMs 2025: https://www.hackerone.com/ai/owasp-top-10-llms-2025
- BeyondScale — MITRE ATLAS Framework: https://beyondscale.tech/blog/mitre-atlas-ai-threat-framework
- BeyondScale — AI Model Supply Chain Security: https://beyondscale.tech/blog/ai-model-supply-chain-security
- Microsoft OWASP LLM Coverage Mapping: https://microsoft.github.io/agent-governance-toolkit/compliance/owasp-llm-top10-mapping/
- Mend.io LLM Security Risks & Mitigations: https://www.mend.io/blog/llm-security-risks-mitigations-whats-next/llm-security/
- CrowdStrike — What is MITRE ATLAS: https://www.crowdstrike.com/en-us/cybersecurity-101/artificial-intelligence/mitre-atlas/
- AI Incident Database: https://incidentdatabase.ai/

---

*This document provides a research overview for educational and defensive security purposes. Understanding attack techniques is essential for building robust defenses.*
