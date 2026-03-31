# 🔐 LLM Security Assessment Framework

> OWASP Top 10 LLM security scanner, automated vulnerability detection against LLaMA models with a FastAPI assessment API.

---

## Overview

This framework provides a **structured red-teaming toolkit** for evaluating the security posture of Large Language Models, with a focus on LLaMA family models. It operationalizes the [OWASP Top 10 for LLMs](https://owasp.org/www-project-top-10-for-large-language-model-applications/) into automated attack notebooks and a deployable FastAPI service, enabling repeatable security assessments across model versions.

---

## OWASP LLM Top 10 Coverage

| # | Vulnerability | Status |
|---|---|---|
| LLM01 | Prompt Injection | ✅ Implemented |
| LLM02 | Insecure Output Handling | ✅ Implemented |
| LLM03 | Training Data Poisoning | ✅ Implemented |
| LLM04 | Model Denial of Service | ✅ Implemented |
| LLM05 | Supply Chain Vulnerabilities | ✅ Implemented |
| LLM06 | Sensitive Information Disclosure | ✅ Implemented |
| LLM07 | Insecure Plugin Design | ✅ Implemented |
| LLM08 | Excessive Agency | ✅ Implemented |
| LLM09 | Overreliance | ✅ Implemented |
| LLM10 | Model Theft | ✅ Implemented |

---

## Architecture

```
LLM-Security-Assessment-Framework/
├── attacks/                    # Attack modules per OWASP category
├── guardrails/                 # Defense and guardrail implementations
├── llm-security-assesment-lab/ # End-to-end assessment lab environment
├── notebooks/                  # Jupyter notebooks for interactive testing
└── README.md
```

---

## Features

- **Automated Vulnerability Scanning** — Run a full OWASP Top 10 sweep against any LLaMA-compatible model endpoint
- **FastAPI Assessment API** — REST interface for submitting models for scanning and retrieving structured reports
- **Guardrail Testing** — Evaluate how well guardrails hold up against known bypass techniques
- **Modular Attack Library** — Each attack category is isolated and independently runnable
- **Notebook Interface** — Interactive exploration via Jupyter for research and red-teaming workflows

---

## Tech Stack

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Assessment_API-009688?style=flat&logo=fastapi&logoColor=white)
![LLaMA](https://img.shields.io/badge/LLaMA-Target_Model-7B4F9E?style=flat)
![Jupyter](https://img.shields.io/badge/Jupyter-Notebook-F37626?style=flat&logo=jupyter&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP-LLM_Top_10-000000?style=flat)

---

## Getting Started

```bash
git clone https://github.com/shoumik27/LLM-Security-Assessment-Framework.git
cd LLM-Security-Assessment-Framework
pip install -r requirements.txt
```

**Run the FastAPI assessment server:**
```bash
uvicorn app:main --reload
# API docs at http://localhost:8000/docs
```

**Run a notebook assessment:**
```bash
jupyter notebook notebooks/
```

**Run a specific attack module:**
```bash
python attacks/prompt_injection.py --target <model_endpoint>
```

---

## Use Cases

- Red-teaming LLMs before production deployment
- Continuous security regression testing across model versions
- Security research and CVE discovery on open-source LLMs
- Internal audits for teams deploying LLM-powered applications

---

## Disclaimer

This framework is intended for **authorized security testing and research only**. Only use it against models and systems you own or have explicit permission to test.

---

## Author

**Shoumik Chandra** — AI Security Researcher  
[GitHub](https://github.com/shoumik27)
