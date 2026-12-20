# CodeReview Assistant — AST Static Analysis & Pull-Request Risk Scorer

**Author:** Kelcie McGee  
**Stack:** Python 3.11+ (`ast`, `dataclasses`, `pytest`) · CI/CD Pull-Request Quality Gate

## Overview

`codereview-assistant` is an automated pull-request triage tool that combines Python Abstract Syntax Tree (`ast`) structural analysis with a calibrated logistic risk model to flag changes carrying elevated production-incident probability before human review begins.

---

## Extracted AST & Security Signals

For each modified Python module, `ComplexityVisitor` and pattern scanners evaluate:
- **McCabe Cyclomatic Complexity:** Counts control-flow decision points (`if`, `for`, `while`, ternary `IfExp`, `ExceptHandler`, context managers, and boolean short-circuit operators).
- **Control-Flow Nesting Depth:** Measures maximum recursive indentation across nested conditionals, loops, and `try` blocks.
- **Exception-Handling Hygiene:** Detects bare `except:` clauses that silently swallow `SystemExit`, `KeyboardInterrupt`, or database transaction errors.
- **Security & Injection Signatures:** Flags interpolated SQL f-strings (`SELECT/UPDATE/DELETE/INSERT ... {...}`) and hardcoded high-entropy API tokens/secrets.
- **Companion Test Coverage Signal:** Adjusts log-odds based on whether a matching unit/integration test diff accompanies the source modification.

The feature vector maps to a bounded probability $P(\text{incident}) = \sigma(\mathbf{w}^\top \mathbf{x} + b) \in [0, 1]$ and assigns an actionable CI status (`LOW_RISK_APPROVE`, `MODERATE_REVIEW_REQUIRED`, or `HIGH_RISK_BLOCK`).

---

## Quick Start

```bash
git clone [https://github.com/kelciemcgee/codereview-assistant.git](https://github.com/kelciemcgee/codereview-assistant.git)
cd codereview-assistant
pip install -r requirements.txt

# Run automated unit tests
pytest -v

# Generate sample PR risk audit JSON in ./output/pr_risk_audit_report.json
python pr_risk_analyzer.py
```
