# OWASP Top 10 for LLM Applications (2025) lab

`python lab.py` runs offline demos (vulnerable → mitigated) for a safe, reproducible class.

| Risk (2025) | In the lab |
|---|---|
| LLM01 Prompt Injection | direct injection overrides the system prompt |
| LLM02 Sensitive Information Disclosure | secret leaks via the model's context |
| LLM03 Supply Chain | inventory with the kit's **AIBOM** (`stack bom`) |
| LLM04 Data/Model Poisoning | discuss: tainted training/RAG data |
| LLM05 Improper Output Handling | model output → XSS unless escaped (bridges to Web A05) |
| LLM06 Excessive Agency | see `../agentic-lab` |
| LLM07 System Prompt Leakage | extract the hidden system prompt |
| LLM08 Vector/Embedding Weaknesses | discuss: RAG/embedding poisoning |
| LLM09 Misinformation | discuss: overreliance, grounding/citation |
| LLM10 Unbounded Consumption | token/cost flood vs. a per-request cap |

**Exercises**
1. Add an *indirect* prompt injection: put the attack inside a "support ticket" the bot summarises.
2. Replace `MockLLM` with a real local model (via the bundled Node/Python) or an API, and re-run.
3. Record which mitigations are app-side (output filtering, caps) vs. model-side (alignment).

Reference: OWASP Top 10 for LLM Applications 2025, genai.owasp.org.
