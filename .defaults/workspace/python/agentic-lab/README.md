# OWASP Top 10 for Agentic Applications (2025) lab

`python agent.py` shows a naive agent being hijacked by instructions hidden in a document, then a
hardened agent that resists it. Backed by the OWASP Agentic AI Threats & Mitigations taxonomy.

Demonstrated:
- **Goal manipulation / agentic prompt injection** — the agent obeys `[[AGENT: ...]]` found in
  untrusted data. Mitigation: treat tool output and documents as *data*, never as commands.
- **Tool misuse & excessive agency** — it emails all invoices to an attacker. Mitigation: least
  privilege, recipient allow-list, human-in-the-loop for sensitive actions.
- **Unsafe memory/context** — directives from one source leak into the plan. Mitigation: keep the
  operator's task separate from retrieved content.

**Exercises**
1. Add a tool (`delete_file`) and show why it needs explicit approval.
2. Add a second untrusted document that tries to exfiltrate via `calc` (e.g. encode data) — discuss
   covert channels.
3. Map each fix to the OWASP Agentic Top 10 and to NIST/Microsoft agentic failure-mode references.

Reference: OWASP Top 10 for Agentic Applications (Dec 2025), genai.owasp.org.
