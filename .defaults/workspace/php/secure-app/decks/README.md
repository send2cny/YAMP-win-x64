# Slide Decks — plan, storytelling method, and how to use these specs

The teaching content is broken into **portions**; each portion becomes **two decks of 15 slides**.
These `.md` files are *specs*, not rendered slides: for every slide you get a **Prompt** (paste into a
slide generator such as Claude Slides to create the slide) and a **Narrative** (the speaker's script).
Every deck is built as a **story**, not a bullet dump.

## The storytelling method (same for every deck)
A five-beat **sparkline** — the shape of every good talk:
1. **Setup** — the ordinary world; who we are, what we do. (slides 1–2)
2. **Tension** — the problem and the stakes; what goes wrong / what's at risk. (3–6)
3. **Turn** — the insight / the decision to act. (7–8)
4. **Resolution** — how we fix it, step by step; the payoff. (9–13)
5. **Call to action** — what the audience does next. (14–15)

Two devices keep it concrete and memorable:
- **A recurring protagonist:** a fictional Singapore fintech, **"MerlionPay"**, appears across all
  portions, so every abstract control is shown happening to someone.
- **Contrast:** every deck moves from a *before* (painful) to an *after* (resolved) — the audience
  feels the gap the control closes.

## Slide-spec format
Each slide is:
```
### Slide N — <short title>
- **Prompt:** <one instruction to generate the slide: headline + key visual + 3–5 points max>
- **Narrative:** <what the presenter says — 2–4 sentences, in story voice>
```
Keep slides visual: one idea per slide, a headline that's a full sentence, an image or diagram cue, and
few words. The Narrative carries the detail, not the slide.

## How to turn a spec into real slides
1. Open Claude Slides (or your tool). 2. Paste a deck's **Prompt** lines as the outline. 3. Use the
**Narrative** lines as speaker notes. 4. Apply your template/brand. 5. Rehearse to the sparkline beats.

## The portions (each = Deck A + Deck B, 15 slides each)
| # | Portion | Deck A | Deck B |
|---|---|---|---|
| P1 | The Threat & Why | Harvest-now-decrypt-later | The 2027 clock (OWASP + quantum) |
| P2 | Secure Coding — the 8 controls | Controls 1–4 (MVC, ORM, RBAC/AAA, passwords) | Controls 5–8 (regex, middleware, encryption, hardening) |
| P3 | Compliance & Standards | Singapore law (PDPA, CMA, Cyb Act, CCoP, MAS) | Int'l standards + the gap analysis |
| P4 | Auth & Account Lifecycle | Identity: login, MFA, recovery, lockout | Lifecycle: registration, verification, reset, API tokens |
| **P5** | **Security From Nothing** | **"The Breach"** | **"The Build"** | *(worked example — `portion-05-security-from-nothing.md`)* |
| P6 | XSS Deep-Dive | The three kinds of XSS | Defences (escaping, CSP, safe sinks) |
| P7 | REST API Security | Designing the API | API threats & defences |
| P8 | BCP/DR & Operations | Backup, restore, disaster recovery | Assess, compliance, keep proving it |
| P9 | OT & Post-Quantum *(optional)* | OT security (IEC 62443) | Quantum-safe migration |

**All portions are written in full** (16 decks, 240 slide specs), each as `portion-0N-*.md`:
`portion-01-threat-and-why.md`, `portion-02-secure-coding-controls.md`,
`portion-03-compliance-and-standards.md`, `portion-04-auth-and-lifecycle.md`,
`portion-05-security-from-nothing.md`, `portion-06-xss-deep-dive.md`,
`portion-07-rest-api-security.md`, `portion-08-bcpdr-and-operations.md`.
(P9 OT & Post-Quantum is available on request.) Feed each deck's **Prompt** lines into Claude Slides as
the outline and use the **Narrative** lines as speaker notes.
