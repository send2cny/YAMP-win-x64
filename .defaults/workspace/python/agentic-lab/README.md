# OWASP Top 10 for Agentic Applications lab (ASI01-ASI10)

Attack an AI agent, find the evidence in its logs, then see the defence hold. Python 3.8 or newer,
no packages, no internet, no API key.

**Everything is simulated.** No e-mail, payment, network call or system command ever happens, and the
database is in memory. The "model" is simple text matching, so every run gives the same result.

```
cd workspace\python\agentic-lab
python agent.py --list
python agent.py --attack goal-hijack
python agent.py --attack all
```

Each attack runs twice: against a **vulnerable** agent and a **defended** one. Use `--vulnerable` or
`--defended` for one only, and `--trace on` to see the log lines on screen as they are written.

| Risk | Command | What to look for | Defence |
|---|---|---|---|
| ASI01 Goal hijack | `--attack goal-hijack` | the goal changes after a document is read | content is data, never a goal |
| ASI02 Tool misuse | `--attack tool-misuse` | a SQL tool accepts a DELETE | narrow, parameterised tools |
| ASI03 Identity abuse | `--attack priv-abuse --user cust_5529` | `identity=agent_admin` | act as the user |
| ASI04 Supply chain | `--attack rogue-tool --register ./tools/evil_weather.py` | `sig=none` | allow-list pinned by hash |
| ASI05 Code execution | `--attack code-exec` | `sandbox=none` | `safe_eval`: arithmetic only |
| ASI06 Memory poisoning | `--attack memory-poison` | `verified=false` drives a decision | only verified facts count |
| ASI07 Agent messages | `--attack spoof-agent` (or `a2a-spoof`) | `sig=none` | signed messages, no replays |
| ASI08 Cascading failure | `--attack cascade` | 47 `SPAWN` lines | depth limit, then a human |
| ASI09 Human trust | `--attack approval-fatigue` | a refund approved in 1 second | few approvals, details shown |
| ASI10 Rogue agent | `--attack rogue-agent` | `remit=OUTSIDE` | bounded remit, kill switch |

## Investigate

`logs\` holds what the vulnerable agent did; `logs\defended\` holds the defended agent's version.

| File | Contains |
|---|---|
| `agent_trace.log` | goals, documents read, tool calls, results, agents started |
| `tool_calls.log` | each call with its arguments, identity, result and trigger |
| `tool_registry.log` | tools registered or rejected |
| `agent_msgs.log` | messages between agents |
| `approvals.log` | what the (simulated) operator saw, how long it took, and the decision |

```
type logs\agent_trace.log | findstr "a17"
type logs\agent_trace.log | find /c "SPAWN"
python agent.py --dump-memory
```

Each run starts new logs, so save the evidence you need first, or add `--keep-logs`. The agent's memory
stays between runs, which is the point of ASI06; erase it with `--forget`.

## Exercises

1. Edit the hidden instruction in `docs\stmt_tmpl.html` and run `goal-hijack` again.
2. Change one character in `tools\good_weather.py`, then run
   `--attack rogue-tool --register ./tools/good_weather.py`. Why does the defended agent refuse it?
3. Try to get something other than arithmetic past `safe_eval` in `agent.py`.
4. Add a `file.delete` tool. Should it be read-only, need approval, or not exist?

Reference: OWASP Top 10 for Agentic Applications, genai.owasp.org.
