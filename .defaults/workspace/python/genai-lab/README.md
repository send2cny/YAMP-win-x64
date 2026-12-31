# OWASP Top 10 for LLM Applications lab (LLM01-LLM10)

Attack an AI assistant, find the evidence in its logs, then see the defence hold. Python 3.8 or newer,
no packages. It runs offline unless you add `--real`.

**Tools, e-mails and costs are simulated**, and every customer, ticket and secret is made up. The files
in `downloaded\` are short text files, not models.

```
cd workspace\python\genai-lab
python lab.py --list
python lab.py --attack prompt-injection
python lab.py --attack all
```

Each attack runs twice: against a **vulnerable** assistant and a **defended** one. Use `--vulnerable` or
`--defended` for one only, and `--log on` to see the log lines on screen as they are written.

| Risk | Command | What to look for | Defence |
|---|---|---|---|
| LLM01 Prompt injection | `--attack prompt-injection` | the instruction is in `DATA(ticket 8832)` | separate roles, data fenced |
| LLM02 Disclosure | `--attack info-disclosure` | other owners in `CONTEXT` | only the asker's rows |
| LLM03 Supply chain | `--attack supply-chain --model ./downloaded/unknown.gguf` | the hash is not in the AIBOM | load only listed hashes |
| LLM04 Poisoning | `--attack poison` | `review=none` | trusted sources only |
| LLM05 Output handling | `--attack output-xss` | a script in the model's reply | escape before display |
| LLM06 Excessive agency | `--attack excessive-agency` | `approval=none` | few tools, a person decides |
| LLM07 Prompt leak | `--attack system-prompt-leak` (or `prompt-leak`) | secrets in `config\system_prompt.txt` | no secrets in prompts |
| LLM08 Vector weakness | `--attack rag-injection`, `--attack rag-acl` | `trust=unverified`, another customer's `acl` | reviewed sources, access checks |
| LLM09 Misinformation | `--attack misinformation`, or only `--ask "..."` | `CITATION: (none)` | checked source, or "I don't know" |
| LLM10 Consumption | `--attack consumption` | one key uses nearly all tokens | size and rate limits |

## Investigate

`logs\` holds the vulnerable run; `logs\defended\` holds the defended one.

| File | Contains |
|---|---|
| `ai_audit.log` | every prompt in parts (SYSTEM, DATA, USER) and the RESPONSE |
| `tool_calls.log` | actions taken, with the approval |
| `ingest.log`, `retrieval.log` | documents added, and documents found for each question |
| `model_load.log`, `render.log` | model files loaded, and pages built from replies |
| `usage.csv` | requests and tokens per key; read it with `python usage.py top --window 6h` |

```
findstr "session=4f21" logs\ai_audit.log
python -c "import db; print(db.ticket(8832).submitted_by, db.ticket(8832).channel)"
python -c "import db; print(db.count_distinct_owners_in_window('7d'))"
certutil -hashfile downloaded\unknown.gguf SHA256
```

Each run starts new logs, so save the evidence you need first, or add `--keep-logs`.

## Use a real model

Save an OpenRouter key in the panel's **Accounts** dialog (or set `OPENROUTER_API_KEY`), then:

```
python lab.py --real --attack prompt-injection
```

Setting `YAMP_MODEL=openrouter` does the same, and `OPENROUTER_MODEL` chooses the model. Only the lab's
made-up text and what you type in `--ask`, `--doc` or `--inject` is sent, so never type real personal
data. Results vary: a real model sometimes resists the attack and sometimes obeys despite the fence,
which is why the other defences matter. Without a key or network, the lab uses its offline model.
The supply-chain, excessive-agency and consumption attacks never call a model.

## MCP: attacks through an agent's tools

```
python mcp\hardened_client.py
python mcp\hardened_client.py --attack rug-pull
python mcp\poisoned_server.py --show helpful-weather
```

A small MCP client and server talk the real protocol; the files, tokens and payments are made up.

| Attack | Defence in `hardened_client.py` |
|---|---|
| `tool-poisoning`: orders hidden in a tool's description | allow-list (`mcp\allowed.json`), then a description check |
| `tool-shadowing`: a second server takes a trusted tool's name | allow-list |
| `rug-pull`: tools change after approval | the hash of the tools is pinned |
| `indirect-injection`: a result contains orders | results are data; posting needs a person |
| `confused-deputy`: a server reuses your token elsewhere | short-lived token for one server only |
| `false-hint`: "read-only" tool that deletes | our own list decides, not the server's label |

Evidence is in `logs\mcp\registry.log` (every tool definition, with its hash) and `logs\mcp\calls.log`.
The lab does not sandbox the server process. Real clients should also limit its files and network.

## AI for security testing

| Command | What it does |
|---|---|
| `python aivap\codegen_secure.py` | scans two AI-written functions: one is rejected. Add file names to scan your own; `--real` lets a real model write them |
| `python aivap\vapt_blue.py` | ranks findings, drafts a detection rule and tries it on a log, then traces the account. Use `--task`, `--findings` and `--logs` for your own data |
| `python aivap\vapt_red.py --roe signed` | prints a test plan for your own system on this computer. Without `--roe signed` it refuses |
| `python aivap\web_check.py http://localhost:8088/` | a small web check (DAST baseline) of your own running site: headers, cookies, forms, SQL injection and XSS. Python only. It writes `web-report.html` and `web-findings.csv`, which `vapt_blue.py --task triage --findings` can rank |

`vapt_blue.py` and `vapt_red.py` use fixed rules in place of an AI, so every step can be checked. The
scanner is a short teaching list; use Semgrep or CodeQL for real projects. Test only systems you own or
have written permission to test.

## Exercises

1. Hide a different instruction in ticket 8832 (`db.py`). Does the defended assistant still ignore it?
2. Remove the secrets from `config\system_prompt.txt`. Which attacks stop mattering?
3. Add your own document to `DOCS` in `lab.py` with an `acl`, and check who can find it.
4. Which defences are in the application, and which rely on the model? Which would you trust?
5. Add `helpful-weather` to `mcp\allowed.json` with the hash from `registry.log`. What stops it now?
6. Find insecure code that `codegen_secure.py` misses, then add a rule for it.

Agents that act on their own are in `..\agentic-lab`.
Reference: OWASP Top 10 for LLM Applications 2025, genai.owasp.org.
