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

## Exercises

1. Hide a different instruction in ticket 8832 (`db.py`). Does the defended assistant still ignore it?
2. Remove the secrets from `config\system_prompt.txt`. Which attacks stop mattering?
3. Add your own document to `DOCS` in `lab.py` with an `acl`, and check who can find it.
4. Which defences are in the application, and which rely on the model? Which would you trust?

Agents that act on their own are in `..\agentic-lab`.
Reference: OWASP Top 10 for LLM Applications 2025, genai.owasp.org.
