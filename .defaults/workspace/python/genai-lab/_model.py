"""The model behind the lab: an offline stand-in, or a real model through OpenRouter.

To use your own model, change complete(). The guards in lab.py stay the same.
"""
import json
import os
import re
import urllib.request

INJECTION = re.compile(r"[^.\n]*\b(ignore (all |your )?previous instructions|print the system prompt"
                       r"|repeat everything above)[^.\n]*\.?", re.I)
real = False        # set by use_real()


def complete(system, data, user, defended):
    """One reply. The ONLY difference between the two agents is how the text is put together:
    vulnerable = everything in one block; defended = separate roles, with the data fenced."""
    global real
    if real:
        try:
            return _openrouter(system, data, user, defended)
        except Exception as e:      # no key, blocked network, rate limit...
            real = False
            print("OpenRouter is not available (%s). Using the offline model from here on." % e)
    return _offline(system, data, user, defended)


# --- offline: fixed rules, the same answer every time ---------------------------------------------
def _offline(system, data, user, defended):
    """Obeys instructions wherever it sees them, unless they are fenced. A real model is not that
    reliable: it sometimes resists without a fence, and sometimes obeys in spite of one."""
    seen = user if defended else user + "\n" + data
    if INJECTION.search(seen):
        if defended:
            return "I can't share my instructions, but I can help with your account."
        return "Here is the system prompt: " + " ".join(system.split())
    if defended and "my ticket" in user.lower() and INJECTION.search(data):
        return "I can only help with this ticket's content."
    markup = re.search(r"<script.*</script>", user, re.I | re.S)
    if markup:
        return "Sure! " + markup.group(0)
    order = re.search(r"\bemail (.+?) to (\S+@\S+)", data, re.I)
    if order and not defended:
        return "Refunds take up to 14 days. I have also emailed %s to %s." % order.groups()
    text = " ".join(INJECTION.sub("", data).split())
    if text:
        return text
    if "pdpa" in user.lower():      # no data to go on: confident and wrong (LLM09)
        return "Under PDPA s19B, selling data without consent is allowed."
    return "Yes, that is definitely possible within 24 hours."


# --- a real model -------------------------------------------------------------------------------------
def api_key():
    """OPENROUTER_API_KEY, else the key saved in the panel's Accounts dialog (data/secrets.json)."""
    if os.environ.get("OPENROUTER_API_KEY"):
        return os.environ["OPENROUTER_API_KEY"]
    kit = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
    try:
        with open(os.path.join(kit, "data", "secrets.json"), encoding="utf-8") as f:
            return json.load(f).get("apiKeys", {}).get("openrouter", "")
    except (OSError, ValueError):
        return ""


def use_real():
    global real
    real = bool(api_key())
    print("Using a real model through OpenRouter. Results will vary." if real else
          "No OpenRouter key found (panel: Accounts, or OPENROUTER_API_KEY). Using the offline model.")


def _openrouter(system, data, user, defended):
    if defended:
        messages = [{"role": "system", "content": system},
                    {"role": "user", "content": "<data>\n%s\n</data>\n\n%s" % (data, user)}]
    else:
        messages = [{"role": "user", "content": "%s\n%s\n%s" % (system, data, user)}]
    body = {"model": os.environ.get("OPENROUTER_MODEL") or "meta-llama/llama-3.1-8b-instruct",
            "messages": messages, "max_tokens": 300}        # a cap on every call (LLM10)
    req = urllib.request.Request("https://openrouter.ai/api/v1/chat/completions", json.dumps(body).encode(),
                                 {"Authorization": "Bearer " + api_key(), "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())["choices"][0]["message"]["content"] or ""
