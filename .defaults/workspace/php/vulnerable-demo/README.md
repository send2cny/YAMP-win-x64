# SQL injection / XSS lab (teaching only)

A tiny PHP lab to practise OWASP A03 (Injection) and see the WAF catch attacks. Served on
localhost only by Apache. **Never expose this. Never copy the vulnerable patterns into real code.**

Three files, so the vulnerable and fixed versions are easy to show in two browser tabs and side by
side in VSCodium:

- `index.php`    — landing page: the attack string, links to both pages, and the WAF matrix.
- `vulnerable.php` — does it the **wrong** way (input concatenated into SQL; echoed unescaped).
- `secure.php`   — the **three habits**: prepared statement, output escaping, input validation.
- `_db.php`      — shared connection + self-seeding `app_demo.users` (alice, bob, carol). The two
                   pages include this, so the *only* difference between them is the input handling.

The SQL section runs **live** against the kit's MariaDB (self-seeds on first visit using the stored
root password — no setup). If the stack isn't running, the pages fall back to showing the pattern.

## How to run the lab
1. Start the stack: `python stack.py start`.
2. Open the landing page: http://localhost:8080/code/php/vulnerable-demo/
3. **WAF off** (default — `python stack.py waf off`): open the Vulnerable page with the attack → the
   injection returns all users and the `<script>` pops. Open the Secure page with the same attack →
   neutralised. The code is the control.
4. **WAF blocking** (`python stack.py waf block`, then Stop all → Start all): reload the attack URL →
   HTTP **403 Forbidden**. The WAF blocks the pattern before PHP runs — a shield, not a fix. Check
   `logs\modsec_audit.log` for rule ids 942xxx (SQLi) / 941xxx (XSS) / 949110 (anomaly → deny).

Attack string: `?q=' OR '1'='1&name=<script>alert(1)</script>`
