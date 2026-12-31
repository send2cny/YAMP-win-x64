# Business Continuity & Disaster Recovery — at the code level

BCP/DR is mostly process, but several pieces are **code you can run and test**. This is the code-level
half, built on `src/Backup.php` and `cli.php`, plus the runbook to exercise it. *Drivers: SOC 2
Availability; MAS Business Continuity Management; NIST CSF RECOVER; IEC 62443 availability.*

## Targets to agree first
- **RPO** (how much data you can afford to lose) → sets backup **frequency**. Example: RPO 1 h → hourly backups.
- **RTO** (how fast you must be back) → sets restore rehearsal + standby readiness. Example: RTO 4 h.

Write your chosen RPO/RTO at the top of your runbook; everything below serves them.

## 1. Backups (code)
- `php cli.php backup` dumps `app_demo` and **encrypts** it (AES-256-GCM) before it touches disk, so a
  stolen backup is not a second copy of your PII. Output: `data/secure-app-backups/*.sql.enc` (0600).
- Each backup is **authenticated**: `php cli.php restore <file>` refuses a corrupted or tampered file
  (the GCM tag fails) — verified integrity, not just a copy.
- `php cli.php backups` lists what you have.

**Schedule it** (so backups aren't a human habit). As a YAMP scheduled task, e.g. hourly:
```
python stack.py shell
# run on a schedule:
php workspace\php\secure-app\cli.php backup
```
Keep the backup **key** (`data/secure-app-keys/app-aes.key`) somewhere separate from the backups — a
backup you can't decrypt is not a backup, and a key stored beside the backup defeats the encryption.

## 2. Offsite / 3-2-1
Follow **3-2-1**: 3 copies, on 2 media, 1 offsite. Copy `*.sql.enc` off the host (they're already
encrypted, so transit/storage is safe). Never copy the key to the same place.

## 3. Restore drill (the part everyone skips)
A backup is only real if a restore has been rehearsed. Quarterly, on a scratch database:
1. `php cli.php backups` → pick the latest.
2. `php cli.php restore <file>`.
3. Confirm row counts and a known record; run `php cli.php assess` to confirm the controls survived.
4. Record how long it took — that's your real RTO. Fix the gap if it exceeds target.
5. Prove the negative: flip a byte in a copy and confirm `restore` **refuses** it (tamper-evidence).

## 4. Health check (code)
The front controller already fails safe: if MariaDB is unreachable it returns **HTTP 503** with a short
message instead of a stack trace. Point your uptime monitor at the app; a 503 is your "DB down" signal
and the trigger to start this runbook.

## 5. Incident runbook (continuity)
1. **Detect** — monitor alert / 503 / failed backup.
2. **Contain** — take the app to maintenance; stop further writes if data integrity is in doubt.
3. **Assess** — what's lost vs. last good backup (your RPO window).
4. **Recover** — restore the latest verified backup to a known-good DB; `assess`; bring the app back.
5. **Notify** — if personal data was exposed, start the **PDPA breach-notification** clock (PDPC within
   3 calendar days for a notifiable breach) and any Cybersecurity Act / MAS reporting.
6. **Review** — post-incident: what failed, what to change; update this runbook.

## 6. Beyond code (note for completeness)
Full DR also needs infrastructure this app can't provide by itself: database **replication / standby**,
redundant hosts, and periodic **failover** tests. The code above gives you recoverable, verifiable,
encrypted state and a rehearsed procedure — the foundation those build on.
