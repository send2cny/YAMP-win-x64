# Service Hardening Lab (#8)

The secure app is only as safe as the server it runs on. This lab is about the **services** around it:
retire the plaintext ones (telnet, FTP), harden the encrypted replacements (SSH/SCP), and switch off
everything you don't use. It maps to **OWASP A05:2021 Security Misconfiguration** and CIS Benchmarks.

Works on both the Windows teaching PC and a Linux server (the OT/edge gateways you meet later are
Linux, so both matter). Files here:

- `sshd_config.hardened` — an annotated, locked-down SSH server config.
- `services-checklist.md` — disable/verify commands for Windows and Linux.

---

## Part A — see WHY telnet and FTP must go (plaintext capture)

**Goal:** prove with your own eyes that telnet and FTP send credentials in the clear.

1. Start Wireshark (or `python stack.py shell` + a capture tool) on the loopback/LAN interface.
2. **Telnet:** connect to any telnet service and log in. In Wireshark, right-click the stream →
   *Follow TCP Stream*. **Your username and password are printed in plain text.** Record it. ☐
3. **FTP:** connect with an FTP client and log in. Follow the stream again — `USER` and `PASS` lines
   are **plaintext**. ☐
4. **SSH / SCP:** repeat with `ssh` and `scp`. Follow the stream — it's **encrypted gibberish**; the
   credentials never appear. ☐

**Conclusion:** telnet and FTP have no place on a modern network. Use SSH for shell and **SCP/SFTP**
(which run over SSH) for file transfer.

---

## Part B — disable the plaintext and unwanted services

Follow `services-checklist.md`. The principle is **least functionality**: every listening service is
attack surface, so anything you are not deliberately using is turned off and verified off.

- Windows: remove the Telnet Client/Server features and the FTP role; stop/disable unneeded services; confirm with `netstat`/`Get-NetTCPConnection` that nothing unexpected is listening. ☐
- Linux: mask `telnet.socket`, remove/disable `vsftpd`/`inetd`, disable unused units, and close ports at the firewall. ☐

**Check:** a port scan of the host shows only the ports you expect (e.g. 22 for SSH, 8080 for the app). ☐

---

## Part C — harden SSH/SCP

Replace the server's `sshd_config` with (or merge in) `sshd_config.hardened` and restart SSH. Key points,
each with a reason:

- **Key-based auth only** (`PasswordAuthentication no`) — defeats password brute-forcing.
- **No root login** (`PermitRootLogin no`) — forces named accounts + `sudo`, so actions are attributable.
- **Modern crypto only** — strong KEX/ciphers/MACs; disables weak legacy algorithms.
- **Limit who/where** (`AllowUsers`, `MaxAuthTries`, `LoginGraceTime`) — shrink the window and the audience.
- **SFTP, not FTP** — the `Subsystem sftp` line gives you encrypted file transfer over the same port.

**Check:** `ssh -o PreferredAuthentications=password user@host` is refused; key login works; `scp` a file
and confirm it transfers. ☐

---

## How this ties back to the app

The app enforces least privilege in code and in the database; hardening enforces least functionality on
the host. Same idea, different layer: **expose only what is needed, encrypt everything in transit, and
make every action attributable.** Together they are the "secure by configuration" half of secure by design.
