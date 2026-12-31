# Disable plaintext & unwanted services — checklist

Run as administrator/root. **Verify** after each change; disabling without confirming is not hardening.

## Windows (PowerShell, admin)

```powershell
# --- remove the plaintext services ---
Disable-WindowsOptionalFeature -Online -FeatureName TelnetClient -NoRestart
Get-WindowsOptionalFeature -Online -FeatureName TelnetServer | Disable-WindowsOptionalFeature -Online -NoRestart
Disable-WindowsOptionalFeature -Online -FeatureName IIS-FTPServer -NoRestart   # FTP role, if present

# --- turn off commonly-unneeded / legacy services ---
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart     # SMBv1 is obsolete/dangerous
foreach ($s in 'RemoteRegistry','SNMP','SSDPSRV','upnphost') {
  Set-Service -Name $s -StartupType Disabled -ErrorAction SilentlyContinue
  Stop-Service -Name $s -Force -ErrorAction SilentlyContinue
}

# --- use the modern, encrypted services instead ---
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0   # SSH/SCP/SFTP
Set-Service sshd -StartupType Automatic; Start-Service sshd

# --- VERIFY: what is actually listening? ---
Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess | Sort-Object LocalPort
```
**Check:** no `23` (telnet) or `21` (FTP) listening; only the ports you expect (e.g. 22, 8080). ☐

## Linux (bash, root)

```bash
# --- remove the plaintext services ---
sudo systemctl stop  telnet.socket vsftpd 2>/dev/null
sudo systemctl mask  telnet.socket           # mask = can't be started, even as a dependency
sudo systemctl disable vsftpd 2>/dev/null
sudo apt-get purge -y telnetd vsftpd inetutils-telnetd xinetd 2>/dev/null

# --- disable unused units; list what is enabled and prune ---
systemctl list-unit-files --type=service --state=enabled
sudo systemctl disable --now avahi-daemon cups rpcbind 2>/dev/null   # example: turn off what you don't use

# --- use SSH/SCP/SFTP; apply the hardened config ---
sudo cp sshd_config.hardened /etc/ssh/sshd_config && sudo sshd -t && sudo systemctl restart ssh

# --- close ports at the firewall (default-deny) ---
sudo ufw default deny incoming
sudo ufw allow 22/tcp          # SSH
sudo ufw allow 8080/tcp        # the app
sudo ufw enable

# --- VERIFY: what is listening, and what does a scan see? ---
sudo ss -tlnp
# from another host:  nmap -sT <host>
```
**Check:** `ss` shows no `:23` or `:21`; the external scan shows only 22 and 8080. ☐

## The principle

**Least functionality:** every listening service is attack surface. Keep only what the system's job
needs, encrypt what remains (SSH/SCP/SFTP, not telnet/FTP), and re-scan to prove the surface shrank.
