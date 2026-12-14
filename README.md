# Cisco Secure Client Remediation Troubleshooter

A diagnostic bash script to identify specific reasons why Cisco Secure Client is quarantining or requesting remediation of your system.

## Problem

Cisco Secure Client often displays remediation notifications without providing specific details about what compliance check failed. This makes troubleshooting difficult.

## Solution

This script aggregates logs from multiple sources to pinpoint the exact issues:

- **ClamAV virus database age** (most common culprit)
- **Cisco Secure Client logs** (quarantine/remediation messages)
- **Systemd journal** (Cisco daemon errors)
- **System compliance settings** (firewall, AppArmor, SELinux)
- **Network connectivity** (DNS, internet access)
- **System configuration** (kernel, GPU, display server)

## Usage

### Basic report
```bash
sudo ./cisco-secure-client-troubleshoot.sh
```

### Save report to file (for sharing)
```bash
sudo ./cisco-secure-client-troubleshoot.sh -o cisco-report.txt
```

### Verbose output with full log details
```bash
sudo ./cisco-secure-client-troubleshoot.sh -v
```

### Help
```bash
./cisco-secure-client-troubleshoot.sh -h
```

## Common Issues Found

### 1. Stale ClamAV Database
Most common cause of Cisco remediation requests. The virus database older than 7 days triggers compliance failure.

**Fix:**
```bash
sudo freshclam -v
sudo systemctl restart clamav-freshclam
```

### 2. Freshclam Service Not Running
ClamAV's freshclam service must run continuously to keep databases current.

**Fix:**
```bash
sudo systemctl start clamav-freshclam
sudo systemctl enable clamav-freshclam
```

### 3. Log File Lock Contention
Stale locks on `/var/log/clamav/freshclam.log` prevent service restart.

**Fix:**
```bash
sudo systemctl restart clamav-freshclam
```

### 4. Network/DNS Issues
If Cisco can't reach its compliance servers or verify security updates.

**Fix:**
- Check `/etc/resolv.conf`
- Verify firewall rules
- Check proxy settings in Cisco client

## Output

The script provides color-coded output:
- 🟢 **Green** (✓) = OK
- 🟡 **Yellow** (⚠) = Warning
- 🔴 **Red** (✗) = Critical issue requiring action

Actionable recommendations are provided for each issue found.

## For Shared Environments

You can share this script with colleagues:
1. Run: `sudo ./cisco-secure-client-troubleshoot.sh -o report.txt`
2. Share the `report.txt` file with your IT team
3. They'll see exactly what needs to be fixed

## Requirements

- Bash 4.0+
- Linux system (Debian/Ubuntu)
- `sudo` access
- Standard utilities: grep, find, stat, du, etc.

## Notes

- Written by Claude AI at the request of jeaton@liquidweb.com
- This script is non-destructive and read-only
- Some checks require root/sudo privileges for complete diagnostics
- Best run when Cisco shows remediation notification for immediate context
