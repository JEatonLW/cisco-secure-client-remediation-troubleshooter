#!/bin/bash

################################################################################
# Cisco Secure Client Troubleshooting Script
#
# Written by Claude AI at the request of jeaton@liquidweb.com
# Purpose: Analyze Cisco Secure Client remediation notifications and identify
#          specific issues causing quarantine/remediation requirements
#
# Coworkers: This script aggregates logs from multiple sources to identify why
#           Cisco Secure Client is unhappy with your system compliance.
################################################################################

set -o pipefail

# Color output for readability
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

SCRIPT_VERSION="1.0"
OUTPUT_FILE=""
VERBOSE=0

# Parse command line arguments
while [[ $# -gt 0 ]]; do
  case $1 in
    -o|--output)
      OUTPUT_FILE="$2"
      shift 2
      ;;
    -v|--verbose)
      VERBOSE=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [OPTIONS]"
      echo ""
      echo "OPTIONS:"
      echo "  -o, --output FILE    Write output to FILE instead of stdout"
      echo "  -v, --verbose        Include additional diagnostic information"
      echo "  -h, --help           Show this help message"
      exit 0
      ;;
    *)
      echo "Unknown option: $1"
      exit 1
      ;;
  esac
done

# Output function that respects -o flag
output() {
  if [ -n "$OUTPUT_FILE" ]; then
    echo -e "$@" >> "$OUTPUT_FILE"
  else
    echo -e "$@"
  fi
}

# Initialize output file if specified
if [ -n "$OUTPUT_FILE" ]; then
  > "$OUTPUT_FILE"
fi

output "${BLUE}=== Cisco Secure Client Troubleshooting Report ===${NC}"
output "Generated: $(date)"
output "Hostname: $(hostname)"
output "Script Version: $SCRIPT_VERSION"
output ""

# Check if running as root
if [ "$EUID" -ne 0 ]; then
  output "${YELLOW}WARNING: Not running as root. Some checks may be incomplete.${NC}"
  output "Run with 'sudo' for complete diagnostics."
  output ""
fi

################################################################################
# 1. CLAMAV VIRUS DATABASE CHECK
################################################################################
output "${BLUE}--- ClamAV Virus Database Status ---${NC}"

if command -v clamscan &> /dev/null; then
  output "${GREEN}✓ ClamAV is installed${NC}"

  # Check database age
  CLAM_VERSION=$(clamscan --version 2>/dev/null | head -1)
  output "Version: $CLAM_VERSION"

  if [ -d /var/lib/clamav ]; then
    output ""
    output "Database files:"
    for db in /var/lib/clamav/*.cld; do
      if [ -f "$db" ]; then
        MTIME=$(stat -c%y "$db" 2>/dev/null | cut -d' ' -f1-2)
        SIZE=$(du -h "$db" 2>/dev/null | cut -f1)
        output "  $(basename $db): $SIZE (Last updated: $MTIME)"
      fi
    done

    # Calculate age of databases
    OLDEST_DB=$(find /var/lib/clamav -name "*.cld" -printf '%T@\n' | sort -n | head -1)
    if [ -n "$OLDEST_DB" ]; then
      OLDEST_EPOCH=$(printf "%.0f" "$OLDEST_DB")
      CURRENT_EPOCH=$(date +%s)
      DB_AGE_DAYS=$(( (CURRENT_EPOCH - OLDEST_EPOCH) / 86400 ))

      output ""
      if [ "$DB_AGE_DAYS" -gt 7 ]; then
        output "${RED}✗ WARNING: ClamAV database is $DB_AGE_DAYS days old (older than 7 days)${NC}"
        output "  ACTION: Run 'sudo freshclam -v' or restart clamav-freshclam service"
        output "  sudo systemctl restart clamav-freshclam"
      elif [ "$DB_AGE_DAYS" -gt 3 ]; then
        output "${YELLOW}⚠ ClamAV database is $DB_AGE_DAYS days old${NC}"
      else
        output "${GREEN}✓ ClamAV database is current ($DB_AGE_DAYS days old)${NC}"
      fi
    fi
  fi

  # Check freshclam service status
  output ""
  output "Freshclam service status:"
  if systemctl is-active --quiet clamav-freshclam; then
    output "${GREEN}✓ clamav-freshclam service is running${NC}"
  else
    output "${RED}✗ clamav-freshclam service is NOT running${NC}"
    output "  ACTION: sudo systemctl start clamav-freshclam"
  fi

  # Check for log file lock issues
  if [ -f /var/log/clamav/freshclam.log ]; then
    RECENT_LOCK_ERRORS=$(tail -100 /var/log/clamav/freshclam.log 2>/dev/null | grep -i "lock" | head -5)
    if [ -n "$RECENT_LOCK_ERRORS" ]; then
      output ""
      output "${RED}✗ Recent lock errors in freshclam.log:${NC}"
      output "$RECENT_LOCK_ERRORS"
      output "  ACTION: sudo systemctl restart clamav-freshclam"
    fi
  fi
else
  output "${RED}✗ ClamAV is NOT installed${NC}"
  output "  ACTION: sudo apt install clamav clamav-daemon"
fi

################################################################################
# 2. CISCO SECURE CLIENT LOGS
################################################################################
output ""
output "${BLUE}--- Cisco Secure Client Logs ---${NC}"

CISCO_LOG_PATHS=(
  "/opt/cisco/secure_client/secureio/etc/opt/cisco/secureio/logs"
  "/opt/cisco/secure_client/logs"
  "/var/log/cisco"
  "/opt/cisco/secure_client/lib/logs"
)

CISCO_LOGS_FOUND=0
for LOG_PATH in "${CISCO_LOG_PATHS[@]}"; do
  if [ -d "$LOG_PATH" ]; then
    output "Found logs in: $LOG_PATH"
    CISCO_LOGS_FOUND=1

    # Look for recent errors/warnings
    if [ "$VERBOSE" -eq 1 ]; then
      output ""
      output "Recent log entries (last 50 lines):"
      find "$LOG_PATH" -type f -name "*.log" -exec tail -50 {} \; 2>/dev/null | tail -50
    fi

    # Check for specific error patterns
    output ""
    output "Checking for common error patterns..."

    # Quarantine-related messages
    QUARANTINE_MSGS=$(find "$LOG_PATH" -type f -name "*.log" -exec grep -h -i "quarantine\|remediat\|complian\|failing" {} \; 2>/dev/null | head -10)
    if [ -n "$QUARANTINE_MSGS" ]; then
      output "${RED}✗ Found quarantine/remediation messages:${NC}"
      echo "$QUARANTINE_MSGS" | while read line; do
        output "  $line"
      done
    fi

    # Compliance check failures
    COMPLIANCE_FAILS=$(find "$LOG_PATH" -type f -name "*.log" -exec grep -h -i "compliance.*fail\|check.*fail\|policy.*fail" {} \; 2>/dev/null | head -10)
    if [ -n "$COMPLIANCE_FAILS" ]; then
      output "${RED}✗ Found compliance check failures:${NC}"
      echo "$COMPLIANCE_FAILS" | while read line; do
        output "  $line"
      done
    fi
  fi
done

if [ "$CISCO_LOGS_FOUND" -eq 0 ]; then
  output "${YELLOW}⚠ No Cisco Secure Client logs found in standard locations${NC}"
fi

################################################################################
# 3. SYSTEMD JOURNAL ANALYSIS
################################################################################
output ""
output "${BLUE}--- Systemd Journal Entries (Last 24 hours) ---${NC}"

# Look for Cisco-related errors
CISCO_JOURNAL=$(journalctl --no-pager -u ciscod 2>/dev/null || journalctl --no-pager | grep -i cisco | tail -20)
if [ -n "$CISCO_JOURNAL" ]; then
  output "Cisco daemon entries:"
  output "$CISCO_JOURNAL"
else
  output "No recent Cisco daemon entries found"
fi

# Look for compliance/quarantine-related messages
QUARANTINE_JOURNAL=$(journalctl --no-pager -S "24 hours ago" 2>/dev/null | grep -i "quarantine\|remediat\|complian" | head -15)
if [ -n "$QUARANTINE_JOURNAL" ]; then
  output ""
  output "${RED}✗ Quarantine/remediation messages in journal:${NC}"
  output "$QUARANTINE_JOURNAL"
fi

# Check DBus errors (common with Wayland lock screen issues)
DBUS_ERRORS=$(journalctl --no-pager -S "24 hours ago" 2>/dev/null | grep -i "dbus.*fail\|dbus.*error" | head -10)
if [ -n "$DBUS_ERRORS" ]; then
  output ""
  output "${YELLOW}⚠ DBus errors found:${NC}"
  output "$DBUS_ERRORS"
fi

################################################################################
# 4. SYSTEM COMPLIANCE CHECKS
################################################################################
output ""
output "${BLUE}--- System Compliance Checks ---${NC}"

# Check firewall status
output ""
output "Firewall status:"
if command -v ufw &> /dev/null; then
  UFW_STATUS=$(ufw status 2>/dev/null)
  if echo "$UFW_STATUS" | grep -q "active"; then
    output "${GREEN}✓ UFW firewall is enabled${NC}"
  else
    output "${YELLOW}⚠ UFW firewall is disabled${NC}"
  fi
else
  output "UFW not installed"
fi

# Check if SELinux is in use (less common on Debian/Ubuntu)
if command -v getenforce &> /dev/null; then
  SELINUX_STATUS=$(getenforce)
  output "SELinux status: $SELINUX_STATUS"
fi

# Check AppArmor
if systemctl is-active --quiet apparmor; then
  output "${GREEN}✓ AppArmor is enabled${NC}"
  APPARMOR_ISSUES=$(apparmor_status 2>/dev/null | grep -i "disabl\|complain" | head -5)
  if [ -n "$APPARMOR_ISSUES" ]; then
    output "AppArmor issues:"
    output "$APPARMOR_ISSUES"
  fi
else
  output "AppArmor is not running"
fi

################################################################################
# 5. NETWORK CONNECTIVITY
################################################################################
output ""
output "${BLUE}--- Network Connectivity ---${NC}"

# Check DNS resolution
if getent hosts google.com &>/dev/null; then
  output "${GREEN}✓ DNS resolution is working${NC}"
else
  output "${RED}✗ DNS resolution failing${NC}"
  output "  ACTION: Check /etc/resolv.conf and network settings"
fi

# Check connectivity to Cisco servers (if resolvable)
if command -v timeout &> /dev/null; then
  if timeout 2 ping -c 1 8.8.8.8 &>/dev/null; then
    output "${GREEN}✓ General internet connectivity is working${NC}"
  else
    output "${YELLOW}⚠ No internet connectivity (ping to 8.8.8.8 failed)${NC}"
  fi
fi

################################################################################
# 6. SYSTEM CONFIGURATION
################################################################################
output ""
output "${BLUE}--- System Configuration ---${NC}"

# Check kernel version
KERNEL=$(uname -r)
output "Kernel: $KERNEL"

# Check if running on NVIDIA GPU (from memory context)
if lspci 2>/dev/null | grep -i nvidia &>/dev/null; then
  output "GPU: NVIDIA detected"
  NVIDIA_DRIVER=$(nvidia-smi --query-gpu=driver_version --format=csv,noheader 2>/dev/null)
  if [ -n "$NVIDIA_DRIVER" ]; then
    output "NVIDIA Driver: $NVIDIA_DRIVER"
  fi

  # Check for Wayland + NVIDIA issues
  if echo "$XDG_SESSION_TYPE" | grep -q "wayland"; then
    output "${YELLOW}⚠ Running on Wayland with NVIDIA GPU${NC}"
    output "  Note: This combination may cause display power management issues with Cisco"
    output "  But should not affect compliance checks"
  fi
fi

# Check display server
output "Display server: ${XDG_SESSION_TYPE:-unknown}"

################################################################################
# 7. SUMMARY AND RECOMMENDATIONS
################################################################################
output ""
output "${BLUE}=== TROUBLESHOOTING RECOMMENDATIONS ===${NC}"

# Generate recommendations based on findings
RECOMMENDATIONS_MADE=0

if [ "$DB_AGE_DAYS" -gt 7 ] 2>/dev/null; then
  output ""
  output "1. ${RED}UPDATE CLAMAV DATABASE${NC}"
  output "   sudo freshclam -v"
  output "   sudo systemctl restart clamav-freshclam"
  RECOMMENDATIONS_MADE=1
fi

if systemctl is-active --quiet clamav-freshclam; then
  : # Service is running, good
else
  output ""
  output "$((RECOMMENDATIONS_MADE + 1)). ${RED}START FRESHCLAM SERVICE${NC}"
  output "   sudo systemctl start clamav-freshclam"
  output "   sudo systemctl enable clamav-freshclam"
  RECOMMENDATIONS_MADE=$((RECOMMENDATIONS_MADE + 1))
fi

output ""
output "$((RECOMMENDATIONS_MADE + 1)). ${BLUE}VERIFY CISCO COMPLIANCE CHECK${NC}"
output "   - Check Cisco Secure Client settings in your system"
output "   - Verify endpoint security software is up to date"
output "   - Restart Cisco Secure Client:"
output "     sudo systemctl restart cisco-secure-client"
RECOMMENDATIONS_MADE=$((RECOMMENDATIONS_MADE + 1))

output ""
output "$((RECOMMENDATIONS_MADE + 1)). ${BLUE}CHECK PROXY/FIREWALL${NC}"
output "   - If behind corporate proxy, verify Cisco client proxy settings"
output "   - Check if firewall is blocking Cisco services"
output "   - Verify DNS and routing to Cisco endpoints"
RECOMMENDATIONS_MADE=$((RECOMMENDATIONS_MADE + 1))

output ""
output "$((RECOMMENDATIONS_MADE + 1)). ${BLUE}REVIEW DETAILED LOGS${NC}"
output "   - Re-run this script with -v flag for verbose output"
output "   - Check journalctl: journalctl -u ciscod -n 100"
output "   - Check Cisco logs directly for specific error codes"

################################################################################
# 8. GENERATE SHARING INFO
################################################################################
output ""
output "${BLUE}=== SHARING THIS REPORT ===${NC}"
if [ -n "$OUTPUT_FILE" ]; then
  output "Report saved to: $OUTPUT_FILE"
  output "You can share this file with colleagues or Cisco support."
else
  output "To save this report for sharing:"
  output "  sudo $0 -o cisco-troubleshoot-report.txt"
  output "  Then share cisco-troubleshoot-report.txt with your team"
fi

output ""
output "End of report"
