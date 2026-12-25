#!/usr/bin/env bash
# =============================================================================
# NetWatch IDS - attack runner for the KALI VM (VirtualBox lab ONLY)
#
# Runs one test-case attack exactly as written in docs/TEST_CASES.md.
#   sudo ./kali_attacks.sh TC-02        (one case)
#   sudo ./kali_attacks.sh list         (show all cases)
#
# Safety: refuses to run unless this machine has the lab address 192.168.56.20
# on the lab adapter AND cannot reach the internet (NAT adapter disconnected).
# =============================================================================
set -u
IFACE=${IFACE:-eth1}              # Kali's lab adapter (check with: ip -br addr)
KALI=192.168.56.20
VICTIM=192.168.56.30
GATEWAY=192.168.56.1

usage() {
    cat <<EOF
Cases:
  TC-02   nmap SYN scan            TC-02A  nmap TCP connect scan
  TC-02B  nmap FIN scan            TC-02C  nmap NULL scan
  TC-02D  nmap Xmas scan           TC-03   nmap UDP scan (stopped after 90 s)
  TC-04   arpspoof: pretend to be the router (15 s)
  TC-05   arpspoof: pretend to be the victim (15 s)
  ST-02   arpspoof: pretend to be the router for 150 s (expect 3 alerts)
  ST-04   arpspoof for 40 s - start the IDS on the IDS VM WHILE this runs
Environment: IFACE=$IFACE (lab adapter)
EOF
}

[ "${1:-list}" = "list" ] && { usage; exit 0; }
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo: sudo $0 $1"; exit 1; }

# ---------------------------------------------------------------- safety checks
if ! ip -4 addr show "$IFACE" 2>/dev/null | grep -q "inet $KALI/"; then
    echo "STOP: $IFACE does not have the lab address $KALI. Check 'ip -br addr' and set IFACE=..."
    exit 1
fi
if ping -c 1 -W 2 8.8.8.8 > /dev/null 2>&1; then
    echo "STOP: this machine can reach the internet. Disconnect the NAT adapter"
    echo "(VirtualBox: Devices > Network > untick Network Adapter 1) and run again."
    exit 1
fi
if ! ping -c 1 -W 2 "$VICTIM" > /dev/null 2>&1; then
    echo "STOP: the victim $VICTIM does not answer ping. Check the lab network (LV-03)."
    exit 1
fi

echo "Case $1 - attack starts at $(date '+%Y-%m-%d %H:%M:%S.%3N') (write this down for ST-01)"
case "$1" in
    TC-02)  nmap -v -n -sS "$VICTIM" ;;
    TC-02A) nmap -v -n -sT "$VICTIM" ;;
    TC-02B) nmap -v -n -sF "$VICTIM" ;;
    TC-02C) nmap -v -n -sN "$VICTIM" ;;
    TC-02D) nmap -v -n -sX "$VICTIM" ;;
    TC-03)  timeout -s INT 90 nmap -v -n -sU "$VICTIM" ;;
    TC-04)  timeout -s INT 15 arpspoof -i "$IFACE" -t "$VICTIM" "$GATEWAY" ;;
    TC-05)  timeout -s INT 15 arpspoof -i "$IFACE" -t "$GATEWAY" "$VICTIM" ;;
    ST-02)  timeout -s INT 150 arpspoof -i "$IFACE" -t "$VICTIM" "$GATEWAY" ;;
    ST-04)  echo "Now start NetWatch IDS on the IDS VM (you have 40 s)..."
            timeout -s INT 40 arpspoof -i "$IFACE" -t "$VICTIM" "$GATEWAY" ;;
    *)      echo "Unknown case '$1'"; usage; exit 1 ;;
esac
echo "Case $1 - attack finished at $(date '+%H:%M:%S.%3N')"
