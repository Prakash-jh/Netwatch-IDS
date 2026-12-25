#!/usr/bin/env bash
# =============================================================================
# NetWatch IDS - sandbox lab (developer verification tool)
#
# Builds 3 isolated "computers" (Linux network namespaces) on one virtual
# switch (Linux bridge) INSIDE a container that has NO network connection:
#
#     ids    192.168.56.1   08:00:27:00:00:01   runs NetWatch IDS (lab gateway)
#     kali   192.168.56.20  08:00:27:3a:9c:11   runs nmap / arpspoof (attacker)
#     victim 192.168.56.30  08:00:27:00:00:30   web servers (target)
#
# Then runs the synopsis test cases with REAL tools and REAL packets and saves
# evidence (pcaps, logs, databases, dashboard HTML) to /results.
#
# This is NOT the VirtualBox lab required by the synopsis (section 10). It is
# used so the code can be verified with real traffic before the lab exists.
# =============================================================================
set -uo pipefail
set -m   # job control: background programs receive Ctrl+C (SIGINT) normally

SRC=/src; WORK=/work; OUT=/results; RUN=/tmp/run
PY=/opt/venv/bin/python
IDS_IP=192.168.56.1;   IDS_MAC=08:00:27:00:00:01
KALI_IP=192.168.56.20; KALI_MAC=08:00:27:3a:9c:11
VIC_IP=192.168.56.30;  VIC_MAC=08:00:27:00:00:30
TC06_MINUTES=${TC06_MINUTES:-30}
ONLY=${ONLY:-}

log() { echo "[$(date +%H:%M:%S)] $*"; }
want() { [ -z "$ONLY" ] || [[ " $ONLY " == *" $1 "* ]]; }

mkdir -p "$OUT" && rm -rf "${OUT:?}"/*
mkdir -p "$OUT"/{pcaps,logs,db,html} "$RUN" "$WORK"

# ---------------------------------------------------------------- project copy
tar -C "$SRC" --exclude=./venv --exclude=./study --exclude=./data --exclude=./logs \
    --exclude=./docs --exclude=./dev_tools --exclude=__pycache__ -cf - . | tar -C "$WORK" -xf -
mkdir -p "$WORK/data" "$WORK/logs"
ln -s /opt/venv "$WORK/venv"
cp "$WORK/config.py" "$WORK/config.base.py"
IDS_FILTER=$(cd "$WORK" && $PY -c 'import config; print(config.CAPTURE_FILTER)')
export REFRESH=$(cd "$WORK" && $PY -c 'import config; print(config.DASHBOARD_REFRESH_SECONDS)')

set_config() {   # $1 = extra python lines appended to the shipped config.py
    cp "$WORK/config.base.py" "$WORK/config.py"
    printf '\n# --- sandbox lab overrides ---\nINTERFACE = "eth0"\n%s\n' "${1:-}" >> "$WORK/config.py"
}

# ------------------------------------------------------------------ network
make_host() {   # name ip mac
    ip netns add "$1"
    ip link add "v-$1" type veth peer name eth0 netns "$1"
    ip link set "v-$1" master br0 up
    ip -n "$1" link set lo up
    ip -n "$1" link set eth0 address "$3"
    ip -n "$1" addr add "$2/24" dev eth0
    ip -n "$1" link set eth0 up
}
switch_mode() { ip link set br0 type bridge ageing_time 30000; bridge fdb flush dev br0 2>/dev/null || true; }
hub_mode()    { ip link set br0 type bridge ageing_time 0; }   # deliver every frame to every port
flush_arp()   { for n in ids kali victim; do ip -n $n neigh flush all 2>/dev/null; done; }

log "Creating isolated lab network"
ip link add br0 type bridge && ip link set br0 up
make_host ids    $IDS_IP  $IDS_MAC
make_host kali   $KALI_IP $KALI_MAC
make_host victim $VIC_IP  $VIC_MAC
ip -n victim route add default via $IDS_IP
ip -n kali route add default via $IDS_IP
{ echo "== container interfaces (no internet adapter) =="; ip -br link; echo "routes:"; ip route; \
  for n in ids kali victim; do echo "== $n =="; ip -n $n -br link; ip -n $n -br addr; done; \
  echo "== internet test from kali (must fail) =="; ip netns exec kali ping -c1 -W2 8.8.8.8; echo "exit=$?"; } \
  > "$OUT/logs/LV-01-02_network.txt" 2>&1

# ----------------------------------------------------------------- services
mkdir -p /srv/ids /srv/victim /srv/kali
echo "<html><body><h1>Lab intranet</h1><a href=page2.html>next</a></body></html>" > /srv/ids/index.html
for f in page2 page3 news; do echo "<html><body>$f</body></html>" > /srv/ids/$f.html; done
head -c 300K /dev/urandom > /srv/ids/photo.jpg
head -c 2M /dev/urandom > /srv/ids/report.pdf
head -c 5M /dev/urandom > /srv/ids/project.zip
echo "<html><body>Victim web server</body></html>" > /srv/victim/index.html
head -c 1M /dev/urandom > /srv/kali/notes.bin
ip netns exec ids    python3 -m http.server 8000 --directory /srv/ids    >/dev/null 2>&1 &
ip netns exec victim python3 -m http.server 80   --directory /srv/victim >/dev/null 2>&1 &
ip netns exec victim python3 -m http.server 8080 --directory /srv/victim >/dev/null 2>&1 &
ip netns exec victim sh -c 'while true; do nc -l 9000 > /dev/null; done' >/dev/null 2>&1 &
sleep 1

# ------------------------------------------------------------- IDS control
start_ids() {   # name [database path]
    CASE=$1
    DB=${2:-$RUN/$CASE.db}
    rm -f "$WORK"/logs/netwatch.log* "$DB"*
    # -s 128: save only the first 128 bytes (headers) of each packet - no message contents
    ip netns exec ids tcpdump -i eth0 -n -U -Z root -s 128 -w "$RUN/$CASE.pcap" 'arp or ip' \
        2> "$OUT/logs/$CASE.tcpdump.txt" &
    TCPDUMP_PID=$!
    (cd "$WORK" && exec ip netns exec ids $PY app.py --db "$DB") \
        > "$OUT/logs/$CASE.console.txt" 2>&1 &
    IDS_PID=$!
    for _ in $(seq 1 40); do
        ip netns exec ids curl -s -o /dev/null http://127.0.0.1:5000/api/stats && break
        sleep 0.25
    done
    sleep 0.5
}

warmup() {   # normal pings so every machine is seen (TC-01 behaviour)
    ip netns exec ids  ping -c1 -W1 $KALI_IP >/dev/null
    ip netns exec ids  ping -c1 -W1 $VIC_IP  >/dev/null
    ip netns exec kali ping -c1 -W1 $VIC_IP  >/dev/null
    sleep 1
}

attack_start() { date +%s.%N > "$OUT/logs/$CASE.attack_start"; }

stop_ids() {
    sleep 2
    ip netns exec ids curl -s http://127.0.0.1:5000/api/stats > "$OUT/logs/$CASE.stats.json"
    ip netns exec ids curl -s http://127.0.0.1:5000/ > "$OUT/html/$CASE.html"
    kill -INT $IDS_PID 2>/dev/null; wait $IDS_PID 2>/dev/null
    kill -INT $TCPDUMP_PID 2>/dev/null; wait $TCPDUMP_PID 2>/dev/null
    cp "${DB}" "$OUT/db/$CASE.db"
    cp "$RUN/$CASE.pcap" "$OUT/pcaps/"
    # how many captured packets match NetWatch IDS's own capture filter
    tcpdump -r "$RUN/$CASE.pcap" -n "$IDS_FILTER" 2>/dev/null | wc -l > "$OUT/logs/$CASE.relevant_count"
    cp "$WORK/logs/netwatch.log" "$OUT/logs/$CASE.netwatch.log" 2>/dev/null
    log "  $CASE done: $(cat "$OUT/logs/$CASE.stats.json" | head -c 300)"
}

run_arpspoof() {   # seconds target host
    ip netns exec kali timeout -s INT "$1" arpspoof -i eth0 -t "$2" "$3" > "$OUT/logs/$CASE.arpspoof.txt" 2>&1
}

# ============================================================== LAB CHECKS
if want LV; then
    log "LV-04 (switch / learning bridge): can the IDS see Kali -> Victim pings?"
    switch_mode; flush_arp
    ip netns exec ids timeout 6 tcpdump -i eth0 -n -e -l icmp > "$OUT/logs/LV-04_switch_icmp.txt" 2>&1 &
    sleep 1; ip netns exec kali ping -c 3 -i 0.5 $VIC_IP > /dev/null; wait $!
    log "LV-05 (hub / every frame to every port, like VirtualBox 'Allow All')"
    hub_mode; flush_arp
    ip netns exec ids timeout 6 tcpdump -i eth0 -n -e -l icmp > "$OUT/logs/LV-05_hub_icmp.txt" 2>&1 &
    sleep 1; ip netns exec kali ping -c 3 -i 0.5 $VIC_IP > /dev/null; wait $!
    log "LV-07: unicast ARP reply visibility"
    flush_arp
    ip netns exec ids timeout 6 tcpdump -i eth0 -n -e -l arp > "$OUT/logs/LV-07_arp.txt" 2>&1 &
    sleep 1; ip netns exec kali arping -c 3 -I eth0 $VIC_IP > /dev/null 2>&1; wait $!
fi
hub_mode   # all test cases run with the IDS able to see all traffic

# ============================================================== TEST CASES
set_config ""

if want TC-01; then
    log "TC-01: start IDS, normal pings, devices listed"
    start_ids TC-01; warmup; sleep 3; stop_ids
fi

scan_case() {   # case nmap-options
    log "$1: nmap $2"
    start_ids "$1"; warmup; attack_start
    ip netns exec kali nmap -v -n $2 $VIC_IP > "$OUT/logs/$1.nmap.txt" 2>&1
    stop_ids
}
want TC-02  && scan_case TC-02  "-sS"
want TC-02A && scan_case TC-02A "-sT"
want TC-02B && scan_case TC-02B "-sF"
want TC-02C && scan_case TC-02C "-sN"
want TC-02D && scan_case TC-02D "-sX"

if want TC-03; then
    log "TC-03: nmap -sU (default settings, stopped after 90 s)"
    start_ids TC-03; warmup; attack_start
    ip netns exec kali timeout -s INT 90 nmap -v -n -sU $VIC_IP > "$OUT/logs/TC-03.nmap.txt" 2>&1
    stop_ids
fi

if want TC-04; then
    log "TC-04: arpspoof pretends to be the router (gateway)"
    start_ids TC-04; warmup; attack_start; run_arpspoof 15 $VIC_IP $IDS_IP; stop_ids
fi

if want TC-05; then
    log "TC-05: arpspoof pretends to be the victim"
    start_ids TC-05; warmup; attack_start; run_arpspoof 15 $IDS_IP $VIC_IP; stop_ids
fi

if want ST-02; then
    log "ST-02: continuous gateway spoofing for 150 s (expect 3 alerts: 0, 60, 120 s)"
    start_ids ST-02; warmup; attack_start; run_arpspoof 150 $VIC_IP $IDS_IP; stop_ids
fi

if want ST-04; then
    log "ST-04: attack already running BEFORE the IDS starts, GATEWAY_MAC configured"
    set_config "GATEWAY_MAC = \"$IDS_MAC\""
    CASE=ST-04
    ip netns exec kali timeout -s INT 25 arpspoof -i eth0 -t $VIC_IP $IDS_IP > "$OUT/logs/ST-04.arpspoof.txt" 2>&1 &
    SPOOF_PID=$!
    sleep 4
    start_ids ST-04; attack_start; wait $SPOOF_PID; stop_ids
    set_config ""
fi

if want TC-07; then
    log "TC-07: scan from a trusted device (Kali added to TRUSTED_DEVICES)"
    set_config "TRUSTED_DEVICES = [{\"name\": \"Kali (trusted for TC-07)\", \"ip\": \"$KALI_IP\", \"mac\": \"$KALI_MAC\"}]"
    scan_case TC-07 "-sS"
    log "TC-07B: trusted device pretends to be the gateway (decision D3: must still alert)"
    start_ids TC-07B; warmup; attack_start; run_arpspoof 10 $VIC_IP $IDS_IP; stop_ids
    set_config ""
fi

if want TC-08; then
    log "TC-08: dashboard after a SYN scan + gateway spoofing + victim spoofing"
    start_ids TC-08; warmup; attack_start
    ip netns exec kali nmap -n -sS $VIC_IP > "$OUT/logs/TC-08.nmap.txt" 2>&1
    run_arpspoof 8 $VIC_IP $IDS_IP
    run_arpspoof 8 $IDS_IP $VIC_IP
    stop_ids
fi

if want LAB-SCRIPTS; then
    log "LAB-SCRIPTS: lab/kali_attacks.sh + lab/ids_save_evidence.sh (VirtualBox helper scripts)"
    start_ids LAB-SCRIPTS "$WORK/data/netwatch.db"; warmup; attack_start
    ip netns exec kali env IFACE=eth0 bash "$WORK/lab/kali_attacks.sh" TC-02 > "$OUT/logs/LAB-SCRIPTS.kali.txt" 2>&1
    ip netns exec kali env IFACE=eth0 bash "$WORK/lab/kali_attacks.sh" TC-04 >> "$OUT/logs/LAB-SCRIPTS.kali.txt" 2>&1
    ip netns exec kali env IFACE=eth0 bash "$WORK/lab/kali_attacks.sh" BOGUS >> "$OUT/logs/LAB-SCRIPTS.kali.txt" 2>&1
    sleep 2
    ip netns exec ids bash "$WORK/lab/ids_save_evidence.sh" LAB-SCRIPTS > "$OUT/logs/LAB-SCRIPTS.evidence.txt" 2>&1
    mkdir -p "$OUT/lab_scripts" && cp -r "$WORK/docs/test_results/vbox/LAB-SCRIPTS/." "$OUT/lab_scripts/"
    stop_ids
fi

busy_traffic() {   # seconds: browsing with parallel connections, big downloads, file copies, pings
    local end=$1    # compared with the INNER shell's $SECONDS, which starts at 0
    ip netns exec victim bash -c "
        while [ \$SECONDS -lt $end ]; do
            curl -s -o /dev/null --parallel --parallel-max 6 \
                http://$IDS_IP:8000/index.html http://$IDS_IP:8000/page2.html \
                http://$IDS_IP:8000/page3.html http://$IDS_IP:8000/news.html \
                http://$IDS_IP:8000/photo.jpg http://$IDS_IP:8000/report.pdf
            [ \$((RANDOM % 5)) -eq 0 ] && curl -s -o /tmp/project.zip http://$IDS_IP:8000/project.zip
            ping -c 1 -W 1 $IDS_IP > /dev/null
            sleep \$((RANDOM % 4 + 1))
        done" > /dev/null 2>&1 &
    ip netns exec kali bash -c "
        while [ \$SECONDS -lt $end ]; do
            curl -s -o /dev/null --parallel http://$VIC_IP/ http://$VIC_IP:8080/ http://$IDS_IP:8000/index.html
            [ \$((RANDOM % 3)) -eq 0 ] && nc -N $VIC_IP 9000 < /srv/kali/notes.bin
            ping -c 1 -W 1 $VIC_IP > /dev/null
            sleep \$((RANDOM % 5 + 2))
        done" > /dev/null 2>&1 &
}

if want ST-06; then
    log "ST-06: SYN scan hidden inside busy download traffic"
    start_ids ST-06; warmup
    busy_traffic 60
    sleep 20; attack_start
    ip netns exec kali nmap -v -n -sS $VIC_IP > "$OUT/logs/ST-06.nmap.txt" 2>&1
    sleep 45
    stop_ids
fi

if want TC-06; then
    log "TC-06: ${TC06_MINUTES} minutes of normal traffic (browsing, downloads, file copies, pings)"
    start_ids TC-06; warmup; attack_start
    busy_traffic $((TC06_MINUTES * 60))
    sleep $((TC06_MINUTES * 60 + 5))
    stop_ids
fi

log "Summarising results"
$PY /lab/summarize.py "$OUT"
log "All done"
