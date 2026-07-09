#!/usr/bin/env bash
#
# End-to-end ARP+DNS spoofing demo on a Docker LAN.
#
#   victim (172.28.0.10)  ──┐
#   dns    (172.28.0.20)  ──┼──  bridge "lan"  (172.28.0.0/24)
#   webserv(172.28.0.40)  ──┤
#   attacker(172.28.0.30) ──┘
#
# Phase 1: victim/dns/webserver only — bank.local serves the real page.
# Phase 2: start the attacker, ARP cache flips, same query serves phishing.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

# ── colors ──────────────────────────────────────────────────────────────────
if [[ -t 1 ]]; then
    BOLD=$'\033[1m'; DIM=$'\033[2m'; NC=$'\033[0m'
    RED=$'\033[1;31m'; GREEN=$'\033[1;32m'; YELLOW=$'\033[1;33m'
    BLUE=$'\033[1;34m'; MAGENTA=$'\033[1;35m'; CYAN=$'\033[1;36m'
else
    BOLD=""; DIM=""; NC=""; RED=""; GREEN=""; YELLOW=""; BLUE=""; MAGENTA=""; CYAN=""
fi

banner() {
    printf '\n%s════════════════════════════════════════════════════════════════%s\n' "$BLUE" "$NC"
    printf '%s  %s%s\n' "$BOLD" "$1" "$NC"
    printf '%s════════════════════════════════════════════════════════════════%s\n\n' "$BLUE" "$NC"
}

step()    { printf '\n%s▶ %s%s\n' "$CYAN" "$1" "$NC"; }
narrate() { printf '%s   %s%s\n' "$DIM" "$1" "$NC"; }
ok()      { printf '%s   ✔ %s%s\n' "$GREEN" "$1" "$NC"; }
bad()     { printf '%s   ✘ %s%s\n' "$RED" "$1" "$NC"; }

# Wait for a keypress between steps. Set NONINTERACTIVE=1 (or pipe stdin)
# to run straight through.
pause() {
    if [[ "${NONINTERACTIVE:-0}" == "1" || ! -t 0 ]]; then
        return
    fi
    printf '\n%s   ↵ press any key to continue...%s' "$DIM" "$NC"
    read -n 1 -s -r </dev/tty
    printf '\r\033[2K'  # erase the prompt line
}

run() {
    # Echo the command, then run it.
    printf '%s$ %s%s\n' "$DIM" "$*" "$NC"
    "$@"
}

# ── prelude ────────────────────────────────────────────────────────────────
banner "ARP + DNS spoofing demo"
cat <<EOF
${BOLD}Topology${NC}
   ${GREEN}victim    ${NC}172.28.0.10   alpine + dig + curl
   ${GREEN}dns       ${NC}172.28.0.20   dnsmasq (authoritative for bank.local)
   ${GREEN}webserver ${NC}172.28.0.40   nginx, the real bank
   ${RED}attacker  ${NC}172.28.0.30   scapy ARP-poisoner + phishing HTTP server

${BOLD}Plan${NC}
   1. Bring everything up ${BOLD}except${NC} the attacker.
   2. Check the victim resolves and fetches the real site.
   3. Start the attacker and watch the ARP cache flip.
   4. Run the same query again — now it's the ${RED}phishing page${NC}.
EOF
pause

# ── phase 0: clean slate ───────────────────────────────────────────────────
step "Phase 0 — tear down any previous run"
run docker compose down -v >/dev/null 2>&1 || true
ok "clean state"

# ── phase 1: legitimate world ──────────────────────────────────────────────
step "Phase 1 — bring up victim, dns, webserver (no attacker yet)"
run docker compose up -d --build dns webserver victim >/dev/null
pause
ok "containers up"

step "victim's /etc/resolv.conf"
run docker compose exec -T victim cat /etc/resolv.conf
pause

step "victim queries DNS for bank.local"
narrate "should point at the real webserver, 172.28.0.40"
run docker compose exec -T victim dig +noall +answer bank.local
pause

step "victim fetches http://bank.local"
docker compose exec -T victim curl -s http://bank.local \
    | sed -n '/<div class="seal">/,/<\/div>/p' \
    | sed "s/.*/${GREEN}&${NC}/"
pause

step "victim's ARP cache — clean"
narrate "each IP maps to its own MAC"
run docker compose exec -T victim ip neigh show
DNS_MAC_LEGIT=$(docker compose exec -T victim ip neigh show 172.28.0.20 | awk '{print $5}')
ok "DNS (172.28.0.20) is at $DNS_MAC_LEGIT"
pause

# ── phase 2: launch the attacker ───────────────────────────────────────────
banner "LAUNCHING ATTACKER"
step "Phase 2 — bring up attacker container"
run docker compose up -d --build attacker >/dev/null
narrate "waiting for ARP poison to settle ..."

# Wait for the attacker's first poison log line (max ~15s).
for _ in $(seq 1 30); do
    if docker compose logs attacker 2>/dev/null | grep -q "poisoned ARP"; then break; fi
    sleep 0.5
done
# Let the poison overwrite the victim's ARP entry.
sleep 4

step "attacker's perspective — last few log lines"
docker compose logs --tail=10 attacker | sed "s/.*/${RED}&${NC}/"
pause

# ── phase 3: poisoned world ────────────────────────────────────────────────
banner "AFTER THE ATTACK"

step "victim's ARP cache — POISONED"
narrate "watch the MAC for 172.28.0.20"
run docker compose exec -T victim ip neigh show
DNS_MAC_NOW=$(docker compose exec -T victim ip neigh show 172.28.0.20 | awk '{print $5}')
ATTACKER_MAC=$(docker compose exec -T victim ip neigh show 172.28.0.30 | awk '{print $5}')

if [[ "$DNS_MAC_NOW" == "$ATTACKER_MAC" && "$DNS_MAC_NOW" != "$DNS_MAC_LEGIT" ]]; then
    bad "DNS server's IP now points at the attacker's MAC ($DNS_MAC_NOW)"
    bad "the victim's DNS queries all go to the attacker now"
else
    narrate "WARNING: ARP cache did not flip as expected"
    narrate "  was:  $DNS_MAC_LEGIT"
    narrate "  now:  $DNS_MAC_NOW   (attacker: $ATTACKER_MAC)"
fi
pause

step "victim queries DNS for bank.local — same command as before"
narrate "this reply is forged by the attacker"
run docker compose exec -T victim dig +noall +answer bank.local
pause

step "victim fetches http://bank.local — same URL, different content"
docker compose exec -T victim curl -s http://bank.local \
    | sed -n '/<div class="seal">/,/<\/div>/p' \
    | sed "s/.*/${RED}&${NC}/"
pause

step "attacker's log — the forged replies"
docker compose logs attacker 2>/dev/null | grep -E "FORGED reply" | tail -5 \
    | sed "s/.*/${RED}&${NC}/" || narrate "no forged-reply lines logged yet — try another dig"

# ── outro ──────────────────────────────────────────────────────────────────
banner "Demo complete"
cat <<EOF
The victim ran the ${BOLD}same command${NC} both times:
   ${DIM}\$ curl http://bank.local${NC}

The second time, ARP poisoning sent its DNS query to the attacker, who
answered with its own IP, so curl connected to the phishing site instead
of the real bank.

To dig deeper:
   ${DIM}\$ docker compose logs -f attacker${NC}
   ${DIM}\$ docker compose exec victim sh${NC}

To tear everything down:
   ${DIM}\$ docker compose down -v${NC}
EOF
