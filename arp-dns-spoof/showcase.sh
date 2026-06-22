#!/usr/bin/env bash
#
# Vivid end-to-end demonstration of ARP+DNS spoofing on a Docker LAN.
#
#   victim (172.28.0.10)  ──┐
#   dns    (172.28.0.20)  ──┼──  bridge "lan"  (172.28.0.0/24)
#   webserv(172.28.0.40)  ──┤
#   attacker(172.28.0.30) ──┘
#
# Phase 1: bring up victim/dns/webserver only, query bank.local — legit page.
# Phase 2: bring up attacker, watch the ARP cache flip, query again — phishing.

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

# Wait for the operator to acknowledge the current step.
# Set NONINTERACTIVE=1 (or pipe stdin) to run straight through — useful for
# CI, screencast capture, or anyone who wants the un-paused experience.
pause() {
    if [[ "${NONINTERACTIVE:-0}" == "1" || ! -t 0 ]]; then
        return
    fi
    printf '\n%s   ↵ press any key to continue...%s' "$DIM" "$NC"
    read -n 1 -s -r </dev/tty
    # Erase the prompt line so it doesn't clutter the transcript.
    printf '\r\033[2K'
}

run() {
    # Echo the command we are about to run in dim, then execute it.
    printf '%s$ %s%s\n' "$DIM" "$*" "$NC"
    "$@"
}

# ── prelude ────────────────────────────────────────────────────────────────
banner "ARP + DNS SPOOFING — LIVE DEMO"
cat <<EOF
${BOLD}Topology${NC}
   ${GREEN}victim    ${NC}172.28.0.10   alpine + dig + curl
   ${GREEN}dns       ${NC}172.28.0.20   dnsmasq (authoritative for bank.local)
   ${GREEN}webserver ${NC}172.28.0.40   nginx, the REAL bank
   ${RED}attacker  ${NC}172.28.0.30   scapy ARP-poisoner + phishing HTTP server

${BOLD}Plan${NC}
   1. Bring up everything ${BOLD}except${NC} the attacker.
   2. Confirm victim resolves and fetches the LEGITIMATE site.
   3. Launch the attacker; watch the victim's ARP cache flip.
   4. Re-query — same domain, same command, ${RED}phishing page${NC} now served.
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
narrate "expecting the LEGITIMATE webserver at 172.28.0.40"
run docker compose exec -T victim dig +noall +answer bank.local
pause

step "victim fetches http://bank.local"
docker compose exec -T victim curl -s http://bank.local \
    | sed -n '/<div class="seal">/,/<\/div>/p' \
    | sed "s/.*/${GREEN}&${NC}/"
pause

step "victim's ARP cache — clean"
narrate "each IP maps to its own real MAC"
run docker compose exec -T victim ip neigh show
DNS_MAC_LEGIT=$(docker compose exec -T victim ip neigh show 172.28.0.20 | awk '{print $5}')
ok "DNS (172.28.0.20) is at $DNS_MAC_LEGIT"
pause

# ── phase 2: launch the attacker ───────────────────────────────────────────
banner "LAUNCHING ATTACKER"
step "Phase 2 — bring up attacker container"
run docker compose up -d --build attacker >/dev/null
narrate "waiting for ARP poison to settle ..."

# Wait until attacker has sent its first heartbeat (max ~15s).
for _ in $(seq 1 30); do
    if docker compose logs attacker 2>/dev/null | grep -q "poison heartbeat"; then break; fi
    sleep 0.5
done
# Give the request+reply pair a moment to overwrite the victim's ARP entry.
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
    bad "DNS server's IP now points at the ATTACKER's MAC ($DNS_MAC_NOW)"
    bad "every DNS query the victim sends is being intercepted"
else
    narrate "WARNING: ARP cache did not flip as expected"
    narrate "  was:  $DNS_MAC_LEGIT"
    narrate "  now:  $DNS_MAC_NOW   (attacker: $ATTACKER_MAC)"
fi
pause

step "victim queries DNS for bank.local — SAME COMMAND AS BEFORE"
narrate "the reply is forged by the attacker"
run docker compose exec -T victim dig +noall +answer bank.local
pause

step "victim fetches http://bank.local — same URL, different content"
docker compose exec -T victim curl -s http://bank.local \
    | sed -n '/<div class="seal">/,/<\/div>/p' \
    | sed "s/.*/${RED}&${NC}/"
pause

step "attacker's log — the moment of forgery"
docker compose logs attacker 2>/dev/null | grep -E "FORGED reply" | tail -5 \
    | sed "s/.*/${RED}&${NC}/" || narrate "no forged-reply lines logged yet — try another dig"

# ── outro ──────────────────────────────────────────────────────────────────
banner "DEMO COMPLETE"
cat <<EOF
The victim ran the ${BOLD}exact same command${NC} both times:
   ${DIM}\$ curl http://bank.local${NC}

But the second time, ARP poisoning rerouted its DNS query to the attacker,
who answered with its own IP — so curl unknowingly connected to the
phishing site instead of the real bank.

To inspect further:
   ${DIM}\$ docker compose logs -f attacker${NC}
   ${DIM}\$ docker compose exec victim sh${NC}

To tear everything down:
   ${DIM}\$ docker compose down -v${NC}
EOF
