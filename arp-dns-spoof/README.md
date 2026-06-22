# ARP + DNS Spoofing Demo (Docker)

A self-contained, reproducible demonstration of on-path **ARP cache poisoning
combined with DNS spoofing** — the classic LAN attack that lets an attacker
redirect a victim's traffic to a phishing site without touching the real DNS
server, the real web server, or the victim's configuration.

The whole demo runs inside a Docker bridge network, so no host networking,
extra privileges, or hardware are required. Just run `./showcase.sh` to watch 
the attack play out.

> ⚠ **Educational use only.** This setup is intentionally isolated to a
> private Docker bridge. Do not point any of these tools at networks or
> hosts you do not own.

---

## Topology

```
              172.28.0.0/24  (Docker bridge "lan")
   ┌────────────┐   ┌────────────┐   ┌────────────┐   ┌────────────┐
   │  victim    │   │  dns       │   │ webserver  │   │  attacker  │
   │ 172.28.0.10│   │ 172.28.0.20│   │ 172.28.0.40│   │ 172.28.0.30│
   │  alpine    │   │  dnsmasq   │   │  nginx     │   │ scapy + py │
   │  dig/curl  │   │  bank.local│   │  REAL bank │   │ http.server│
   └────────────┘   └────────────┘   └────────────┘   └────────────┘
```

* **victim** — Alpine with `dig`, `curl`, and an `/etc/resolv.conf` pointing
  at `172.28.0.20`. (We bind-mount our own `resolv.conf` because Docker's
  embedded resolver at `127.0.0.11` would otherwise short-circuit DNS and
  the queries would never traverse the bridge — defeating the spoof.)
* **dns** — `dnsmasq`, authoritative for `bank.local → 172.28.0.40`.
* **webserver** — `nginx` serving the *legitimate* SecureBank page with a
  green "LEGITIMATE SITE" banner.
* **attacker** — Python container running two things side by side:
  1. `attack.py` (scapy) — continuously poisons the victim's ARP cache so
     `172.28.0.20` (the DNS server) resolves to the attacker's MAC, and
     forges DNS replies for `bank.local`.
  2. `python3 -m http.server` serving a clone of the bank page with a red
     "PHISHING PAGE" banner.

---

## Quick start

```sh
cd arp-dns-spoof
./showcase.sh                       # guided demo — press any key between steps
NONINTERACTIVE=1 ./showcase.sh      # run straight through (CI / screencast)
# or, manually:
docker compose up -d --build
docker compose logs -f attacker
docker compose exec victim sh
docker compose down -v
```

`showcase.sh` walks through the attack in three labelled phases:

1. **Phase 1** — bring up `victim`, `dns`, `webserver` only; verify the
   victim resolves `bank.local` to the real webserver and fetches the
   legitimate page.
2. **Phase 2** — bring up `attacker`; wait for the first ARP-poison
   heartbeat to land.
3. **Phase 3 (post-attack)** — re-run the *exact same* `dig` and `curl`
   from the victim; show that DNS now points at the attacker and the
   victim is being served the phishing page.

---

## How the attack works

Two halves, both running inside `attacker/attack.py`:

### 1. ARP cache poisoning

For every cycle (default every 1.5 s) we send the victim two crafted
frames whose payload says *"172.28.0.20 lives at AA:BB:CC:DD:EE:FF
(the attacker's MAC)"*:

| Frame | `op` | Why |
|------|------|-----|
| ARP **reply** | 2 | The classic poison. Updates the victim's existing entry. |
| ARP **request** | 1 | Linux also *learns from incoming requests*. This bypasses the kernel's REACHABLE/`locktime` protection that drops unsolicited replies. |

Sending both is what Ettercap / bettercap have been doing since forever
and is what makes the spoof reliable against a modern Linux stack.

### 2. DNS response forgery

The poison reroutes every DNS query the victim sends — at L2 they're now
delivered to the attacker's MAC, even though their IP destination is
still `172.28.0.20`. The attacker's kernel drops them (wrong dst IP) but
scapy's sniffer sees them via a raw socket. For each query whose name
ends in `bank.local`, the attacker assembles a reply:

```
Ether(src=attacker_mac, dst=victim_mac)
  / IP(src=172.28.0.20,  dst=172.28.0.10)
  / UDP(sport=53, dport=<victim's source port>)
  / DNS(id=<victim's txid>, qr=1, an=DNSRR(rdata=172.28.0.30))
```

— the real DNS server never sees the query, the victim accepts the reply
because the transaction ID and source port match, and the next `curl
http://bank.local` lands on the attacker's phishing webserver.

---

## Configuration knobs

`attack.py` reads these env vars (set them in `docker-compose.yml`
under the `attacker:` service if you change the topology):

| Variable          | Default        | Meaning                                     |
|-------------------|----------------|---------------------------------------------|
| `VICTIM_IP`       | `172.28.0.10`  | Who to lie to.                              |
| `DNS_IP`          | `172.28.0.20`  | IP we impersonate at L2.                    |
| `ATTACKER_IP`     | `172.28.0.30`  | Where forged A-records point.               |
| `TARGET_DOMAIN`   | `bank.local`   | Suffix match — `*.bank.local` also flips.   |
| `POISON_INTERVAL` | `1.5`          | Seconds between ARP heartbeats.             |

---

## Defences (i.e. why this doesn't work on a hardened LAN)

* **Static ARP entries** for the gateway / DNS server on the victim.
* **Switch-level Dynamic ARP Inspection (DAI)** + DHCP snooping — drops
  ARP frames whose `psrc`/`hwsrc` pair contradicts the DHCP binding.
* **DNS-over-TLS / DNS-over-HTTPS** — the resolver's cert wouldn't validate
  for the attacker, and the channel is integrity-protected end-to-end.
* **DNSSEC** if (and only if) the stub resolver actually validates.
* **802.1X / WPA3 Enterprise** so the attacker can't even sit on the LAN.

---

## Cleanup

```sh
docker compose down -v        # remove containers + bridge network
docker image prune            # optional: drop the built images too
```
