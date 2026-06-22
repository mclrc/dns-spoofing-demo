# dns-spoofing-demo

A reproducible Docker demonstration of **ARP cache poisoning + DNS spoofing**
— the classic on-path LAN attack that lets an attacker redirect a victim
to a phishing site without touching the real DNS server.

The demo lives in [`arp-dns-spoof/`](./arp-dns-spoof). Start there:

```sh
cd arp-dns-spoof
./showcase.sh
```

See [`arp-dns-spoof/README.md`](./arp-dns-spoof/README.md) for the full
write-up, topology diagram, and explanation of the attack.
