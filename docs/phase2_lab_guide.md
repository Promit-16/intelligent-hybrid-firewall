# Phase 2 Lab Guide - collecting labeled traffic

ONLY attack machines you own, inside your own isolated lab network.

## Lab layout
- **Windows 11 host** = victim + capture machine (runs `ifw collect`).
- **Ubuntu VM** = attacker (runs nmap / hping3).
- Put the VM on a **Host-only** network (VirtualBox: File > Host Network Manager;
  VMware: VMnet1). Note both IPs, e.g. host 192.168.56.1, VM 192.168.56.101.
- Check connectivity: from the VM `ping 192.168.56.1`.
  (Windows blocks ping by default; if it fails that is OK, ports still work.)

On the VM:  `sudo apt install -y nmap hping3`

## Step 1 - find the capture interface (Windows, Admin PowerShell, venv active)
    ifw interfaces
Pick the host-only adapter (e.g. "VirtualBox Host-Only Ethernet Adapter") for attack
captures. For normal traffic use your Wi-Fi/Ethernet adapter.

## Step 2 - normal traffic (10+ minutes total, vary it!)
    ifw collect --out data/raw/normal_01.jsonl --duration 300 --iface "Wi-Fi"
While it runs: browse, watch YouTube, download a file, use Teams/Zoom, run updates.
Repeat 2-3 times with different activity (normal_02, normal_03).
Also record VM-to-host *legitimate* use (e.g. VM browsing a python http.server on the
host) so "traffic from the VM" is not always an attack.

## Step 3 - attack traffic (host-only interface)
Start capture on Windows:
    ifw collect --out data/raw/scan_01.jsonl --duration 120 --iface "VirtualBox Host-Only Ethernet Adapter"
Within those 120 s, run on the VM (replace IP with the host's host-only IP):
    nmap -sS -p 1-1000 192.168.56.1          # SYN scan
    nmap -sT -p 1-2000 192.168.56.1          # connect scan
    nmap -sU --top-ports 50 192.168.56.1     # UDP scan
    nmap -sS -T2 -p 1-500 192.168.56.1       # slow scan (harder to detect)
    sudo hping3 -S -p 80 --faster -c 3000 192.168.56.1   # bounded SYN burst
Do one capture file per attack type (scan_01, scan_udp_01, slow_01, synburst_01).

## Step 4 - build the dataset
    ifw dataset --normal data/raw/normal_01.jsonl data/raw/normal_02.jsonl `
      --attack data/raw/scan_01.jsonl=192.168.56.101 data/raw/synburst_01.jsonl=192.168.56.101 `
      --out data/processed/dataset.csv
Each `file=ip` pair says: traffic FROM that IP in that file is `attack`.

Aim for at least a few hundred windows per class. The command prints the counts.

## Notes
- `remote_ip` and `source` columns are for debugging only; do NOT train on them.
- Features are per (remote IP, 5 s window). Change with `--window`.
