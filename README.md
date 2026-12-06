# Port Scanner

![tests](https://github.com/pavan25417/port-scanner/actions/workflows/tests.yml/badge.svg)

A multithreaded TCP port scanner in Python with banner grabbing, service identification and warnings for risky exposed services.

No dependencies: only the Python standard library.

> ⚠️ **Only scan machines you own or have written permission to test.** Scanning other people's systems can be illegal. `scanme.nmap.org` is a host the Nmap project provides for exactly this kind of testing.

## Features
- **Connect scan:** for each port, completes a TCP handshake and reports `open`, `closed` (host replied with RST) or `filtered` (no reply, usually a firewall)
- **Fast:** scans ports in parallel with a thread pool (100 threads by default)
- **Banner grabbing:** reads what the service announces, e.g. `SSH-2.0-OpenSSH_9.6`. For HTTP ports it sends a `HEAD` request and shows the status line and `Server` header
- **Service identification from the banner**, so SSH on port 2222 is still reported as `ssh`
- **Risk warnings** for services that shouldn't be exposed: Telnet, FTP, SMB, RDP, VNC, Redis, Elasticsearch, MongoDB
- Flexible port lists (`22,80,8000-8100`), text or JSON output

## Usage

```bash
python3 scanner.py scanme.nmap.org                 # 30 common ports
python3 scanner.py 192.168.1.10 -p 1-1024          # range
python3 scanner.py localhost -p 22,80,443,8000-8100 --show-closed
python3 scanner.py 10.0.0.5 -p 1-65535 -t 0.5 -w 300 --json > result.json
```

```
-p, --ports SPEC     ports to scan, e.g. "22,80,443" or "1-1024" (default: 30 common ports)
-t, --timeout SEC    seconds to wait per port (default 1.0)
-w, --workers N      parallel threads (default 100)
--no-banner          skip banner grabbing
--show-closed        also list closed and filtered ports
--json               JSON output
```

## Example

```
$ python3 scanner.py scanme.nmap.org
Scan report for scanme.nmap.org (45.33.32.156)
30 ports scanned in 1.3s: 2 open, 28 closed, 0 filtered

PORT     STATE     SERVICE       BANNER
22/tcp   open      ssh           SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
80/tcp   open      http          HTTP/1.1 200 OK | Server: Apache/2.4.7 (Ubuntu)
```

The banners already show a security finding: OpenSSH 6.6.1 and Apache 2.4.7 are both very old versions with published vulnerabilities. Version disclosure like this is the first thing an attacker (or a defender doing an audit) looks for.

## How it works
1. **Resolve** the hostname to an IP address.
2. **Connect** to each port with `socket.create_connection()` and a timeout, using `ThreadPoolExecutor` so slow ports don't block the rest. Port scanning is network-bound, not CPU-bound, so threads give a big speed-up even with Python's GIL.
3. **Classify:** connection accepted → `open`; `ConnectionRefusedError` → `closed`; timeout → `filtered`.
4. **Grab a banner** from open ports, clean out control characters, and match known prefixes (`SSH-`, `HTTP/`, `220 `, ...) to name the service.

### Connect scan vs SYN scan
Tools like Nmap default to a *SYN scan*: they send only the first packet of the handshake and never finish it. That is faster and quieter, but it needs raw sockets and root privileges. This tool does a full *connect scan*, which works for any user on any OS but is more likely to show up in the target's logs.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The tests start small fake services on `127.0.0.1`, so they never touch the network. They run on every push with GitHub Actions.

## Ideas for later
- UDP scanning
- CIDR ranges (`192.168.1.0/24`) for host discovery
- Compare banner versions against a CVE list

## License
MIT
