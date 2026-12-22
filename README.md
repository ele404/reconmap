# reconmap

A single-file Python tool that automates the first phase of a lab pentest: it finds live hosts, scans their ports with nmap, enumerates the services, and writes an organised summary with ready-to-copy commands for each service. It also has a small DNS module: record lookup, zone transfer attempts, subdomain brute force and reverse DNS sweeps.

> ## Authorized use only
> Use reconmap **only** in private lab environments (your own VMs, practice labs, exams, CTFs) or on systems you own or have **explicit written permission** to test. Scanning or probing other people's systems without permission may be illegal. You alone are responsible for how you use this tool. See [docs/responsible-use.md](docs/responsible-use.md).

I built it while practising for lab-based pentest exams, to stop retyping the same nmap commands and to keep notes tidy. It is a learning project. It does not replace tools like AutoRecon, which do much more. The point here is a small codebase you can read in one sitting, with no dependencies.

## What it does

| Command | What happens |
|---|---|
| `scan` | Host discovery, then a fast scan of all TCP ports, then `-sV -sC` only on the open ports. Writes a Markdown summary, JSON, and suggested next commands per service. |
| `dns` | Looks up A, AAAA, NS, MX, TXT and SOA records, tries a zone transfer (AXFR) against each name server, and brute-forces subdomains. Detects wildcard DNS. Optionally adds names found in public certificate logs (crt.sh). |
| `ptr` | Reverse DNS lookup for every address in a network. |

## Requirements

- Python 3.9 or newer, standard library only
- `nmap` for the `scan` command (it comes preinstalled on Kali)

It is one file, so it is easy to copy onto a lab machine.

## Quick start

```
python3 reconmap.py scan 10.10.10.0/24
python3 reconmap.py scan 10.10.10.5 --top-ports 1000
python3 reconmap.py scan 10.10.10.5 --dry-run          # only print the nmap commands
python3 reconmap.py dns example.lab --dns-server 10.10.10.2
python3 reconmap.py ptr 10.10.10.0/24 --dns-server 10.10.10.2
```

### `scan` options

| Option | Description |
|---|---|
| `targets` | IPs, hostnames or CIDR ranges |
| `-L FILE` | File with one target per line (`#` comments allowed) |
| `-o DIR` | Output folder (default `recon`) |
| `--top-ports N` | Scan only the N most common ports instead of all 65535 |
| `--min-rate N` | nmap `--min-rate` (default 1000). Lower it for fragile hosts |
| `--parallel N` | Hosts scanned at the same time (default 3) |
| `--skip-discovery` | Treat every target as up (use it when hosts block ping) |
| `--os` | Add OS detection (needs root) |
| `--dry-run` | Print the commands and exit |
| `--allow-public` | Allow non-private targets (only if you are explicitly authorized) |

### `dns` and `ptr` options

| Option | Description |
|---|---|
| `--dns-server IP` | DNS server to ask (default: first one in `/etc/resolv.conf`) |
| `--dns-port N` | Port of the DNS server (default 53) |
| `--wordlist FILE` | Subdomain wordlist (`dns` only, default: a small built-in list) |
| `--passive` | Also search certificate transparency logs on crt.sh and resolve the names found (`dns` only). Needs internet and sends the domain name to crt.sh. Private lab domains are never in these logs |
| `--max-hosts N` | Largest network allowed (`ptr` only, default 1024) |
| `--threads N`, `--timeout S` | Concurrency and per-query timeout |
| `-o DIR`, `--allow-public` | Same as for `scan` |

## Output

`scan` writes this to the output folder:

| File | Content |
|---|---|
| `summary.md` | One section per host: ports, services, versions, script output |
| `next-steps.md` | Suggested commands per open port (whatweb, gobuster, smbclient, searchsploit...) |
| `summary.json` | Everything in machine-readable form |
| `hosts.txt` | Live hosts, one per line. No hosts means an empty file (0 bytes) |
| `etc_hosts_suggested.txt` | Names found, in `/etc/hosts` format (only valid hostnames). Only present if there is at least one |
| `<ip>/` | Raw nmap files for each host (`ports.xml`, `services.nmap`, `.xml`, `.gnmap`) |

`dns` writes `dns_<domain>.json` and `dns_hosts_suggested.txt`, and `ptr` writes `ptr.json` and `ptr_hosts_suggested.txt`. The two `*_hosts_suggested.txt` files are only present if there is at least one valid name.

### Using the same folder again

- Each command replaces its own files and leaves everything else alone: the files of the other commands, the `dns_<domain>.json` of other domains, the `<ip>/` folders, your notes.
- A `*_hosts_suggested.txt` file left by an earlier run is removed when the new run finds no valid names, so it never describes old results. `dns_hosts_suggested.txt` has a fixed name: it always refers to the last `dns` run saved in that folder, whatever the domain.
- The files of a run are saved together. If one cannot be written (disk full, a folder or a symbolic link in its place, a read-only file, Ctrl+C), the previous ones are put back, the error names the file and the exit code is not 0.
- If putting them back fails too, the error message gives the path of a `.reconmap-*/old` folder with the copies of the previous files. Copy them back by hand, then delete the `.reconmap-*` folder.
- If the temporary `.reconmap-*` folder cannot be deleted at the end, a warning on stderr gives its path and the reason. The reports and the exit code are not affected, but the folder may contain copies of the reports (readable only by you): delete it by hand.
- This does not cover a power cut or a `kill -9` in the middle of saving, or two reconmap processes writing to the same folder at the same time. Use one folder per process.

## Example

This is made-up data, only to show the format.

```
$ python3 reconmap.py scan 10.0.0.0/29
[*] Host discovery...
[*] 3 host(s) up
[+] 10.0.0.5         3 open: 22/ssh, 80/http, 445/microsoft-ds
[+] 10.0.0.6         2 open: 21/ftp, 3306/mysql
[+] 10.0.0.7         0 open: -

[*] Results saved in recon/ (summary.md, next-steps.md, summary.json, ...)
```

An extract of `next-steps.md`:

```bash
# 80/tcp http
whatweb http://10.0.0.5
curl -i http://10.0.0.5/robots.txt
gobuster dir -u http://10.0.0.5 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html
nikto -h http://10.0.0.5
searchsploit 'Apache httpd 2.4.41'

# 445/tcp microsoft-ds
smbclient -L //10.0.0.5/ -N
smbmap -H 10.0.0.5
enum4linux -a 10.0.0.5
```

And the DNS module:

```
$ python3 reconmap.py dns lab.test --dns-server 10.0.0.2
Domain lab.test (server 10.0.0.2)
  A     10.0.0.1
  NS    ns1.lab.test
  MX    10 mail.lab.test

[+] ZONE TRANSFER ALLOWED by ns1.lab.test (10.0.0.2): 10 records
    www.lab.test                        A      10.0.0.5
    dev.lab.test                        A      10.0.0.6
    ...
Subdomains found: 3
  dev.lab.test                             10.0.0.6
  www.lab.test                             10.0.0.5
```

## Safety features

- A banner with the authorized-use notice is printed on every run.
- Without `--allow-public` the tool refuses targets that are not in private address ranges. Hostnames are resolved first, so a name that points to a public address is refused too. This is a guard rail, not a substitute for permission.
- Targets are validated before use, so a value like `-oN/tmp/x` or `10.0.0.5;id` is rejected. Commands are always built as argument lists, never passed through a shell.
- Banners and script output come from the scanned machines and are not trusted. In `next-steps.md` they are shell-quoted, and in the Markdown they are escaped, so a malicious banner cannot become a command when you copy and paste it.
- Hostnames from DNS and nmap are checked before they are written to the suggested `/etc/hosts` file.
- The suggested commands are only suggestions. Read them before you run them.
- Results describe the weak points of a network, so keep them out of Git: the safest choice is an output folder outside this checkout, for example `-o ~/labs/acme`. The `.gitignore` covers the files reconmap and nmap write, in any folder except `tests/` and `docs/`, but it is only a safety net. It does not cover files you rename, files added with `git add -f`, or files that are already tracked.

## Using it in a lab

1. Run `scan` on the whole range, then read `summary.md` for the overview.
2. Use `next-steps.md` as a checklist for each service. Do the manual work and read the output yourself: the tool saves typing, it does not do the thinking.
3. If names show up (DNS, web pages), add them to `/etc/hosts` from `etc_hosts_suggested.txt`. Look at the lines first.
4. If there is a DNS server in scope, run `dns` and `ptr` against it.
5. UDP is not scanned. `next-steps.md` reminds you with a quick `nmap -sU` command.

Check the rules of your lab or exam provider about automated tools before you rely on them, and check which tools and Python version are available in that environment.

## Tests

```
python3 -m unittest -v
```

The tests need no network and no nmap. nmap is replaced by a fake that writes sample XML files, and the DNS client talks to a fake DNS server running on localhost. Some DNS tests use packets built by hand, byte by byte, outside the project code, so a parser bug cannot hide behind code that writes and reads packets the same wrong way. crt.sh is replaced by canned answers. The sample XML follows nmap's documented format, so it is worth running the tool against a real lab machine as well.

CI runs the tests on Python 3.9 and 3.13 (see `.github/workflows/ci.yml`), the oldest supported version and a recent one. The versions in between should work but are not tested there. Python 3.9 is out of support since October 2025: it stays because lab machines are often old.

## Limitations

- TCP only. UDP is left to you.
- It wraps nmap and depends on its XML format. I tested it with sample XML, not with every nmap version.
- Host discovery uses ping scan. Hosts that block ping are missed unless you use `--skip-discovery`.
- `-sC` runs nmap's default scripts, which is noisier than a plain port scan, and `--min-rate 1000` is fast. Lower it for fragile hosts.
- The DNS client is minimal: no EDNS, no DNSSEC, no DNS over HTTPS, no IDN names. Zone transfers use TCP only.
- TXT records made of several strings are shown the way `dig` shows them (`"v=spf" "1 -all"`), not joined.
- crt.sh is often slow or busy. If it does not answer, the rest of the DNS mapping still runs.
- The built-in subdomain list is short. The wildcard filter also drops a real subdomain that happens to have the same IP as the wildcard.
- Without discovery, a network larger than 4096 addresses is refused.
- Only tried on Linux.

## Ideas for later

- Optional UDP scan of the top ports
- HTML report
- Virtual host discovery for web servers
- Parse more NSE output (SMB shares, FTP anonymous login) into the summary
- A notes template per host

## License

MIT, see [LICENSE](LICENSE). The software is provided as is, without warranty, and the authors are not responsible for misuse.
