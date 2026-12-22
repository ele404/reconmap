# How it works

Notes on the design. Everything is in `reconmap.py`, organised in sections, so it can be copied to a lab machine as one file.

## Sections of the file

| Section | What it contains |
|---|---|
| 1. Safety | `validate_target()`, `check_scope()`, hostname validation |
| 2. DNS client | Building and parsing DNS packets, UDP/TCP queries, zone transfer |
| 3. DNS mapping | Subdomain brute force, wildcard detection, domain enumeration, reverse sweep |
| 4. nmap | Data models, XML parser, command builders, the scan flow |
| 5. Suggestions | Which commands to propose for which service |
| 6. Reports | Markdown, JSON and hosts file output |
| 7. CLI | `argparse` sub-commands and `main()` |

## The scan in two phases

1. **Discovery**: `nmap -sn -n` on the targets, parsed to get the hosts that are up and any names nmap found.
2. **Port scan** (per host): `nmap -p- --min-rate 1000 --open -Pn -n -T4`, which is fast because it only looks for open ports.
3. **Service scan** (per host, only if there are open ports): `nmap -sV -sC -p <open ports>`. Version detection and scripts are slow, so running them only on open ports saves a lot of time compared with one big `-sV -sC -p-`.

Hosts are scanned in parallel with a thread pool (`--parallel`, default 3). If one host fails, the error is recorded and the others continue. All nmap output is kept in one folder per host.

Every nmap command is a list of arguments passed to `subprocess.run()` without a shell. `--dry-run` prints the same lists, shell-quoted.

## The DNS client

Python's `socket` module can only ask the system resolver for A/AAAA records. It cannot pick the lab's DNS server, read NS/MX/TXT/SOA records or do a zone transfer. So there is a small client written from RFC 1035:

- `build_query()` creates the packet: a 12-byte header and one question.
- `decode_name()` reads names, including **compression**: a byte starting with the bits `11` is a pointer to an earlier place in the packet. A hop counter stops pointer loops.
- `parse_message()` reads the answer section and `parse_rdata()` turns each record into text (A, AAAA, NS, CNAME, PTR, MX, TXT, SOA).
- `query()` uses UDP, checks the transaction ID, and retries over TCP if the server sets the truncation flag.
- `zone_transfer()` opens a TCP connection and reads messages until the second SOA record, which marks the end of a zone. A refusal (`REFUSED`, the right answer from a well-configured server) is reported, not hidden.

The tests check the packet format against bytes written by hand from the RFC, and run the client against a fake DNS server on localhost.

### Subdomain brute force

Each word in the list is looked up as an A record using a thread pool. First, a random name that cannot exist is looked up. If it resolves, the domain has a **wildcard record** and every name would look valid, so results with that IP are dropped.

### Passive search (crt.sh)

Public TLS certificates are written to certificate transparency logs, which anyone can search. The host names in those certificates are a passive source: the target is never contacted. With `--passive`, `passive_lookup()` asks crt.sh for `%.domain`, `parse_crtsh()` keeps only valid names of that domain (wildcards like `*.dev.example.com` become `dev.example.com`), and those names are added to the brute-force list, so only the ones that actually resolve end up in the results.

Two trade-offs: the domain name is sent to a third party, and private lab domains never appear in public logs. That is why it is off by default. The response size is capped at 20 MB and any network error becomes a warning, not a crash.

### Domain enumeration

`enumerate_domain()` asks for the basic records, then tries a zone transfer against the IP of each NS record plus the server you queried, then runs the brute force (plus the crt.sh names, if any). Transfer failures are shown but do not stop the rest.

## Suggestions

`service_key()` maps a port to a category, first by the service name nmap detected and then by port number. `COMMANDS` holds command templates per category. Anything with a product and version also gets a `searchsploit` line.

## Saving the reports

`write_scan_outputs()`, `write_dns_outputs()` and `write_ptr_outputs()` build every file in memory, then hand them to `save_reports()` as a `{name: bytes}` map, where `None` means "this file must not exist". `save_reports()`:

1. checks every destination: only known report names, and only regular, writable files can be replaced
2. writes the new files and copies the current ones into a private temporary folder inside the output folder
3. moves the new files into place with `os.replace()`
4. on any error, or Ctrl+C, puts the copies back
5. deletes the temporary folder, unless step 4 failed and the copies are still needed. If it cannot be deleted, `remove_work_dir()` prints a warning and nothing else changes

Each replacement is atomic, the whole set is not. `restore_reports()` finds out what was already replaced by looking at the disk instead of keeping a list, so a Ctrl+C that lands right after a replacement is not missed.

## Data from the target is untrusted

Banners, product names, script output and DNS names are chosen by the machine being scanned. The tool treats them as hostile:

| Where it ends up | Protection |
|---|---|
| A command line in `next-steps.md` | `shlex.quote()`, and whitespace/newlines collapsed |
| A Markdown table cell | `\|`, newlines and link/image/HTML syntax escaped |
| The terminal (and every text file) | Control characters made visible (`\x1b` instead of a raw ESC), so an ANSI sequence in a banner or DNS record cannot clear the screen, retitle the window or hide lines |
| A Markdown code block | Triple backticks replaced, length limited |
| A comment line | Characters outside `A-Za-z0-9_./-` replaced |
| The suggested `/etc/hosts` file | Only valid hostnames and valid IPs |
| A file name | `safe_name()` |

There are tests for each of these, for example a banner like `Evil; rm -rf / $(id)`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Finished (individual hosts may still have failed, the output says so) |
| 2 | Usage error, refused target, missing nmap, network error, reports not saved |
| 130 | Interrupted with Ctrl+C. Raw nmap files already written are kept |
