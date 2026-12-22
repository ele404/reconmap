# Responsible use

reconmap actively probes machines: it sends connection attempts to many ports, runs nmap's default scripts and sends DNS queries, including zone transfer requests. That is normal in a penetration test and also exactly what an attacker does, so it must only be done with permission.

## When it is fine to use

- Your own machines and virtual labs (for example VMs on your laptop).
- Practice platforms and exam labs, within their rules.
- CTF targets that the organisers say you can attack.
- Systems of a client or employer, **only** with written authorization that covers the targets and the kind of testing.

## When it is not

- Any system you do not own and have no permission to test, even "just to look".
- Public ranges, other people's websites, your school or workplace network without approval.
- Anything outside the scope of an engagement or a lab's rules, even if it is reachable from the lab network.

Laws on unauthorized scanning and access differ between countries, but in many places they can be crimes. "I was only learning" is usually not a defence. If you are not sure whether you are allowed, you are not: ask first.

## What the tool does to help

- It prints an authorized-use banner on every run.
- It refuses non-private targets unless you pass `--allow-public`. Hostnames are resolved and checked too. The same applies to the DNS server you ask.
- It refuses to sweep very large networks (`ptr` has a limit, and `scan --skip-discovery` has one too).

These are guard rails. They can be switched off with a flag, and a private address does not mean you have permission (a shared office or school network is private too). Authorization always comes from the owner of the system, never from the tool.

## Good habits

- Write down the scope before you start: which addresses, which dates, which actions are allowed.
- Start gentle (`--top-ports`, a lower `--min-rate`, `--parallel 1`) on anything that is not a throw-away lab.
- Do not run the password-guessing suggestions (such as `hydra`) unless brute-forcing is explicitly allowed.
- Keep the output folders private. They describe the weak points of a network. Save them outside any Git checkout (`-o ~/labs/acme`).
- Delete scan results when the exercise or engagement is over, if the rules say so.
