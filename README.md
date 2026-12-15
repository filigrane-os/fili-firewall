# Douane (fili-firewall)

Which program may reach the network. A rule per application: `all`, `lan` (the local network only) or `none`. The rules
are enforced in the kernel by four small eBPF programs on the root cgroup (TCP and UDP, IPv4 and IPv6), loaded at boot by
the runit service `fili-firewall`; nothing of Douane stays running as root.

- A program is recognised by its file (device, inode, generation), not by its name: a copy or a program that renames
  itself does not take another's rule.
- A refusal holds for everything the program starts (the strictest rule of the line of parents wins): a shell or a script
  launched by a refused application stays refused.
- Loopback is always allowed; services of the system (below uid 1000) are not filtered.
- Refusing more needs no password; allowing more asks an administrator (polkit).
- Modes: `light` (default, a program without a rule goes out), `medium`, `strict` (questions, to come).

```
fili-firewall-engine rule add fili-preview none --note "a PDF viewer has no reason to go online"
fili-firewall-engine rule list
fili-firewall-engine refusals
fili-firewall-engine status
```

The rules of the user live in `~/.config/filigrane/fili-firewall.toml`, the copy the kernel enforces in
`/etc/filigrane/fili-firewall.toml` (written by root only). `fili-firewall-engine watch`, started at login, notifies refusals
and keeps rules valid across package updates.

## Build and test

```
make            # release binary
make check      # formatting and unit tests (the kernel is not touched)
sudo make bench # the engine in the real kernel, attached to a test cgroup only
```

Plan and design: `docs/plan-fili-firewall.md` in the Filigrane repository.

## Limits

- Rules are by program, not by site (yet): a browser is all or nothing.
- A program without a rule of its own run by an interpreter (`python3 script.py`) takes the interpreter's place: give the
  rule to the application that starts it.
- The ring buffer of refusals is readable and writable by every local user (the watcher of the user moves its read
  position): another account could see which programs were refused, or make notifications be missed.

## Licence

GPL-3.0-or-later.
