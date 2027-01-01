# Douane (fili-firewall)

Which program may reach the network. A rule per application: `all`, `sites` (the host names you list), `lan` (the local network
only) or `none`. The rules are enforced in the kernel by small eBPF programs on the root cgroup (TCP and UDP, IPv4 and
IPv6, and the DNS answers of the `sites` rules), loaded at boot by
the runit service `fili-firewall`; nothing of Douane stays running as root.

- A program is recognised by its file (device, inode, generation), not by its name: a copy or a program that renames
  itself does not take another's rule.
- A refusal holds for everything the program starts (the strictest rule of the line of parents wins): a shell or a script
  launched by a refused application stays refused.
- Loopback is always allowed; services of the system (below uid 1000) are not filtered.
- Adding, changing or removing a rule, and "Allow once", need no password in your session (polkit, as in Little Snitch).
  Turning Douane off asks an administrator. For the cautious, `fili-firewall-engine password ask` (or the switch of
  "How Much Should Douane Ask?" in the window) makes allowing more ask for the administrator password again; `password
  skip` takes it back, and asks.
- A program that updates itself (each version in its own folder, a link in `PATH` moved at each update, like
  `~/.local/bin/claude`) gets its rule on the link: the rule follows the updates, and the previous version stays
  allowed while it still runs.
- Modes: `light` (default, a program without a rule goes out); `medium` (its first connection is announced, and a
  program the user owns, or one run by an agent's session (Lia's `fili-ai-session` and `fili-ai-daemon`), is refused and asked); `strict` (a program without a rule is refused, then asked: Allow once,
  Deny once, Always allow, Local network only, Never). "Allow once" / "Deny once" are not rules: they last while the
  program runs (Deny once: still refused, not asked again), nothing is kept, and Douane asks again at its next launch.
  The question is a small window of its own (`fili-firewall-window --ask`, floated by niri on its title "Douane —
  Question"): the program, its command line (secrets hidden), the address and port it tried (this computer, local
  network or Internet, and the usual service), and each answer with a sentence that says what it does. Where the window
  cannot open (no display, no Qt), a notification asks instead. Closing the question (its cross, Escape)
  decides nothing: the connection stays refused and the question comes back if the program still tries, 5 minutes after the first close,
  15 minutes after the second, then every hour (until it quits or gets an answer).
- "Ask Lia's Opinion…", where the assistant is installed (`fili-ai-daemon` in `PATH`; hidden otherwise): in the strict
  question (an answer of its window; in the notification, a button and the click on the bubble, since the fili-shell
  shows four buttons at most) and in the window
  (the details of a program, the Rule menu, `ctl action ask-lia`). It decides nothing: Lia receives one paragraph with
  what Douane knows (the program and its package and repository, its process, command line (secrets hidden) and parent,
  the addresses and ports it was just refused (from the question only: kept in memory while it is pending, never
  written), its refusals today and in 30 days, the mode, its rule and note) and is asked to answer only. The question
  comes back at once, and the program stays refused meanwhile. Sent with `fili-ai ask TEXT` (the question) or `fili-ai
  here TEXT` (the window), the documented commands of the assistant.
- An application may declare its program's default (`/usr/share/filigrane/shell/firewall/<program>.toml`, from its
  package: root's files for root's programs under `/usr` only), shown with its reason; the user's own rule replaces it.
  A declared "none" or "local network" is the program's own, not inherited by what it starts (the browser it opens).
- `sites`: the program may ask the name servers of `/etc/resolv.conf`, and connect only to the addresses they answered
  for its listed names (each name whole: `www.example.org` is not `example.org`). Limits: a site sharing its addresses
  with others (a CDN) opens those others too; DNS over HTTPS or TLS, and DNS over TCP, are not read (the program then
  reaches nothing); an address stays allowed about 19 hours, whatever its TTL; an address the program resolved before
  the rule is refused until it asks again.

```
fili-firewall-engine rule add fili-preview none --note "a PDF viewer has no reason to go online"
fili-firewall-engine rule add /usr/bin/curl sites --site api.example.org --site example.org
fili-firewall-engine rule list
fili-firewall-engine refusals
fili-firewall-engine status
fili-firewall-engine off        # take Douane out of the kernel until "on" (asks an administrator), boot included
fili-firewall-engine on
fili-firewall-engine password ask   # allowing a program asks for the administrator password ("skip": no more)
```

The window (`fili-firewall-window`, `douane`, Douane in the launcher) shows the same: Programs (the rules: where each
program may go, its note, its refusals of the last 14 days), Refused (the programs refused in the last 30 days, to give
them a rule or change it), and Incoming > Ports (the services and ports of the firewall of Filigrane). New rule: Ctrl+N or
`+`, from an application of the launcher, a program running now or a typed path. The menu lives in the fili-bar.

The fili-bar module (`shell/fili-bar/firewall`, on by default, in the drawer while nothing is new) shows a shield: alone
while Douane filters, with a number when programs were refused since its panel was last opened, with OFF when Douane is
not in the kernel (in the warning colour when it was not turned off on purpose). Its panel turns Douane on or off, lists
the programs refused today and opens the window. It reads the state files and the engine's stamp, never polls.

The rules of the user live in `~/.config/filigrane/fili-firewall.toml`, the copy the kernel enforces in
`/etc/filigrane/fili-firewall.toml` (written by root only). `fili-firewall-engine watch`, started at login, notifies refusals
and keeps rules valid across package updates. A refused program only says it "could not connect": Douane says why (its rule)
and where it tried to go (address and port; the address is shown, never written down: the counts of refusals keep
programs only). A command run in a terminal gets one line in that terminal, under its own error; a program without one
gets a notification, one per program and address per hour (per day in light mode), one a minute at most per program.

## Build and test

```
make            # release programs (the engine and the window)
make check      # formatting, unit tests (the kernel is not touched), translations, bar menu, ctl catalog
make dev run    # quick build, then the window with the QML read from the sources
sudo make bench # the engine in the real kernel, attached to a test cgroup only
```

Plan and design: `docs/plan-fili-firewall.md` in the Filigrane repository.

## Weight

| Version | Measured | CPU | RAM (RSS) |
|---|---|---|---|
| 0.4.0 | watcher (`fili-firewall-engine watch`), at rest | 0 % (waits on the ring buffer) | ~3 MiB |
| 0.4.0 | question window, only while a question is open | ~4 % at start | ~130 MiB |

## Limits

- Rules are by program, not by site (yet): a browser is all or nothing.
- Rules do not know scripts: one run by an interpreter (`python3 script.py`) follows the rule of the application that
  started it, which the details of the interpreter name (Refused > Interpreters). An interpreter the user installed (the
  ruby of a version manager) may have a rule of its own, for scripts detached from any application: every script it runs
  then gets it. The shells and the interpreters of the system never do.
- Without the password, any program running as you can allow itself (`fili-firewall-engine rule add … all`), as it could
  edit your files. Douane is there to see and stop what your programs send (leaks, trackers, a tool that talks too much),
  not to hold back malware that already runs on your account, nor root. If you want that line, turn on `password ask`:
  allowing more then asks an administrator, and refusing more still never does.
- The ring buffer of refusals is readable and writable by every local user (the watcher of the user moves its read
  position): another account could see which programs were refused, or make notifications be missed.

## Licence

GPL-3.0-or-later.
