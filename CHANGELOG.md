# Changelog

## 0.7.1 - 2027-01-01

- Menus: one taller than the window scrolls, a submenu without room beside its menu takes its place with a row to go back,
  and the arrow keys skip separators and unavailable entries in submenus too (fili-ui kit v0.46.0).

## 0.7.0 - 2026-12-29

- Interpreters (ruby, python, node…) have a section of their own on the Refused page, no longer under "To decide": a script
  follows the rule of the application that started it. Their details name that application, noted at each refusal
  (`started.tsv`, 30 days; `started_by` in `refusals --json`), and a click gives it a rule or shows the one it has.
- An interpreter the user installed (the ruby of mise) can have a rule of its own, with a warning, for scripts detached from
  any application. The shells, `env` and the interpreters of the system still cannot, whatever link leads to them.
- The refusals of a process that ended at once keep its path: they were counted under its bare name, without a file.
- The cross of the details closes them: the scrolled content above it took the click.

## 0.6.0 - 2026-12-28

- The window says things more clearly. Programs: what happens to a program without a rule comes first, then the rules
  grouped by how far they let a program go, with the icon and the name of each application (Agenda, not fili-cal) and
  where its file is. Refused: what waits for a decision comes first, apart from what a rule refuses, what was allowed since
  and the programs that are gone; the sidebar counts only the first. Every answer says what it means where it is chosen.
- New rule in two steps: the program (applications with their icons, arrow keys and Enter), then where it may connect.
  Nothing is chosen in advance for a program without a rule (it was "Blocked"), and the sheet scrolls in a small window
  instead of losing its buttons.
- An application takes the name of its own launcher: Casier is no longer "Archiver", and a hidden link handler no longer
  names a program. A file outside /usr and /opt never borrows the name of an application.

## 0.5.0 - 2026-12-27

- Themes may bring ornaments ([decor] of the theme file, see the noel theme): snow, a frame and figures around the window, in the sidebar, on dialogs and buttons. A window that is already open takes them, and gives them back, when the theme changes. Nothing changes under a theme without them (fili-ui kit v0.43.1).

## 0.4.0 - 2026-12-22

- The strict question opens a small window of its own instead of a notification (`fili-firewall-window --ask`, floated
  by niri on its title "Douane — Question"): every answer is there, "Never" and "Ask Lia's Opinion…" included (the
  notification showed four buttons at most), each with a sentence that says what it does (and that it asks for the
  administrator password when the setting `password ask` is on). Above them, what is known of the connection: the
  program, its command line (secrets hidden), the address and port it tried (this computer, local network or Internet,
  and the usual service). Its cross and Escape decide nothing, like a dismissed notification: the question comes back
  after 5 minutes, 15 minutes, then every hour. "Ask Lia's Opinion…" asks her and opens the same question again without
  it. Where the window cannot open (no display, no Qt), the notification asks as before.

## 0.3.0 - 2026-12-21

- "Ask Lia's Opinion…" (Demander à Lia son opinion…), only where the assistant is installed: in the strict question (its
  last button, and the click on the bubble) and in the window (a button in the details of a program, Rule menu, `ctl
  action ask-lia`). Lia receives what Douane knows of the program (path, package and repository, process, command line
  with its secrets hidden, parent, the addresses it was just refused, refusals, mode, rule and note) and the question,
  and answers only: the choice stays with the user. The strict question comes back at once, the program still refused.
  The addresses are kept in memory while the question is pending, never written.

## 0.2.1 - 2026-12-21

- No password for the rules: in the active session, adding, changing and removing a rule, a mode, "Allow once" and the
  answers of the strict question no longer ask for the administrator password (polkit `allow_active` yes). Turning
  Douane off still asks; outside the active session everything asks.
- `fili-firewall-engine password ask|skip`, and its switch in "How Much Should Douane Ask?": for the cautious, allowing
  more asks an administrator again (a mark root writes, `/etc/filigrane/fili-firewall-ask-password`, read by the new
  polkit rule `60-fili-firewall.rules`). Turning it on needs no password, turning it off asks.

## 0.2.0 - 2026-12-21

- A module of the fili-bar, shipped with the app (`shell/fili-bar/firewall`): a shield, a number for the programs refused
  since its panel was last opened, OFF when Douane is not in the kernel. Its panel turns Douane on or off, lists the
  programs refused today and opens the window.
- `fili-firewall-engine on|off`: off takes the engine out of the kernel and keeps it out at boot (asks an administrator),
  on puts it back (no password). `status --json` says `off` when it was turned off.
- The strict question has "Deny once", right after "Allow once": the program stays refused and is not asked again while
  it runs; no rule, no password, asked again at its next launch. Its refusals are counted like the others.
- A strict question closed without an answer decides nothing: the connection stays refused, and the question comes back
  if the program still tries, 5 minutes after the first close, 15 after the second, then every hour; reset when it quits
  or an answer is chosen.

## 0.1.0

- The engine: four eBPF programs on the root cgroup (TCP and UDP, IPv4 and IPv6) refuse a connection when the program
  that makes it, or one of the programs that started it, has a rule `none`; `lan` lets through the local network only.
  Loopback is always allowed, services of the system are not filtered. Written as instructions, no compiler, no library.
- Programs are recognised by their file (device, inode and generation), never by their name.
- `fili-firewall-engine rule add|set|rm|list`, `mode`, `refusals`, `status`; refusing more needs no password, allowing
  more asks an administrator (polkit).
- `watch`: a notification when a program is refused, counts per day, rules kept after a package update.
- The window, Douane: Programs (rules with their verdict, note, origin and refusals of the last 14 days; change, add,
  delete), Refused (the last 30 days), Incoming > Ports (services and open ports of the firewall of Filigrane), the three
  modes at the first launch and from the status bar. Its menu lives in the fili-bar (`fili-firewall ctl`), Lia has a brief.
- Four verdicts: all, chosen sites (`--site`: only the addresses the name servers gave for those names, read from the DNS
  answers by a fifth eBPF program; limits in the README), local network only, none.
- Three modes for the programs without a rule: light (allowed), medium (the first connection announced; a program the
  user owns or one run by an agent's session is asked), strict (refused and asked). An answer can allow once, while the
  program runs.
- Rules declared by the applications (`shell/firewall/<program>.toml` in their repository), below the user's rules.
- A refusal says why and where: one line in the terminal of the command that failed, else a notification with the rule
  and the address tried (shown, never written down).
- The new rule sheet: one search field for applications, commands of PATH and pasted paths, the four verdicts with what
  each means, filled from the program's current rule.
