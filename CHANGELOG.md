# Changelog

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
