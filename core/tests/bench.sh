#!/bin/sh
# Douane in the real kernel, without touching the machine: the engine is attached to a cgroup of its own
# (/sys/fs/cgroup/fili-firewall-bench), pinned in another folder, with rules in a temporary file. Only the processes this
# script puts in that cgroup are filtered. Run as root through sudo, by `sudo make bench` (the tests run as the user who
# called sudo: services of the system, below uid 1000, are never filtered).
#
#   sudo sh tests/bench.sh target/release/fili-firewall-engine
set -u
ENGINE=$(realpath "${1:?usage: bench.sh ENGINE}")
[ "$(id -u)" = 0 ] || { echo "bench: run as root (sudo make bench)" >&2; exit 2; }
USER_ID=${SUDO_UID:-}
GROUP_ID=${SUDO_GID:-}
[ -n "$USER_ID" ] && [ "$USER_ID" -ge 1000 ] || { echo "bench: start it with sudo from your own account" >&2; exit 2; }

CG=/sys/fs/cgroup/fili-firewall-bench
TMP=$(mktemp -d /tmp/fili-firewall-bench.XXXXXX)
chmod 755 "$TMP"
export FILI_FIREWALL_PIN=/sys/fs/bpf/fili-firewall-bench
export FILI_FIREWALL_AGENTS="$TMP/agent-session"
export FILI_FIREWALL_ROOT_RULES="$TMP/rules.toml"
export FILI_FIREWALL_DECLARED="$TMP/declared"
export FILI_FIREWALL_SUDO=none
export FILI_FIREWALL_ASK_MARK="$TMP/ask-password"
export LC_ALL=C
WAN=1.1.1.1
GATEWAY=$(ip -4 route show default | awk '{print $3; exit}')

cleanup() {
	"$ENGINE" unload
	[ -d "$CG" ] && rmdir "$CG"
	rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

# Programs of their own: copies have their own inode, so a rule on a copy touches nothing else
for name in none lan all sites; do cp /usr/bin/bash "$TMP/net-$name"; done
# A program the user owns (built or downloaded by them): "unverified"
cp /usr/bin/bash "$TMP/own-bash" && chown "$USER_ID" "$TMP/own-bash"
cp /usr/bin/bash "$TMP/once-bash"
cp /usr/bin/bash "$TMP/agent-session"
cp /usr/bin/python3 "$TMP/py-none"
cat > "$TMP/rules.toml" <<RULES
mode = "light"

[apps."$TMP/net-none"]
allow = "none"

[apps."$TMP/net-lan"]
allow = "lan"

[apps."$TMP/net-all"]
allow = "all"

[apps."$TMP/net-sites"]
allow = "sites"
sites = ["one.one.one.one"]

[apps."$TMP/py-none"]
allow = "none"
RULES

# What the applications declare (declared.rs): socat and xargs, programs of /usr, declare no network; a declaration for a
# program outside /usr counts for nothing
mkdir -m 755 "$TMP/declared"
printf 'allow = "none"\nwhy = "bench"\n' > "$TMP/declared/socat.toml"
printf 'allow = "none"\nwhy = "bench"\nprogram = "%s"\n' "$TMP/own-bash" > "$TMP/declared/own-bash.toml"
printf 'allow = "none"\nwhy = "bench"\n' > "$TMP/declared/xargs.toml"
SOCAT=$(command -v socat || true)

PASS=0
FAIL=0
# run AS_USER COMMAND...: in the test cgroup, as the user; prints the error output
run() {
	as=$1
	shift
	if [ "$as" = user ]; then
		timeout 6 sh -c 'echo $$ > "$0/cgroup.procs" && exec "$@"' "$CG" chpst -u ":$USER_ID:$GROUP_ID" "$@" 2>&1 >/dev/null
	else
		timeout 6 sh -c 'echo $$ > "$0/cgroup.procs" && exec "$@"' "$CG" "$@" 2>&1 >/dev/null
	fi
}
refused() { case "$1" in *"Operation not permitted"* | *PermissionError*) return 0 ;; esac; return 1; }
expect() {
	want=$1 what=$2 out=$3
	if refused "$out"; then got=refused; else got=allowed; fi
	if [ "$got" = "$want" ]; then
		PASS=$((PASS + 1))
		echo "ok    $what: $got"
	else
		FAIL=$((FAIL + 1))
		echo "FAIL  $what: $got, expected $want  [$out]"
	fi
}
tcp() { echo "exec 3<>/dev/tcp/$1/$2; true"; }

mkdir "$CG" || exit 1
# Before loading, the copies go out: a refusal later is the engine's
expect allowed "before loading, net-none" "$(run user "$TMP/net-none" -c "$(tcp $WAN 443)")"
expect allowed "before loading, name lookup" "$(run user "$TMP/net-none" -c 'getent ahosts example.org >/dev/null || echo "Operation not permitted (getent failed)" >&2; true')"

"$ENGINE" load --cgroup "$CG" || { echo "bench: the engine did not load" >&2; exit 1; }
"$ENGINE" status

expect refused "TCP to the internet, rule none" "$(run user "$TMP/net-none" -c "$(tcp $WAN 443)")"
expect refused "IPv6 TCP, rule none" "$(run user "$TMP/net-none" -c "$(tcp 2606:4700:4700::1111 443)")"
expect refused "UDP connect, rule none" "$(run user "$TMP/net-none" -c "exec 3<>/dev/udp/$WAN/53; true")"
expect refused "UDP sendto, rule none" "$(run user "$TMP/py-none" -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('$WAN', 53))")"
expect refused "name lookup by a child (getent)" "$(run user "$TMP/net-none" -c 'getent ahosts example.org || echo "Operation not permitted (getent failed)" >&2; true')"
expect refused "inherited: bash started by net-none" "$(run user "$TMP/net-none" -c "/usr/bin/bash -c '$(tcp $WAN 443)'; true")"
expect allowed "loopback, rule none" "$(run user "$TMP/net-none" -c "$(tcp 127.0.0.1 9)")"
expect allowed "IPv6 loopback, rule none" "$(run user "$TMP/net-none" -c "$(tcp ::1 9)")"
expect allowed "root is not filtered" "$(run root "$TMP/net-none" -c "$(tcp $WAN 443)")"
expect allowed "no rule" "$(run user /usr/bin/bash -c "$(tcp $WAN 443)")"
expect allowed "rule all" "$(run user "$TMP/net-all" -c "$(tcp $WAN 443)")"
expect refused "internet, rule lan" "$(run user "$TMP/net-lan" -c "$(tcp $WAN 443)")"
if [ -n "$GATEWAY" ]; then
	expect allowed "local network ($GATEWAY), rule lan" "$(run user "$TMP/net-lan" -c "$(tcp "$GATEWAY" 53)")"
fi
# A child with a wider rule stays refused: the strictest verdict of the line wins
expect refused "rule all under rule none" "$(run user "$TMP/net-none" -c "$TMP/net-all -c '$(tcp $WAN 443)'; true")"

# Sites: only the addresses the resolver gave for one of its names (bash resolves /dev/tcp names itself, through getaddrinfo)
expect allowed "sites, an allowed name" "$(run user "$TMP/net-sites" -c "$(tcp one.one.one.one 443)")"
expect allowed "sites, an allowed name, in a child" "$(run user "$TMP/net-sites" -c "/usr/bin/bash -c '$(tcp one.one.one.one 443)'; true")"
expect refused "sites, another name" "$(run user "$TMP/net-sites" -c "$(tcp dns.google 443)")"
expect refused "sites, an address never resolved" "$(run user "$TMP/net-sites" -c "$(tcp 9.9.9.9 443)")"
expect allowed "sites, loopback" "$(run user "$TMP/net-sites" -c "$(tcp 127.0.0.1 9)")"
# 1.1.1.1 is an answer for one.one.one.one, learned above: reached by its address alone, but not under a rule none (whose
# refusal of the name lookup would not show as "Operation not permitted")
expect allowed "sites, an address its name resolved to" "$(run user "$TMP/net-sites" -c "$(tcp 1.1.1.1 443)")"
expect refused "sites, under rule none" "$(run user "$TMP/net-none" -c "$TMP/net-sites -c '$(tcp 1.1.1.1 443)'; true")"

# A package update: a new file takes the place of the old one; after refresh it is recognised again
cp /usr/bin/bash "$TMP/net-none.new" && mv "$TMP/net-none.new" "$TMP/net-none"
"$ENGINE" refresh
expect refused "after an update and refresh" "$(run user "$TMP/net-none" -c "$(tcp $WAN 443)")"

# The modes: what a program without a rule may do (the entry of key 0); the rules stay the same in each
# Declared by the application: applied below the user's rules
if [ -n "$SOCAT" ]; then
	expect refused "declared none (socat)" "$(run user "$SOCAT" -u /dev/null TCP:$WAN:443,connect-timeout=3)"
	# The user's rule names socat by another path when /usr/sbin is a link to /usr/bin: the same file, their rule wins
	USER_SOCAT=$SOCAT
	[ -L /usr/sbin ] && USER_SOCAT=/usr/sbin/socat
	printf '\n[apps."%s"]\nallow = "all"\n' "$USER_SOCAT" >> "$TMP/rules.toml"
	"$ENGINE" refresh
	expect allowed "declared none, user rule all" "$(run user "$SOCAT" -u /dev/null TCP:$WAN:443,connect-timeout=3)"
	sed -i '/^\[apps\."[^"]*socat"\]/,+1d' "$TMP/rules.toml"
	"$ENGINE" refresh
	expect refused "declared none again, user rule removed" "$(run user "$SOCAT" -u /dev/null TCP:$WAN:443,connect-timeout=3)"
else
	echo "skip  declared rules: no socat"
fi
# A declared refusal is its program's own: what it starts (xargs runs bash) is not refused with it
expect allowed "declared none, not inherited" "$(run user /usr/bin/xargs -a /dev/null "$TMP/own-bash" -c "$(tcp $WAN 443)")"
expect allowed "declared outside /usr: ignored" "$(run user "$TMP/own-bash" -c "$(tcp $WAN 443)")"
mode() { sed -i "s/^mode = .*/mode = \"$1\"/" "$TMP/rules.toml" && "$ENGINE" refresh; }
mode strict
expect refused "strict, no rule" "$(run user /usr/bin/bash -c "$(tcp $WAN 443)")"
expect refused "strict, no rule, UDP sendto" "$(run user /usr/bin/python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('$WAN', 53))")"
expect allowed "strict, no rule, loopback" "$(run user /usr/bin/bash -c "$(tcp 127.0.0.1 9)")"
expect allowed "strict, rule all" "$(run user "$TMP/net-all" -c "$(tcp $WAN 443)")"
expect allowed "strict, no rule under rule all" "$(run user "$TMP/net-all" -c "/usr/bin/bash -c '$(tcp $WAN 443)'; true")"
# Allow once: while a process runs the program, then gone at the next sync
expect refused "strict, before allow once" "$(run user "$TMP/once-bash" -c "$(tcp $WAN 443)")"
# "; true": a lone command would replace bash (exec), and nothing would run once-bash any more
"$TMP/once-bash" -c 'sleep 30; true' &
ONCE=$!
# The engine looks for a process running once-bash: wait for the fork to have become it
for _ in 1 2 3 4 5 6 7 8 9 10; do
	[ "$(readlink "/proc/$ONCE/exe")" = "$TMP/once-bash" ] && break
	sleep 0.1
done
"$ENGINE" once "$TMP/once-bash"
expect allowed "strict, allowed once, while it runs" "$(run user "$TMP/once-bash" -c "$(tcp $WAN 443)")"
kill "$ONCE" && wait "$ONCE" 2>/dev/null
"$ENGINE" refresh
expect refused "strict, allowed once, after it ended" "$(run user "$TMP/once-bash" -c "$(tcp $WAN 443)")"
mode medium
# The first connection is announced (once per program and boot), the second one is not; both go out
expect allowed "medium, no rule, first connection" "$(run user /usr/bin/bash -c "$(tcp $WAN 443)")"
expect allowed "medium, no rule, second connection" "$(run user /usr/bin/bash -c "$(tcp $WAN 443)")"
expect refused "medium, rule none" "$(run user "$TMP/net-none" -c "$(tcp $WAN 443)")"
expect refused "medium, unverified program without a rule" "$(run user "$TMP/own-bash" -c "$(tcp $WAN 443)")"
expect refused "medium, a tool run by an agent" "$(run user "$TMP/agent-session" -c "/usr/bin/bash -c '$(tcp $WAN 443)'; true")"
expect refused "medium, the agent's session itself" "$(run user "$TMP/agent-session" -c "$(tcp $WAN 443)")"
expect allowed "medium, a tool with a rule, run by an agent" "$(run user "$TMP/agent-session" -c "$TMP/net-all -c '$(tcp $WAN 443)'; true")"
mode light
expect allowed "light again, no rule" "$(run user /usr/bin/bash -c "$(tcp $WAN 443)")"

"$ENGINE" unload
[ -e "$FILI_FIREWALL_PIN" ] && { FAIL=$((FAIL + 1)); echo "FAIL  unload left $FILI_FIREWALL_PIN"; }
expect allowed "after unloading" "$(run user "$TMP/net-none" -c "$(tcp $WAN 443)")"

# The setting "Ask for the administrator password": a mark root writes and polkit reads
"$ENGINE" password ask && [ -e "$FILI_FIREWALL_ASK_MARK" ] && [ "$("$ENGINE" password)" = ask ] && PASS=$((PASS + 1)) ||
	{ FAIL=$((FAIL + 1)); echo "FAIL  password ask"; }
"$ENGINE" password skip && [ ! -e "$FILI_FIREWALL_ASK_MARK" ] && [ "$("$ENGINE" password)" = skip ] && PASS=$((PASS + 1)) ||
	{ FAIL=$((FAIL + 1)); echo "FAIL  password skip"; }

echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
