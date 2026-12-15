# Douane (fili-firewall): build, test and install.
#
#   make                build the release binary
#   make test           unit tests (the kernel is never touched)
#   make check          formatting, then make test
#   sudo make bench     the engine in the real kernel, on a test cgroup only (tests/bench.sh)
#   sudo make install   install under /usr/local (PREFIX=/usr for a system package)
PREFIX ?= /usr/local
DESTDIR ?=
BINDIR ?= $(PREFIX)/bin
DATADIR ?= $(PREFIX)/share
SVDIR ?= /etc/sv
CARGO ?= cargo
TARGET_DIR ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)

.PHONY: all build test check bench install uninstall

all: build

build:
	$(CARGO) build --release --locked

test: build
	$(CARGO) test --release --locked

check:
	$(CARGO) fmt --all --check
	$(MAKE) test

bench:
	@test -x $(TARGET_DIR)/release/fili-firewall-engine || { echo "build first (make, as your user)" >&2; exit 1; }
	sh tests/bench.sh $(TARGET_DIR)/release/fili-firewall-engine

install: install-data
	install -Dm755 $(TARGET_DIR)/release/fili-firewall-engine $(DESTDIR)$(BINDIR)/fili-firewall-engine
	install -Dm755 data/sv/run $(DESTDIR)$(SVDIR)/fili-firewall/run
	install -Dm755 data/sv/finish $(DESTDIR)$(SVDIR)/fili-firewall/finish
	ln -sfn /run/runit/supervise.fili-firewall $(DESTDIR)$(SVDIR)/fili-firewall/supervise

install-data:
	mkdir -p $(DESTDIR)$(DATADIR)/polkit-1/actions
	sed 's|@BINDIR@|$(BINDIR)|g' data/polkit/org.filigrane.douane.policy.in > $(DESTDIR)$(DATADIR)/polkit-1/actions/org.filigrane.douane.policy
	install -Dm644 LICENSE $(DESTDIR)$(DATADIR)/licenses/fili-firewall/LICENSE

uninstall:
	rm -f $(DESTDIR)$(SVDIR)/fili-firewall/run $(DESTDIR)$(SVDIR)/fili-firewall/finish $(DESTDIR)$(SVDIR)/fili-firewall/supervise
	-rmdir $(DESTDIR)$(SVDIR)/fili-firewall
	rm -f $(DESTDIR)$(BINDIR)/fili-firewall-engine
	rm -f $(DESTDIR)$(DATADIR)/polkit-1/actions/org.filigrane.douane.policy $(DESTDIR)$(DATADIR)/licenses/fili-firewall/LICENSE
	-rmdir $(DESTDIR)$(DATADIR)/licenses/fili-firewall
