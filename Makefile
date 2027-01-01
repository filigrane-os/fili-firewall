# Douane (fili-firewall): build, test and install.
#
#   make                build the release programs (the engine and the window)
#   make test           unit tests (the kernel is never touched), translations, bar menu, ctl catalog
#   make check          formatting, then make test
#   make dev run        quick build without link-time optimisation, then the window with the QML read from the sources
#   sudo make bench     the engine in the real kernel, on a test cgroup only (core/tests/bench.sh)
#   sudo make install   install under /usr/local (PREFIX=/usr for a system package)
#   make install-data   everything but the programs (launcher, icon, polkit, licences, what the shell reads: menu, ctl,
#                       brief of Lia, module of the fili-bar)
PREFIX ?= /usr/local
DESTDIR ?=
BINDIR ?= $(PREFIX)/bin
DATADIR ?= $(PREFIX)/share
SVDIR ?= /etc/sv
CARGO ?= cargo
TARGET_DIR ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)
# cxx-qt finds Qt through qmake (Qt 6 only)
QMAKE ?= $(firstword $(wildcard /usr/lib/qt6/bin/qmake6 /usr/lib64/qt6/bin/qmake6 /usr/lib/qt6/bin/qmake /usr/lib64/qt6/bin/qmake) $(shell command -v qmake6 qmake-qt6 2>/dev/null))
export QMAKE

.PHONY: all build dev run test check bench install install-data uninstall

all: build

build:
	$(CARGO) build --workspace --release --locked

test: build
	$(CARGO) test --workspace --release --locked
	python3 -I scripts/check-i18n.py
	python3 -I scripts/check-shell-menu.py
	python3 -I scripts/fili-api-lint --app .

check:
	$(CARGO) fmt --all --check
	$(CARGO) clippy --workspace --release --locked --all-targets -- -D warnings
	$(MAKE) test

bench:
	@test -x $(TARGET_DIR)/release/fili-firewall-engine || { echo "build first (make, as your user)" >&2; exit 1; }
	sh core/tests/bench.sh $(TARGET_DIR)/release/fili-firewall-engine

install: build install-data
	install -Dm755 $(TARGET_DIR)/release/fili-firewall-engine $(DESTDIR)$(BINDIR)/fili-firewall-engine
	install -Dm755 $(TARGET_DIR)/release/fili-firewall-window $(DESTDIR)$(BINDIR)/fili-firewall-window
	ln -sf fili-firewall-window $(DESTDIR)$(BINDIR)/douane
	install -Dm755 data/sv/run $(DESTDIR)$(SVDIR)/fili-firewall/run
	install -Dm755 data/sv/finish $(DESTDIR)$(SVDIR)/fili-firewall/finish
	ln -sfn /run/runit/supervise.fili-firewall $(DESTDIR)$(SVDIR)/fili-firewall/supervise

install-data:
	mkdir -p $(DESTDIR)$(DATADIR)/polkit-1/actions
	sed 's|@BINDIR@|$(BINDIR)|g' data/polkit/org.filigrane.douane.policy.in > $(DESTDIR)$(DATADIR)/polkit-1/actions/org.filigrane.douane.policy
	install -Dm644 data/polkit/60-fili-firewall.rules $(DESTDIR)$(DATADIR)/polkit-1/rules.d/60-fili-firewall.rules
	install -Dm644 data/fili-firewall.desktop $(DESTDIR)$(DATADIR)/applications/fili-firewall.desktop
	install -Dm644 icons/fili-firewall.svg $(DESTDIR)$(DATADIR)/icons/hicolor/scalable/apps/fili-firewall.svg
	install -Dm644 LICENSE $(DESTDIR)$(DATADIR)/licenses/fili-firewall/LICENSE
	for f in licenses/*; do install -Dm644 $$f $(DESTDIR)$(DATADIR)/licenses/fili-firewall/$$(basename $$f); done
	mkdir -p $(DESTDIR)$(DATADIR)/filigrane/shell
	cp -r shell/. $(DESTDIR)$(DATADIR)/filigrane/shell/

uninstall:
	rm -f $(DESTDIR)$(SVDIR)/fili-firewall/run $(DESTDIR)$(SVDIR)/fili-firewall/finish $(DESTDIR)$(SVDIR)/fili-firewall/supervise
	-rmdir $(DESTDIR)$(SVDIR)/fili-firewall
	rm -f $(DESTDIR)$(BINDIR)/fili-firewall-engine $(DESTDIR)$(BINDIR)/fili-firewall-window $(DESTDIR)$(BINDIR)/douane
	rm -f $(DESTDIR)$(DATADIR)/polkit-1/actions/org.filigrane.douane.policy $(DESTDIR)$(DATADIR)/polkit-1/rules.d/60-fili-firewall.rules
	rm -f $(DESTDIR)$(DATADIR)/applications/fili-firewall.desktop $(DESTDIR)$(DATADIR)/icons/hicolor/scalable/apps/fili-firewall.svg
	for f in module.toml FirewallModule.qml FirewallPanel.qml i18n/fr.json; do rm -f $(DESTDIR)$(DATADIR)/filigrane/shell/fili-bar/firewall/$$f; done
	-rmdir $(DESTDIR)$(DATADIR)/filigrane/shell/fili-bar/firewall/i18n $(DESTDIR)$(DATADIR)/filigrane/shell/fili-bar/firewall $(DESTDIR)$(DATADIR)/filigrane/shell/fili-bar
	rm -f $(DESTDIR)$(DATADIR)/filigrane/shell/ctl/fili-firewall.json $(DESTDIR)$(DATADIR)/filigrane/shell/appmenu/fili-firewall.json $(DESTDIR)$(DATADIR)/filigrane/shell/lia/fili-firewall.md
	for f in LICENSE licenses/*; do rm -f $(DESTDIR)$(DATADIR)/licenses/fili-firewall/$$(basename $$f); done
	-rmdir $(DESTDIR)$(DATADIR)/licenses/fili-firewall

# Development: after a change of a .qml file just run again, no build (the kit stays the one pinned in Cargo.toml)
dev:
	$(CARGO) build --workspace --profile fast

run:
	@test -x $(TARGET_DIR)/fast/fili-firewall-window || { echo "build first (make dev)" >&2; exit 1; }
	FILI_QML_DIR=$(CURDIR)/qml QT_QUICK_BACKEND=software FILI_FIREWALL_ENGINE=$(TARGET_DIR)/fast/fili-firewall-engine $(TARGET_DIR)/fast/fili-firewall-window $(ARGS)
