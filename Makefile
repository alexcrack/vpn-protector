VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GO       ?= go
BIN      := bin
LDFLAGS  := -s -w -X vpn-protector/internal/buildinfo.Version=$(VERSION)
GOFLAGS  := -trimpath
CMDS     := vpn-protectord vpn-protectorctl

.PHONY: all build tray tray-test test test-race test-integration vet fmt fmt-check check clean install-dbus-policy uninstall-dbus-policy

all: check build

build: $(addprefix $(BIN)/,$(CMDS))

# Always rebuild; go's own cache makes this cheap.
$(BIN)/%: FORCE
	CGO_ENABLED=0 $(GO) build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $@ ./cmd/$*

FORCE:

# The Qt tray app (CMake; build dir tray/build).
TRAY_BUILD := tray/build

tray:
	cmake -S tray -B $(TRAY_BUILD) -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
	cmake --build $(TRAY_BUILD)

tray-test: tray
	ctest --test-dir $(TRAY_BUILD) --output-on-failure

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

# Root-only tests in throw-away network namespaces (your own network is not
# touched). Compiled as you, executed via sudo.
test-integration:
	$(GO) test -c -tags integration -o $(BIN)/integration.test ./test/integration
	sudo $(BIN)/integration.test -test.v -test.count=1 $(if $(RUN),-test.run '$(RUN)')

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

check: fmt-check vet test

clean:
	rm -rf $(BIN) $(TRAY_BUILD)

# Development: lets the daemon own org.local.VpnProtector on the system bus
# (the .deb installs the same file to /usr/share/dbus-1/system.d).
DBUS_POLICY := /etc/dbus-1/system.d/org.local.VpnProtector.conf

# Members of the vpn-protector group may change settings (everyone may read).
install-dbus-policy:
	getent group vpn-protector >/dev/null || sudo groupadd --system vpn-protector
	sudo install -D -m 0644 dist/dbus/org.local.VpnProtector.conf $(DBUS_POLICY)
	sudo systemctl reload dbus
	@id -nG | grep -qw vpn-protector || echo "To change settings without sudo: sudo adduser $$USER vpn-protector, then log out and back in."

uninstall-dbus-policy:
	sudo rm -f $(DBUS_POLICY)
	sudo systemctl reload dbus
