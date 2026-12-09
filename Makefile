VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GO       ?= go
BIN      := bin
LDFLAGS  := -s -w -X vpn-protector/internal/buildinfo.Version=$(VERSION)
GOFLAGS  := -trimpath
CMDS     := vpn-protectord vpn-protectorctl

.PHONY: all build test test-race test-integration vet fmt fmt-check check clean install-dbus-policy uninstall-dbus-policy

all: check build

build: $(addprefix $(BIN)/,$(CMDS))

# Always rebuild; go's own cache makes this cheap.
$(BIN)/%: FORCE
	CGO_ENABLED=0 $(GO) build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $@ ./cmd/$*

FORCE:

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
	rm -rf $(BIN)

# Development: lets the daemon own org.local.VpnProtector on the system bus
# (the .deb installs the same file to /usr/share/dbus-1/system.d).
DBUS_POLICY := /etc/dbus-1/system.d/org.local.VpnProtector.conf

install-dbus-policy:
	sudo install -D -m 0644 dist/dbus/org.local.VpnProtector.conf $(DBUS_POLICY)
	sudo systemctl reload dbus

uninstall-dbus-policy:
	sudo rm -f $(DBUS_POLICY)
	sudo systemctl reload dbus
