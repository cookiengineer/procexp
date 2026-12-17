APP := procexp
BUILD_DIR := build
VERSION ?= dev
PROBE_DIR := services/probeassets/binaries
PROBE_ARCHES := amd64 arm64

.PHONY: all build probes run test test-race fmt vet lint clean install

all: build

probes:
	mkdir -p $(PROBE_DIR)
	for arch in $(PROBE_ARCHES); do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(PROBE_DIR)/probe-linux-$$arch ./cmd/procexp-probe || exit 1; \
	done

build: probes
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=1 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BUILD_DIR)/$(APP) ./cmd/procexp

run: probes
	go run ./cmd/procexp

test: probes
	go test ./...

test-race: probes
	go test -race ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './.git/*')

vet: probes
	go vet ./...

lint: fmt vet

clean:
	rm -rf $(BUILD_DIR)
	rm -f $(PROBE_DIR)/probe-linux-*

install: build
	install -Dm755 $(BUILD_DIR)/$(APP) $(DESTDIR)$(HOME)/.local/bin/$(APP)
	install -Dm644 packaging/$(APP).desktop $(DESTDIR)$(HOME)/.local/share/applications/$(APP).desktop
	install -Dm644 packaging/$(APP).svg $(DESTDIR)$(HOME)/.local/share/icons/hicolor/scalable/apps/$(APP).svg
