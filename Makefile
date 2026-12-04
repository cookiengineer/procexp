APP := procexp
BUILD_DIR := build
VERSION ?= dev

.PHONY: all build run test test-race fmt vet lint clean install

all: build

build:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=1 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BUILD_DIR)/$(APP) ./cmd/procexp

run:
	go run ./cmd/procexp

test:
	go test ./...

test-race:
	go test -race ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './.git/*')

vet:
	go vet ./...

lint: fmt vet

clean:
	rm -rf $(BUILD_DIR)

install: build
	install -Dm755 $(BUILD_DIR)/$(APP) $(DESTDIR)$(HOME)/.local/bin/$(APP)
	install -Dm644 packaging/$(APP).desktop $(DESTDIR)$(HOME)/.local/share/applications/$(APP).desktop
	install -Dm644 packaging/$(APP).svg $(DESTDIR)$(HOME)/.local/share/icons/hicolor/scalable/apps/$(APP).svg
