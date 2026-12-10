# This Makefile is meant to be used by people that do not usually work
# with Go source code. If you know what GOPATH is then you probably
# don't need to bother with make.

.PHONY: cypher stark-qc android ios cypher-cross evm all test clean
.PHONY: cypher-linux cypher-linux-386 cypher-linux-amd64 cypher-linux-mips64 cypher-linux-mips64le
.PHONY: cypher-linux-arm cypher-linux-arm-5 cypher-linux-arm-6 cypher-linux-arm-7 cypher-linux-arm64
.PHONY: cypher-darwin cypher-darwin-386 cypher-darwin-amd64
.PHONY: cypher-windows cypher-windows-386 cypher-windows-amd64

GOBIN = ./build/bin
GO ?= latest
GORUN = env GO111MODULE=on GOFLAGS=-mod=mod go run
CARGO ?= cargo
RUSTFLAGS ?= -C target-cpu=native
STARKQC_DIR := build/stark-qc
STARKQC_ARCHIVE := $(STARKQC_DIR)/target/release/libcypher_stark_qc_worker.a
-include $(STARKQC_DIR)/local.mk

cypher: stark-qc
	@# Go's build cache does not track the contents of static C libraries.
	@worker_hash=$$(sha256sum "$(STARKQC_ARCHIVE)") && \
		CGO_ENABLED=1 CGO_CFLAGS="$${CGO_CFLAGS:--O2 -g} -DCPH_STARK_QC_HASH_$${worker_hash%% *}" \
		$(GORUN) build/ci.go install -tags starkqc ./cmd/cypher
	@echo "Done building."
	@echo "Run \"$(GOBIN)/cypher\" to launch cypher."

stark-qc: $(STARKQC_DIR)/leanvm/.unpacked
	@test "$$(go env GOOS)" = linux || { echo "The embedded STARK worker build requires Linux" >&2; exit 1; }
	cd $(STARKQC_DIR) && sha256sum -c SHA256SUMS
	cd $(STARKQC_DIR) && CPH_STARK_QC_GUEST_ELF="$(abspath $(STARKQC_DIR)/guest.elf)" \
		CARGO_TARGET_DIR="$(abspath $(STARKQC_DIR)/target)" RUSTFLAGS="$(RUSTFLAGS)" \
		$(CARGO) build --release --locked $(CARGO_STARK_FLAGS)

$(STARKQC_DIR)/leanvm/.unpacked: $(STARKQC_DIR)/leanvm.tar.gz $(STARKQC_DIR)/SHA256SUMS
	cd $(STARKQC_DIR) && sha256sum -c SHA256SUMS
	@staging=$$(mktemp -d "$(STARKQC_DIR)/.leanvm.XXXXXXXX") && \
		trap 'rm -rf "$$staging"' EXIT && \
		tar -xzf "$(STARKQC_DIR)/leanvm.tar.gz" --strip-components=1 -C "$$staging" && \
		touch "$$staging/.unpacked" && rm -rf "$(@D)" && mv "$$staging" "$(@D)"

bootnode:
	$(GORUN) build/ci.go install ./cmd/bootnode
	@echo "Done building."
	@echo "Run \"$(GOBIN)/bootnode\" to launch bootnode."

all:
	$(GORUN) build/ci.go install

android:
	$(GORUN) build/ci.go aar --local
	@echo "Done building."
	@echo "Import \"$(GOBIN)/cypher.aar\" to use the library."

ios:
	$(GORUN) build/ci.go xcode --local
	@echo "Done building."
	@echo "Import \"$(GOBIN)/Geth.framework\" to use the library."

test: all
	$(GORUN) build/ci.go test

lint: ## Run linters.
	$(GORUN) build/ci.go lint

clean:
	env GO111MODULE=on go clean -cache
	rm -fr build/_workspace/pkg/ $(GOBIN)/*

# The devtools target installs tools required for 'go generate'.
# You need to put $GOBIN (or $GOPATH/bin) in your PATH to use 'go generate'.

devtools:
	env GOBIN= go get -u golang.org/x/tools/cmd/stringer
	env GOBIN= go get -u github.com/kevinburke/go-bindata/go-bindata
	env GOBIN= go get -u github.com/fjl/gencodec
	env GOBIN= go get -u github.com/golang/protobuf/protoc-gen-go
	env GOBIN= go install ./cmd/abigen
	@type "npm" 2> /dev/null || echo 'Please install node.js and npm'
	@type "solc" 2> /dev/null || echo 'Please install solc'
	@type "protoc" 2> /dev/null || echo 'Please install protoc'

# Cross Compilation Targets (xgo)

cypher-cross: cypher-linux cypher-darwin cypher-windows cypher-android cypher-ios
	@echo "Full cross compilation done:"
	@ls -ld $(GOBIN)/cypher-*

cypher-linux: cypher-linux-386 cypher-linux-amd64 cypher-linux-arm cypher-linux-mips64 cypher-linux-mips64le
	@echo "Linux cross compilation done:"
	@ls -ld $(GOBIN)/cypher-linux-*

cypher-linux-386:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=linux/386 -v ./cmd/cypher
	@echo "Linux 386 cross compilation done:"
	@ls -ld $(GOBIN)/cypher-linux-* | grep 386

cypher-linux-amd64:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=linux/amd64 -v ./cmd/cypher
	@echo "Linux amd64 cross compilation done:"
	@ls -ld $(GOBIN)/cypher-linux-* | grep amd64

cypher-linux-arm: cypher-linux-arm-5 cypher-linux-arm-6 cypher-linux-arm-7 cypher-linux-arm64
	@echo "Linux ARM cross compilation done:"
	@ls -ld $(GOBIN)/cypher-linux-* | grep arm

cypher-linux-arm-5:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=linux/arm-5 -v ./cmd/cypher
	@echo "Linux ARMv5 cross compilation done:"
	@ls -ld $(GOBIN)/cypher-linux-* | grep arm-5

cypher-linux-arm-6:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=linux/arm-6 -v ./cmd/cypher
	@echo "Linux ARMv6 cross compilation done:"
	@ls -ld $(GOBIN)/cypher-linux-* | grep arm-6

cypher-linux-arm-7:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=linux/arm-7 -v ./cmd/cypher
	@echo "Linux ARMv7 cross compilation done:"
	@ls -ld $(GOBIN)/cypher-linux-* | grep arm-7

cypher-linux-arm64:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=linux/arm64 -v ./cmd/cypher
	@echo "Linux ARM64 cross compilation done:"
	@ls -ld $(GOBIN)/cypher-linux-* | grep arm64

cypher-linux-mips:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=linux/mips --ldflags '-extldflags "-static"' -v ./cmd/cypher
	@echo "Linux MIPS cross compilation done:"
	@ls -ld $(GOBIN)/cypher-linux-* | grep mips

cypher-linux-mipsle:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=linux/mipsle --ldflags '-extldflags "-static"' -v ./cmd/cypher
	@echo "Linux MIPSle cross compilation done:"
	@ls -ld $(GOBIN)/cypher-linux-* | grep mipsle

cypher-linux-mips64:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=linux/mips64 --ldflags '-extldflags "-static"' -v ./cmd/cypher
	@echo "Linux MIPS64 cross compilation done:"
	@ls -ld $(GOBIN)/cypher-linux-* | grep mips64

cypher-linux-mips64le:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=linux/mips64le --ldflags '-extldflags "-static"' -v ./cmd/cypher
	@echo "Linux MIPS64le cross compilation done:"
	@ls -ld $(GOBIN)/cypher-linux-* | grep mips64le

cypher-darwin: cypher-darwin-386 cypher-darwin-amd64
	@echo "Darwin cross compilation done:"
	@ls -ld $(GOBIN)/cypher-darwin-*

cypher-darwin-386:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=darwin/386 -v ./cmd/cypher
	@echo "Darwin 386 cross compilation done:"
	@ls -ld $(GOBIN)/cypher-darwin-* | grep 386

cypher-darwin-amd64:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=darwin/amd64 -v ./cmd/cypher
	@echo "Darwin amd64 cross compilation done:"
	@ls -ld $(GOBIN)/cypher-darwin-* | grep amd64

cypher-windows: cypher-windows-386 cypher-windows-amd64
	@echo "Windows cross compilation done:"
	@ls -ld $(GOBIN)/cypher-windows-*

cypher-windows-386:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=windows/386 -v ./cmd/cypher
	@echo "Windows 386 cross compilation done:"
	@ls -ld $(GOBIN)/cypher-windows-* | grep 386

cypher-windows-amd64:
	$(GORUN) build/ci.go xgo -- --go=$(GO) --targets=windows/amd64 -v ./cmd/cypher
	@echo "Windows amd64 cross compilation done:"
	@ls -ld $(GOBIN)/cypher-windows-* | grep amd64
