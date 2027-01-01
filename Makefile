# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# K-ZTOP platform - public edition. Needs Go 1.27 or later (go.mod pins the toolchain).

BIN    := $(CURDIR)/.build/bin
GOMODS := $(sort $(patsubst %/go.mod,%,$(shell find . -name go.mod -not -path './.build/*' | sed 's|^\./||')))

.PHONY: help
help: ## list targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /\t/'

.PHONY: build
build: ## build ztop-pdp, ztop-policytool and ztop-testkit into .build/bin
	@mkdir -p $(BIN)
	cd runtime/pdp && CGO_ENABLED=0 go build -trimpath -o $(BIN)/ ./cmd/...
	cd runtime/toolchain && CGO_ENABLED=0 go build -trimpath -o $(BIN)/ ./cmd/...
	cd testkit && CGO_ENABLED=0 go build -trimpath -o $(BIN)/ ./cmd/ztop-testkit

.PHONY: test
test: ## go vet + go test in every module
	@for m in $(GOMODS); do echo "== test $$m"; (cd $$m && go vet ./... && go test -count=1 ./...) || exit 1; done

.PHONY: check
check: ## gofmt check + test (run before a pull request)
	@out=$$(gofmt -l $(GOMODS)); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	@$(MAKE) --no-print-directory test

.PHONY: run-pdp
run-pdp: build ## run the decision point locally on 127.0.0.1:8181 with the sample policy
	$(BIN)/ztop-testkit fixture bundle > .build/bundle.json
	$(BIN)/ztop-pdp -listen 127.0.0.1:8181 -bundle-file .build/bundle.json -bundle-allow-stub -insecure

.PHONY: clean
clean: ## remove build output
	rm -rf .build
