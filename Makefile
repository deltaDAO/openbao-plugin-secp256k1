# Builds and tests run in the pinned Go image (see Dockerfile) for reproducible results.
GO_IMAGE ?= golang:1.26.10-alpine3.24@sha256:a2012b4a1d1f9f7e9f44e0d39b805a901e856b1dd80b4e6ee4338db547050308
GOVULNCHECK ?= golang.org/x/vuln/cmd/govulncheck@v1.9.0
RUN = docker run --rm --network none -v "$(CURDIR):/src" -w /src -e GOTOOLCHAIN=local -e GOFLAGS=-mod=vendor -e CGO_ENABLED=0 $(GO_IMAGE)
# Updating dependencies needs the network and re-vendors: review the vendor/ diff.
deps:
	docker run --rm -v "$(CURDIR):/src" -w /src -e GOTOOLCHAIN=local $(GO_IMAGE) sh -c 'go mod tidy && go mod verify && go mod vendor'

.PHONY: deps test vuln build image sha256
test:
	$(RUN) sh -c 'test -z "$$(gofmt -l main.go backend)" && go vet ./... && go test -count=1 ./...'
vuln:
	docker run --rm -v "$(CURDIR):/src" -w /src -e GOTOOLCHAIN=local $(GO_IMAGE) go run $(GOVULNCHECK) ./...
build:
	docker build --target export --output type=local,dest=dist .
image:
	docker build -t openbao-plugin-secp256k1:dev .
sha256: build
	cd dist && sha256sum secp256k1 2>/dev/null || shasum -a 256 secp256k1
