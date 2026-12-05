#!/usr/bin/env sh
set -eu

rm -rf completions
mkdir -p completions

CGO_ENABLED=0 go run ./cmd/snowy completion bash > completions/snowy.bash
CGO_ENABLED=0 go run ./cmd/snowy completion zsh > completions/_snowy
CGO_ENABLED=0 go run ./cmd/snowy completion fish > completions/snowy.fish
