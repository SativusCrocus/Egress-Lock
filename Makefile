BINARY := bin/egress-lock
BPF_OBJ := bpf/egress_lock.o
ARCH := $(shell uname -m)

.PHONY: all bpf build test clean

all: bpf build test

bpf:
	clang -O2 -g -Wall -Werror -target bpf \
		-I./bpf -I/usr/include/$(ARCH)-linux-gnu \
		-c bpf/egress_lock.c -o $(BPF_OBJ)

build:
	@mkdir -p bin
	go build -ldflags="-s -w" -o $(BINARY) ./cmd/egress-lock

test:
	go test -v -race ./...

clean:
	rm -rf bin $(BPF_OBJ)
