.PHONY: all build run test clean install systemd help

all: build

build:
	@echo "Building..."
	go build -o ./bin/nftserver ./main.go

run:
	@echo "Running..."
	go run ./main.go

test:
	@echo "Testing..."
	go test ./...

clean:
	@echo "Cleaning..."
	rm -rf ./bin

install:
	@echo "Installing..."
	cp ./bin/nftserver /usr/local/bin

systemd:
	@echo "Installing systemd service..."
	cp nftserver.service /etc/systemd/system
	systemctl daemon-reload

help:
	@echo "Usage:"
	@echo "  make build    - Build the binary"
	@echo "  make run      - Run the server"
	@echo "  make test     - Run tests"
	@echo "  make clean    - Remove build artifacts"
	@echo "  make install  - Install binary to /usr/local/bin"
	@echo "  make systemd  - Install systemd service"
