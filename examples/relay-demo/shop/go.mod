module github.com/muthuishere/unicomm/examples/relay-demo/shop

go 1.26.0

require github.com/muthuishere/unicomm/mvp/relay/goclient v0.0.0

require (
	github.com/coder/websocket v1.8.12 // indirect
	github.com/hashicorp/yamux v0.1.2 // indirect
)

replace github.com/muthuishere/unicomm/mvp/relay/goclient => ../../../mvp/relay/goclient
