// refrelay: Go reference implementation of the unicomm-relay contract, with the same flags as the Rust binary.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/refrelay"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8443", "shop leg listen address")
	fwd := flag.String("forward-listen", "127.0.0.1:8080", "forward leg listen address (loopback only)")
	_ = flag.Bool("plain", false, "ws:// (always plain in the reference relay)")
	keys := flag.String("keys-file", "", "JSON {name: key}")
	authURL := flag.String("auth-url", "", "POST {name,key} -> 200|401|403|404")
	hold := flag.Duration("hold", 15*time.Second, "hold for a redial")
	flag.Parse()
	s, err := refrelay.New(refrelay.Config{KeysFile: *keys, AuthURL: *authURL, HoldFor: *hold, Log: os.Stderr})
	if err != nil {
		fmt.Fprintln(os.Stderr, "refrelay:", err)
		os.Exit(2)
	}
	shopL, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "refrelay:", err)
		os.Exit(2)
	}
	fwdL, err := net.Listen("tcp", *fwd)
	if err != nil {
		fmt.Fprintln(os.Stderr, "refrelay:", err)
		os.Exit(2)
	}
	shopSrv := &http.Server{Handler: s.ShopHandler()}
	fwdSrv := &http.Server{Handler: s.ForwardHandler()}
	go shopSrv.Serve(shopL)
	go fwdSrv.Serve(fwdL)
	fmt.Fprintf(os.Stderr, "refrelay: shop leg %s forward leg %s\n", shopL.Addr(), fwdL.Addr())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.Drain(ctx)
	fwdSrv.Shutdown(ctx)
	shopSrv.Close()
}
