// Command gateway is the Go implementation of dof-gateway (Gateway), the HTTP
// login and account registration server for DNF 1031.
//
// Run it from the directory containing Config.json and privatekey.pem:
//
//	./Gateway
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	_ "time/tzdata" // Log timestamps follow TZ even without host zoneinfo.

	"github.com/weiguangchao/dof-gateway/internal/gateway"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := gateway.Run(ctx, ".", os.Stdout); err != nil {
		return 1
	}

	return 0
}
