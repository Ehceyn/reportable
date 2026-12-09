// Command reportable checks a product for exploited vulnerabilities and says
// whether a report under Article 14 of the EU Cyber Resilience Act is due.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/Ehceyn/reportable/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Run(ctx, os.Args[1:], cli.DefaultEnv())
	stop()
	os.Exit(code)
}
