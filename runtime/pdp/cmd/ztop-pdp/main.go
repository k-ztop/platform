// Command ztop-pdp. Shell entry point until the service is implemented.
package main

import (
	"os"

	"github.com/k-ztop/platform/runtime/internal/shell"
)

func main() {
	os.Exit(shell.Main("ztop-pdp", os.Args[1:], os.Stdout))
}
