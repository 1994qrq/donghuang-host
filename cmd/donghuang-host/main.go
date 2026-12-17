// Compatibility command name for existing systemd installations.
package main

import (
	"donghuang/internal/app"
	"log"
	"os"
)

func main() {
	if err := app.Run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
