// Command minisoar runs the Better Call SOAR service: the webhook intake, the
// matching engine, the Thai web UI and the responder adapters all live under
// internal/app. This file only pins the entry point so the package stays a
// package (and so `go test ./...` never compiles a main).
package main

import "minisoar/internal/app"

func main() {
	app.Main()
}
