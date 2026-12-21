// Bifröst – a small, self-hosted start page with OIDC login, per-user dashboards and service status.
// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
	"time"
	_ "time/tzdata"

	"github.com/bifroest-dashboard/bifroest/internal/app"
)

// version is set at build time (-ldflags "-X main.version=v1.2.3").
var version = "dev"

// healthcheck probes /healthz on the address the server listens on (server.listen from the same config file and
// environment as the server, default :8080).
func healthcheck() int {
	path, required := configPath()
	listen, err := app.ListenAddress(path, required, os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "health: %v\n", err)
		return 1
	}
	addr, err := app.HealthTarget(listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "health: %v\n", err)
		return 1
	}
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}

// configPath: BIFROEST_CONFIG (must exist) or the default path (optional).
func configPath() (string, bool) {
	if p := os.Getenv("BIFROEST_CONFIG"); p != "" {
		return p, true
	}
	return app.DefaultConfigPath, false
}

func loadSettings(logger *log.Logger) *app.Settings {
	path, required := configPath()
	set, err := app.LoadSettings(path, required, os.Getenv)
	if err != nil {
		logger.Printf("fatal: %v", err)
		os.Exit(2)
	}
	for _, w := range set.Warnings {
		logger.Printf("warning: config: %s", w)
	}
	return set
}

// migrateV1 copies a v1 (single-user) data dir into the configured data dir as one user.
func migrateV1(args []string) int {
	fs := flag.NewFlagSet("migrate-v1", flag.ExitOnError)
	from := fs.String("from", "", "v1 data dir to read (never modified; use a copy of it)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: bifroest migrate-v1 -from <v1 data dir>")
		fmt.Fprintln(fs.Output(), "Uses the normal configuration (issuer, data_dir); the user id is derived from issuer + owner sub.")
		fmt.Fprintln(fs.Output(), "Run it while Bifröst is stopped. An existing target user is never replaced: delete it first.")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	logger := log.New(os.Stderr, "", log.LstdFlags|log.LUTC)
	if *from == "" || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	set := loadSettings(logger)
	res, err := app.MigrateV1(set, *from, logger.Printf)
	if err != nil {
		logger.Printf("migrate-v1 failed: %v", err)
		return 1
	}
	fmt.Printf("migrated %q as user %s: %d links, %d backups, %d icons, legacy status page: %t\n",
		res.Username, res.UID, res.Links, res.Backups, res.Icons, res.Kuma)
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "migrate-v1" {
		os.Exit(migrateV1(os.Args[2:]))
	}
	health := flag.Bool("health", false, "probe /healthz and exit (container healthcheck)")
	showVersion := flag.Bool("version", false, "print version and Go runtime, then exit")
	check := flag.Bool("check-config", false, "validate the configuration and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version, runtime.Version())
		return
	}
	if *health {
		os.Exit(healthcheck())
	}
	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	set := loadSettings(logger)
	if *check {
		fmt.Println("configuration ok")
		return
	}
	if err := app.Run(set, logger); err != nil {
		logger.Printf("fatal: %v", err)
		os.Exit(1)
	}
}
