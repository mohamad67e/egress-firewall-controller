package main

import (
	_ "embed"
	"log"
	"net/http"
	"os"

	"egress-controller/internal/api"
	"egress-controller/internal/firewall"
	"egress-controller/internal/store"
	"egress-controller/internal/telemetry"
)

//go:embed web/index.html
var webHTML []byte

func main() {
	dataPath := os.Getenv("FW_DATA_PATH")
	if dataPath == "" {
		dataPath = "/data/egress.db"
	}

	st, err := store.NewStore(dataPath)
	if err != nil {
		log.Fatalf("failed to init store: %v", err)
	}

	fw := firewall.NewManager(st)
	if err := fw.SyncDNSAndApply(); err != nil {
		log.Fatalf("failed to apply initial firewall rules: %v", err)
	}
	fw.StartBackgroundWorkers()

	col := telemetry.NewCollector(fw, 2000)
	col.Start()

	srv := api.NewServer(st, fw, col, webHTML)

	addr := os.Getenv("FW_LISTEN_ADDR")
	if addr == "" {
		addr = ":9090"
	}
	log.Printf("Egress Firewall Controller listening on %s", addr)
	if err := http.ListenAndServe(addr, srv.Router()); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
