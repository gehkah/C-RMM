package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/releasevault/releasevault/agent/internal/client"
	"github.com/releasevault/releasevault/agent/internal/platform"
)

func main() {
	sub := "run"
	args := os.Args[1:]
	if len(args) > 0 && (args[0] == "run" || args[0] == "install-service" || args[0] == "uninstall-service" || args[0] == "version") {
		sub = args[0]
		args = args[1:]
	}

	if sub == "version" {
		fmt.Printf("releasevault-agent v%s\n", client.AgentVersion)
		return
	}

	if sub == "uninstall-service" {
		if err := platform.UninstallService(); err != nil {
			log.Fatalf("Dienst konnte nicht deinstalliert werden: %v", err)
		}
		fmt.Println("ReleaseVault Agent Dienst wurde entfernt.")
		return
	}

	fs := flag.NewFlagSet(sub, flag.ExitOnError)
	serverURL := fs.String("server", os.Getenv("RV_SERVER_URL"), "URL der ReleaseVault Web-App (z. B. https://rv.example.com)")
	token := fs.String("token", os.Getenv("RV_AGENT_TOKEN"), "Agent-Token aus der Web-App")
	insecure := fs.Bool("insecure", os.Getenv("RV_INSECURE_TLS") == "true", "Selbstsignierte TLS-Zertifikate akzeptieren")
	configPath := fs.String("config", os.Getenv("RV_AGENT_CONFIG"), "Optionaler Pfad zu agent-config.json")
	_ = fs.Parse(args)

	cfg := client.Config{
		ServerURL:   *serverURL,
		Token:       *token,
		InsecureTLS: *insecure,
	}
	if *configPath != "" {
		data, err := os.ReadFile(*configPath)
		if err != nil {
			log.Fatalf("Konfigurationsdatei konnte nicht gelesen werden: %v", err)
		}
		var fileCfg client.Config
		if err := json.Unmarshal(data, &fileCfg); err != nil {
			log.Fatalf("Ungültige JSON-Konfiguration: %v", err)
		}
		if cfg.ServerURL == "" {
			cfg.ServerURL = fileCfg.ServerURL
		}
		if cfg.Token == "" {
			cfg.Token = fileCfg.Token
		}
		if !cfg.InsecureTLS {
			cfg.InsecureTLS = fileCfg.InsecureTLS
		}
	}

	if cfg.ServerURL == "" || cfg.Token == "" {
		log.Fatalf("Sowohl --server (RV_SERVER_URL) als auch --token (RV_AGENT_TOKEN) müssen angegeben werden.")
	}

	if sub == "install-service" {
		exe, err := os.Executable()
		if err != nil {
			log.Fatalf("Pfad zur eigenen Binary nicht ermittelbar: %v", err)
		}
		if err := platform.InstallService(exe, cfg.ServerURL, cfg.Token, cfg.InsecureTLS); err != nil {
			log.Fatalf("Dienst-Installation fehlgeschlagen: %v", err)
		}
		fmt.Println("ReleaseVault Agent wurde erfolgreich als Systemdienst installiert und gestartet!")
		return
	}

	runner := client.New(cfg)

	// If launched by Windows Service Control Manager, run in service mode
	handled, err := platform.RunAsServiceIfManaged(runner.Run)
	if err != nil {
		log.Fatalf("Windows-Dienst-Fehler: %v", err)
	}
	if handled {
		return
	}

	// Foreground / systemd mode
	stop := make(chan struct{})
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("[agent] Beende Agent...")
		close(stop)
	}()

	runner.Run(stop)
}
