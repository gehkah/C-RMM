package health

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/releasevault/releasevault/agent/internal/platform"
	"github.com/releasevault/releasevault/pkg/protocol"
)

type LogFunc = func(level, msg string)

// Check executes the configured healthcheck with retries.
func Check(cfg protocol.TargetConfig, workDir string, logf LogFunc, env ...string) error {
	hcType := strings.ToLower(strings.TrimSpace(cfg.HealthcheckType))
	if hcType == "" || hcType == "none" {
		return nil
	}
	target := strings.TrimSpace(cfg.HealthcheckTarget)
	if target == "" {
		return nil
	}
	timeoutSec := cfg.HealthcheckTimeout
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	retries := cfg.HealthcheckRetries
	if retries <= 0 {
		retries = 3
	}

	if hcType == "http" && cfg.HealthcheckInsecureTLS && strings.HasPrefix(strings.ToLower(target), "https://") {
		logf("warn", "Sicherheitshinweis: TLS-Zertifikatsprüfung ist für diesen HTTPS-Healthcheck deaktiviert (healthcheck_insecure_tls=true).")
	}

	var lastErr error
	for attempt := 1; attempt <= retries; attempt++ {
		logf("info", fmt.Sprintf("Healthcheck (%s: %s) Versuch %d/%d...", hcType, target, attempt, retries))
		switch hcType {
		case "http":
			lastErr = checkHTTP(target, time.Duration(timeoutSec)*time.Second, cfg.HealthcheckInsecureTLS)
		case "tcp":
			lastErr = checkTCP(target, time.Duration(timeoutSec)*time.Second)
		case "command":
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
			out, err := platform.RunShellCommand(ctx, workDir, target, env...)
			cancel()
			if err != nil {
				lastErr = fmt.Errorf("%v (%s)", err, strings.TrimSpace(out))
			} else {
				lastErr = nil
			}
		default:
			return fmt.Errorf("unbekannter Healthcheck-Typ: %s", hcType)
		}
		if lastErr == nil {
			logf("success", "Healthcheck erfolgreich bestanden!")
			return nil
		}
		logf("warn", fmt.Sprintf("Healthcheck Versuch %d fehlgeschlagen: %v", attempt, lastErr))
		if attempt < retries {
			time.Sleep(2 * time.Second)
		}
	}
	return fmt.Errorf("Healthcheck nach %d Versuchen fehlgeschlagen: %w", retries, lastErr)
}

func checkHTTP(url string, timeout time.Duration, insecureSkipVerify bool) error {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify,
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP Status %d", resp.StatusCode)
	}
	return nil
}

func checkTCP(addr string, timeout time.Duration) error {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}
