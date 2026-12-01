package config

import (
	"os"
	"strings"
)

// Config holds runtime settings for the ingest control-plane service.
type Config struct {
	DatabaseURL             string
	NATSURL                 string
	Port                    string
	AlertmanagerBearerToken string
}

// Load reads configuration from environment variables with safe local defaults.
func Load() Config {
	return Config{
		DatabaseURL:             getEnv("DATABASE_URL", "postgres://aiops_app:<password>@127.0.0.1:5433/aiops_db"),
		NATSURL:                 getEnv("NATS_URL", "nats://127.0.0.1:4222"),
		Port:                    getEnv("PORT", "8081"),
		AlertmanagerBearerToken: getEnv("ALERTMANAGER_BEARER_TOKEN", "dev-token"),
	}
}

func getEnv(key, fallback string) string {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	return val
}

