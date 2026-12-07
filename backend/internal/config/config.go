// Package config loads runtime settings from environment variables.
package config

import (
	"os"
	"strings"
)

type Config struct {
	Env         string // "development" or "production"
	HTTPAddr    string
	DatabaseURL string
	RedisURL    string
	JWTSecret   string // required in production; at least 32 random bytes
	CORSOrigin  string

	FrontendURL         string
	StripeSecretKey     string
	StripeWebhookSecret string
	StripePricePro      string
	StripePriceBusiness string

	AdminEmails []string // ADMIN_EMAILS, comma separated
}

func Load() Config {
	return Config{
		Env:         getenv("APP_ENV", "development"),
		HTTPAddr:    getenv("API_ADDR", ":8080"),
		DatabaseURL: getenv("DATABASE_URL", "postgres://oneaction:oneaction@localhost:5432/oneaction?sslmode=disable"),
		RedisURL:    getenv("REDIS_URL", "redis://localhost:6379/0"),
		JWTSecret:   os.Getenv("JWT_SECRET"),
		CORSOrigin:  getenv("CORS_ORIGIN", "http://localhost:3000"),

		FrontendURL:         getenv("FRONTEND_URL", "http://localhost:3000"),
		StripeSecretKey:     os.Getenv("STRIPE_SECRET_KEY"),
		StripeWebhookSecret: os.Getenv("STRIPE_WEBHOOK_SECRET"),
		StripePricePro:      os.Getenv("STRIPE_PRICE_PRO"),
		StripePriceBusiness: os.Getenv("STRIPE_PRICE_BUSINESS"),

		AdminEmails: splitList(os.Getenv("ADMIN_EMAILS")),
	}
}

func (c Config) Production() bool { return c.Env == "production" }

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			out = append(out, p)
		}
	}
	return out
}
