package main

import (
	"context"
	"crypto/rand"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/oneaction/oneaction/backend/internal/auth"
	"github.com/oneaction/oneaction/backend/internal/billing"
	"github.com/oneaction/oneaction/backend/internal/config"
	"github.com/oneaction/oneaction/backend/internal/database"
	"github.com/oneaction/oneaction/backend/internal/envfile"
	"github.com/oneaction/oneaction/backend/internal/httpapi"
	"github.com/oneaction/oneaction/backend/internal/queue"
	"github.com/oneaction/oneaction/backend/internal/repo"
	"github.com/oneaction/oneaction/backend/internal/verification"
)

func main() {
	if p, err := envfile.Load(); err != nil {
		log.Fatalf("read .env: %v", err)
	} else if p != "" {
		log.Printf("loaded settings from %s", p)
	}
	cfg := config.Load()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	secret := []byte(cfg.JWTSecret)
	if len(secret) < 32 {
		if cfg.Production() {
			log.Fatal("JWT_SECRET must be set to at least 32 characters in production")
		}
		log.Println("WARNING: JWT_SECRET not set; using a random secret (tokens reset on restart)")
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}

	pool, err := database.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer pool.Close()
	if err := database.Migrate(ctx, pool); err != nil {
		log.Fatalf("migrate: %v", err)
	}

	r := repo.New(pool)
	if err := r.PromoteAdmins(ctx, cfg.AdminEmails); err != nil {
		log.Fatalf("admins: %v", err)
	}
	if len(cfg.AdminEmails) == 0 {
		log.Println("ADMIN_EMAILS not set: no one can open the admin panel")
	}

	q, err := queue.NewRedis(cfg.RedisURL)
	if err != nil {
		log.Fatalf("redis: %v", err)
	}
	defer q.Close()
	if err := q.Ping(ctx); err != nil {
		log.Fatalf("redis ping: %v", err)
	}

	var payments billing.Provider
	if st := billing.NewStripe(cfg.StripeSecretKey, cfg.StripeWebhookSecret); st != nil {
		payments = st
		log.Println("billing: Stripe enabled")
	} else {
		log.Println("billing: STRIPE_SECRET_KEY not set, everyone stays on the Free plan")
	}

	e := httpapi.New(httpapi.Deps{
		Repo:       r,
		Tokens:     auth.NewTokens(secret, auth.DefaultTTL),
		Verifier:   verification.NewDefaultVerifier(),
		Queue:      q,
		CORSOrigin: cfg.CORSOrigin,

		Catalog:     billing.NewCatalog(cfg.StripePricePro, cfg.StripePriceBusiness),
		Billing:     payments,
		FrontendURL: cfg.FrontendURL,
		AdminEmails: cfg.AdminEmails,
	})

	go func() {
		log.Printf("ONEAction API listening on %s", cfg.HTTPAddr)
		if err := e.Start(cfg.HTTPAddr); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = e.Shutdown(shutdownCtx)
}
