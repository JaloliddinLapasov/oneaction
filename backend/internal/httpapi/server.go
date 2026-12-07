// Package httpapi wires the public REST API.
package httpapi

import (
	"net/http"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"golang.org/x/time/rate"

	"github.com/oneaction/oneaction/backend/internal/auth"
	"github.com/oneaction/oneaction/backend/internal/billing"
	"github.com/oneaction/oneaction/backend/internal/queue"
	"github.com/oneaction/oneaction/backend/internal/repo"
	"github.com/oneaction/oneaction/backend/internal/verification"
)

type Deps struct {
	Repo       *repo.Repo
	Tokens     *auth.Tokens
	Verifier   verification.Verifier
	Queue      queue.Publisher
	CORSOrigin string

	Catalog     *billing.Catalog
	Billing     billing.Provider // nil or disabled: everyone stays on Free
	FrontendURL string           // for Stripe success/cancel/return URLs

	AdminEmails []string // lower-case; these accounts are always admins (ADMIN_EMAILS)
}

type Server struct{ Deps }

func New(d Deps) *echo.Echo {
	if d.Catalog == nil {
		d.Catalog = billing.NewCatalog("", "")
	}
	s := &Server{d}

	e := echo.New()
	e.HideBanner = true
	e.Use(middleware.Recover(), middleware.RequestID(), middleware.Logger())
	e.Use(middleware.BodyLimit("64K"))
	e.Use(middleware.SecureWithConfig(middleware.SecureConfig{
		XSSProtection: "0", ContentTypeNosniff: "nosniff", XFrameOptions: "DENY",
	}))
	if d.CORSOrigin != "" {
		e.Use(middleware.CORSWithConfig(middleware.CORSConfig{
			AllowOrigins: []string{d.CORSOrigin},
			AllowHeaders: []string{echo.HeaderContentType, echo.HeaderAuthorization},
		}))
	}

	e.GET("/healthz", s.health)

	api := e.Group("/api/v1")
	api.GET("/hello", s.hello)

	// Brute-force protection on auth endpoints: ~10 requests/minute per IP.
	authLimiter := middleware.RateLimiter(middleware.NewRateLimiterMemoryStoreWithConfig(
		middleware.RateLimiterMemoryStoreConfig{Rate: rate.Limit(10.0 / 60), Burst: 10}))
	a := api.Group("/auth", authLimiter)
	a.POST("/register", s.register)
	a.POST("/login", s.login)

	api.GET("/billing/plans", s.listPlans)
	api.POST("/billing/webhook", s.stripeWebhook) // authenticated by Stripe signature

	p := api.Group("", d.Tokens.Middleware(), s.loadUser)
	p.GET("/me", s.me)
	p.GET("/domains", s.listDomains)
	p.POST("/domains", s.createDomain)
	p.GET("/domains/:id", s.getDomain)
	p.POST("/domains/:id/verify", s.verifyDomain)
	p.GET("/scans", s.listScans)
	p.POST("/scans", s.createScan)
	p.GET("/scans/:id", s.getScan)
	p.GET("/billing", s.getBilling)
	p.POST("/billing/checkout", s.checkout)
	p.POST("/billing/portal", s.portal)

	adm := p.Group("/admin", s.requireAdmin)
	adm.GET("/stats", s.adminStats)
	adm.GET("/users", s.adminUsers)
	adm.PATCH("/users/:id", s.adminUpdateUser)
	adm.POST("/users/:id/plan", s.adminSetPlan)
	adm.POST("/users/:id/cancel-subscription", s.adminCancelSubscription)
	adm.GET("/audit", s.adminAudit)
	return e
}

func (s *Server) health(c echo.Context) error {
	return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) hello(c echo.Context) error {
	return c.JSON(http.StatusOK, map[string]string{"message": "Hello from ONEAction API"})
}
