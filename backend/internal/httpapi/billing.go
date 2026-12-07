package httpapi

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/labstack/echo/v4"

	"github.com/oneaction/oneaction/backend/internal/auth"
	"github.com/oneaction/oneaction/backend/internal/billing"
	"github.com/oneaction/oneaction/backend/internal/repo"
)

// effectivePlan: a paid plan only counts while its Stripe status is active.
func (s *Server) effectivePlan(sub repo.Subscription) billing.Plan {
	expiredManual := sub.Source == "manual" && sub.CurrentPeriodEnd != nil && sub.CurrentPeriodEnd.Before(time.Now())
	if billing.ActiveStatus(sub.Status) && !expiredManual {
		if p, ok := s.Catalog.Get(sub.Plan); ok {
			return p
		}
	}
	p, _ := s.Catalog.Get(billing.Free)
	return p
}

func (s *Server) billingEnabled() bool { return s.Billing != nil && s.Billing.Enabled() }

// checkLimit returns a 402 error when the user's plan does not allow more.
func (s *Server) checkLimit(c echo.Context, what string) error {
	ctx := c.Request().Context()
	uid := auth.UserID(c)
	sub, err := s.Repo.Subscription(ctx, uid)
	if err != nil {
		return err
	}
	plan := s.effectivePlan(sub)
	u, err := s.Repo.Usage(ctx, uid)
	if err != nil {
		return err
	}
	switch what {
	case "domain":
		if u.Domains >= plan.MaxDomains {
			return echo.NewHTTPError(http.StatusPaymentRequired,
				fmt.Sprintf("The %s plan allows %d domain(s). Upgrade on the Billing page to add more.", plan.Name, plan.MaxDomains))
		}
	case "scan":
		if u.ScansThisMonth >= plan.MaxScansMonth {
			return echo.NewHTTPError(http.StatusPaymentRequired,
				fmt.Sprintf("The %s plan allows %d scans per month. Upgrade on the Billing page for more.", plan.Name, plan.MaxScansMonth))
		}
	}
	return nil
}

func (s *Server) listPlans(c echo.Context) error {
	type planOut struct {
		billing.Plan
		Purchasable bool `json:"purchasable"`
	}
	out := []planOut{}
	for _, p := range s.Catalog.All() {
		out = append(out, planOut{p, s.billingEnabled() && p.Purchasable()})
	}
	return c.JSON(http.StatusOK, out)
}

func (s *Server) getBilling(c echo.Context) error {
	ctx := c.Request().Context()
	uid := auth.UserID(c)
	sub, err := s.Repo.Subscription(ctx, uid)
	if err != nil {
		return err
	}
	u, err := s.Repo.Usage(ctx, uid)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{
		"plan":            s.effectivePlan(sub),
		"subscription":    sub,
		"usage":           u,
		"billing_enabled": s.billingEnabled(),
		"has_customer":    sub.StripeCustomerID != nil,
	})
}

type checkoutReq struct {
	Plan string `json:"plan"`
}

func (s *Server) checkout(c echo.Context) error {
	if !s.billingEnabled() {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Payments are not configured yet.")
	}
	var req checkoutReq
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid body")
	}
	plan, ok := s.Catalog.Get(req.Plan)
	if !ok || !plan.Purchasable() {
		return echo.NewHTTPError(http.StatusBadRequest, "unknown or unavailable plan")
	}
	ctx := c.Request().Context()
	uid := auth.UserID(c)
	sub, err := s.Repo.Subscription(ctx, uid)
	if err != nil {
		return err
	}
	if billing.ActiveStatus(sub.Status) && sub.Plan != billing.Free {
		return echo.NewHTTPError(http.StatusConflict, "You already have a subscription. Use \"Manage subscription\" to change plans.")
	}
	customerID, err := s.ensureCustomer(c, sub)
	if err != nil {
		return err
	}
	url, err := s.Billing.CheckoutURL(ctx, customerID, uid, plan.StripePriceID,
		s.FrontendURL+"/billing?checkout=success", s.FrontendURL+"/billing?checkout=cancelled")
	if err != nil {
		log.Printf("stripe checkout: %v", err)
		return echo.NewHTTPError(http.StatusBadGateway, "could not start checkout")
	}
	return c.JSON(http.StatusOK, map[string]string{"url": url})
}

func (s *Server) ensureCustomer(c echo.Context, sub repo.Subscription) (string, error) {
	if sub.StripeCustomerID != nil {
		return *sub.StripeCustomerID, nil
	}
	ctx := c.Request().Context()
	u, err := s.Repo.UserByID(ctx, auth.UserID(c))
	if err != nil {
		return "", err
	}
	id, err := s.Billing.CreateCustomer(ctx, u.ID, u.Email)
	if err != nil {
		log.Printf("stripe customer: %v", err)
		return "", echo.NewHTTPError(http.StatusBadGateway, "could not create billing customer")
	}
	return id, s.Repo.SetStripeCustomer(ctx, u.ID, id)
}

func (s *Server) portal(c echo.Context) error {
	if !s.billingEnabled() {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Payments are not configured yet.")
	}
	ctx := c.Request().Context()
	sub, err := s.Repo.Subscription(ctx, auth.UserID(c))
	if err != nil {
		return err
	}
	if sub.StripeCustomerID == nil {
		return echo.NewHTTPError(http.StatusBadRequest, "no billing account yet")
	}
	url, err := s.Billing.PortalURL(ctx, *sub.StripeCustomerID, s.FrontendURL+"/billing")
	if err != nil {
		log.Printf("stripe portal: %v", err)
		return echo.NewHTTPError(http.StatusBadGateway, "could not open billing portal")
	}
	return c.JSON(http.StatusOK, map[string]string{"url": url})
}

// stripeWebhook is the only source of truth for plan changes: the browser
// redirect after checkout never upgrades anyone by itself.
func (s *Server) stripeWebhook(c echo.Context) error {
	if !s.billingEnabled() {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "billing disabled")
	}
	payload, err := io.ReadAll(io.LimitReader(c.Request().Body, 64<<10))
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "read body")
	}
	ev, err := s.Billing.ParseWebhook(payload, c.Request().Header.Get("Stripe-Signature"))
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid signature")
	}
	ctx := c.Request().Context()
	fresh, err := s.Repo.RecordStripeEvent(ctx, ev.ID, ev.Type)
	if err != nil {
		return err
	}
	if !fresh || ev.Subscription == nil {
		return c.NoContent(http.StatusOK)
	}
	u := ev.Subscription
	plan := billing.Free
	if p, ok := s.Catalog.ByPriceID(u.PriceID); ok {
		plan = p.ID
	}
	var periodEnd *time.Time
	if u.CurrentPeriodEnd > 0 {
		t := time.Unix(u.CurrentPeriodEnd, 0).UTC()
		periodEnd = &t
	}
	err = s.Repo.ApplySubscription(ctx, u.CustomerID, u.ID, plan, u.Status, periodEnd, u.CancelAtPeriodEnd)
	if errors.Is(err, repo.ErrNotFound) {
		log.Printf("stripe webhook %s: no user for customer %s", ev.ID, u.CustomerID)
		return c.NoContent(http.StatusOK)
	}
	if err != nil {
		_ = s.Repo.ForgetStripeEvent(ctx, ev.ID) // let Stripe retry
		return err
	}
	return c.NoContent(http.StatusOK)
}
