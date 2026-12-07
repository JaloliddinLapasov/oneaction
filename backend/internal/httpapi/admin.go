package httpapi

import (
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v4"

	"github.com/oneaction/oneaction/backend/internal/auth"
	"github.com/oneaction/oneaction/backend/internal/billing"
	"github.com/oneaction/oneaction/backend/internal/repo"
)

const currentUserKey = "auth.user"

var (
	errDisabled  = echo.NewHTTPError(http.StatusForbidden, "account disabled")
	errForbidden = echo.NewHTTPError(http.StatusForbidden, "admin only")
)

// loadUser runs after JWT validation on every protected route: a token is not
// enough on its own, the account must still exist and not be disabled.
func (s *Server) loadUser(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		u, err := s.Repo.UserByID(c.Request().Context(), auth.UserID(c))
		if errors.Is(err, repo.ErrNotFound) {
			return echo.NewHTTPError(http.StatusUnauthorized, "user no longer exists")
		}
		if err != nil {
			return err
		}
		if u.Disabled() {
			return errDisabled
		}
		c.Set(currentUserKey, u)
		return next(c)
	}
}

func currentUser(c echo.Context) repo.User {
	u, _ := c.Get(currentUserKey).(repo.User)
	return u
}

func (s *Server) requireAdmin(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if !currentUser(c).IsAdmin() {
			return errForbidden
		}
		return next(c)
	}
}

func (s *Server) isEnvAdmin(email string) bool {
	return slices.Contains(s.AdminEmails, strings.ToLower(email))
}

// ---------- read ----------

func (s *Server) adminStats(c echo.Context) error {
	st, err := s.Repo.AdminStats(c.Request().Context())
	if err != nil {
		return err
	}
	mrr := 0
	for planID, n := range st.PaidByPlan {
		if p, ok := s.Catalog.Get(planID); ok {
			mrr += p.PriceUSD * n
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"stats": st, "mrr_usd": mrr, "billing_enabled": s.billingEnabled()})
}

func (s *Server) adminUsers(c echo.Context) error {
	limit, _ := strconv.Atoi(c.QueryParam("limit"))
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	users, err := s.Repo.AdminListUsers(c.Request().Context(), strings.TrimSpace(c.QueryParam("q")), limit)
	if err != nil {
		return err
	}
	type row struct {
		repo.AdminUser
		EnvAdmin bool `json:"env_admin"` // listed in ADMIN_EMAILS: role cannot be changed here
	}
	out := make([]row, 0, len(users))
	for _, u := range users {
		out = append(out, row{u, s.isEnvAdmin(u.Email)})
	}
	return c.JSON(http.StatusOK, out)
}

func (s *Server) adminAudit(c echo.Context) error {
	log, err := s.Repo.AuditLog(c.Request().Context(), 200)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, log)
}

// ---------- write ----------

func (s *Server) targetUser(c echo.Context) (repo.User, error) {
	id := c.Param("id")
	if !validID(id) {
		return repo.User{}, echo.NewHTTPError(http.StatusNotFound, "user not found")
	}
	u, err := s.Repo.UserByID(c.Request().Context(), id)
	if errors.Is(err, repo.ErrNotFound) {
		return u, echo.NewHTTPError(http.StatusNotFound, "user not found")
	}
	return u, err
}

type updateUserReq struct {
	Role     *string `json:"role"`
	Disabled *bool   `json:"disabled"`
	CanScan  *bool   `json:"can_scan"`
}

func (s *Server) adminUpdateUser(c echo.Context) error {
	var req updateUserReq
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid body")
	}
	ctx := c.Request().Context()
	admin := currentUser(c)
	target, err := s.targetUser(c)
	if err != nil {
		return err
	}
	self := target.ID == admin.ID

	if req.Role != nil {
		role := *req.Role
		if role != "user" && role != "admin" {
			return echo.NewHTTPError(http.StatusBadRequest, "role must be user or admin")
		}
		if role != "admin" && (self || s.isEnvAdmin(target.Email)) {
			return echo.NewHTTPError(http.StatusConflict, "cannot remove admin role from yourself or from an ADMIN_EMAILS account")
		}
		if role != target.Role {
			if err := s.Repo.SetUserRole(ctx, target.ID, role); err != nil {
				return err
			}
			_ = s.Repo.Audit(ctx, admin, "set_role", &target, map[string]string{"from": target.Role, "to": role})
		}
	}
	if req.Disabled != nil && *req.Disabled != target.Disabled() {
		if *req.Disabled && (self || s.isEnvAdmin(target.Email)) {
			return echo.NewHTTPError(http.StatusConflict, "cannot disable yourself or an ADMIN_EMAILS account")
		}
		if err := s.Repo.SetUserDisabled(ctx, target.ID, *req.Disabled); err != nil {
			return err
		}
		action := "enable_user"
		if *req.Disabled {
			action = "disable_user"
		}
		_ = s.Repo.Audit(ctx, admin, action, &target, nil)
	}
	if req.CanScan != nil && *req.CanScan != target.CanScan {
		if err := s.Repo.SetUserCanScan(ctx, target.ID, *req.CanScan); err != nil {
			return err
		}
		action := "allow_scans"
		if !*req.CanScan {
			action = "block_scans"
		}
		_ = s.Repo.Audit(ctx, admin, action, &target, nil)
	}
	u, err := s.Repo.UserByID(ctx, target.ID)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, u)
}

type setPlanReq struct {
	Plan   string `json:"plan"`
	Months int    `json:"months"` // 0 = no end date
}

// adminSetPlan grants a plan by hand (no charge). Stripe-managed
// subscriptions must be cancelled first so the two do not fight.
func (s *Server) adminSetPlan(c echo.Context) error {
	var req setPlanReq
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid body")
	}
	if _, ok := s.Catalog.Get(req.Plan); !ok {
		return echo.NewHTTPError(http.StatusBadRequest, "unknown plan")
	}
	if req.Months < 0 || req.Months > 120 {
		return echo.NewHTTPError(http.StatusBadRequest, "months must be 0-120")
	}
	ctx := c.Request().Context()
	target, err := s.targetUser(c)
	if err != nil {
		return err
	}
	sub, err := s.Repo.Subscription(ctx, target.ID)
	if err != nil {
		return err
	}
	if sub.Source == "stripe" && sub.StripeSubscriptionID != nil && billing.ActiveStatus(sub.Status) {
		return echo.NewHTTPError(http.StatusConflict, "user has an active Stripe subscription; cancel it first")
	}
	var until *time.Time
	if req.Months > 0 && req.Plan != billing.Free {
		t := time.Now().UTC().AddDate(0, req.Months, 0)
		until = &t
	}
	if err := s.Repo.SetManualPlan(ctx, target.ID, req.Plan, until); err != nil {
		return err
	}
	_ = s.Repo.Audit(ctx, currentUser(c), "set_plan", &target, map[string]any{"from": sub.Plan, "to": req.Plan, "months": req.Months})
	return c.NoContent(http.StatusNoContent)
}

func (s *Server) adminCancelSubscription(c echo.Context) error {
	ctx := c.Request().Context()
	target, err := s.targetUser(c)
	if err != nil {
		return err
	}
	sub, err := s.Repo.Subscription(ctx, target.ID)
	if err != nil {
		return err
	}
	if !billing.ActiveStatus(sub.Status) {
		return echo.NewHTTPError(http.StatusConflict, "no active subscription")
	}
	if sub.Source == "stripe" && sub.StripeSubscriptionID != nil {
		if !s.billingEnabled() {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "Payments are not configured yet.")
		}
		if err := s.Billing.CancelSubscription(ctx, *sub.StripeSubscriptionID); err != nil {
			log.Printf("stripe cancel: %v", err)
			return echo.NewHTTPError(http.StatusBadGateway, "Stripe could not cancel the subscription")
		}
	}
	// Reflect it immediately; the Stripe webhook will confirm the same state.
	if err := s.Repo.MarkSubscriptionCanceled(ctx, target.ID); err != nil {
		return err
	}
	_ = s.Repo.Audit(ctx, currentUser(c), "cancel_subscription", &target, map[string]string{"plan": sub.Plan, "source": sub.Source})
	return c.NoContent(http.StatusNoContent)
}
