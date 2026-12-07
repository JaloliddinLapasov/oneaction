package httpapi

import (
	"errors"
	"net/http"
	"net/mail"
	"strings"

	"github.com/labstack/echo/v4"

	"github.com/oneaction/oneaction/backend/internal/auth"
	"github.com/oneaction/oneaction/backend/internal/repo"
)

const minPasswordLen = 10

type credentials struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) tokenResponse(c echo.Context, status int, u repo.User) error {
	tok, exp, err := s.Tokens.Issue(u.ID)
	if err != nil {
		return err
	}
	return c.JSON(status, map[string]any{"token": tok, "expires_at": exp, "user": u})
}

func (s *Server) register(c echo.Context) error {
	var req credentials
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid body")
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if addr, err := mail.ParseAddress(email); err != nil || addr.Address != email {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid email")
	}
	if len(req.Password) < minPasswordLen || len(req.Password) > 256 {
		return echo.NewHTTPError(http.StatusBadRequest, "password must be 10-256 characters")
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		return err
	}
	ctx := c.Request().Context()
	u, err := s.Repo.CreateUser(ctx, email, hash)
	if errors.Is(err, repo.ErrDuplicate) {
		return echo.NewHTTPError(http.StatusConflict, "email already registered")
	}
	if err != nil {
		return err
	}
	if s.isEnvAdmin(u.Email) {
		if err := s.Repo.SetUserRole(ctx, u.ID, "admin"); err != nil {
			return err
		}
		u.Role = "admin"
	}
	return s.tokenResponse(c, http.StatusCreated, u)
}

func (s *Server) login(c echo.Context) error {
	var req credentials
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid body")
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	u, err := s.Repo.UserByEmail(c.Request().Context(), email)
	if errors.Is(err, repo.ErrNotFound) {
		auth.DummyCheck(req.Password)
		return echo.NewHTTPError(http.StatusUnauthorized, "invalid email or password")
	}
	if err != nil {
		return err
	}
	ok, err := auth.CheckPassword(req.Password, u.PasswordHash)
	if err != nil || !ok {
		return echo.NewHTTPError(http.StatusUnauthorized, "invalid email or password")
	}
	if u.Disabled() {
		return errDisabled
	}
	return s.tokenResponse(c, http.StatusOK, u)
}

func (s *Server) me(c echo.Context) error {
	return c.JSON(http.StatusOK, currentUser(c))
}
