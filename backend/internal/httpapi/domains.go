package httpapi

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/oneaction/oneaction/backend/internal/auth"
	"github.com/oneaction/oneaction/backend/internal/repo"
	"github.com/oneaction/oneaction/backend/internal/verification"
)

var domainRe = regexp.MustCompile(`^(?i)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func validID(id string) bool { return uuid.Validate(id) == nil }

type createDomainReq struct {
	Name   string              `json:"name"`
	Method verification.Method `json:"method"`
}

func (s *Server) listDomains(c echo.Context) error {
	ds, err := s.Repo.ListDomains(c.Request().Context(), auth.UserID(c))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, ds)
}

func (s *Server) createDomain(c echo.Context) error {
	var req createDomainReq
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid body")
	}
	// People paste "https://www.site.uz/" — keep only the host.
	name := verification.NormalizeDomain(req.Name)
	if !domainRe.MatchString(name) {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid domain name")
	}
	switch req.Method {
	case verification.MethodDNS, verification.MethodFile, verification.MethodMeta:
	default:
		req.Method = verification.MethodMeta // easiest for most hosting
	}
	if err := s.checkLimit(c, "domain"); err != nil {
		return err
	}
	token, err := verification.NewToken()
	if err != nil {
		return err
	}
	d, err := s.Repo.CreateDomain(c.Request().Context(), auth.UserID(c), name, string(req.Method), token)
	if errors.Is(err, repo.ErrDuplicate) {
		return echo.NewHTTPError(http.StatusConflict, "domain already added")
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, domainDetail(d))
}

// domainDetail includes the challenge for every method so the owner can pick
// whichever is easiest; a check accepts any of them.
func domainDetail(d repo.Domain) map[string]any {
	return map[string]any{
		"domain": d,
		"token":  d.Token,
		"meta": map[string]string{
			"name":    verification.MetaName,
			"content": d.Token,
			"tag":     `<meta name="` + verification.MetaName + `" content="` + d.Token + `" />`,
			"url":     "https://" + d.Name + "/",
		},
		"file": map[string]string{
			"filename": verification.FileName,
			"url":      "https://" + d.Name + verification.FilePath,
			"alt_url":  "https://" + d.Name + verification.WellKnownPath,
			"content":  d.Token,
		},
		"dns": map[string]string{
			"type":  "TXT",
			"host":  verification.DNSHost,
			"name":  verification.DNSRecordPrefix + d.Name,
			"value": verification.DNSValuePrefix + d.Token,
		},
	}
}

func (s *Server) getDomain(c echo.Context) error {
	id := c.Param("id")
	if !validID(id) {
		return echo.NewHTTPError(http.StatusNotFound, "domain not found")
	}
	d, err := s.Repo.DomainForOwner(c.Request().Context(), auth.UserID(c), id)
	if errors.Is(err, repo.ErrNotFound) {
		return echo.NewHTTPError(http.StatusNotFound, "domain not found")
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, domainDetail(d))
}

func (s *Server) verifyDomain(c echo.Context) error {
	id := c.Param("id")
	if !validID(id) {
		return echo.NewHTTPError(http.StatusNotFound, "domain not found")
	}
	uid := auth.UserID(c)
	d, err := s.Repo.DomainForOwner(c.Request().Context(), uid, id)
	if errors.Is(err, repo.ErrNotFound) {
		return echo.NewHTTPError(http.StatusNotFound, "domain not found")
	}
	if err != nil {
		return err
	}
	if d.VerifiedAt != nil {
		return c.JSON(http.StatusOK, map[string]any{"verified": true, "method": d.Method, "domain": d, "checks": []any{}})
	}
	ctx, cancel := context.WithTimeout(c.Request().Context(), 20*time.Second)
	defer cancel()
	res := s.Verifier.Check(ctx, d.Name, d.Token)
	if !res.Verified {
		return c.JSON(http.StatusUnprocessableEntity, map[string]any{
			"verified": false, "error": res.Summary(), "checks": res.Checks,
		})
	}
	d, err = s.Repo.MarkDomainVerified(c.Request().Context(), uid, id, string(res.Method))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"verified": true, "method": res.Method, "domain": d, "checks": res.Checks})
}
