package httpapi

import (
	"errors"
	"net/http"

	"github.com/labstack/echo/v4"

	"github.com/oneaction/oneaction/backend/internal/auth"
	"github.com/oneaction/oneaction/backend/internal/repo"
	"github.com/oneaction/oneaction/backend/internal/verification"
)

type createScanReq struct {
	DomainID string `json:"domain_id"`
}

// createScan enforces the core rule: unverified domains are never scanned,
// and a user can only scan domains they own.
func (s *Server) createScan(c echo.Context) error {
	var req createScanReq
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid body")
	}
	if !validID(req.DomainID) {
		return echo.NewHTTPError(http.StatusNotFound, "domain not found")
	}
	ctx := c.Request().Context()
	d, err := s.Repo.DomainForOwner(ctx, auth.UserID(c), req.DomainID)
	if errors.Is(err, repo.ErrNotFound) {
		return echo.NewHTTPError(http.StatusNotFound, "domain not found")
	}
	if err != nil {
		return err
	}
	if !d.Verified() {
		return echo.NewHTTPError(http.StatusForbidden, verification.ErrNotVerified.Error())
	}
	if !currentUser(c).CanScan {
		return echo.NewHTTPError(http.StatusForbidden, "scanning is disabled for this account")
	}
	if err := s.checkLimit(c, "scan"); err != nil {
		return err
	}
	scan, err := s.Repo.CreateScan(ctx, d.ID)
	if err != nil {
		return err
	}
	if err := s.Queue.EnqueueScan(ctx, scan.ID); err != nil {
		_ = s.Repo.SetScanFailed(ctx, scan.ID, "could not enqueue job")
		return echo.NewHTTPError(http.StatusServiceUnavailable, "scan queue unavailable")
	}
	scan.Domain = d.Name
	return c.JSON(http.StatusAccepted, scan)
}

func (s *Server) listScans(c echo.Context) error {
	scans, err := s.Repo.ListScans(c.Request().Context(), auth.UserID(c))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, scans)
}

func (s *Server) getScan(c echo.Context) error {
	id := c.Param("id")
	if !validID(id) {
		return echo.NewHTTPError(http.StatusNotFound, "scan not found")
	}
	ctx := c.Request().Context()
	scan, err := s.Repo.ScanForOwner(ctx, auth.UserID(c), id)
	if errors.Is(err, repo.ErrNotFound) {
		return echo.NewHTTPError(http.StatusNotFound, "scan not found")
	}
	if err != nil {
		return err
	}
	techs, err := s.Repo.Technologies(ctx, id)
	if err != nil {
		return err
	}
	findings, err := s.Repo.Findings(ctx, id)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"scan": scan, "technologies": techs, "findings": findings})
}
