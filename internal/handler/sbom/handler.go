// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

package sbom

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"ex-sbom/internal/domain"
	"ex-sbom/internal/handler/middleware"
	"ex-sbom/internal/repository"
	ssbom "ex-sbom/internal/service/sbom"
	psvc "ex-sbom/internal/service/workspace"
	"ex-sbom/util"
	"ex-sbom/util/msg"

	"github.com/gin-gonic/gin"
)

// MaxSBOMUploadBytes is the maximum accepted size for an uploaded SBOM file.
// Requests exceeding this limit are rejected with HTTP 413 before parsing.
const MaxSBOMUploadBytes int64 = 50 << 20 // 50 MiB

// Handler holds SBOM-related HTTP handlers.
type Handler struct {
	sbomSvc    *ssbom.Service
	projectSvc *psvc.Service
	previewKey [sha256.Size]byte
}

// New creates a new SBOM Handler.
func New(sbomSvc *ssbom.Service, projectSvc *psvc.Service) *Handler {
	h := &Handler{
		sbomSvc:    sbomSvc,
		projectSvc: projectSvc,
	}
	if _, err := rand.Read(h.previewKey[:]); err != nil {
		panic(fmt.Errorf("generate preview token key: %w", err))
	}
	return h
}

// List returns the versions of all currently loaded SBOMs for a project.
// GET /projects/:id/sboms
func (h *Handler) List(c *gin.Context) {
	projectID, ok := middleware.GetProjectID(c)
	if !ok {
		return
	}

	versions := h.sbomSvc.List(projectID)
	if versions == nil {
		versions = []domain.Version{}
	}

	c.JSON(http.StatusOK, gin.H{msg.RespData: versions})
}

type versionListItem struct {
	Version        domain.Version        `json:"version"`
	CreatedAt      time.Time             `json:"created_at"`
	VulnCount      *int                  `json:"vuln_count,omitempty"`
	SeverityCounts *ssbom.SeverityCounts `json:"severity_counts,omitempty"`
	SeverityDelta  *ssbom.SeverityCounts `json:"severity_delta,omitempty"`
}

// ListVersions returns all stored SBOM versions for a project, newest first.
// GET /projects/:id/versions
func (h *Handler) ListVersions(c *gin.Context) {
	projectID, ok := middleware.GetProjectID(c)
	if !ok {
		return
	}

	versions, err := h.sbomSvc.ListVersions(projectID)
	if err != nil {
		slog.Error("Failed to list versions", "projectID", projectID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{msg.RespErr: err.Error(), msg.RespCode: msg.CodeInternalError})
		return
	}

	items := make([]versionListItem, len(versions))
	for i, v := range versions {
		items[i] = versionListItem{Version: v.Version, CreatedAt: v.CreatedAt}
		if bom, getErr := h.sbomSvc.Get(projectID, v.Version); getErr == nil {
			vc := countVulns(bom)
			sc := ssbom.CountBySeverity(bom)
			items[i].VulnCount = &vc
			items[i].SeverityCounts = &sc
		}
	}
	for i := 0; i < len(items)-1; i++ {
		if items[i].SeverityCounts != nil && items[i+1].SeverityCounts != nil {
			delta := ssbom.DiffSeverityCounts(*items[i+1].SeverityCounts, *items[i].SeverityCounts)
			items[i].SeverityDelta = &delta
		}
	}

	c.JSON(http.StatusOK, gin.H{msg.RespData: items})
}

// Rename updates the version name for an existing SBOM.
// PUT /projects/:id/sboms/:name
func (h *Handler) Rename(c *gin.Context) {
	projectID, ok := middleware.GetProjectID(c)
	if !ok {
		return
	}
	oldVersion := c.Param("name")

	var body struct {
		Version domain.Version `json:"version"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Version == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			msg.RespErr:    fmt.Sprintf(msg.ErrMissingParam, "version"),
			msg.RespCode:   msg.CodeMissingParam,
			msg.RespParams: gin.H{"param": "version"},
		})
		return
	}

	if err := h.sbomSvc.Rename(projectID, oldVersion, body.Version); err != nil {
		if errors.Is(err, repository.ErrVersionNotFound) {
			c.JSON(http.StatusNotFound, gin.H{msg.RespErr: msg.ErrSBOMNotFound, msg.RespCode: msg.CodeSBOMNotFound})
			return
		}
		if errors.Is(err, repository.ErrVersionExists) {
			c.JSON(http.StatusConflict, gin.H{
				msg.RespErr:    fmt.Sprintf("版本「%s」已存在", body.Version),
				msg.RespCode:   msg.CodeVersionExists,
				msg.RespParams: gin.H{"version": body.Version},
			})
			return
		}

		slog.Error("Failed to rename SBOM version", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{msg.RespErr: err.Error(), msg.RespCode: msg.CodeInternalError})
		return
	}

	slog.Info("SBOM version renamed", "from", util.LogSafe(oldVersion), "to", util.LogSafe(body.Version))
	c.JSON(http.StatusOK, gin.H{msg.RespMsg: "ok", msg.RespData: gin.H{"version": body.Version}})
}

// Delete removes an SBOM version and reloads the project.
// DELETE /projects/:id/sboms/:name
func (h *Handler) Delete(c *gin.Context) {
	projectID, ok := middleware.GetProjectID(c)
	if !ok {
		return
	}

	version := c.Param("name")
	if len(version) == 0 {
		slog.Error("Missing SBOM version", "error", msg.ErrMissingParam)
		c.JSON(http.StatusBadRequest, gin.H{
			msg.RespErr:    fmt.Sprintf(msg.ErrMissingParam, "name"),
			msg.RespCode:   msg.CodeMissingParam,
			msg.RespParams: gin.H{"param": "name"},
		})
		return
	}

	if err := h.sbomSvc.Delete(projectID, version); err != nil {
		if errors.Is(err, repository.ErrVersionNotFound) {
			c.JSON(http.StatusNotFound, gin.H{msg.RespErr: msg.ErrSBOMNotFound, msg.RespCode: msg.CodeSBOMNotFound})
			return
		}
		slog.Error("Failed to delete SBOM", "version", util.LogSafe(version), "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{msg.RespErr: err.Error(), msg.RespCode: msg.CodeInternalError})
		return
	}

	versions, corrupted, err := h.projectSvc.Load(projectID)
	if err != nil {
		slog.Error("Failed to reload project", "projectID", projectID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{msg.RespErr: err.Error(), msg.RespCode: msg.CodeInternalError})
		return
	}

	slog.Info("SBOM deleted successfully", "version", util.LogSafe(version))
	data := gin.H{
		"project_id": projectID,
		"sboms":      versions,
	}
	if len(corrupted) > 0 {
		data["corrupted"] = corrupted
	}

	c.JSON(http.StatusOK, gin.H{msg.RespMsg: "ok", msg.RespData: data})
}

// Diff compares two uploaded SBOMs and returns added/removed/changed components.
// GET /projects/:id/diff?a=<sbom name>&b=<sbom name>
func (h *Handler) Diff(c *gin.Context) {
	projectID, ok := middleware.GetProjectID(c)
	if !ok {
		return
	}

	nameA := c.Query("a")
	nameB := c.Query("b")
	if nameA == "" || nameB == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			msg.RespErr:    "both 'a' and 'b' query parameters are required",
			msg.RespCode:   msg.CodeMissingParam,
			msg.RespParams: gin.H{"param": "a,b"},
		})
		return
	}

	result, err := h.sbomSvc.Diff(projectID, nameA, nameB)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{msg.RespErr: err.Error(), msg.RespCode: msg.CodeSBOMNotFound})
		return
	}

	c.JSON(http.StatusOK, gin.H{msg.RespData: result})
}

// Search handles GET /projects/:id/search?q=<query>
func (h *Handler) Search(c *gin.Context) {
	projectID, ok := middleware.GetProjectID(c)
	if !ok {
		return
	}

	query := c.Query("q")
	if query == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			msg.RespErr:    "query parameter 'q' is required",
			msg.RespCode:   msg.CodeMissingParam,
			msg.RespParams: gin.H{"param": "q"},
		})
		return
	}

	results := h.sbomSvc.Search(projectID, query)
	if results == nil {
		results = []ssbom.SearchResult{}
	}

	c.JSON(http.StatusOK, gin.H{
		msg.RespData: gin.H{
			"query":   query,
			"results": results,
			"total":   len(results),
		},
	})
}

// Preview parses an uploaded SBOM file and returns the result without saving to DB.
// POST /projects/:id/sboms/preview
func (h *Handler) Preview(c *gin.Context) {
	projectID, ok := middleware.GetProjectID(c)
	if !ok {
		return
	}

	// Cap the request body so an oversized upload is rejected before it is
	// buffered into memory; MaxBytesReader takes effect during FormFile parsing.
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxSBOMUploadBytes)

	file, fileHeader, err := c.Request.FormFile("file")
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{msg.RespErr: msg.ErrFileTooLarge, msg.RespCode: msg.CodeFileTooLarge})
			return
		}

		c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: msg.ErrBindingJSON, msg.RespCode: msg.CodeInvalidRequest})
		return
	}
	defer file.Close()

	baseName := fileHeader.Filename
	if idx := strings.LastIndex(baseName, "."); idx > 0 {
		baseName = baseName[:idx]
	}

	sbomData, err := io.ReadAll(io.LimitReader(file, MaxSBOMUploadBytes+1))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: msg.ErrBindingJSON, msg.RespCode: msg.CodeInvalidRequest})
		return
	}
	if int64(len(sbomData)) > MaxSBOMUploadBytes {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{msg.RespErr: msg.ErrFileTooLarge, msg.RespCode: msg.CodeFileTooLarge})
		return
	}

	bomResult, sha256Hash, bomTimestamp, err := h.sbomSvc.PreviewContext(c.Request.Context(), sbomData)
	if err != nil {
		switch {
		case errors.Is(err, ssbom.ErrXMLNotSupported):
			c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: msg.ErrXMLNotSupport, msg.RespCode: msg.CodeXMLNotSupported})
		case errors.Is(err, ssbom.ErrInvalidJSON):
			c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: msg.ErrInvalidJSON, msg.RespCode: msg.CodeInvalidJSON})
		case errors.Is(err, ssbom.ErrInvalidFileType):
			c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: msg.ErrFileTypeNotSupport, msg.RespCode: msg.CodeUnsupportedFileType})
		case errors.Is(err, ssbom.ErrInvalidSBOMFormat):
			c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: msg.ErrInvalidSBOM, msg.RespCode: msg.CodeInvalidSBOM})
		case errors.Is(err, ssbom.ErrSPDXParseFailed):
			c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: fmt.Sprintf("%s: %s", msg.ErrParsingSPDX, errCause(err)), msg.RespCode: msg.CodeSPDXParseFailed})
		case errors.Is(err, ssbom.ErrCycloneDXParseFailed):
			c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: fmt.Sprintf("%s: %s", msg.ErrParsingCycloneDX, errCause(err)), msg.RespCode: msg.CodeCycloneDXParseFailed})
		case errors.Is(err, ssbom.ErrScanFailed):
			// Never present an unscanned SBOM as a clean zero-vulnerability result
			c.JSON(http.StatusBadGateway, gin.H{msg.RespErr: err.Error(), msg.RespCode: msg.CodeScanFailed})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{msg.RespErr: err.Error(), msg.RespCode: msg.CodeInternalError})
		}

		return
	}

	if bomResult.ReportSource != nil {
		bomResult.ReportSource.FileName = fileHeader.Filename
		bomResult.ReportSource.FileSHA256 = fmt.Sprintf("%x", sha256.Sum256(sbomData))
	}
	existingVersion, err := h.sbomSvc.FindVersionForSBOM(projectID, sha256Hash, bomResult)
	if err != nil {
		slog.Error("Failed to check duplicate SHA-256", "error", err)
		existingVersion = ""
	}
	previewToken, err := h.previewToken(projectID, sha256Hash, bomTimestamp, bomResult.ReportSource)
	if err != nil {
		slog.Error("Failed to sign SBOM preview", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{msg.RespErr: "failed to sign SBOM preview", msg.RespCode: msg.CodeInternalError})
		return
	}

	goAdvisories := make(map[string][]advisoryCandidates)
	for key, component := range bomResult.ComponentInfo {
		if len(component.Vulns) == 0 || !ssbom.IsGoComponent(bomResult.ReportSource, key, component) {
			continue
		}
		candidates := make([]advisoryCandidates, len(component.Vulns))
		for i, vuln := range component.Vulns {
			display := vuln.GoAdvisoryDisplay()
			candidates[i] = advisoryCandidates{display.SuggestFixVersion, display.OtherFixVersions}
		}
		goAdvisories[key] = candidates
	}
	c.JSON(http.StatusOK, gin.H{msg.RespData: gin.H{
		"remediation_by_component": bomResult.RemediationByComponent(),
		"bom_result":               bomResult,
		"go_advisories":            goAdvisories,
		"sha256":                   sha256Hash,
		"bom_timestamp":            bomTimestamp,
		"preview_token":            previewToken,
		"filename":                 baseName,
		"existing_version":         existingVersion,
		"summary": gin.H{
			"component_count": len(bomResult.Components),
			"vuln_count":      countVulns(bomResult),
			"severity_counts": ssbom.CountBySeverity(bomResult),
		},
	}})
}

type advisoryCandidates struct {
	SuggestFixVersion string `json:"suggest_fix_version"`
	OtherFixVersions  string `json:"other_fix_versions"`
}

// Create saves a pre-parsed SBOM result to DB under the given version name.
// POST /projects/:id/sboms
func (h *Handler) Create(c *gin.Context) {
	projectID, ok := middleware.GetProjectID(c)
	if !ok {
		return
	}

	// Cap the commit body before JSON binding materializes it in memory.
	// The parsed representation (components + vulns) can exceed the raw file
	// size, so allow twice the preview upload limit.
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 2*MaxSBOMUploadBytes)

	var body struct {
		Version      domain.Version      `json:"version"`
		BomResult    ssbom.FormattedSBOM `json:"bom_result"`
		SHA256       domain.SHA256       `json:"sha256"`
		BomTimestamp time.Time           `json:"bom_timestamp"`
		PreviewToken string              `json:"preview_token"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{msg.RespErr: msg.ErrFileTooLarge, msg.RespCode: msg.CodeFileTooLarge})
			return
		}

		c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: msg.ErrBindingJSON, msg.RespCode: msg.CodeInvalidRequest})
		return
	}
	if body.Version == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			msg.RespErr:    fmt.Sprintf(msg.ErrMissingParam, "version"),
			msg.RespCode:   msg.CodeMissingParam,
			msg.RespParams: gin.H{"param": "version"},
		})
		return
	}
	if !h.validPreviewToken(body.PreviewToken, projectID, body.SHA256, body.BomTimestamp, body.BomResult.ReportSource) {
		c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: "invalid preview token; preview the SBOM again", msg.RespCode: msg.CodeInvalidPreviewToken})
		return
	}

	if err := h.sbomSvc.SaveParsed(projectID, body.Version, body.BomResult, body.SHA256, body.BomTimestamp); err != nil {
		if errors.Is(err, domain.ErrProjectNotFound) {
			c.JSON(http.StatusNotFound, gin.H{msg.RespErr: msg.ErrProjectNotFound, msg.RespCode: msg.CodeProjectNotFound})
			return
		}

		var dupErr *ssbom.DuplicateSHA256Error
		if errors.As(err, &dupErr) {
			c.JSON(http.StatusConflict, gin.H{
				msg.RespErr:    fmt.Sprintf("相同檔案已存在，版本：%s", dupErr.Version),
				msg.RespCode:   msg.CodeDuplicateFile,
				msg.RespParams: gin.H{"existing_version": dupErr.Version},
			})
			return
		}

		if errors.Is(err, repository.ErrVersionExists) {
			c.JSON(http.StatusConflict, gin.H{
				msg.RespErr:    fmt.Sprintf("版本「%s」已存在", body.Version),
				msg.RespCode:   msg.CodeVersionExists,
				msg.RespParams: gin.H{"version": body.Version},
			})
			return
		}

		if errors.Is(err, ssbom.ErrSHA256Mismatch) {
			c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: msg.ErrSBOMChecksumMismatch, msg.RespCode: msg.CodeChecksumMismatch})
			return
		}

		slog.Error("Failed to save SBOM", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{msg.RespErr: err.Error(), msg.RespCode: msg.CodeInternalError})
		return
	}

	names, corrupted, err := h.projectSvc.Load(projectID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{msg.RespErr: err.Error(), msg.RespCode: msg.CodeInternalError})
		return
	}

	slog.Info("SBOM version created", "version", util.LogSafe(body.Version))
	c.JSON(http.StatusOK, toCreateResponse(projectID, names, corrupted))
}

func countVulns(bom ssbom.FormattedSBOM) int {
	count := 0
	for _, info := range bom.ComponentInfo {
		count += info.VulnNumber
	}

	return count
}

func toCreateResponse(projectID domain.ProjectID, versions, corrupted []domain.Version) gin.H {
	data := gin.H{
		"project_id": projectID,
		"sboms":      versions,
	}
	if len(corrupted) > 0 {
		data["corrupted"] = corrupted
	}

	return gin.H{
		msg.RespMsg:  "ok",
		msg.RespData: data,
	}
}

// errCause returns the message of the innermost wrapped error, so responses can
// surface the concrete parse failure (e.g. "invalid specification version")
// instead of only the sentinel wrapper. Errors are wrapped with two %w verbs
// (fmt.Errorf("%w: %w", sentinel, cause)), which yields a multi-error Unwrap.
func errCause(err error) string {
	if u, ok := err.(interface{ Unwrap() []error }); ok {
		if errs := u.Unwrap(); len(errs) > 0 {
			return errs[len(errs)-1].Error()
		}
	}
	return err.Error()
}

type previewClaim struct {
	ProjectID    domain.ProjectID    `json:"project_id"`
	SHA256       domain.SHA256       `json:"sha256"`
	BomTimestamp time.Time           `json:"bom_timestamp"`
	ReportSource *ssbom.ReportSource `json:"report_source,omitempty"`
}

func (h *Handler) previewToken(projectID domain.ProjectID, checksum domain.SHA256, timestamp time.Time, source *ssbom.ReportSource) (string, error) {
	claim, err := json.Marshal(previewClaim{
		ProjectID:    projectID,
		SHA256:       checksum,
		BomTimestamp: timestamp,
		ReportSource: source,
	})
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, h.previewKey[:])
	_, _ = mac.Write(claim)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func (h *Handler) validPreviewToken(token string, projectID domain.ProjectID, checksum domain.SHA256, timestamp time.Time, source *ssbom.ReportSource) bool {
	if len(token) != 2*sha256.Size {
		return false
	}
	expected, err := h.previewToken(projectID, checksum, timestamp, source)
	return err == nil && hmac.Equal([]byte(token), []byte(expected))
}
