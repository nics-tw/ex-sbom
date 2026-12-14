// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

package topology

import (
	"cmp"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"ex-sbom/internal/handler/middleware"
	ssbom "ex-sbom/internal/service/sbom"
	"ex-sbom/util"
	"ex-sbom/util/msg"

	"github.com/gin-gonic/gin"
)

// Handler holds topology-related HTTP handlers.
type Handler struct {
	svc *ssbom.Service
}

// New creates a new topology Handler.
func New(svc *ssbom.Service) *Handler {
	return &Handler{svc: svc}
}

type levelInfo struct {
	Level                 int      `json:"level"`
	Components            []string `json:"components"`
	ComponentsWithVuln    []string `json:"components_with_vuln"`
	ComponentsWithVulnDep []string `json:"components_with_vuln_dep"`
	TotalComponents       int      `json:"total_components"`
	TotalVulns            int      `json:"total_vulns"`
}

type relation struct {
	RootComponent string `json:"root_component"`
	RootLevel     int    `json:"root_level"`
	SubComponent  string `json:"sub_component"`
	SubLevel      int    `json:"sub_level"`
}

// ListComponents returns components grouped by dependency depth.
// GET /projects/:id/sboms/:name/topology
func (h *Handler) ListComponents(c *gin.Context) {
	projectID, ok := middleware.GetProjectID(c)
	if !ok {
		return
	}

	bom, err := h.svc.Get(projectID, c.Param("name"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{msg.RespErr: msg.ErrSBOMNotFound, msg.RespCode: msg.CodeSBOMNotFound})
		return
	}

	// Initialize as an empty slice (not nil) so the JSON response is always a
	// [] array rather than null; the frontend treats data as an array and a
	// null would push valid SBOMs without dependency levels into an error path.
	levels := make([]levelInfo, 0)
	for level, components := range bom.DependencyLevel {
		var totalVulns int
		var withVuln, withVulnDep []string
		for _, comp := range components {
			if info, ok := bom.ComponentInfo[comp]; ok {
				totalVulns += info.VulnNumber
				if info.VulnNumber > 0 {
					withVuln = append(withVuln, comp)
				}
				if info.ContainsVulnDep {
					withVulnDep = append(withVulnDep, comp)
				}
			}
		}
		levels = append(levels, levelInfo{
			Level:                 level,
			Components:            components,
			ComponentsWithVuln:    withVuln,
			ComponentsWithVulnDep: withVulnDep,
			TotalComponents:       len(components),
			TotalVulns:            totalVulns,
		})
	}

	slices.SortFunc(levels, func(a, b levelInfo) int {
		return cmp.Compare(a.Level, b.Level)
	})

	c.JSON(http.StatusOK, gin.H{msg.RespMsg: "ok", msg.RespData: levels})
}

// GetRelations returns the dependency graph as a flat list of root→sub pairs.
// GET /projects/:id/sboms/:name/topology/relations
func (h *Handler) GetRelations(c *gin.Context) {
	projectID, ok := middleware.GetProjectID(c)
	if !ok {
		return
	}

	bom, err := h.svc.Get(projectID, c.Param("name"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{msg.RespErr: msg.ErrSBOMNotFound, msg.RespCode: msg.CodeSBOMNotFound})
		return
	}

	// Empty slice (not nil) so the JSON data field is always [] rather than null.
	relations := make([]relation, 0)
	for rootComp, subComps := range bom.Dependency {
		rootLevel, ok := bom.ComponentToLevel[rootComp]
		if !ok {
			if !slices.Contains(bom.Components, rootComp) {
				slog.Error("failed to get root level", "component", util.LogSafe(rootComp))
				continue
			}
			rootLevel = 0
		}
		for _, subComp := range subComps {
			subLevel, ok := bom.ComponentToLevel[subComp]
			if !ok {
				slog.Error("failed to get sub level", "component", util.LogSafe(subComp))
				continue
			}

			relations = append(relations, relation{
				RootComponent: rootComp,
				RootLevel:     rootLevel,
				SubComponent:  subComp,
				SubLevel:      subLevel,
			})
		}
	}

	slices.SortFunc(relations, func(a, b relation) int {
		return cmp.Or(
			cmp.Compare(a.RootLevel, b.RootLevel),
			cmp.Compare(a.RootComponent, b.RootComponent),
			cmp.Compare(a.SubLevel, b.SubLevel),
			cmp.Compare(a.SubComponent, b.SubComponent),
		)
	})

	c.JSON(http.StatusOK, gin.H{msg.RespMsg: "ok", msg.RespData: relations})
}

// GetComponent returns detailed info for a single component.
// GET /projects/:id/sboms/:name/topology/component?component=
func (h *Handler) GetComponent(c *gin.Context) {
	projectID, ok := middleware.GetProjectID(c)
	if !ok {
		return
	}

	comp := c.Query("component")
	if len(comp) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			msg.RespErr:    fmt.Sprintf(msg.ErrMissingParam, "component"),
			msg.RespCode:   msg.CodeMissingParam,
			msg.RespParams: gin.H{"param": "component"},
		})
		return
	}

	name := c.Param("name")
	bom, remediation, err := h.svc.GetForComponent(projectID, name, comp)
	if err != nil {
		slog.Error("GetComponent: sbom not found", "name", util.LogSafe(name))
		c.JSON(http.StatusNotFound, gin.H{msg.RespErr: msg.ErrSBOMNotFound, msg.RespCode: msg.CodeSBOMNotFound})
		return
	}

	component, ok := bom.ComponentInfo[comp]
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{
			msg.RespErr:    "component not found",
			msg.RespCode:   msg.CodeComponentNotFound,
			msg.RespParams: gin.H{"component": comp},
		})
		return
	}

	response := toComponentResp(component, ssbom.IsGoComponent(bom.ReportSource, comp, component))
	if remediation != nil {
		response["remediation"] = remediation
	}
	if bom.ReportSource != nil && bom.ReportSource.LEVArchiveStatus != "" {
		response["lev_archive_status"] = bom.ReportSource.LEVArchiveStatus
	}
	c.JSON(http.StatusOK, gin.H{msg.RespMsg: "ok", msg.RespData: response})
}

// GetComponentVulnDep returns vulnerability dependency paths for a component.
// GET /projects/:id/sboms/:name/topology/component/vuln-dep?component=
func (h *Handler) GetComponentVulnDep(c *gin.Context) {
	projectID, ok := middleware.GetProjectID(c)
	if !ok {
		return
	}

	name := c.Param("name")
	comp := c.Query("component")
	if len(comp) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			msg.RespErr:    fmt.Sprintf(msg.ErrMissingParam, "component"),
			msg.RespCode:   msg.CodeMissingParam,
			msg.RespParams: gin.H{"param": "component"},
		})
		return
	}

	if len(name) == 0 || len(comp) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: msg.ErrInvalidComponent, msg.RespCode: msg.CodeInvalidRequest})
		return
	}

	bom, err := h.svc.Get(projectID, name)
	if err != nil {
		slog.Error("SBOM not found", slog.String("name", util.LogSafe(name)))
		c.JSON(http.StatusBadRequest, gin.H{msg.RespErr: msg.ErrInvalidComponent, msg.RespCode: msg.CodeSBOMNotFound})
		return
	}

	if !slices.Contains(bom.Components, comp) {
		slog.Error("Component not found in SBOM", slog.String("name", util.LogSafe(name)), slog.String("component", util.LogSafe(comp)))
		c.JSON(http.StatusBadRequest, gin.H{
			msg.RespErr:    msg.ErrInvalidComponent,
			msg.RespCode:   msg.CodeComponentNotFound,
			msg.RespParams: gin.H{"component": comp},
		})
		return
	}

	vulnComps := bom.GetVulnComponents()

	// Always return data as a [] array (never omit it or send null) so the API
	// contract stays consistent with the other topology endpoints and the
	// frontend can treat data as an array unconditionally.
	paths := ssbom.GetVulnDepPaths(comp, vulnComps, bom.Dependency)
	if paths == nil {
		paths = []ssbom.VlunDepPath{}
	}

	c.JSON(http.StatusOK, gin.H{msg.RespMsg: "ok", msg.RespData: paths})
}

func toComponentResp(c ssbom.Component, isGo bool) map[string]any {
	hasSevere := ssbom.HasSevereVuln(c.Vulns)
	var versions [][]string
	for _, v := range c.Vulns {
		if !hasSevere || ssbom.IsSevereVuln(v) {
			versions = append(versions, v.FixVersions)
		}
	}

	suggest := ssbom.GetSuggestFixVersions(c.Version, versions...)
	if isGo {
		suggest = ssbom.GoCandidateVersions(suggest)
	}
	vulns := slices.Clone(c.Vulns)
	for i := range vulns {
		if isGo {
			vulns[i] = vulns[i].GoAdvisoryDisplay()
		}
		if _, valid := vulns[i].VerifiedLEV(); !valid {
			vulns[i].LEV = ""
			vulns[i].LEVPartial = false
		}
	}

	resp := map[string]any{
		"name":                  c.Name,
		"version":               c.Version,
		"vuln_number":           c.VulnNumber,
		"vulns":                 vulns,
		"contain_vuln_dep":      c.ContainsVulnDep,
		"suggested_fix_version": suggest,
		"is_breaking_change":    ssbom.IsBreakingChange(c.Version, suggest),
		"has_severe_vuln":       hasSevere,
		"licences":              c.Licences,
	}
	if c.QueryStatus != "" {
		resp["query_status"] = c.QueryStatus
	}
	if c.QueryReason != "" {
		resp["query_reason"] = c.QueryReason
	}
	return resp
}
