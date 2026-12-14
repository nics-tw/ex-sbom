// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

package middleware

import (
	"net/http"
	"net/url"
	"strconv"

	"ex-sbom/internal/domain"
	"ex-sbom/util/msg"

	"github.com/gin-gonic/gin"
)

const ProjectIDKey = "projectID"

// ProjectID is a Gin middleware that parses the :id path parameter into an int64
// and stores it in the context under ProjectIDKey.
func ProjectID() gin.HandlerFunc {
	return func(c *gin.Context) {
		rawID := c.Param("id")
		if c.Request.URL.RawPath != "" {
			rawID, _ = url.PathUnescape(rawID)
		}
		id, err := strconv.ParseInt(rawID, 10, 64)
		if err != nil || id == 0 {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
				msg.RespErr:    "invalid project id",
				msg.RespCode:   msg.CodeInvalidRequest,
				msg.RespParams: gin.H{"param": "id"},
			})
			return
		}

		c.Set(ProjectIDKey, id)
		c.Next()
	}
}

// DecodeVersionName decodes the name only if Gin matched the raw path.
func DecodeVersionName() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.URL.RawPath != "" {
			name, err := url.PathUnescape(c.Param("name"))
			if err != nil {
				c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
					msg.RespErr:    "invalid version name",
					msg.RespCode:   msg.CodeInvalidRequest,
					msg.RespParams: gin.H{"param": "name"},
				})
				return
			}
			for i := range c.Params {
				if c.Params[i].Key == "name" {
					c.Params[i].Value = name
					break
				}
			}
		}
		c.Next()
	}
}

// GetProjectID retrieves the project ID stored by the ProjectID middleware.
// It returns ok=false and aborts the request with 500 when the key is missing
// or has an unexpected type (e.g. a route wired without the ProjectID
// middleware), so callers can stop handling instead of panicking.
func GetProjectID(c *gin.Context) (domain.ProjectID, bool) {
	v, ok := c.Get(ProjectIDKey)
	if !ok {
		c.AbortWithStatusJSON(http.StatusInternalServerError,
			gin.H{msg.RespErr: "project id not found in context", msg.RespCode: msg.CodeInternalError})
		return 0, false
	}

	id, ok := v.(int64)
	if !ok {
		c.AbortWithStatusJSON(http.StatusInternalServerError,
			gin.H{msg.RespErr: "invalid project id type", msg.RespCode: msg.CodeInternalError})
		return 0, false
	}

	return id, true
}
