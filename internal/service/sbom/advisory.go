// SPDX-License-Identifier: MIT

package ssbom

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

// VerifiedAdvisoryURL checks both incoming OSV data and links from saved snapshots.
func (v Vuln) VerifiedAdvisoryURL() string {
	u, err := url.ParseRequestURI(v.AdvisoryURL)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || strings.ContainsAny(v.AdvisoryURL, " \\\t\r\n") {
		return ""
	}
	return v.AdvisoryURL
}

func advisoryReference(v *osvschema.Vulnerability, displayID string) (aliases []string, published, link string) {
	aliases = append(slices.Clone(v.Aliases), v.Id)
	slices.Sort(aliases)
	aliases = slices.Compact(aliases)
	aliases = slices.DeleteFunc(aliases, func(id string) bool { return id == displayID || id == "" })
	if v.Published != nil && v.Published.IsValid() {
		published = v.Published.AsTime().UTC().Format(time.RFC3339Nano)
	}
	for _, ref := range v.References {
		if ref.GetType() == osvschema.Reference_ADVISORY {
			if link = (Vuln{AdvisoryURL: ref.GetUrl()}).VerifiedAdvisoryURL(); link != "" {
				break
			}
		}
	}
	return
}
