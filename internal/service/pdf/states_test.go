// SPDX-License-Identifier: MIT

//go:build unit

package pdf

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"ex-sbom/internal/domain"
	ssbom "ex-sbom/internal/service/sbom"

	"github.com/stretchr/testify/require"
)

var queryTime = time.Date(2026, 12, 28, 8, 40, 0, 0, time.UTC)

func finding2099(n int, score, epss string, fixes ...string) ssbom.Vuln {
	id := fmt.Sprintf("CVE-2099-%05d", n)
	v := ssbom.Vuln{
		ID: id, CVEIDs: []string{id}, KEV: ssbom.KEVUnlisted, CVSSScore: score, CVSSVersion: "3.1",
		EPSS: epss, EPSSDate: "2026-12-27", EPSSCVE: id, FixVersions: fixes, SuggestFixVersion: strings.Join(fixes, ", "),
		Summary: "Improper input validation", Details: "A crafted request can reach the parser before it is validated.",
		Aliases: []string{fmt.Sprintf("GHSA-smp1-0410-%04d", n)}, Published: "2026-05-12T00:00:00Z",
	}
	return v
}

func repairable(v ssbom.Vuln, name, installed, fixed string) ssbom.Vuln {
	v.FixVersions, v.SuggestFixVersion = []string{fixed}, fixed
	v.RepairEvidence = &ssbom.RepairEvidence{AdvisoryID: v.Aliases[0], Ecosystem: "npm", Package: name, Installed: installed,
		Ranges: []ssbom.RepairInterval{{Start: "0", Fixed: fixed}}}
	return v
}

func inKEV(v ssbom.Vuln) ssbom.Vuln {
	v.KEV, v.KEVCVE, v.KEVCVEs = ssbom.KEVListed, v.ID, []string{v.ID}
	return v
}

func withoutCVE(v ssbom.Vuln) ssbom.Vuln {
	v.ID, v.CVEIDs, v.KEV, v.EPSS, v.EPSSCVE, v.Aliases = v.Aliases[0], nil, "", "", "", nil
	return v
}

func malware(n int) ssbom.Vuln {
	return ssbom.Vuln{ID: fmt.Sprintf("MAL-2099-%04d", n), Summary: "Malicious code in package", Details: "The package runs a script that sends environment variables to a remote host.", Published: "2026-12-20T00:00:00Z"}
}

func installed(name, version string, findings ...ssbom.Vuln) ssbom.Component {
	return ssbom.Component{Name: name, Version: version, Licences: "MIT", QueryStatus: ssbom.QueryCompleted, Vulns: findings, VulnNumber: len(findings),
		InstalledVersion: &ssbom.InstalledVersionEvidence{Ecosystem: "npm", Package: name, Version: version, Confirmed: true}}
}

func unconfirmed(c ssbom.Component) ssbom.Component {
	c.InstalledVersion = nil
	return c
}

func skipped(name, version, reason string) ssbom.Component {
	return ssbom.Component{Name: name, Version: version, QueryStatus: ssbom.QueryNotRun, QueryReason: reason}
}

func inventoryOf(components ...ssbom.Component) ssbom.FormattedSBOM {
	bom := ssbom.FormattedSBOM{
		ComponentInfo: map[string]ssbom.Component{}, Dependency: map[string][]string{}, ReverseDependency: map[string][]string{}, ComponentToLevel: map[string]int{},
		ReportSource: &ssbom.ReportSource{FileName: "demo-portal.cdx.json", FileSHA256: strings.Repeat("0123456789abcdef", 4), Specification: "CycloneDX 1.5",
			Status: ssbom.QueryCompleted, QueriedAt: &queryTime, KEVCheckedAt: &queryTime, KEVCatalogVersion: "2026.12.27"},
	}
	for i, c := range components {
		key := fmt.Sprintf("%s@%s#%04d", c.Name, c.Version, i)
		bom.Components = append(bom.Components, key)
		bom.ComponentInfo[key] = c
	}
	for i := 1; i < len(bom.Components); i++ {
		parent, child := bom.Components[(i-1)/6], bom.Components[i]
		bom.Dependency[parent] = append(bom.Dependency[parent], child)
		bom.ReverseDependency[child] = []string{parent}
		bom.ComponentToLevel[child] = bom.ComponentToLevel[parent] + 1
	}
	if len(bom.Components) > 0 {
		bom.ComponentToLevel[bom.Components[0]] = 0
	}
	return bom
}

func portal(affected, clean, unqueried int, edit func(int, ssbom.Component) ssbom.Component) []ssbom.Component {
	var all []ssbom.Component
	scores := []string{"9.8", "7.5", "7.5", "8.1", "5.5", "7.2", "6.1", "3.1"}
	for i := range affected {
		name, version := fmt.Sprintf("demo-package-%02d", i+1), fmt.Sprintf("%d.%d.0", 1+i%5, i%7)
		v := finding2099(1000+i, scores[i%len(scores)], "0.02")
		if i%3 == 0 {
			v = repairable(v, name, version, fmt.Sprintf("%d.%d.3", 1+i%5, i%7+1))
		}
		if i%3 == 1 {
			v.FixVersions, v.SuggestFixVersion = []string{"9.0.0"}, "9.0.0"
		}
		c := installed(name, version, v)
		if edit != nil {
			c = edit(i, c)
		}
		all = append(all, c)
	}
	for i := range clean {
		all = append(all, installed(fmt.Sprintf("demo-clean-%04d", i+1), "1.0.0"))
	}
	reasons := []string{ssbom.QueryReasonMissingPURL, ssbom.QueryReasonMissingVersion, ssbom.QueryReasonUnsupportedEcosystem, ssbom.QueryReasonNotQueried}
	for i := range unqueried {
		all = append(all, skipped(fmt.Sprintf("demo-internal-%d", i+1), "2.0.0", reasons[i%len(reasons)]))
	}
	return all
}

func eachFindingOf(change func(ssbom.Vuln) ssbom.Vuln) func(int, ssbom.Component) ssbom.Component {
	return func(_ int, c ssbom.Component) ssbom.Component {
		for i := range c.Vulns {
			c.Vulns[i] = change(c.Vulns[i])
		}
		return c
	}
}

type state struct {
	name     string
	sbom     ssbom.FormattedSBOM
	project  string
	version  string
	zh, en   []string
	never    []string
	maxPages int
}

func (s state) report(language string) Report {
	project, version := s.project, s.version
	if project == "" {
		project = "Demo Portal"
	}
	if version == "" {
		version = "v2.4.0"
	}
	return Report{Project: domain.ProjectInfo{ID: 1, Name: domain.ProjectName(project)}, Version: version,
		GeneratedAt: queryTime.Add(2 * time.Minute), Language: language, SBOM: s.sbom}
}

func changed(bom ssbom.FormattedSBOM, change func(*ssbom.FormattedSBOM)) ssbom.FormattedSBOM {
	change(&bom)
	return bom
}

func reportStates() []state {
	var malicious, many, vast []ssbom.Component
	for i := range 14 {
		malicious = append(malicious, installed(fmt.Sprintf("demo-malware-%02d", i+1), "1.0.0", malware(i+1)))
	}
	for i := range 70 {
		many = append(many, installed(fmt.Sprintf("demo-package-%02d", i), "1.0.0", finding2099(2000+i, "7.5", "0.02")))
	}
	vast = portal(400, 2600, 40, nil)
	crowded := installed("demo-kernel", "5.10.0")
	for i := range 90 {
		crowded.Vulns = append(crowded.Vulns, finding2099(3000+i, "5.5", "0.001", "5.10.9"))
	}
	twins := []ssbom.Component{}
	for i := range 3 {
		twin := installed("demo-shared", "1.2.0", repairable(finding2099(4001, "7.5", "0.02"), "demo-shared", "1.2.0", "1.2.9"), repairable(finding2099(4002, "9.8", "0.02"), "demo-shared", "1.2.0", "1.2.9"))
		if i == 2 {
			twin.Vulns = append(twin.Vulns, inKEV(finding2099(4003, "5.0", "0.5")))
		}
		twins = append(twins, twin)
	}
	partlyFixed := func(name string) ssbom.Component {
		return installed(name, "1.2.0", repairable(finding2099(4101, "9.8", "0.02"), name, "1.2.0", "1.2.9"), finding2099(4102, "", "0.02"), finding2099(4103, "4.3", "0.02"))
	}
	fullyFixed := installed("demo-pair", "2.0.0", repairable(finding2099(4201, "7.5", "0.02"), "demo-pair", "2.0.0", "2.0.4"), repairable(finding2099(4202, "9.8", "0.02"), "demo-pair", "2.0.0", "2.0.4"))
	long := strings.Repeat("very-long-scope/component-name-that-keeps-going.", 5)
	unrecorded := func(bom *ssbom.FormattedSBOM) {
		for key, c := range bom.ComponentInfo {
			c.QueryStatus = ""
			for i := range c.Vulns {
				c.Vulns[i].KEV, c.Vulns[i].EPSS = "", ""
			}
			bom.ComponentInfo[key] = c
		}
		bom.ReportSource = nil
	}
	noCatalog := func(bom *ssbom.FormattedSBOM) {
		bom.ReportSource.KEVCheckedAt, bom.ReportSource.KEVCatalogVersion = nil, ""
	}
	return []state{
		{name: "01-no-known-exploitation", sbom: inventoryOf(portal(32, 84, 4, nil)...),
			zh: []string{"32 個有弱點的元件，都沒有已知遭利用的弱點。", "未查詢的 4 個元件還不能確定有沒有弱點"}, en: []string{"No known exploitation in the 32 components with findings."}},
		{name: "02-catalog-missing", sbom: changed(inventoryOf(portal(32, 84, 4, eachFindingOf(func(v ssbom.Vuln) ssbom.Vuln { v.KEV = ssbom.KEVUnknown; return v }))...), noCatalog),
			zh: []string{"還不能確定有沒有已知遭利用的弱點。", "沒有取得美國網路安全暨基礎設施安全局（CISA）的 KEV 目錄", "未取得 KEV 目錄，等級沒有計入 KEV，可能偏低。"},
			en: []string{"Known exploitation could not be determined.", "U.S. CISA KEV catalog not obtained", "priorities do not reflect KEV and may be too low."}},
		{name: "03-some-without-cve", sbom: inventoryOf(portal(32, 84, 4, func(i int, c ssbom.Component) ssbom.Component {
			if i < 12 {
				c.Vulns[0] = withoutCVE(c.Vulns[0])
			}
			return c
		})...), zh: []string{"沒有比對到已知遭利用的弱點。", "另有 12 筆弱點沒有 CVE 編號，無法比對。"}, en: []string{"12 findings have no CVE IDs and cannot be checked."}},
		{name: "04-all-without-cve", sbom: inventoryOf(portal(32, 84, 4, eachFindingOf(withoutCVE))...),
			zh: []string{"未比對", "弱點都沒有 CVE 編號，無法比對。"}, en: []string{"The findings have no CVE IDs and cannot be checked."}},
		{name: "05-exploited-version-unknown", sbom: inventoryOf(portal(32, 84, 4, func(i int, c ssbom.Component) ssbom.Component {
			if i == 0 {
				c.Vulns[0] = inKEV(c.Vulns[0])
				return unconfirmed(c)
			}
			return c
		})...), zh: []string{"demo-package-01 的安裝版本不明，不能確定實際安裝的版本是否受影響。", "沒有計算預計修補的筆數"}, en: []string{"Installed version of demo-package-01 unknown; it may not be affected.", "expected fixes not calculated"}},
		{name: "06-exploited-versions-unknown", sbom: inventoryOf(portal(32, 84, 4, func(i int, c ssbom.Component) ssbom.Component {
			if i < 6 {
				c.Vulns[0] = inKEV(c.Vulns[0])
			}
			if i == 1 {
				c.InstalledVersion.Version, c.InstalledVersion.Confirmed = "9.9.9", false
			}
			if i == 2 {
				return unconfirmed(c)
			}
			return c
		})...), zh: []string{"其中 2 個元件的安裝版本不明", "安裝版本不明（SBOM 內的版本資訊不一致）"}, en: []string{"Installed versions of 2 of them unknown; they may not be affected."}},
		{name: "07-exploited-some-unchecked", sbom: inventoryOf(portal(32, 84, 4, func(i int, c ssbom.Component) ssbom.Component {
			c.Vulns[0] = inKEV(c.Vulns[0])
			if i > 5 {
				c.Vulns[0].KEV, c.Vulns[0].KEVCVE, c.Vulns[0].KEVCVEs = ssbom.KEVUnknown, "", nil
			}
			return c
		})...), zh: []string{"至少 6 個元件有弱點已被用來攻擊。"}, en: []string{"At least 6 of the 32"}},
		{name: "08-status-unrecorded", sbom: changed(inventoryOf(portal(32, 88, 0, nil)...), unrecorded),
			zh: []string{"查詢狀態未記錄", "未記錄", "弱點查詢時間未記錄"}, en: []string{"Query status not recorded", "Vulnerability query time not recorded"}, never: []string{"未發現已知弱點", "No known vulnerabilities"}},
		{name: "09-status-unrecorded-no-findings", sbom: changed(inventoryOf(portal(0, 120, 0, nil)...), unrecorded),
			zh: []string{"還不能確定有沒有弱點。"}, en: []string{"It is not yet known whether they have vulnerabilities."}, never: []string{"未發現已知弱點", "No known vulnerabilities"}},
		{name: "10-partial-query", sbom: changed(inventoryOf(portal(12, 60, 48, nil)...), func(bom *ssbom.FormattedSBOM) { bom.ReportSource.Status = ssbom.QueryPartial }),
			zh: []string{"未查詢的 48 個元件還不能確定有沒有弱點", "120 個元件：72 個已查詢，48 個未查詢"}, en: []string{"120 components: 72 queried, 48 not queried"}},
		{name: "11-partial-without-skipped", sbom: changed(inventoryOf(portal(3, 10, 0, nil)...), func(bom *ssbom.FormattedSBOM) { bom.ReportSource.Status = ssbom.QueryPartial }),
			zh: []string{"回傳的弱點紀錄無法完整確認。"}, en: []string{"The returned findings could not be fully confirmed."}},
		{name: "30-partial-without-findings", sbom: changed(inventoryOf(portal(0, 10, 0, nil)...), func(bom *ssbom.FormattedSBOM) { bom.ReportSource.Status = ssbom.QueryPartial }),
			zh: []string{"未查詢回傳的弱點紀錄無法完整確認。"}, en: []string{"Not queriedThe returned findings could not be fully confirmed."}},
		{name: "31-exploited-and-without-cve", sbom: inventoryOf(portal(3, 2, 0, func(i int, c ssbom.Component) ssbom.Component {
			c.Vulns[0] = withoutCVE(c.Vulns[0])
			if i == 0 {
				c.Vulns[0] = inKEV(finding2099(9001, "9.8", "0.5"))
			}
			return c
		})...), zh: []string{"1 個元件有弱點已被用來攻擊。另有 2 筆弱點沒有 CVE 編號，無法比對。"}, en: []string{"used in attacks.2 findings have no CVE IDs and cannot be checked."}},
		{name: "32-advisory-wording", sbom: inventoryOf(
			installed("demo-old-fix", "3.0.0", finding2099(9101, "7.5", "0.02", "2.1.0")),
			installed("demo-zero", "0.5.0", finding2099(9102, "7.5", "0.02", "0.6.0")),
			installed("demo-last", "1.2.0", repairable(finding2099(9103, "5.0", "0.02"), "demo-last", "1.2.0", "1.5.0"), func() ssbom.Vuln {
				v := repairable(finding2099(9104, "9.8", "0.02"), "demo-last", "1.2.0", "")
				v.FixVersions, v.RepairEvidence.Ranges = nil, []ssbom.RepairInterval{{Start: "0", Last: "1.4.0"}}
				return v
			}()),
			installed("github.com/GoogleCloudPlatform/opentelemetry-operations-go/exporter/metric", "v0.0.0-20230110123456-abcdef123456+incompatible", finding2099(9105, "7.5", "0.02")),
		), zh: []string{"公告未列更新的版本", "0.x 跨次版，可能不相容"}, en: []string{"No newer fix listed", "New minor version of 0.x, may be incompatible"}},
		{name: "33-not-affected-in-listed-version", sbom: inventoryOf(
			installed("demo-last", "1.2.0", repairable(finding2099(9201, "7.5", "0.02"), "demo-last", "1.2.0", "2.0.0"), func() ssbom.Vuln {
				v := repairable(finding2099(9202, "5.0", "0.02"), "demo-last", "1.2.0", "")
				v.FixVersions, v.RepairEvidence.Ranges = nil, []ssbom.RepairInterval{{Start: "0", Last: "1.4.0"}}
				return v
			}()),
		), zh: []string{"2.0.0 不受影響", "修補版本：2.0.0 不受影響"}, en: []string{"Not affected in 2.0.0", "Fix version: not affected in 2.0.0", "Severity: Critical 0, High 1, Medium 1, Low 0, Unknown 0 Fix versions: listed in advisory only 1, none listed 1"}},
		{name: "12-none-queried", sbom: changed(inventoryOf(portal(0, 0, 120, nil)...), func(bom *ssbom.FormattedSBOM) {
			bom.ReportSource.Status, bom.ReportSource.QueriedAt = ssbom.QueryNotRun, nil
		}),
			zh: []string{"還不能確定有沒有弱點。", "未執行弱點查詢"}, en: []string{"It is not yet known whether they have vulnerabilities."}, never: []string{"未發現已知弱點", "No known vulnerabilities"}},
		{name: "13-query-failed", sbom: changed(inventoryOf(portal(0, 120, 0, nil)...), func(bom *ssbom.FormattedSBOM) {
			bom.ReportSource.Status, bom.ReportSource.QueriedAt = ssbom.QueryFailed, nil
			for key, c := range bom.ComponentInfo {
				c.QueryStatus = ""
				bom.ComponentInfo[key] = c
			}
		}), zh: []string{"弱點查詢失敗，還不能確定有沒有弱點。", "OSV，查詢失敗"}, en: []string{"Query failed. Vulnerabilities could not be checked."}, never: []string{"未發現已知弱點", "No known vulnerabilities"}},
		{name: "14-no-findings", sbom: inventoryOf(portal(0, 116, 4, nil)...), zh: []string{"附錄 A：查詢範圍與限制", "附錄 B：元件清單"}, en: []string{"Appendix A: Query coverage and limitations", "Appendix B: Component inventory"},
			never: []string{"弱點明細", "修補順序表", "Vulnerability details", "Remediation order"}},
		{name: "15-one-malicious", sbom: inventoryOf(append(portal(0, 119, 0, nil), malicious[0])...),
			zh: []string{"曾安裝 demo-malware-01 1.0.0 的環境可能已受影響。", "停止使用並移除，可改用其他套件。", "公告明細"}, en: []string{"Systems that installed demo-malware-01 1.0.0 may be affected."}},
		{name: "16-many-malicious", sbom: inventoryOf(append(portal(0, 106, 0, nil), malicious...)...),
			zh: []string{"曾安裝下表 14 個惡意套件的環境可能已受影響。"}, en: []string{"Systems that installed any of the 14 malicious packages below may be affected."}},
		{name: "17-malicious-and-findings", sbom: inventoryOf(append(portal(32, 83, 4, nil), malicious[0])...),
			zh: []string{"曾安裝 demo-malware-01 1.0.0 的環境可能已受影響，處理方式見第 2 頁。", "惡意套件不計入嚴重程度和修補版本。"}, en: []string{"may be affected. See page 2."}},
		{name: "18-malicious-version-unknown", sbom: inventoryOf(append(portal(32, 82, 4, nil), unconfirmed(malicious[0]), malicious[1])...),
			zh: []string{"可能含有惡意套件", "如果是惡意版本：停止使用並移除"}, en: []string{"Possible malicious package", "If it is the malicious version: stop using it"}},
		{name: "19-malicious-with-vulnerability", sbom: inventoryOf(append(portal(2, 5, 0, nil), installed("demo-both", "1.0.0", malware(9), inKEV(finding2099(5001, "9.8", "0.9"))))...),
			zh: []string{"目前 1.0.0 · 惡意套件 · 已知遭利用", "惡意套件不計入已知遭利用、嚴重程度和修補版本。"}, en: []string{"Malicious package · Known exploitation", "Known exploitation, severity, and fix versions exclude malicious packages."}},
		{name: "20-thousands", sbom: inventoryOf(vast...), zh: []string{"共 3,040 個元件", "2,600"}, en: []string{"3,040 components"}},
		{name: "21-same-name", sbom: inventoryOf(append(twins, fullyFixed, fullyFixed, partlyFixed("demo-half"), partlyFixed("demo-half"), installed("demo-other", "1.0.0"))...),
			zh: []string{"3 個中的 1 個", "預計修補全部 2 筆", "預計修補全部 4 筆（每個 2 筆）", "每個元件預計修補 1 筆，還剩 2 筆（最高：中；1 筆沒有分數）"}, en: []string{"1 of 3 components", "Expected fixes: 4 of 4 (2 each)", "Expected fixes per component: 1 of 3"}},
		{name: "22-long-text", sbom: inventoryOf(func() []ssbom.Component {
			a := installed(long, "1.0.0-rc.1+build."+strings.Repeat("20261228.", 6), finding2099(6001, "7.5", "0.02", "2.0.0-rc.1+build.20261228.1234567890"))
			b := installed("demo-licensed", "1.0.0", repairable(finding2099(6002, "9.8", "0.02"), "demo-licensed", "1.0.0", "1.4.0"))
			b.Licences = strings.Repeat("GPL-2.0-only WITH Classpath-exception-2.0 OR LicenseRef-demo-proprietary-", 4)
			c := installed("示範元件名稱很長需要換行的內部開發套件名稱示範元件名稱很長需要換行", "1.0.0")
			return []ssbom.Component{a, b, c}
		}()...), zh: []string{long}, en: []string{long}},
		{name: "23-one-component-many-findings", sbom: inventoryOf(crowded, installed("demo-app", "1.0.0")), zh: []string{"90 筆弱點 · 本頁第 1–"}, en: []string{"90 findings · 1–"}},
		{name: "24-no-dependencies", sbom: changed(inventoryOf(portal(5, 5, 0, nil)...), func(bom *ssbom.FormattedSBOM) {
			bom.Dependency, bom.ReverseDependency, bom.ComponentToLevel = nil, nil, nil
		}), zh: []string{"SBOM 未提供相依關係"}, en: []string{"The SBOM has no dependency relationships"}, never: []string{"由 demo", "Parent demo"}},
		{name: "25-long-project", project: strings.Repeat("示範單位資訊系統維運服務平臺", 6), version: "release/" + strings.Repeat("2026.12-hotfix-", 9), sbom: inventoryOf(portal(3, 5, 1, nil)...),
			zh: []string{"2026.12-hotfix-"}, en: []string{"2026.12-hotfix-"}},
		{name: "26-empty", sbom: ssbom.FormattedSBOM{}, zh: []string{"沒有元件紀錄。"}, en: []string{"No component records."}, maxPages: 3},
		{name: "27-one-page-order", sbom: inventoryOf(many...), zh: []string{"70 個元件"}, en: []string{"70 components"}},
		{name: "29-long-names-on-page-one", project: long + long, sbom: inventoryOf(append(portal(3, 3, 2, nil), installed(strings.Repeat(long, 8), "1.0.0", malware(1)),
			unconfirmed(installed(strings.Repeat(long, 9), "1.0.0", inKEV(finding2099(8001, "9.8", "0.9")))))...), zh: []string{strings.Repeat(long, 8)}, en: []string{strings.Repeat(long, 8)}},
		{name: "28-scores", sbom: inventoryOf(
			installed("demo-zero", "1.0.0", finding2099(7001, "0.0", "0.00001")), installed("demo-unscored", "1.0.0", finding2099(7002, "", "")),
			installed("demo-aliases", "1.0.0", func() ssbom.Vuln {
				v := inKEV(finding2099(7003, "9.8", "0.4"))
				v.KEVCVEs, v.CVEIDs, v.EPSSCVE = []string{"CVE-2099-07003", "CVE-2099-07999"}, []string{"CVE-2099-07003", "CVE-2099-07999"}, "CVE-2099-07999"
				return v
			}()),
			installed("demo-left", "1.2.0", repairable(finding2099(7004, "9.8", "0.02"), "demo-left", "1.2.0", "1.2.9"), inKEV(finding2099(7005, "6.0", "0.9"))),
		), zh: []string{"無 0.0", "0.001%", "還剩 1 筆，含已知遭利用的弱點（最高：中）", "已列入 KEV（CVE-2099-07003、CVE-2099-07999）"}, en: []string{"None 0.0", "including a known exploited finding"}},
	}
}

func TestReportStates(t *testing.T) {
	for _, s := range reportStates() {
		for _, language := range []string{TraditionalChinese, English} {
			t.Run(s.name+"/"+language, func(t *testing.T) {
				t.Parallel()
				result := render(t, s.report(language))
				said := strings.ReplaceAll(result.extracted(), "\n", "")
				wanted := s.zh
				if language == English {
					wanted = s.en
				}
				for _, text := range wanted {
					require.Contains(t, said, text)
				}
				for _, text := range s.never {
					require.NotContains(t, said, text)
				}
				require.NotContains(t, said, "%!")
				require.NotContains(t, said, "\uFFFD")
				requireReadableLayout(t, result)
				if s.maxPages > 0 {
					require.LessOrEqual(t, len(result.pages), s.maxPages)
				}
			})
		}
	}
}
