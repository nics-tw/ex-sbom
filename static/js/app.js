    // ═══════════════════════════════════════════════════════════════════════════
    // Project owns projectID, Sbom owns the open and active tabs, and i18n owns language.
    // Request ownership stays with each feature, alongside its render and reset logic.
    // ═══════════════════════════════════════════════════════════════════════════
    const State = {
      projectID: null,
      uploadedFiles: new Set(),
      activeTab: null,
      language: "en",
    };

    // ═══════════════════════════════════════════════════════════════════════════
    // i18n — translations and language switching
    // ═══════════════════════════════════════════════════════════════════════════
    const i18n = {
      data: {
        en: {
          closeVersion: "Close analysis for {0}",
          historyLoading: "Loading versions…",
          historyNoProject: "Select a project to view versions.",
          historyLoadError: "Could not load versions: {0}",
          historyEmpty: "No versions yet. Add a version to start analysis.",
          historyOpen: "Open analysis",
          historyOpenVersion: "Open analysis for {0}",
          historyRename: "Rename",
          historyRenameVersion: "Rename {0}",
          historyDelete: "Delete",
          historyDeleteVersion: "Delete {0}",
          historyVersion: "Version",
          historyCreated: "Created",
          historyActions: "Actions",
          historyTable: "Version history",
          historyPrev: "Previous page",
          historyNext: "Next page",
          historyPrompt: "Enter the new version name:",
          historyConfirm: "Delete version {0}?",
          historyRenameError: "Could not rename version: {0}",
          historyDeleteError: "Could not delete version: {0}",
          searchFound: "Search results: {0}",
          searchFailed: "Could not complete the search. Please try again.",
          uploadSelectTitle: "Select SBOM file",
          uploadPick: "Choose file",
          uploadCancel: "Cancel",
          uploadPreview: "Preview",
          uploadBack: "Back",
          uploadCommit: "Save version",
          uploadVersion: "Version name",
          uploadNoFile: "No file selected",
          uploadMissingFile: "Select an SBOM file first.",
          uploadPreviewing: "Preparing preview…",
          uploadPreviewTitle: "Preview results",
          uploadComponentCount: "Components",
          uploadVulnCount: "Vulnerabilities",
          uploadDuplicate: "This file already exists in version {0}.",
          uploadVersionHint: "Enter a version name, for example v1.0.0.",
          uploadVersionRequired: "Enter a version name.",
          uploadPreviewExpired: "The preview has expired. Preview the file again.",
          uploadProjectChanged: "The project changed. Preview the file again before saving.",
          uploadSaving: "Saving…",
          uploadSaveError: "Could not save the version.",
          uploadPreviewError: "Could not preview the SBOM.",
          appTitle: "ex-sbom",
          appDescription: "SBOM Explorer, designed by NICS-ra",
          selectFiles: "Add Version",
          selectedFiles: "Selected files:",
          uploadedFiles: "Selected SBOM Versions",
          noFilesUploaded: "No files selected yet",
          uploading: "Processing {0}...",
          uploadedSuccessfully: "{0} processed successfully",
          uploadFailed: "{0}: {1}",
          errorReadingFile: "Error reading file",
          warningOverwrite: "Warning: the previous <strong>{0}</strong> will be overwritten since the file names are same.",
          downloadReport: "Download PDF Report",
          reportPreparing: "Preparing the PDF report…",
          reportDownloadStarted: "Download requested for {0}. You can find it in your browser’s downloads.",
          reportDownloadError: "Could not create the PDF report. Please try again.",
          delete: "Delete",
          deletedSuccessfully: "{0} deleted successfully",
          errorDeleting: "Error deleting file: {0}",
          failedToDelete: "Failed to delete file: {0}",
          loadingTopology: "Loading topology data...",
          failedToLoadTopology: "Failed to load topology data",
          noTopologyData: "No topology data available for this SBOM",
          rootLevel: "Root Level",
          level: "Level {0}",
          topLevelDependencies: "(Top-level dependencies, which is directly import as package/component)",
          componentsCount: "({0} components)",
          vulnerabilities: "{0} vulnerabilities",
          noVulnerabilities: "No vulnerabilities",
          noComponents: "No components at this level",
          showAll: "Show all {0} components",
          showLess: "Show less",
          unknownError: "Unknown error occurred",
          componentDetails: "Component Details",
          componentDetailsFor: "Component details for {0}",
          componentLoadError: "Unable to load component details.",
          componentLoaded: "Component details loaded.",
          severityCritical: "Critical",
          severityHigh: "High",
          severityMedium: "Medium",
          severityLow: "Low",
          severityNone: "None",
          severityUnknown: "Unknown",
          topologyVulnerableComponent: "Known vulnerability",
          topologyVulnerableDependency: "Vulnerable dependency",
          searchNoResults: "No results found",
          searchComponentMatch: "Component",
          componentName: "Component Name",
          componentVersion: "Version",
          componentLicense: "License",
          vulnerabilityCount: "Vulnerabilities of this component",
          noVulnerabilitiesFound: "No vulnerabilities found for this component",
          vulnerabilityId: "Vulnerability ID",
          cvssScore: "CVSS Score",
          severity: "Severity",
          summary: "Summary",
          details: "Details",
          remediationUrgent: "Update immediately",
          remediationElevated: "Prioritize fix assessment",
          remediationAttention: "Schedule assessment",
          remediationReview: "Assess next",
          remediationRoutine: "Routine maintenance",
          upgradeToTest: "Upgrade to test",
          noVerifiedVersion: "No verified version",
          confirmFix: "How to confirm the fix",
          verifyWithScan: "Test the upgrade, then import the updated SBOM and rescan.",
          reviewAdvisory: "Review each advisory for a fix or mitigation.",
          confirmInstalled: "Confirm the installed version, then rescan with an updated SBOM.",
          expectedCoverage: "Expected coverage: {0}/{1} findings",
          residualKEV: "KEV findings without confirmed coverage: {0}",
          priorityReason: "Why this priority?",
          priorityFinding: "Finding used for ranking: {0}",
          exploitationSignal: "Exploitation signal",
          enabledMaximum: "Enabled-source maximum (LEV disabled)",
          knownExploitation: "Known exploitation (CISA KEV)",
          checkDeployment: "Confirm actual deployment and exposure.",
          checkParent: "Identify the parent dependency and check its upgrade or lockfile. Confirm with a new SBOM scan.",
          scoreUnavailable: "Unavailable",
          atLeast: "At least {0}",
          componentKEV: "Component KEV status",
          kevListed: "Listed by CISA KEV",
          kevUnlisted: "Not listed in CISA KEV",
          kevUnknown: "KEV unknown",
          fixVersion: "Advisory fix candidate",
          otherFixVersions: "Other advisory fix candidates",
          close: "Close",
          loading: "Loading...",
          tutorialBtn: "Tutorial",
          backToMain: "Back to Main",
          dependencyVulnPaths: "Dependency Vulnerability Paths",
          vulnerablePath: "Vulnerability Path {0}",
          vulnerableComponent: "(Vulnerable)",
          project: "Project",
          newProject: "New project name",
          projectSwitch: "Switch",
          projectRename: "Rename",
          projectDelete: "Delete",
          projectRenamePrompt: "Enter new project name:",
          projectDeleteConfirm: "Delete this project from the app? Its SBOMs will remain in the database.",
          projectNameRequired: "Enter a new project name.",
          epssLowerBound: "At least {0} (missing alias scores)",
          levUnavailable: "Unavailable or unverified",
          levDisabled: "LEV was disabled at scan time.",
          diffFiles: "Diff Files",
          diffSbomTitle: "Compare SBOMs",
          diffSbomA: "SBOM A (before)",
          diffSbomB: "SBOM B (after)",
          diffCompare: "Compare",
          diffSwap: "Swap A ↔ B",
          diffAdded: "Added",
          diffRemoved: "Removed",
          diffChanged: "Changed",
          diffComponent: "Component",
          diffVersionA: "Version (A)",
          diffVersionB: "Version (B)",
          diffVulnsA: "Vulns (A)",
          diffVulnsB: "Vulns (B)",
          diffLevel: "Level",
          diffVersionDetails: "{0} — {1} in SBOM {2}",
          diffTableCaption: "Version comparison at dependency level {0}",
          diffTotalVulnsA: "Total Vulns (A)",
          diffTotalVulnsB: "Total Vulns (B)",
          diffSevere: "Severe",
          diffNoChanges: "No differences found",
          diffSelectBoth: "Please select two different SBOMs",
          diffVersionsFailed: "Could not load versions. Open the comparison tab again to retry.",
          diffSummary: "Showing {0} additions, {1} removals, {2} changes",
          diffVulns: "Vulns",
        },
        zh: {
          closeVersion: "關閉「{0}」的分析",
          historyLoading: "正在載入版本…",
          historyNoProject: "請選擇專案以查看版本。",
          historyLoadError: "無法載入版本：{0}",
          historyEmpty: "尚無版本，請先新增版本。",
          historyOpen: "開啟分析",
          historyOpenVersion: "開啟分析「{0}」",
          historyRename: "重新命名",
          historyRenameVersion: "重新命名「{0}」",
          historyDelete: "刪除",
          historyDeleteVersion: "刪除「{0}」",
          historyVersion: "版本",
          historyCreated: "建立時間",
          historyActions: "操作",
          historyTable: "版本歷史",
          historyPrev: "上一頁",
          historyNext: "下一頁",
          historyPrompt: "輸入新的版本名稱：",
          historyConfirm: "確定要刪除版本「{0}」？",
          historyRenameError: "無法重新命名版本：{0}",
          historyDeleteError: "無法刪除版本：{0}",
          searchFound: "搜尋結果：{0} 筆",
          searchFailed: "無法完成搜尋，請再試一次。",
          uploadSelectTitle: "選擇 SBOM 檔案",
          uploadPick: "選擇檔案",
          uploadCancel: "取消",
          uploadPreview: "預覽",
          uploadBack: "返回",
          uploadCommit: "建立版本",
          uploadVersion: "版本名稱",
          uploadNoFile: "尚未選擇檔案",
          uploadMissingFile: "請先選擇 SBOM 檔案。",
          uploadPreviewing: "正在預覽…",
          uploadPreviewTitle: "預覽結果",
          uploadComponentCount: "元件數量",
          uploadVulnCount: "弱點數量",
          uploadDuplicate: "此檔案已存在於版本 {0}。",
          uploadVersionHint: "請輸入版本名稱，例如 v1.0.0。",
          uploadVersionRequired: "請輸入版本名稱。",
          uploadPreviewExpired: "預覽資料已失效，請重新預覽。",
          uploadProjectChanged: "專案已變更，請重新預覽後再建立版本。",
          uploadSaving: "正在建立版本…",
          uploadSaveError: "無法建立版本。",
          uploadPreviewError: "無法預覽 SBOM。",
          appTitle: "ex-sbom",
          appDescription: "SBOM explorer，由 NICS-ra 設計",
          selectFiles: "新增版本",
          selectedFiles: "已選擇的檔案：",
          uploadedFiles: "選擇的 SBOM 版本",
          noFilesUploaded: "尚未上傳檔案",
          uploading: "正在處理 {0}...",
          uploadedSuccessfully: "{0} 的資料彙整完畢",
          uploadFailed: "{0}: {1}",
          errorReadingFile: "讀取檔案錯誤",
          warningOverwrite: "警告：由於檔案名稱相同，之前的 <strong>{0}</strong> 將被覆蓋。",
          downloadReport: "下載 PDF 報告",
          reportPreparing: "正在產製 PDF 報告…",
          reportDownloadStarted: "已交由瀏覽器下載 {0}，請在瀏覽器的下載清單查找。",
          reportDownloadError: "無法產製 PDF 報告，請再試一次。",
          delete: "刪除",
          deletedSuccessfully: "{0} 刪除成功",
          errorDeleting: "刪除檔案錯誤: {0}",
          failedToDelete: "刪除檔案失敗: {0}",
          loadingTopology: "正在處理...",
          failedToLoadTopology: "資料處理失敗",
          noTopologyData: "此 SBOM 沒有足夠的相關資料",
          rootLevel: "直接使用之元件",
          level: "第 {0} 級",
          topLevelDependencies: "（被直接使用於應用程式之元件、工具、或者套件）",
          componentsCount: "（{0} 個元件）",
          vulnerabilities: "{0} 個漏洞",
          noVulnerabilities: "沒有漏洞",
          noComponents: "此層沒有任何元件",
          showAll: "顯示所有 {0} 個元件",
          showLess: "顯示較少",
          unknownError: "發生錯誤",
          componentDetails: "元件詳細資訊",
          componentDetailsFor: "元件詳細資訊：{0}",
          componentLoadError: "無法載入元件詳細資訊。",
          componentLoaded: "已載入元件詳細資訊。",
          severityCritical: "重大",
          severityHigh: "高",
          severityMedium: "中",
          severityLow: "低",
          severityNone: "無",
          severityUnknown: "未知",
          topologyVulnerableComponent: "具有已知漏洞",
          topologyVulnerableDependency: "相依元件具有漏洞",
          searchNoResults: "找不到符合條件的結果",
          searchComponentMatch: "元件",
          componentName: "元件名稱",
          componentVersion: "版本",
          componentLicense: "授權條款",
          vulnerabilityCount: "此元件漏洞數量",
          noVulnerabilitiesFound: "此元件無已知漏洞",
          vulnerabilityId: "漏洞 ID",
          cvssScore: "CVSS 評分",
          severity: "嚴重程度",
          summary: "摘要",
          details: "詳細資訊",
          remediationUrgent: "立即更新",
          remediationElevated: "優先評估修補",
          remediationAttention: "安排評估",
          remediationReview: "待評估",
          remediationRoutine: "例行維護",
          upgradeToTest: "建議驗測版本",
          noVerifiedVersion: "無已驗證版本",
          confirmFix: "如何確認完成",
          verifyWithScan: "驗測後匯入新版 SBOM，再複掃確認。",
          reviewAdvisory: "參閱各筆公告的修補或緩解措施。",
          confirmInstalled: "確認實際安裝版本，再匯入新版 SBOM 複掃。",
          expectedCoverage: "預計涵蓋 {0}/{1} 筆弱點紀錄",
          residualKEV: "尚未確認涵蓋的 KEV 弱點：{0}",
          priorityReason: "為什麼列為這個順位？",
          priorityFinding: "決定順位的弱點：{0}",
          exploitationSignal: "綜合利用指標",
          enabledMaximum: "已啟用來源最大值（LEV 停用）",
          knownExploitation: "已知遭利用（CISA KEV）",
          checkDeployment: "確認實際部署與曝險。",
          checkParent: "確認上游相依元件，檢查其升級方式或鎖定檔，再以新版 SBOM 複掃確認。",
          scoreUnavailable: "無可用資料",
          atLeast: "至少 {0}",
          componentKEV: "元件的 KEV 查核結果",
          kevListed: "列入 CISA KEV",
          kevUnlisted: "未列入 CISA KEV",
          kevUnknown: "KEV 未知",
          fixVersion: "公告所列的候選修補版本",
          otherFixVersions: "公告所列的其他候選版本",
          close: "關閉",
          loading: "載入中...",
          tutorialBtn: "使用教學",
          backToMain: "返回主頁",
          dependencyVulnPaths: "相依性漏洞路徑",
          vulnerablePath: "漏洞路徑 {0}",
          vulnerableComponent: "(有漏洞)",
          project: "專案",
          newProject: "輸入新專案名稱",
          projectSwitch: "切換",
          projectRename: "重新命名",
          projectDelete: "刪除",
          projectRenamePrompt: "輸入新的專案名稱：",
          projectDeleteConfirm: "確定從應用程式刪除此專案？SBOM 資料仍保留在資料庫。",
          projectNameRequired: "請輸入新專案名稱。",
          epssLowerBound: "至少 {0}（別名分數未齊）",
          levUnavailable: "未取得或未驗證",
          levDisabled: "掃描時未啟用 LEV。",
          diffFiles: "Diff 檔案",
          diffSbomTitle: "比較 SBOM",
          diffSbomA: "SBOM A（舊版）",
          diffSbomB: "SBOM B（新版）",
          diffCompare: "比較",
          diffSwap: "A ↔ B 交換",
          diffAdded: "新增",
          diffRemoved: "移除",
          diffChanged: "變更",
          diffComponent: "元件",
          diffVersionA: "版本 (A)",
          diffVersionB: "版本 (B)",
          diffVulnsA: "漏洞數 (A)",
          diffVulnsB: "漏洞數 (B)",
          diffLevel: "層級",
          diffVersionDetails: "{0} — SBOM {2} 的元件 {1}",
          diffTableCaption: "相依層級 {0} 的版本比較",
          diffTotalVulnsA: "總漏洞數 (A)",
          diffTotalVulnsB: "總漏洞數 (B)",
          diffSevere: "嚴重",
          diffNoChanges: "無差異",
          diffSelectBoth: "請選擇兩個不同的 SBOM",
          diffVersionsFailed: "無法載入版本。請重新開啟差異比對頁籤再試一次。",
          diffSummary: "共 {0} 項新增、{1} 項移除、{2} 項變更",
          diffVulns: "漏洞",
        },
      },

      t(key, ...args) {
        const str = this.data[State.language]?.[key] ?? this.data.en[key] ?? key;
        return str.replace(/{(\d+)}/g, (_, i) => args[i] ?? _);
      },

      apply() {
        document.querySelectorAll("[data-i18n]").forEach(el => {
          const args = el.dataset.i18nArgs ? JSON.parse(el.dataset.i18nArgs) : [];
          el.textContent = this.t(el.dataset.i18n, ...args);
        });
        document.querySelectorAll("[data-i18n-placeholder]").forEach(el => {
          el.placeholder = this.t(el.dataset.i18nPlaceholder);
        });
      },

      change(lang) {
        State.language = lang;
        this.apply();
        Search.translate();
        Diff.translate();
        VersionHistory.translate();
        for (const tab of document.getElementById("file-tabs").children) {
          tab.querySelector(".sbom-tab-close")?.setAttribute("aria-label", t("closeVersion", tab.dataset.version));
        }
      },
    };

    // Convenience shorthand
    function t(key, ...args) { return i18n.t(key, ...args); }

    function localizeText(element, key, ...args) {
      element.dataset.i18n = key;
      if (args.length) element.dataset.i18nArgs = JSON.stringify(args);
      else delete element.dataset.i18nArgs;
      element.textContent = t(key, ...args);
    }

    // esc HTML-escapes a value before it is interpolated into innerHTML.
    // Every dynamic value coming from SBOM content, filenames, versions,
    // vulnerability data or API errors must go through this.
    function esc(v) {
      return String(v ?? "").replace(/[&<>"']/g, c => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
      }[c]));
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // PROJECT — project CRUD + UI state sync
    // ═══════════════════════════════════════════════════════════════════════════
    const Project = {
      _list: new RequestSlot(),
      _selection: new RequestSlot(),
      _selectionGen: 0,

      async load(autoLoad = true, selectID = null) {
        const request = this._list.begin();
        const selection = this._selectionGen;
        try {
          const json = await Api.getProjects(request.controller.signal);
          if (!this._list.owns(request)) return;
          const { projects, current } = json.data;
          const sel = document.getElementById("project-select");
          const preferred = selection === this._selectionGen && selectID !== null
            ? String(selectID) : sel.value;
          const selected = (projects || []).some(w => String(w.ID) === preferred)
            ? preferred : String((projects || []).find(w => w.Name === current)?.ID ?? projects?.[0]?.ID ?? "");
          sel.innerHTML = (projects || [])
            .map(w => `<option value="${esc(w.ID)}"${String(w.ID) === selected ? " selected" : ""}>${esc(w.Name)}</option>`)
            .join("");
          const name = (projects || []).find(w => String(w.ID) === String(State.projectID))?.Name;
          document.getElementById("project-current").textContent = name ? `(${name})` : "";
          if (autoLoad && selection === this._selectionGen) {
            if (sel.value) await this.get(sel.value);
            else this._apply({ data: { project_id: null } });
          }
        } catch (e) {
          if (this._list.owns(request)) console.error("Failed to load projects:", e);
        } finally {
          this._list.finish(request);
        }
      },

      _apply(json) {
        State.projectID = json.data?.project_id ?? null;
        ComponentModal.close();
        SbomModal.close();
        Sbom.reset();
        document.getElementById("upload-status").innerHTML = "";
        Search.clear();

        // Default to SBOM 分析 tab on project load
        MainTab.show("analysis");

        const sel = document.getElementById("project-select");
        const opt = sel.options[sel.selectedIndex];
        document.getElementById("project-current").textContent = State.projectID && opt ? `(${opt.text})` : "";
      },

      async get(id) {
        this._selectionGen++;
        const request = this._selection.begin({ id });
        this._apply({ data: { project_id: null } });
        try {
          const json = await Api.getProject(request.id, request.controller.signal);
          if (!this._selection.owns(request)) return;
          const sel = document.getElementById("project-select");
          if (sel && sel.value !== String(id)) return;
          this._apply(json);
        } catch (e) {
          if (this._selection.owns(request)) console.error("Failed to get project:", e);
        } finally {
          this._selection.finish(request);
        }
      },

      async create(name) {
        const selection = this._selectionGen;
        try {
          const json = await Api.createProject(name);
          const stillSelected = selection === this._selectionGen;
          await this.load(stillSelected, stillSelected ? json.data.project_id : null);
        } catch (e) {
          console.error("Failed to create project:", e);
          if (selection === this._selectionGen) alert(e.message || "Failed to create project");
        }
      },

      async rename(id, name) {
        const selection = this._selectionGen;
        try {
          await Api.renameProject(id, name);
          await this.load(false);
        } catch (e) {
          console.error("Failed to rename project:", e);
          if (selection === this._selectionGen) alert(e.message || "Failed to rename project");
        }
      },

      async delete(id) {
        const selection = this._selectionGen;
        try {
          await Api.deleteProject(id);
          const sel = document.getElementById("project-select");
          const deletedSelection = String(sel.value || State.projectID) === String(id);
          if (deletedSelection) {
            this._selectionGen++;
            this._selection.cancel();
            this._apply({ data: { project_id: null } });
          }
          await this.load(deletedSelection);
        } catch (e) {
          console.error("Failed to delete project:", e);
          if (selection === this._selectionGen) alert(e.message || "Failed to delete project");
        }
      },
    };

    // ═══════════════════════════════════════════════════════════════════════════
    // SBOM — file upload, tabs, topology rendering, delete, report download
    // ═══════════════════════════════════════════════════════════════════════════
    const Sbom = {
      _topology: new RequestSlot(),

      reset() {
        document.getElementById("file-tabs").innerHTML = "";
        State.uploadedFiles.clear();
        this._clearActiveTab();
      },

      _clearActiveTab() {
        this._topology.cancel();
        State.activeTab = null;
        document.getElementById("tab-content").innerHTML =
          `<div id="no-tabs-message" class="status-msg status-msg-info" data-i18n="noFilesUploaded">${t("noFilesUploaded")}</div>`;
      },

      // autoSelect=true: also select+fetch the tab (default for user-uploaded files).
      // autoSelect=false: only create the tab element (used on project load to avoid N fetches).
      addTab(fileName, autoSelect = true) {
        const tabsContainer = document.getElementById("file-tabs");
        const noMsg = document.getElementById("no-tabs-message");
        if (noMsg) noMsg.style.display = "none";

        if (State.uploadedFiles.has(fileName)) {
          const existing = Array.from(tabsContainer.children).find(el => el.dataset.version === fileName);
          if (existing) this.selectTab(existing);
          return;
        }

        State.uploadedFiles.add(fileName);
        const tab = document.createElement("div");
        tab.className = "sbom-tab";
        tab.dataset.version = fileName;

        const fileIcon = document.createElement("span");
        fileIcon.className = "sbom-tab-icon";
        fileIcon.innerHTML = `<svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor">
          <path fill-rule="evenodd" d="M4 4a2 2 0 012-2h4.586A2 2 0 0112 2.586L15.414 6A2 2 0 0116 7.414V16a2 2 0 01-2 2H6a2 2 0 01-2-2V4z" clip-rule="evenodd" />
        </svg>`;

        const label = document.createElement("button");
        label.type = "button";
        label.setAttribute("aria-controls", "tab-content");
        label.setAttribute("aria-pressed", "false");
        label.addEventListener("click", () => this.selectTab(tab));
        label.className = "sbom-tab-label";
        label.textContent = fileName;

        const closeBtn = document.createElement("button");
        closeBtn.type = "button";
        closeBtn.setAttribute("aria-label", t("closeVersion", fileName));
        closeBtn.className = "sbom-tab-close";
        closeBtn.innerHTML = `<svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" class="sbom-tab-close-icon" focusable="false" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round">
          <path d="M3 3l6 6M9 3l-6 6" />
        </svg>`;
        closeBtn.addEventListener("click", e => {
          e.stopPropagation();
          const keyboardFocus = document.activeElement === closeBtn;
          this.removeTab(tab.dataset.version);
          if (keyboardFocus) (State.activeTab?.querySelector(".sbom-tab-label") ?? tabsContainer.querySelector(".sbom-tab-label") ?? document.getElementById("select-sbom-btn")).focus();
        });

        tab.appendChild(fileIcon);
        tab.appendChild(label);
        tab.appendChild(closeBtn);
        tabsContainer.appendChild(tab);
        if (autoSelect) this.selectTab(tab);
      },

      selectTab(tabEl) {
        const previous = State.activeTab;
        previous?.classList.remove("tab-active");
        previous?.querySelector(".sbom-tab-label")?.setAttribute("aria-pressed", "false");
        tabEl.querySelector(".sbom-tab-label")?.setAttribute("aria-pressed", "true");
        tabEl.classList.add("tab-active");
        State.activeTab = tabEl;

        const fileName = tabEl.dataset.version;
        const content = document.getElementById("tab-content");

        // Build header with buttons programmatically (no inline onclick)
        const header = document.createElement("div");
        header.className = "version-bar";

        const title = document.createElement("h2");
        title.className = "version-title";
        title.textContent = fileName;

        const btnGroup = document.createElement("div");
        btnGroup.className = "version-bar-actions";

        const downloadBtn = document.createElement("button");
        downloadBtn.className = "control-primary";
        downloadBtn.innerHTML = `<svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" class="control-icon" focusable="false" viewBox="0 0 20 20" fill="currentColor">
          <path fill-rule="evenodd" d="M3 17a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1zm3.293-7.707a1 1 0 011.414 0L9 10.586V3a1 1 0 112 0v7.586l1.293-1.293a1 1 0 111.414 1.414l-3 3a1 1 0 01-1.414 0l-3-3a1 1 0 010-1.414z" clip-rule="evenodd" />
        </svg><span data-i18n="downloadReport">${t("downloadReport")}</span>`;
        const status = document.createElement("span");
        status.className = "report-status";
        status.setAttribute("role", "status");
        status.setAttribute("aria-atomic", "true");
        downloadBtn.addEventListener("click", () => this.downloadReport(fileName, downloadBtn, status));
        btnGroup.append(downloadBtn);
        header.appendChild(title);
        header.appendChild(btnGroup);
        header.appendChild(status);

        const loading = document.createElement("p");
        loading.className = "status-msg status-msg-loading";
        localizeText(loading, "loadingTopology");

        content.innerHTML = "";
        content.appendChild(header);
        const topology = document.createElement("div");
        topology.id = "active-topology";
        topology.appendChild(loading);
        content.appendChild(topology);

        this.fetchTopology(fileName);
      },

      async downloadReport(version, button, status) {
        const projectID = State.projectID;
        const isCurrent = () => State.projectID === projectID && State.activeTab?.dataset.version === version && button.isConnected;
        if (button.getAttribute("aria-disabled") === "true") return;
        button.setAttribute("aria-disabled", "true");
        status.className = "report-status status-msg status-msg-loading";
        localizeText(status, "reportPreparing");
        try {
          const response = await Api.getReport(projectID, version, State.language);
          if (!response.ok || response.headers.get("Content-Type")?.split(";")[0] !== "application/pdf") {
            throw new Error("PDF report unavailable");
          }
          const filename = this._reportFilename(response.headers.get("Content-Disposition"));
          const pdf = await response.blob();
          if (!isCurrent()) return;
          const url = URL.createObjectURL(pdf);
          try {
            const link = document.createElement("a");
            link.href = url;
            link.download = filename;
            link.click();
          } finally {
            // Give the browser time to start reading the download.
            setTimeout(() => URL.revokeObjectURL(url), 30_000);
          }
          status.className = "report-status status-msg status-msg-info";
          localizeText(status, "reportDownloadStarted", filename);
        } catch {
          if (isCurrent()) {
            status.className = "report-status status-msg status-msg-error";
            localizeText(status, "reportDownloadError");
          }
        } finally {
          button.removeAttribute("aria-disabled");
        }
      },

      _reportFilename(disposition) {
        if (!disposition) return "sbom_report.pdf";
        const encoded = disposition.match(/;\s*filename\*=UTF-8''([^;]+)/i);
        if (encoded) {
          try {
            return decodeURIComponent(encoded[1]);
          } catch {
            return "sbom_report.pdf";
          }
        }
        const filename = disposition.match(/;\s*filename=(?:"([^"]+)"|([^;]+))/i);
        return filename?.[1] || filename?.[2] || "sbom_report.pdf";
      },

      async fetchTopology(fileName) {
        const req = this._topology.begin({ projectID: State.projectID, tab: State.activeTab, fileName });
        const isCurrent = () => this._topology.owns(req) &&
          State.projectID === req.projectID &&
          State.activeTab === req.tab && req.tab?.dataset.version === req.fileName;

        const content = document.getElementById("active-topology");
        try {
          const json = await Api.getTopology(req.projectID, fileName, req.controller.signal);
          if (!isCurrent()) return;
          if (!json.data) throw new Error("No topology data");
          this._renderTopology(json.data, fileName, content);
        } catch (e) {
          if (e.name === "AbortError" || !isCurrent()) return;
          console.error("Topology error:", e);
          content.innerHTML = "";
          const errEl = document.createElement("div");
          errEl.className = "status-msg status-msg-error";
          errEl.setAttribute("role", "alert");
          errEl.innerHTML = `<div class="status-msg-body"><div class="status-msg-title" data-i18n="failedToLoadTopology">${t("failedToLoadTopology")}</div>
            <div class="status-msg-detail">${esc(e.message) || t("unknownError")}</div></div>`;
          content.appendChild(errEl);
        } finally {
          this._topology.finish(req);
        }
      },

      _renderTopology(data, fileName, content) {
        content.innerHTML = "";

        const container = document.createElement("div");
        container.className = "topology-groups";

        const sorted = [...data].sort((a, b) => a.level - b.level);
        if (sorted.length === 0) {
          const empty = document.createElement("div");
          empty.className = "status-msg status-msg-info";
          localizeText(empty, "noTopologyData");
          container.appendChild(empty);
        } else {
          sorted.forEach(level => container.appendChild(this._buildLevelPanel(level, fileName)));
        }
        content.appendChild(container);
      },

      _buildLevelPanel(level, fileName) {
        const panel = document.createElement("div");
        panel.className = "topology-group";

        const header = document.createElement("button");
        header.type = "button";
        header.className = "topology-group-header";
        header.setAttribute("aria-expanded", "true");
        header.setAttribute("aria-controls", `topology-level-${level.level}`);

        const titleEl = document.createElement("span");
        titleEl.className = "topology-group-title";
        titleEl.id = `topology-level-title-${level.level}`;
        const levelName = document.createElement("span");
        levelName.className = "topology-group-name";
        const description = document.createElement("span");
        description.className = "topology-group-desc";
        if (level.level === 0) {
          localizeText(levelName, "rootLevel");
          localizeText(description, "topLevelDependencies");
        } else {
          localizeText(levelName, "level", level.level);
          localizeText(description, "componentsCount", level.components.length);
        }
        titleEl.append(levelName, " ", description);

        const right = document.createElement("span");
        right.className = "topology-group-count";

        const badge = document.createElement("span");
        if (level.total_vulns > 0) {
          localizeText(badge, "vulnerabilities", level.total_vulns);
        } else {
          localizeText(badge, "noVulnerabilities");
        }

        const foldIcon = document.createElement("span");
        foldIcon.className = "topology-chevron";
        foldIcon.setAttribute("aria-hidden", "true");
        foldIcon.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" focusable="false" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
          <path d="M4.5 2.5L8 6l-3.5 3.5" />
        </svg>`;

        right.appendChild(badge);
        header.appendChild(foldIcon);
        header.appendChild(titleEl);
        header.appendChild(right);
        panel.appendChild(header);

        const list = document.createElement("div");
        list.id = `topology-level-${level.level}`;
        list.className = "topology-group-body";

        if (level.components.length === 0) {
          const msg = document.createElement("div");
          msg.className = "status-msg status-msg-info topology-message";
          localizeText(msg, "noComponents");
          list.appendChild(msg);
        } else {
          const openComponent = (comp, trigger) => ComponentModal.show(fileName, comp, trigger);
          list.appendChild(this._buildTopologyList(level, level.components.slice(0, 10), openComponent));

          if (level.components.length > 10) {
            const additional = document.createElement("div");
            additional.id = `topology-level-more-${level.level}`;
            additional.className = "topology-more-list";
            additional.hidden = true;

            const more = document.createElement("button");
            more.type = "button";
            more.className = "topology-more";
            more.id = `topology-level-toggle-${level.level}`;
            more.setAttribute("aria-controls", additional.id);
            more.setAttribute("aria-labelledby", `${more.id} ${titleEl.id}`);
            const updateMore = expanded => {
              if (expanded) {
                additional.appendChild(this._buildTopologyList(level, level.components.slice(10), openComponent));
              } else {
                additional.replaceChildren();
              }
              additional.hidden = !expanded;
              more.setAttribute("aria-expanded", String(expanded));
              if (expanded) localizeText(more, "showLess");
              else localizeText(more, "showAll", level.components.length);
            };
            updateMore(false);
            more.addEventListener("click", () => {
              const expand = additional.hidden;
              updateMore(expand);
              if (expand) {
                // The toggle now sits below the revealed rows, so move focus
                // to the first of them instead of leaving it past the list.
                additional.querySelector(".topology-row")?.focus();
              } else {
                // The toggle jumps up when the rows go away; keep it in view.
                more.scrollIntoView({ block: "nearest" });
              }
            });
            list.append(additional, more);
          }
        }

        header.addEventListener("click", () => {
          list.hidden = !list.hidden;
          header.setAttribute("aria-expanded", String(!list.hidden));
        });

        panel.appendChild(list);
        return panel;
      },

      _buildTopologyList(level, components, openComponent) {
        const list = document.createElement("ul");
        list.setAttribute("role", "list");
        list.className = "topology-list";
        const vulnerable = new Set(level.components_with_vuln ?? []);
        const vulnerableDependencies = new Set(level.components_with_vuln_dep ?? []);

        for (const component of components) {
          const item = document.createElement("li");
          item.className = "topology-item";
          const button = document.createElement("button");
          button.type = "button";
          button.className = "topology-row";
          button.setAttribute("aria-haspopup", "dialog");
          button.textContent = component;
          if (vulnerable.has(component) || vulnerableDependencies.has(component)) {
            const direct = vulnerable.has(component);
            const status = document.createElement("span");
            status.className = direct ? "topology-status topology-status-direct" : "topology-status topology-status-dependency";
            localizeText(status, direct ? "topologyVulnerableComponent" : "topologyVulnerableDependency");
            button.appendChild(status);
          }
          button.addEventListener("click", () => openComponent(component, button));
          item.appendChild(button);
          list.appendChild(item);
        }
        return list;
      },

      renameTab(oldVersion, newVersion) {
        const tabsContainer = document.getElementById("file-tabs");
        const tabEl = Array.from(tabsContainer.children).find(el => el.dataset.version === oldVersion);
        if (!tabEl) return;
        tabEl.dataset.version = newVersion;
        const label = tabEl.querySelector(".sbom-tab-label");
        if (label) label.textContent = newVersion;
        tabEl.querySelector(".sbom-tab-close")?.setAttribute("aria-label", t("closeVersion", newVersion));
        if (State.uploadedFiles.has(oldVersion)) {
          State.uploadedFiles.delete(oldVersion);
          State.uploadedFiles.add(newVersion);
        }
        if (State.activeTab === tabEl) this.selectTab(tabEl);
      },

      removeTab(version) {
        const tabsContainer = document.getElementById("file-tabs");
        const tabEl = Array.from(tabsContainer.children).find(el => el.dataset.version === version);
        if (!tabEl) return;
        State.uploadedFiles.delete(version);
        const wasActive = State.activeTab === tabEl;
        tabsContainer.removeChild(tabEl);
        if (wasActive) {
          const next = tabsContainer.querySelector("div");
          if (next) {
            this.selectTab(next);
          } else {
            this._clearActiveTab();
          }
        }
      },
    };

    // ═══════════════════════════════════════════════════════════════════════════
    // COMPONENT MODAL — lazy-created, event delegation for vuln toggles
    // ═══════════════════════════════════════════════════════════════════════════
    const ComponentModal = {
      _details: new RequestSlot(),
      _ensureModal() {
        if (document.getElementById("component-modal")) return;
        const modal = document.createElement("dialog");
        modal.id = "component-modal";
        modal.setAttribute("aria-labelledby", "component-modal-title");
        modal.className = "component-dialog";
        modal.innerHTML = `
          <div class="component-dialog-frame">
            <div class="component-dialog-header">
              <h2 class="component-dialog-title" id="component-modal-title"></h2>
              <button type="button" id="component-modal-close" class="component-dialog-close" autofocus>
                <svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" class="component-dialog-close-icon" fill="none" viewBox="0 0 14 14" stroke="currentColor">
                  <path stroke-linecap="round" stroke-width="1.5" d="M3 11 11 3M3 3l8 8" />
                </svg>
              </button>
            </div>
            <p class="site-visually-hidden" role="status" id="component-modal-status"></p>
            <div class="component-dialog-body" id="component-modal-content"
                 role="region" aria-labelledby="component-modal-title" tabindex="0"></div>
          </div>`;
        document.body.appendChild(modal);

        document.getElementById("component-modal-close").addEventListener("click", () => this.close());
        modal.addEventListener("cancel", event => {
          event.preventDefault();
          this.close();
        });

        // Event delegation for vuln accordion toggles
        document.getElementById("component-modal-content").addEventListener("click", e => {
          const header = e.target.closest("[data-vuln-id]");
          if (!header) return;
          const id = header.dataset.vulnId;
          const details = document.getElementById(`vuln-body-${id}`);
          if (!details) return;
          const hidden = details.classList.toggle("hidden");
          // The chevron (#vuln-chevron-N) turns via CSS on [aria-expanded].
          header.setAttribute("aria-expanded", String(!hidden));
        });
      },

      _open(component, trigger) {
        const modal = document.getElementById("component-modal");
        const closeButton = document.getElementById("component-modal-close");
        closeButton.setAttribute("aria-label", t("close"));
        document.getElementById("component-modal-title").textContent = t("componentDetailsFor", component);
        document.getElementById("component-modal-status").textContent = "";
        if (!modal.open) {
          this._trigger = trigger;
          this._projectId = State.projectID;
          modal.showModal();
        }
        closeButton.focus({ preventScroll: true });
        return modal;
      },

      close() {
        this._details.cancel();
        const modal = document.getElementById("component-modal");
        if (!modal?.open) return;
        modal.close();
        const trigger = this._trigger;
        this._trigger = null;
        if (this._projectId === State.projectID && trigger?.isConnected && trigger.getClientRects().length) {
          trigger.focus({ preventScroll: true });
        } else {
          const fallback = document.querySelector("dialog[open] button[autofocus]") ||
            document.getElementById("project-select");
          fallback?.focus({ preventScroll: true });
        }
      },

      async show(sbomName, component, trigger = document.activeElement) {
        this._ensureModal();
        const req = this._details.begin({ projectID: State.projectID, sbomName, component });
        const modal = this._open(component, trigger);
        const isCurrent = () => this._details.owns(req) &&
          State.projectID === req.projectID &&
          modal.open;
        const status = document.getElementById("component-modal-status");
        status.textContent = t("loading");
        document.getElementById("component-modal-content").innerHTML = `
          <p class="status-msg status-msg-loading" data-i18n="loading">${t("loading")}</p>`;

        try {
          const [compRes, vulnDepRes] = await Promise.all([
            Api.getComponent(req.projectID, sbomName, component, req.controller.signal).catch(() => null),
            Api.getVulnDep(req.projectID, sbomName, component, req.controller.signal).catch(() => null),
          ]);
          if (!isCurrent()) return;
          if (!compRes?.data) throw new Error(t("componentLoadError"));
          this._renderDetails(compRes.data, vulnDepRes?.data || []);
          status.textContent = t("componentLoaded");
        } catch {
          if (!isCurrent()) return;
          status.textContent = t("componentLoadError");
          document.getElementById("component-modal-content").innerHTML = `
            <div class="status-msg status-msg-error">
              <p class="status-msg-body">${t("componentLoadError")}</p>
            </div>`;
        } finally {
          this._details.finish(req);
        }
      },

      showFromLocal(compKey, compInfo, bomResult, trigger = document.activeElement) {
        this._ensureModal();
        // Local render must not be overwritten by a late in-flight response
        this._details.cancel();
        this._open(compInfo.name || compKey, trigger);

        const vulns = compInfo.vulns || [];
        // Compute vuln dep paths from local dependency map
        const vulnComps = Object.entries(bomResult.ComponentInfo || {})
          .filter(([, info]) => (info.vuln_number || 0) > 0)
          .map(([k]) => k);
        const paths = _getVulnDepPaths(compKey, vulnComps, bomResult.Dependency || {});

        this._renderDetails({
          name: compInfo.name || compKey,
          version: compInfo.version,
          vuln_number: compInfo.vuln_number || 0,
          vulns,
          licences: compInfo.licences,
          remediation: compInfo.remediation,
          lev_archive_status: bomResult.report_source?.lev_archive_status,
        }, paths);
      },

      _renderRemediation({ name, version, remediation: r }) {
        const priority = {
          urgent: "remediationUrgent", elevated: "remediationElevated", attention: "remediationAttention",
          review: "remediationReview", routine: "remediationRoutine",
        };
        const percent = new Intl.NumberFormat(State.language, {
          style: "percent", maximumFractionDigits: 2, roundingMode: "trunc",
        });
        function probability(score, partial, cve) {
          if (score == null) return t("scoreUnavailable");
          const value = percent.format(score);
          return (partial ? t("atLeast", value) : value) + (cve ? ` (${cve})` : "");
        }
        function kev(status, ids) {
          if (status === "listed") return [t("kevListed"), ...(ids || [])].join(" · ");
          return t(status === "unlisted" ? "kevUnlisted" : "kevUnknown");
        }
        let nextStep = t(r.upgrade ? "verifyWithScan" : "reviewAdvisory");
        if (r.indirect) nextStep = t("checkParent");
        if (r.priority === "urgent") nextStep = t("checkDeployment") + " " + nextStep;
        if (r.kev_status === "listed" && !r.installed_confirmed) nextStep = t("confirmInstalled");
        const current = r.installed_version || version;
        const scores = [
          "CVSS: " + (r.cvss ?? t("scoreUnavailable")),
          "EPSS: " + probability(r.epss, r.epss_partial, r.epss_cve),
        ];
        if (!r.lev_disabled) scores.push("LEV: " + probability(r.lev, r.lev_partial, r.lev_cve));
        if (r.driver_kev_status === "listed") {
          scores.push(t("knownExploitation"));
        } else {
          scores.push(t(r.lev_disabled ? "enabledMaximum" : "exploitationSignal") + ": " + probability(r.likelihood, !r.likelihood_complete));
        }
        const driverKEV = kev(r.driver_kev_status, r.driver_kev_ids);
        const componentKEV = kev(r.kev_status, r.kev_ids);
        const target = r.upgrade ? `${current} → ${r.upgrade}` : [current, t("noVerifiedVersion")].filter(Boolean).join(" · ");
        return `<section aria-labelledby="remediation-action" class="cd-section cd-remediation">
          <h3 id="remediation-action" class="remediation-label ${r.priority === "urgent" ? "remediation-label-urgent" : "remediation-label-neutral"}">${t(priority[r.priority] || "remediationReview")}</h3>
          <h4 class="cd-subheading">${t("upgradeToTest")}</h4>
          <p class="cd-line cd-target">${esc(r.display_name || name)} · ${esc(target)}</p>
          ${r.upgrade ? `<p class="cd-line cd-note">${esc(t("expectedCoverage", r.covered, r.total))}</p>` : ""}
          ${r.residual_kev?.length ? `<p class="cd-line cd-note">${esc(t("residualKEV", r.residual_kev.join(", ")))}</p>` : ""}
          <h4 class="cd-subheading">${t("confirmFix")}</h4>
          <p class="cd-line">${nextStep}</p>
          <h4 class="cd-subheading">${t("priorityReason")}</h4>
          ${r.driver_id ? `<p class="cd-line cd-note">${esc(t("priorityFinding", r.driver_id))}</p>` : ""}
          <p class="cd-line cd-note">${esc(driverKEV)}</p>
          <p class="cd-line cd-note">${esc(scores.join(" · "))}</p>
          ${componentKEV !== driverKEV ? `<p class="cd-line cd-note">${t("componentKEV")} · ${esc(componentKEV)}</p>` : ""}
        </section>`;
      },

      _renderDetails(comp, vulnDepPaths = []) {
        const { name, version, vuln_number = 0, vulns: _vulns = [],
                remediation, licences, lev_archive_status } = comp;
        const levDisabled = lev_archive_status === "disabled";
        const vulns = _vulns ?? [];

        let html = `
          ${remediation ? this._renderRemediation(comp) : ""}
          <div class="cd-section cd-info">
            <div class="cd-info-item cd-info-name">
              <h3 class="cd-info-label">${t("componentName")}</h3>
              <p class="cd-info-value cd-mono">${esc(name) || "—"}</p>
            </div>
            <div class="cd-info-item cd-info-version">
              <h3 class="cd-info-label">${t("componentVersion")}</h3>
              <p class="cd-info-value cd-mono">${esc(version) || "—"}</p>
            </div>
            <div class="cd-info-item cd-info-license">
              <h3 class="cd-info-label">${t("componentLicense")}</h3>
              <p class="cd-info-value">${esc(licences) || "—"}</p>
            </div>
          </div>`;

        if (vulnDepPaths.length > 0) {
          html += `<div class="cd-section cd-paths">
            <h3 class="cd-small-heading">${t("dependencyVulnPaths")}</h3>
            <div class="cd-path-list">`;
          vulnDepPaths.forEach((path, i) => {
            html += `<div class="cd-path">
              <div class="cd-path-caption">${t("vulnerablePath", i + 1)}</div>
              <div class="cd-path-chain">
                ${path.path.map((p, j) => {
                  const arrow = j > 0 ? `<span aria-hidden="true" class="cd-path-arrow">→</span>` : "";
                  const vuln = p === path.end;
                  return `<span class="cd-path-hop">${arrow}<span class="cd-path-node${vuln ? " cd-path-node-end" : ""}">${esc(p)}${vuln ? ` ${t("vulnerableComponent")}` : ""}</span></span>`;
                }).join("")}
              </div>
            </div>`;
          });
          html += `</div></div>`;
        }

        html += `<div class="cd-vulns">
          <div class="cd-count-row">
            <h3 class="cd-count-title">${t("vulnerabilityCount")}</h3>
            <span class="cd-count">${vuln_number}</span>
          </div>`;

        if (vulns.length > 0) {
          if (levDisabled) {
            html += `<p class="cd-lev-note">${t("levDisabled")}</p>`;
          }
          vulns.forEach((vuln, i) => {
            const severity  = _severityFromCvss(vuln.cvss_score);
            const sevClass  = _severityClass(severity);
            html += `
              <div class="cd-vuln">
                <button type="button" class="cd-vuln-header"
                        data-vuln-id="${i}" aria-controls="vuln-body-${i}" aria-expanded="false">
                  <svg aria-hidden="true" id="vuln-chevron-${i}" xmlns="http://www.w3.org/2000/svg" class="cd-vuln-chevron" focusable="false" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M4.5 2.5L8 6l-3.5 3.5" />
                  </svg>
                  <span class="cd-vuln-main">
                    <span class="cd-vuln-id">${esc(vuln.id) || t("vulnerabilityId")}</span>
                    <span class="cd-vuln-tags">
                      ${vuln.cvss_score ? `<span class="cd-chip">CVSS: ${esc(vuln.cvss_score)}</span>` : ""}
                      ${vuln.epss       ? `<span class="cd-chip">EPSS: ${vuln.epss_partial ? esc(t("epssLowerBound", vuln.epss)) : esc(vuln.epss)}</span>` : ""}
                      ${levDisabled ? "" : `<span class="cd-chip">LEV: ${vuln.lev ? (vuln.lev_partial ? esc(t("atLeast", vuln.lev)) : esc(vuln.lev)) : t("levUnavailable")}</span>`}
                      <span class="${sevClass}">${t("severity" + severity)}</span>
                    </span>
                  </span>
                </button>
                <div id="vuln-body-${i}" class="cd-vuln-body hidden">
                  ${vuln.summary           ? `<div class="cd-block"><h4 class="cd-block-heading">${t("summary")}</h4><p class="cd-block-text">${esc(vuln.summary)}</p></div>` : ""}
                  ${vuln.details           ? `<div class="cd-block"><h4 class="cd-block-heading">${t("details")}</h4><div class="cd-block-text cd-markdown">${_renderMarkdown(vuln.details)}</div></div>` : ""}
                  ${vuln.suggest_fix_version  ? `<div class="cd-block"><h4 class="cd-block-heading">${t("fixVersion")}</h4><p class="cd-block-text cd-fix-version">${esc(vuln.suggest_fix_version)}</p></div>` : ""}
                  ${vuln.other_fix_versions   ? `<div class="cd-block"><h4 class="cd-block-heading">${t("otherFixVersions")}</h4><p class="cd-block-text cd-other-versions">${esc(vuln.other_fix_versions)}</p></div>` : ""}
                </div>
              </div>`;
          });
        } else {
          html += `<div class="status-msg status-msg-info cd-empty">${t("noVulnerabilitiesFound")}</div>`;
        }

        html += "</div>";
        document.getElementById("component-modal-content").innerHTML = html;
      },
    };

    // ═══════════════════════════════════════════════════════════════════════════
    // SEARCH — debounced search with event delegation for result clicks
    // ═══════════════════════════════════════════════════════════════════════════
    const Search = {
      _results: new RequestSlot(),
      _timer: null,
      _displayed: null,

      translate() {
        if (this._displayed) this._render(this._displayed);
      },

      // The results float over the page. collapse() hides them without
      // dropping the query, so they do not cover the view underneath;
      // expand() brings them back when the field is used again.
      collapse() {
        const popover = document.getElementById("search-popover");
        if (popover) popover.hidden = true;
      },

      expand() {
        const popover = document.getElementById("search-popover");
        if (popover) popover.hidden = false;
      },

      _render(data) {
        this._displayed = data;
        ResultView.search(document.getElementById("search-results"), document.getElementById("search-clear-btn"), data);
        const status = document.getElementById("search-status");
        if (status) {
          if (data.total) localizeText(status, "searchFound", data.total);
          else localizeText(status, "searchNoResults");
        }
      },

      schedule(value) {
        this._displayed = null;
        const query = value.trim();
        if (!query) {
          this.clear();
          return;
        }
        this._cancel();
        const projectID = State.projectID;
        this._timer = setTimeout(() => {
          this._timer = null;
          if (State.projectID === projectID) this.run(query);
        }, 300);
      },

      _cancel() {
        if (this._timer !== null) clearTimeout(this._timer);
        this._timer = null;
        this._results.cancel();
      },

      async run(q) {
        if (!State.projectID) return;
        const req = this._results.begin({ projectID: State.projectID, q });
        // Only render if this is still the latest request and the project +
        // query are unchanged when the response arrives
        const isCurrent = () =>
          this._results.owns(req) &&
          State.projectID === req.projectID &&
          document.getElementById("search-input").value.trim() === req.q;
        const status = document.getElementById("search-status");
        try {
          const json = await Api.search(req.projectID, q, req.controller.signal);
          if (!isCurrent()) return;
          this._render(json.data);
        } catch (e) {
          if (e.name === "AbortError" || !isCurrent()) return;
          console.error("Search error:", e);
          const results = document.getElementById("search-results");
          results.classList.add("hidden");
          results.innerHTML = "";
          document.getElementById("search-clear-btn").classList.remove("hidden");
          if (status) localizeText(status, "searchFailed");
        } finally {
          this._results.finish(req);
        }
      },

      clear() {
        this._displayed = null;
        this._cancel();
        document.getElementById("search-input").value = "";
        const container = document.getElementById("search-results");
        container.classList.add("hidden");
        container.innerHTML = "";
        document.getElementById("search-clear-btn").classList.add("hidden");
        const status = document.getElementById("search-status");
        if (status) {
          delete status.dataset.i18n;
          delete status.dataset.i18nArgs;
          status.textContent = "";
        }
      },
    };

    // ═══════════════════════════════════════════════════════════════════════════
    // DIFF — modal with lazy creation and event delegation
    // ═══════════════════════════════════════════════════════════════════════════
    const Diff = {
      _versions: new RequestSlot(),
      _comparison: new RequestSlot(),
      _displayed: null,

      translate() {
        const compare = document.getElementById("diff-compare-btn");
        if (!compare) return;
        document.getElementById("diff-label-a").textContent = t("diffSbomA");
        document.getElementById("diff-label-b").textContent = t("diffSbomB");
        compare.textContent = t("diffCompare");
        const swap = document.getElementById("diff-swap-btn");
        swap.title = t("diffSwap");
        swap.setAttribute("aria-label", t("diffSwap"));
        if (this._displayed) this._render(this._displayed, { preserveView: true });
        if (document.getElementById("diff-result").querySelector("[data-i18n='loading']")) {
          document.getElementById("diff-status").textContent = t("loading");
        }
      },

      _render(comparison, options) {
        this._displayed = comparison;
        const result = document.getElementById("diff-result");
        ResultView.diff(result, comparison.data, comparison.a, comparison.b, options);
        document.getElementById("diff-status").textContent = result.firstElementChild?.textContent?.trim() ?? "";
      },

      cancel() {
        this._versions.cancel();
        this._comparison.cancel();
      },

      _showStatusError(key) {
        const result = document.getElementById("diff-result");
        const message = document.createElement("p");
        message.className = "status-msg status-msg-error";
        message.setAttribute("aria-hidden", "true");
        localizeText(message, key);
        result.replaceChildren(message);
        localizeText(document.getElementById("diff-status"), key);
      },

      _selectionChanged() {
        this._displayed = null;
        this._comparison.cancel();
        document.getElementById("diff-result").innerHTML = "";
        const status = document.getElementById("diff-status");
        delete status.dataset.i18n;
        status.textContent = "";
      },

      _swap() {
        const a = document.getElementById("diff-select-a");
        const b = document.getElementById("diff-select-b");
        if (!a || !b) return;
        [a.value, b.value] = [b.value, a.value];
        this._selectionChanged();
      },

      async _run() {
        const a = document.getElementById("diff-select-a").value;
        const b = document.getElementById("diff-select-b").value;
        const resultEl = document.getElementById("diff-result");
        this._displayed = null;
        const status = document.getElementById("diff-status");

        if (!a || !b || a === b) {
          this._comparison.cancel();
          this._showStatusError("diffSelectBoth");
          return;
        }

        const pending = this._comparison.current;
        if (pending?.projectID === State.projectID && pending.a === a && pending.b === b) return;
        const req = this._comparison.begin({ projectID: State.projectID, a, b });
        const isCurrent = () =>
          this._comparison.owns(req) &&
          State.projectID === req.projectID &&
          document.getElementById("diff-select-a").value === req.a &&
          document.getElementById("diff-select-b").value === req.b;

        resultEl.innerHTML = `<p class="status-msg status-msg-loading" data-i18n="loading" aria-hidden="true">${t("loading")}</p>`;
        delete status.dataset.i18n;
        status.textContent = t("loading");

        try {
          const json = await Api.diff(req.projectID, a, b, req.controller.signal);
          if (!isCurrent()) return;
          this._render({ data: json.data, a, b });
        } catch (e) {
          if (e.name === "AbortError" || !isCurrent()) return;
          status.textContent = "";
          resultEl.innerHTML = `<p role="alert" class="status-msg status-msg-error">${esc(e.message)}</p>`;
        } finally {
          this._comparison.finish(req);
        }
      },

      async openInPanel() {
        const panel = document.getElementById("panel-diff");

        if (!panel.querySelector("#diff-select-a")) {
          panel.innerHTML = `
            <div class="diff-controls">
              <div class="diff-field">
                <label class="control-label diff-label" id="diff-label-a" for="diff-select-a"></label>
                <select id="diff-select-a" class="control-field diff-select"></select>
              </div>
              <button id="diff-swap-btn" type="button" class="control-secondary diff-swap" title="">
                <svg xmlns="http://www.w3.org/2000/svg" class="diff-swap-icon" aria-hidden="true" focusable="false" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 7h12m0 0l-4-4m4 4l-4 4M16 17H4m0 0l4 4m-4-4l4-4" />
                </svg>
              </button>
              <div class="diff-field">
                <label class="control-label diff-label" id="diff-label-b" for="diff-select-b"></label>
                <select id="diff-select-b" class="control-field diff-select"></select>
              </div>
              <button id="diff-compare-btn" class="control-primary diff-compare"></button>
            </div>
            <p id="diff-status" class="site-visually-hidden" role="status"></p>
            <div id="diff-result" class="diff-result"></div>`;

          document.getElementById("diff-compare-btn").addEventListener("click", () => this._run());
          document.getElementById("diff-swap-btn").addEventListener("click", () => this._swap());
          for (const id of ["diff-select-a", "diff-select-b"]) {
            document.getElementById(id).addEventListener("change", () => this._selectionChanged());
          }
          document.getElementById("diff-result").addEventListener("click", e => {
            const el = e.target.closest("[data-action='show-component']");
            if (!el) return;
            ComponentModal.show(el.dataset.sbom, el.dataset.component, el);
          });
        }

        const selects = ["diff-select-a", "diff-select-b"].map(id => document.getElementById(id));
        const compare = document.getElementById("diff-compare-btn");
        const swap = document.getElementById("diff-swap-btn");
        this._selectionChanged();
        this.translate();
        for (const select of selects) {
          select.innerHTML = "";
          select.disabled = true;
        }
        compare.disabled = true;
        swap.disabled = true;

        const request = this._versions.begin({ projectID: State.projectID });
        const isCurrent = () => this._versions.owns(request) && State.projectID === request.projectID;
        try {
          if (!request.projectID) return;
          const json = await Api.listVersions(request.projectID, request.controller.signal);
          if (!isCurrent()) return;
          const versions = (json.data ?? []).map(v => v.version);
          const options = versions.map(n => `<option value="${esc(n)}">${esc(n)}</option>`).join("");
          selects.forEach((select, i) => {
            select.innerHTML = options;
            if (versions[i]) select.value = versions[i];
            select.disabled = versions.length === 0;
          });
          compare.disabled = versions.length < 2;
          swap.disabled = versions.length < 2;
        } catch {
          if (isCurrent()) this._showStatusError("diffVersionsFailed");
        } finally {
          this._versions.finish(request);
        }
      },

    };

    // ═══════════════════════════════════════════════════════════════════════════
    // ═══════════════════════════════════════════════════════════════════════════
    // MAIN TABS — SBOM 分析 / Diff 比對
    // ═══════════════════════════════════════════════════════════════════════════
    const MainTab = {
      _tabs: ["analysis", "diff"],

      show(tab) {
        Search.collapse();
        this._tabs.forEach(id => {
          document.getElementById(`panel-${id}`).classList.toggle("hidden", id !== tab);
          const btn = document.getElementById(`main-tab-${id}`);
          btn.setAttribute("aria-pressed", String(id === tab));
        });
        if (tab === "analysis") {
          Diff.cancel();
          VersionHistory.load();
        } else {
          VersionHistory.invalidate();
          Diff.openInPanel();
        }
      },
    };

    // ═══════════════════════════════════════════════════════════════════════════
    // VERSION HISTORY — list all stored versions for current project
    // ═══════════════════════════════════════════════════════════════════════════
    const VersionHistory = {
      translate() {
        if (this._projectID !== null && this._projectID === State.projectID) {
          const container = document.getElementById("version-history-list");
          const scrollLeft = container.querySelector(".history-scroll")?.scrollLeft;
          this._render(container);
          const region = container.querySelector(".history-scroll");
          if (region && scrollLeft !== undefined) region.scrollLeft = scrollLeft;
        }
      },

      refreshIfVisible() {
        if (!document.getElementById("panel-analysis").classList.contains("hidden")) this.load();
      },

      _listing: new RequestSlot(),
      _page: 0,
      _versions: [],
      _projectID: null,
      _loadSeq: 0,
      PAGE_SIZE: 10,

      invalidate() {
        this._listing.cancel();
        this._loadSeq++;
        this._projectID = null;
        this._versions = [];
        document.getElementById("version-history-list").innerHTML =
          `<p class="status-msg status-msg-loading" data-i18n="historyLoading">${t("historyLoading")}</p>`;
      },

      async load() {
        const container = document.getElementById("version-history-list");
        const projectID = State.projectID;
        this.invalidate();
        if (!projectID) {
          container.innerHTML = `<p class="status-msg status-msg-info" data-i18n="historyNoProject">${t("historyNoProject")}</p>`;
          return;
        }

        const request = this._listing.begin({ projectID });
        try {
          const json = await Api.listVersions(projectID, request.controller.signal);
          if (!this._listing.owns(request) || State.projectID !== projectID) return;
          this._projectID = projectID;
          this._versions = json.data ?? [];
          this._page = 0;
          this._render(container);
        } catch (e) {
          if (this._listing.owns(request) && State.projectID === projectID) {
            container.innerHTML = `<p class="status-msg status-msg-error" data-i18n="historyLoadError" data-i18n-args="${esc(JSON.stringify([e.message]))}">${t("historyLoadError", esc(e.message))}</p>`;
          }
        } finally {
          this._listing.finish(request);
        }
      },

      _render(container) {
        const projectID = this._projectID;
        const seq = this._loadSeq;
        const selection = Project._selectionGen;
        const ownsSelection = () => State.projectID === projectID &&
          Project._selectionGen === selection;
        const isCurrent = () => this._loadSeq === seq &&
          this._projectID === projectID && ownsSelection();
        const refreshIfSelected = () => {
          if (State.projectID === projectID &&
              document.getElementById("project-select").value === String(projectID)) this.refreshIfVisible();
        };
        const versions = this._versions;
        if (versions.length === 0) {
          container.innerHTML = `<p class="status-msg status-msg-info">${t("historyEmpty")}</p>`;
          return;
        }

        const totalPages = Math.ceil(versions.length / this.PAGE_SIZE);
        const page = Math.min(this._page, totalPages - 1);
        const pageVersions = versions.slice(page * this.PAGE_SIZE, (page + 1) * this.PAGE_SIZE);

        const rows = pageVersions.map(v => {
          const _d = new Date(v.created_at);
          const pad = n => String(n).padStart(2, "0");
          const date = `${_d.getFullYear()}/${pad(_d.getMonth()+1)}/${pad(_d.getDate())} ${pad(_d.getHours())}:${pad(_d.getMinutes())}:${pad(_d.getSeconds())}`;
          return `<tr class="history-row">
            <td class="history-version">${esc(v.version)}</td>
            <td class="history-created">${date}</td>
            <td class="history-actions">
              <div class="history-actions-group">
                <button class="control-secondary control-sm version-load-btn" aria-label="${esc(t("historyOpenVersion", v.version))}" data-version="${esc(v.version)}">${t("historyOpen")}</button>
                <button class="control-secondary control-sm version-rename-btn" aria-label="${esc(t("historyRenameVersion", v.version))}" data-version="${esc(v.version)}">${t("historyRename")}</button>
                <button class="control-danger control-sm version-delete-btn" aria-label="${esc(t("historyDeleteVersion", v.version))}" data-version="${esc(v.version)}">${t("historyDelete")}</button>
              </div>
            </td>
          </tr>`;
        }).join("");

        const pager = totalPages > 1 ? `
          <div class="history-pager">
            <button class="control-secondary control-sm pager-prev" aria-label="${t("historyPrev")}" ${page === 0 ? "disabled" : ""}><svg aria-hidden="true" focusable="false" class="pager-icon" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M7.5 2.5L4 6l3.5 3.5" /></svg><span>${t("historyPrev")}</span></button>
            <span class="history-pager-status">${page + 1} / ${totalPages}</span>
            <button class="control-secondary control-sm pager-next" aria-label="${t("historyNext")}" ${page >= totalPages - 1 ? "disabled" : ""}><span>${t("historyNext")}</span><svg aria-hidden="true" focusable="false" class="pager-icon" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 2.5L8 6l-3.5 3.5" /></svg></button>
          </div>` : "";

        container.innerHTML = `
          <div class="history-scroll" role="region" aria-labelledby="version-history-heading" tabindex="0">
          <table class="history-table">
            <thead>
              <tr>
                <th scope="col" class="history-th-version">${t("historyVersion")}</th>
                <th scope="col" class="history-th-created">${t("historyCreated")}</th>
                <th scope="col" class="history-th-actions"><span class="site-visually-hidden">${t("historyActions")}</span></th>
              </tr>
            </thead>
            <tbody>${rows}</tbody>
          </table></div>${pager}`;

        const scrollRegion = container.querySelector(".history-scroll");
        scrollRegion?.addEventListener("keydown", event => {
          if (event.target !== scrollRegion || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
          if (scrollRegion.scrollWidth <= scrollRegion.clientWidth) return;
          if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
          const direction = event.key === "ArrowRight" ? 1 : -1;
          const previous = scrollRegion.scrollLeft;
          scrollRegion.scrollLeft += direction * 40;
          if (scrollRegion.scrollLeft !== previous) event.preventDefault();
        });

        const restoreActionFocus = (selector, version) => {
          const controls = Array.from(container.querySelectorAll(selector));
          const target = controls.find(control => control.dataset.version === version) ??
            controls[0] ?? container.querySelector('[role="region"]') ??
            document.getElementById("select-sbom-btn");
          target.focus();
        };

        container.querySelectorAll(".version-load-btn").forEach(btn => {
          btn.addEventListener("click", () => {
            if (!isCurrent()) return;
            const version = btn.dataset.version;
            MainTab.show("analysis");
            Sbom.addTab(version, true);
            State.activeTab?.querySelector(".sbom-tab-label")?.focus();
          });
        });

        container.querySelectorAll(".version-rename-btn").forEach(btn => {
          btn.addEventListener("click", async () => {
            if (!isCurrent()) return;
            const oldName = btn.dataset.version;
            const newName = prompt(t("historyPrompt"), oldName);
            if (!newName || newName.trim() === oldName) return;
            try {
              const json = await Api.renameSBOM(projectID, oldName, newName.trim());
              const updatedName = json?.data?.version;
              if (!updatedName) return;
              if (ownsSelection()) Sbom.renameTab(oldName, updatedName);
              if (!isCurrent()) { refreshIfSelected(); return; }
              const entry = this._versions.find(v => v.version === oldName);
              if (entry) entry.version = updatedName;
              const hadFocus = document.activeElement === btn;
              this._render(container);
              if (hadFocus) restoreActionFocus(".version-rename-btn", updatedName);
            } catch (e) {
              if (isCurrent()) alert(t("historyRenameError", e.message));
            }
          });
        });

        container.querySelectorAll(".version-delete-btn").forEach(btn => {
          btn.addEventListener("click", async () => {
            if (!isCurrent()) return;
            const version = btn.dataset.version;
            if (!confirm(t("historyConfirm", version))) return;
            try {
              await Api.deleteSBOM(projectID, version);
              if (ownsSelection()) Sbom.removeTab(version);
              if (!isCurrent()) { refreshIfSelected(); return; }
              // Remove from in-memory list and re-render without a network round-trip
              this._versions = this._versions.filter(v => v.version !== version);
              if (this._page >= Math.ceil(this._versions.length / this.PAGE_SIZE)) {
                this._page = Math.max(0, this._page - 1);
              }
              const hadFocus = document.activeElement === btn;
              this._render(container);
              if (hadFocus) restoreActionFocus(".version-load-btn");
            } catch (e) {
              if (isCurrent()) alert(t("historyDeleteError", e.message));
            }
          });
        });

        container.querySelector(".pager-prev")?.addEventListener("click", () => {
          if (!isCurrent()) return;
          this._page--;
          this._render(container);
          (container.querySelector(".pager-prev:enabled") ?? container.querySelector(".pager-next:enabled"))?.focus();
        });
        container.querySelector(".pager-next")?.addEventListener("click", () => {
          if (!isCurrent()) return;
          this._page++;
          this._render(container);
          (container.querySelector(".pager-next:enabled") ?? container.querySelector(".pager-prev:enabled"))?.focus();
        });
      },
    };

    // SBOM MODAL — two-step: pick file → preview → create version
    // ═══════════════════════════════════════════════════════════════════════════
    const SbomModal = {
      _bomResult: null,
      _sha256: null,
      _bomTimestamp: null,
      _previewToken: null,
      _existingVersion: null,
      // Only this dialog's active project and file can submit its preview.
      _projectID: null,
      _preview: new RequestSlot(),
      _saving: null,

      _resetPreview() {
        this._preview.cancel();
        this._saving = null;
        this._bomResult = null;
        this._sha256 = null;
        this._bomTimestamp = null;
        this._previewToken = null;
        this._existingVersion = null;
        this._projectID = null;
      },

      open() {
        this._resetPreview();
        const previewBtn = document.getElementById("sbom-modal-preview-btn");
        previewBtn.disabled = false;
        previewBtn.textContent = t("uploadPreview");
        previewBtn.classList.remove("control-busy");
        document.getElementById("sbom-modal-commit-btn").textContent = t("uploadCommit");
        document.getElementById("sbom-modal-commit-btn").disabled = false;
        document.getElementById("sbom-modal-commit-btn").classList.remove("control-busy");
        document.getElementById("sbom-file-input").value = "";
        document.getElementById("sbom-filename-display").textContent = t("uploadNoFile");
        document.getElementById("sbom-filename-display").classList.add("sbom-filename-empty");
        document.getElementById("sbom-modal-step1-error").textContent = "";
        document.getElementById("sbom-modal-step1").classList.remove("hidden");
        document.getElementById("sbom-modal-step2").classList.add("hidden");
        const dialog = document.getElementById("sbom-modal");
        dialog.setAttribute("aria-labelledby", "sbom-pick-title");
        if (!dialog.open) dialog.showModal();
      },

      close() {
        const dialog = document.getElementById("sbom-modal");
        if (dialog.open) dialog.close();
        this._resetPreview();
        document.getElementById("sbom-file-input").value = "";
      },

      back() {
        this._resetPreview();
        const button = document.getElementById("sbom-modal-preview-btn");
        button.disabled = false;
        button.textContent = t("uploadPreview");
        button.classList.remove("control-busy");
        document.getElementById("sbom-modal-step2").classList.add("hidden");
        document.getElementById("sbom-modal-step1").classList.remove("hidden");
        document.getElementById("sbom-modal").setAttribute("aria-labelledby", "sbom-pick-title");
        document.getElementById("sbom-pick-file-btn").focus();
      },

      _onFileSelected(files) {
        this._resetPreview();
        const button = document.getElementById("sbom-modal-preview-btn");
        button.disabled = false;
        button.textContent = t("uploadPreview");
        button.classList.remove("control-busy");
        document.getElementById("sbom-filename-display").textContent = files[0]?.name ?? t("uploadNoFile");
        document.getElementById("sbom-filename-display").classList.toggle("sbom-filename-empty", !files[0]);
        document.getElementById("sbom-modal-step1-error").textContent = "";
      },

      async preview() {
        const fileInput = document.getElementById("sbom-file-input");
        const errEl = document.getElementById("sbom-modal-step1-error");
        errEl.textContent = "";

        if (!fileInput.files.length) {
          errEl.textContent = t("uploadMissingFile");

          return;
        }

        const previewBtn = document.getElementById("sbom-modal-preview-btn");
        previewBtn.disabled = true;
        previewBtn.textContent = t("uploadPreviewing");
        previewBtn.classList.add("control-busy");

        this._resetPreview();
        const req = this._preview.begin({ projectID: State.projectID, file: fileInput.files[0] });
        const isCurrent = () => this._preview.owns(req) &&
          State.projectID === req.projectID && fileInput.files[0] === req.file;
        try {
          const resp = await Api.previewSBOM(req.projectID, req.file, req.controller.signal);
          if (!isCurrent()) return;
          const json = await resp.json();
          if (!isCurrent()) return;
          if (!resp.ok) {
            errEl.textContent = json.error || t("uploadPreviewError");

            return;
          }

          const data = json.data;
          this._bomResult = data.bom_result;
          this._sha256 = data.sha256;
          this._bomTimestamp = data.bom_timestamp;
          this._previewToken = data.preview_token;
          this._existingVersion = data.existing_version || "";
          this._projectID = req.projectID;

          const summary = document.getElementById("sbom-preview-summary");
          summary.innerHTML = `
            <div class="sbom-summary">
              <span class="sbom-summary-item">${t("uploadComponentCount")} <strong class="sbom-summary-value">${data.summary.component_count}</strong></span>
              <span class="sbom-summary-item">${t("uploadVulnCount")} <strong class="sbom-summary-value">${data.summary.vuln_count}</strong></span>
            </div>`;
      this._renderPreviewTopology(summary, data.bom_result, data.go_advisories, data.remediation_by_component);

          const displayName = data.filename || req.file.name;
          document.getElementById("sbom-preview-title").innerHTML =
            `${t("uploadPreviewTitle")} <span class="sbom-preview-file">— ${esc(displayName)}</span>`;
          document.getElementById("sbom-version-input").value = "";

          const commitBtn = document.getElementById("sbom-modal-commit-btn");
          if (this._existingVersion) {
            document.getElementById("sbom-version-hint").textContent =
              t("uploadDuplicate", this._existingVersion);
            document.getElementById("sbom-version-hint").classList.add("status-msg", "status-msg-warning");
            commitBtn.disabled = true;
          } else {
            document.getElementById("sbom-version-hint").textContent =
              t("uploadVersionHint");
            document.getElementById("sbom-version-hint").classList.remove("status-msg", "status-msg-warning");
            commitBtn.disabled = false;
          }

          document.getElementById("sbom-modal-step2-error").textContent = "";
          document.getElementById("sbom-modal-step1").classList.add("hidden");
          document.getElementById("sbom-modal-step2").classList.remove("hidden");
          document.getElementById("sbom-modal").setAttribute("aria-labelledby", "sbom-preview-title");
          document.getElementById("sbom-version-input").focus();
        } catch (e) {
          if (!isCurrent()) return;
          errEl.textContent = e.message || t("uploadPreviewError");

        } finally {
          if (this._preview.owns(req)) {
            previewBtn.disabled = false;
            previewBtn.textContent = t("uploadPreview");
            previewBtn.classList.remove("control-busy");
          }
          this._preview.finish(req);
        }
      },

      async commit() {
        if (this._saving) return;
        const version = document.getElementById("sbom-version-input").value.trim();
        const errEl = document.getElementById("sbom-modal-step2-error");
        errEl.textContent = "";
        // A blank name is shown under the field; other failures as a message box.
        errEl.classList.toggle("sbom-field-error", !version);

        if (!version) {
          errEl.textContent = t("uploadVersionRequired");

          return;
        }

        // the preview result is only valid for the project it was scanned
        // against; refuse to commit if the user switched project meanwhile
        if (!this._bomResult || !this._previewToken || this._projectID == null) {
          errEl.textContent = t("uploadPreviewExpired");

          return;
        }
        if (State.projectID !== this._projectID) {
          errEl.textContent = t("uploadProjectChanged");

          return;
        }

        const commitBtn = document.getElementById("sbom-modal-commit-btn");
        const projectID = this._projectID;
        const saving = { projectID };
        this._saving = saving;
        const isCurrent = () => this._saving === saving &&
          State.projectID === saving.projectID;
        commitBtn.disabled = true;
        commitBtn.textContent = t("uploadSaving");
        commitBtn.classList.add("control-busy");

        try {
          const resp = await Api.commitSBOM(projectID, version, this._bomResult, this._sha256, this._bomTimestamp, this._previewToken);
          const json = await resp.json();
          if (!isCurrent()) {
            // The write may already have completed. Refresh only its project.
            if (resp.ok && State.projectID === projectID) VersionHistory.refreshIfVisible();
            return;
          }
          if (resp.status === 409 || !resp.ok) {
            errEl.textContent = json.error || t("uploadSaveError");

            return;
          }

          this.close();
          Sbom.addTab(version);
          VersionHistory.load();
        } catch (e) {
          if (!isCurrent()) return;
          errEl.textContent = e.message || t("uploadSaveError");

        } finally {
          if (this._saving === saving) {
            this._saving = null;
            commitBtn.disabled = false;
            commitBtn.textContent = t("uploadCommit");
            commitBtn.classList.remove("control-busy");
          }
        }
      },

      _renderPreviewTopology(container, bomResult, goAdvisories = {}, remediationByComponent = {}) {
        const depLevel = bomResult?.DependencyLevel || {};
        const compInfo = bomResult?.ComponentInfo || {};
        const levels = Object.entries(depLevel).map(([lvlStr, components]) => {
          let totalVulns = 0;
          const withVuln = [], withVulnDep = [];
          components.forEach(comp => {
            const info = compInfo[comp] || {};
            totalVulns += info.vuln_number || 0;
            if ((info.vuln_number || 0) > 0) withVuln.push(comp);
            if (info.contains_vuln_dep && !(info.vuln_number > 0)) withVulnDep.push(comp);
          });
          return { level: parseInt(lvlStr), components, components_with_vuln: withVuln, components_with_vuln_dep: withVulnDep, total_vulns: totalVulns };
        }).sort((a, b) => a.level - b.level);

        const wrap = document.createElement("div");
        wrap.className = "sbom-preview-topology";
        if (levels.length === 0) {
          wrap.className = "";
          wrap.innerHTML = `<div class="status-msg status-msg-info">無元件資料</div>`;
        } else {
          levels.forEach(lvl => wrap.appendChild(this._buildPreviewLevelPanel(lvl, compInfo, bomResult, goAdvisories, remediationByComponent)));
        }
        container.appendChild(wrap);
      },

      _buildPreviewLevelPanel(level, compInfo, bomResult, goAdvisories, remediationByComponent) {
        const panel = document.createElement("div");
        panel.className = "topology-group sbom-preview-group";

        const hdr = document.createElement("div");
        hdr.className = "topology-group-header sbom-preview-group-header";
        const titleEl = document.createElement("div");
        titleEl.className = "topology-group-title";
        if (level.level === 0) {
          titleEl.innerHTML = `<span class="topology-group-name">${t("rootLevel")}</span> <span class="topology-group-desc">${t("topLevelDependencies")}</span>`;
        } else {
          titleEl.innerHTML = `<span class="topology-group-name">${t("level", level.level)}</span> <span class="topology-group-desc">${t("componentsCount", level.components.length)}</span>`;
        }
        const badge = document.createElement("div");
        badge.className = "topology-group-count";
        if (level.total_vulns > 0) {
          localizeText(badge, "vulnerabilities", level.total_vulns);
        } else {
          localizeText(badge, "noVulnerabilities");
        }
        hdr.appendChild(titleEl);
        hdr.appendChild(badge);
        panel.appendChild(hdr);

        const body = document.createElement("div");
        body.className = "topology-group-body";
        body.appendChild(Sbom._buildTopologyList(level, level.components, (comp, trigger) => {
          const info = Object.hasOwn(compInfo, comp) ? compInfo[comp] : {};
          const candidates = Object.hasOwn(goAdvisories, comp) ? goAdvisories[comp] : null;
          const details = {
            ...info,
            remediation: Object.hasOwn(remediationByComponent, comp) ? remediationByComponent[comp] : null,
            vulns: candidates ? info.vulns.map((vuln, i) => ({ ...vuln, ...candidates[i] })) : info.vulns,
          };
          ComponentModal.showFromLocal(comp, details, bomResult, trigger);
        }));
        panel.appendChild(body);
        return panel;
      },
    };

    // ═══════════════════════════════════════════════════════════════════════════
    // UTILITIES — pure helpers with no side effects
    // ═══════════════════════════════════════════════════════════════════════════
    // JS port of Go's GetVulnDepPaths — BFS from start to each end node.
    function _getVulnDepPaths(start, ends, depMap) {
      const paths = [];
      for (const end of ends) {
        if (start === end) continue;
        const visited = new Set();
        const path = [];
        function find(cur) {
          if (visited.has(cur)) return false;
          visited.add(cur);
          if (cur === end) { path.push(cur); return true; }
          for (const next of (depMap[cur] || [])) {
            if (find(next)) { path.unshift(cur); return true; }
          }
          return false;
        }
        if (find(start)) paths.push({ start, end, path });
      }
      return paths;
    }
    function _severityFromCvss(score) {
      if (!score) return "Unknown";
      const n = parseFloat(score);
      if (isNaN(n))  return "Unknown";
      if (n >= 9.0)  return "Critical";
      if (n >= 7.0)  return "High";
      if (n >= 4.0)  return "Medium";
      if (n >= 0.1)  return "Low";
      return "None";
    }

    // Severity marker: a shape (drawn in CSS) plus the translated label,
    // so the level never depends on colour alone.
    function _severityClass(severity) {
      switch (severity.toLowerCase()) {
        case "critical": return "severity-marker severity-critical";
        case "high":     return "severity-marker severity-high";
        case "medium":   return "severity-marker severity-medium";
        case "low":      return "severity-marker severity-low";
        case "none":     return "severity-marker severity-none";
        default:         return "severity-marker severity-unknown";
      }
    }

    function _renderMarkdown(md) {
      if (!md) return "";
      // escape first: vulnerability details are external input, only the
      // markup generated below is allowed to remain as HTML
      return esc(md)
        .replace(/^### (.*$)/gm, '<h3 class="md-heading">$1</h3>')
        .replace(/^## (.*$)/gm,  '<h2 class="md-heading">$1</h2>')
        .replace(/^# (.*$)/gm,   '<h1 class="md-heading">$1</h1>')
        .replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>")
        .replace(/\*(.*?)\*/g,     "<em>$1</em>")
        .replace(/```([\s\S]*?)```/g, '<pre class="md-pre"><code>$1</code></pre>')
        .replace(/`(.*?)`/g, '<code class="md-code">$1</code>')
        .replace(/\[(.*?)\]\((.*?)\)/g, (m, text, href) =>
          /^https?:\/\//i.test(href)
            ? `<a href="${href}" target="_blank" rel="noopener noreferrer" class="md-link">${text}</a>`
            : text)
        .replace(/^\s*-\s(.*$)/gm, '<li class="md-li">$1</li>')
        .replace(/^\s*(\n)?([^\n]+)/gm, m => /^<(\/)?(h1|h2|h3|pre|li)/i.test(m) ? m : `<p class="md-p">${m}</p>`)
        .replace(/<p><\/p>/g, "");
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // APP INIT — wire up all event listeners, then load initial data
    // ═══════════════════════════════════════════════════════════════════════════
    document.addEventListener("DOMContentLoaded", () => {
      // Language
      bindLanguageSwitcher(lang => i18n.change(lang));

      // Main tab switching
      document.getElementById("main-tab-analysis").addEventListener("click", () => MainTab.show("analysis"));
      document.getElementById("main-tab-diff").addEventListener("click",     () => MainTab.show("diff"));

      // SBOM modal
      document.getElementById("sbom-modal").addEventListener("cancel", e => {
        e.preventDefault();
        SbomModal.close();
      });
      document.getElementById("select-sbom-btn").addEventListener("click", () => SbomModal.open());
      document.getElementById("sbom-pick-file-btn").addEventListener("click", () => document.getElementById("sbom-file-input").click());
      document.getElementById("sbom-file-input").addEventListener("change", e => SbomModal._onFileSelected(e.target.files));
      document.getElementById("sbom-modal-cancel").addEventListener("click", () => SbomModal.close());
      document.getElementById("sbom-modal-preview-btn").addEventListener("click", () => SbomModal.preview());
      document.getElementById("sbom-modal-back-btn").addEventListener("click", () => SbomModal.back());
      document.getElementById("sbom-modal-commit-btn").addEventListener("click", () => SbomModal.commit());
      document.getElementById("sbom-version-input").addEventListener("keydown", e => {
        if (e.key === "Enter" && !document.getElementById("sbom-modal-commit-btn").disabled) {
          SbomModal.commit();
        }
      });

      // Search (debounced)
      document.getElementById("search-input").addEventListener("input", e => {
        Search.expand();
        Search.schedule(e.target.value);
      });
      document.getElementById("search-input").addEventListener("focus", () => Search.expand());
      // A press outside the search area closes the floating results. The
      // component dialog is excluded: it opens from a result row and hands
      // focus back to that row when it closes.
      document.addEventListener("pointerdown", e => {
        if (e.target.id === "search-input") Search.expand();
        else if (!e.target.closest?.(".search-controls, #component-modal")) Search.collapse();
      });
      document.getElementById("search-input").addEventListener("keydown", e => {
        if (e.key === "Escape") Search.clear();
      });
      document.getElementById("search-clear-btn").addEventListener("click", () => {
        document.getElementById("search-input").focus();
        Search.clear();
      });

      // Event delegation: search result rows → open component modal
      document.getElementById("search-results").addEventListener("click", e => {
        const row = e.target.closest("[data-action='show-component']");
        if (row) ComponentModal.show(row.dataset.sbom, row.dataset.component, row);
      });

      // Project controls
      const projectName = document.getElementById("project-input");
      const projectNameError = document.getElementById("project-name-error");
      projectName.addEventListener("input", () => {
        if (!projectName.value.trim()) return;
        projectNameError.hidden = true;
        projectName.removeAttribute("aria-invalid");
        projectName.removeAttribute("aria-describedby");
      });
      document.getElementById("project-select").addEventListener("change", e => Project.get(e.target.value));
      document.getElementById("project-switch-btn").addEventListener("click", () => {
        const name = projectName.value.trim();
        if (!name) {
          projectNameError.hidden = false;
          projectName.setAttribute("aria-invalid", "true");
          projectName.setAttribute("aria-describedby", projectNameError.id);
          projectName.focus();
          return;
        }
        projectName.value = "";
        Project.create(name);
      });
      document.getElementById("project-rename-btn").addEventListener("click", () => {
        if (!State.projectID) return;
        const sel     = document.getElementById("project-select");
        const current = sel.options[sel.selectedIndex]?.text || "";
        const name    = prompt(t("projectRenamePrompt"), current);
        if (!name?.trim() || name.trim() === current) return;
        Project.rename(State.projectID, name.trim());
      });
      document.getElementById("project-delete-btn").addEventListener("click", () => {
        if (!State.projectID) return;
        if (!confirm(t("projectDeleteConfirm"))) return;
        Project.delete(State.projectID);
      });


      // Bootstrap
      Project.load();
    });
