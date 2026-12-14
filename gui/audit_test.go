package gui

import (
	"image/color"
	"testing"
	"time"

	"mymesh/core"
)

func TestAuditFilteringAndMetrics(t *testing.T) {
	now := time.Now().UTC()
	devs := []deviceItem{
		{ID: "dev-self", Name: "Vishal", Platform: "windows", Online: true},
		{ID: "dev-srv", Name: "Dev Server", Platform: "linux", Online: true},
		{ID: "dev-ph", Name: "Android Phone", Platform: "android", Online: false},
	}
	devByID := map[string]deviceItem{
		"dev-self": devs[0],
		"dev-srv":  devs[1],
		"dev-ph":   devs[2],
	}

	rows := []auditEntryView{
		{
			Entry: core.AuditEntry{
				Time:         now.Add(-1 * time.Hour).Format(time.RFC3339),
				ControllerID: "dev-self",
				Capability:   core.CapFilesList,
				Target:       "projects",
				Result:       "ok",
			},
			ParsedTime:       now.Add(-1 * time.Hour),
			TargetDeviceID:   "dev-srv",
			TargetDeviceName: "Dev Server",
			TargetPlatform:   "linux",
		},
		{
			Entry: core.AuditEntry{
				Time:         now.Add(-2 * time.Hour).Format(time.RFC3339),
				ControllerID: "dev-self",
				Capability:   core.CapFilesWrite,
				Target:       "docs/design.fig",
				Result:       "ok",
			},
			ParsedTime:       now.Add(-2 * time.Hour),
			TargetDeviceID:   "dev-ph",
			TargetDeviceName: "Android Phone",
			TargetPlatform:   "android",
		},
		{
			Entry: core.AuditEntry{
				Time:         now.Add(-48 * time.Hour).Format(time.RFC3339),
				ControllerID: "dev-srv",
				Capability:   core.CapActionsRun,
				Target:       "uptime",
				Result:       "ok",
			},
			ParsedTime:       now.Add(-48 * time.Hour),
			TargetDeviceID:   "dev-self",
			TargetDeviceName: "Vishal",
			TargetPlatform:   "windows",
		},
		{
			Entry: core.AuditEntry{
				Time:         now.Add(-72 * time.Hour).Format(time.RFC3339),
				ControllerID: "dev-self",
				Capability:   "destroy",
				Target:       "group",
				Result:       "denied",
			},
			ParsedTime:       now.Add(-72 * time.Hour),
			TargetDeviceID:   "dev-srv",
			TargetDeviceName: "Dev Server",
			TargetPlatform:   "linux",
		},
		// Prior 30-day window entry (40 days ago) for trend delta calculation
		{
			Entry: core.AuditEntry{
				Time:         now.Add(-40 * 24 * time.Hour).Format(time.RFC3339),
				ControllerID: "dev-self",
				Capability:   core.CapFilesRead,
				Target:       "notes.txt",
				Result:       "ok",
			},
			ParsedTime:       now.Add(-40 * 24 * time.Hour),
			TargetDeviceID:   "dev-srv",
			TargetDeviceName: "Dev Server",
			TargetPlatform:   "linux",
		},
	}

	// Default filter: All Events, All Devices, Last 30 Days
	filtered := filterAuditRows(rows, 0, 0, 0, "", devs, devByID, "dev-self")
	if len(filtered) != 4 {
		t.Fatalf("expected 4 rows in Last 30 Days, got %d", len(filtered))
	}

	kpis := computeAuditMetrics(rows, 0, 0, 0, "", devs, devByID, "dev-self", filtered)
	if kpis.TotalEvents != 4 || kpis.OnlineDevices != 2 || kpis.TotalDevices != 3 {
		t.Fatalf("unexpected KPI counts: %+v", kpis)
	}
	if kpis.SuccessPct != 75 || kpis.FailedPct != 25 {
		t.Fatalf("expected 75%%/25%% success/fail, got %d%%/%d%%", kpis.SuccessPct, kpis.FailedPct)
	}
	if kpis.TotalTrend != "↑ 300%" {
		t.Fatalf("expected ↑ 300%% total trend vs prior 30d window, got %q", kpis.TotalTrend)
	}

	// Last 24 Hours filter
	last24 := filterAuditRows(rows, 0, 0, 1, "", devs, devByID, "dev-self")
	if len(last24) != 2 {
		t.Fatalf("expected 2 rows in Last 24 Hours, got %d", len(last24))
	}

	// Failed Only filter
	failedOnly := filterAuditRows(rows, 7, 0, 0, "", devs, devByID, "dev-self")
	if len(failedOnly) != 1 || failedOnly[0].Entry.Capability != "destroy" {
		t.Fatalf("expected 1 failed destroy row, got %+v", failedOnly)
	}

	// Device filter (Android Phone = index 3 -> devFilter=3)
	phOnly := filterAuditRows(rows, 0, 3, 0, "", devs, devByID, "dev-self")
	if len(phOnly) != 1 || phOnly[0].Entry.Target != "docs/design.fig" {
		t.Fatalf("expected 1 Android Phone row, got %+v", phOnly)
	}

	// Search filter
	searchOut := filterAuditRows(rows, 0, 0, 0, "design.fig", devs, devByID, "dev-self")
	if len(searchOut) != 1 {
		t.Fatalf("expected 1 row matching design.fig, got %d", len(searchOut))
	}
}

func TestAuditRowPresentationAndPagination(t *testing.T) {
	devByID := map[string]deviceItem{
		"self": {ID: "self", Name: "Vishal", Platform: "windows"},
		"srv":  {ID: "srv", Name: "Dev Server", Platform: "linux"},
	}
	row := auditEntryView{
		Entry: core.AuditEntry{
			Time:         "2026-08-21T16:15:12Z",
			ControllerID: "self",
			Capability:   core.CapFilesList,
			Target:       "projects",
			Result:       "ok",
		},
		ParsedTime:       parseAuditTime("2026-08-21T16:15:12Z"),
		TargetDeviceID:   "srv",
		TargetDeviceName: "Dev Server",
		TargetPlatform:   "linux",
	}
	meta := auditRowMeta(row, devByID, "self")
	if !meta.ControllerIsSelf || meta.ControllerName != "Vishal (You)" {
		t.Fatalf("unexpected controller meta: %+v", meta)
	}
	if meta.ActionLabel != "Browse Files" || meta.Details != "Accessed /projects" || !meta.Success {
		t.Fatalf("unexpected row meta: %+v", meta)
	}

	slotsStart := buildAuditPageSlots(0, 42)
	wantStart := []int{0, 1, 2, -1, 41}
	if len(slotsStart) != len(wantStart) {
		t.Fatalf("slots mismatch: %v", slotsStart)
	}
	for i := range wantStart {
		if slotsStart[i] != wantStart[i] {
			t.Fatalf("slot[%d] = %d, want %d", i, slotsStart[i], wantStart[i])
		}
	}

	slotsMid := buildAuditPageSlots(10, 42)
	wantMid := []int{0, -1, 9, 10, 11, -1, 41}
	if len(slotsMid) != len(wantMid) {
		t.Fatalf("mid slots mismatch: %v", slotsMid)
	}
	for i := range wantMid {
		if slotsMid[i] != wantMid[i] {
			t.Fatalf("mid slot[%d] = %d, want %d", i, slotsMid[i], wantMid[i])
		}
	}
}

func TestSmoothSDFIconsRenderNonEmpty(t *testing.T) {
	kinds := []string{
		"home", "home_outline", "files", "files_filled", "files_outline_emerald",
		"actions", "actions_filled", "terminal", "terminal_box", "shield",
		"audit", "audit_shield", "settings", "info", "sun", "moon", "copy",
		"monitor", "clock", "clock_filled", "upload", "download", "play", "dots",
		"arrow_right", "arrow_left", "refresh", "chevron_right", "chevron_left",
		"chevron_down", "sort_chevrons", "doc_outline", "doc_file", "check", "close",
		"grid_4", "disk_stack", "broom", "logout", "fullscreen", "lock", "lock_open",
		"swap_arrows", "alert_circle", "trash", "search", "users", "check_circle",
		"check_circle_filled", "phone", "server",
	}
	col := color.NRGBA{R: 0x34, G: 0xD3, B: 0x99, A: 0xFF}
	for _, k := range kinds {
		img := buildSmoothIconImage(k, col, 24)
		nonZero := false
		for i := 3; i < len(img.Pix); i += 4 {
			if img.Pix[i] > 0 {
				nonZero = true
				break
			}
		}
		if !nonZero {
			t.Fatalf("icon %q rendered empty", k)
		}
	}

	osGlyphs := []faGlyphSpec{
		{faBrands, '\uf17a'}, // windows
		{faBrands, '\uf17b'}, // android
		{faBrands, '\uf17c'}, // linux
	}
	for _, spec := range osGlyphs {
		img := renderFAGlyph(spec, col, 16)
		nonZero := false
		for i := 3; i < len(img.Pix); i += 4 {
			if img.Pix[i] > 0 {
				nonZero = true
				break
			}
		}
		if !nonZero {
			t.Fatalf("OS glyph %+v rendered empty", spec)
		}
	}
}
