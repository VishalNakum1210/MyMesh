package gui

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gioui.org/app"
	"gioui.org/font"
	"gioui.org/io/clipboard"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"mymesh/core"
)

type navTab int

const (
	tabDevices navTab = iota
	tabFiles
	tabActions
	tabTerminal
	tabJoinPerms
	tabAudit
	tabSecurity
	tabAbout
)

type deviceItem struct {
	ID        string
	Name      string
	Role      string
	Platform  string
	Online    bool
	AddrHint  string
	SelectBtn widget.Clickable
	FilesBtn  widget.Clickable
	ActBtn    widget.Clickable
}

type fileRow struct {
	Entry   core.FileEntry
	RowBtn  widget.Clickable
	MoreBtn widget.Clickable
}

type termLine struct {
	Prompt string
	Text   string
	IsErr  bool
}

type joinReqRow struct {
	Info    core.JoinRequestInfo
	Approve widget.Clickable
}

type auditEntryView struct {
	Entry            core.AuditEntry
	ParsedTime       time.Time
	TargetDeviceID   string
	TargetDeviceName string
	TargetPlatform   string
}

type cachedConn struct {
	tr   core.Transport
	conn core.Conn
}

type permOption struct {
	Cap   string
	Label string
	Bool  widget.Bool
}

type rootOption struct {
	Alias string
	Bool  widget.Bool
}

// App is the native Gio Desktop GUI for MyMesh.
type App struct {
	dataDir string
	hubAddr string
	win     *app.Window
	th      *material.Theme
	pal     Palette

	mu            sync.Mutex
	enrolled      bool
	manifest      *core.Manifest
	signedM       *core.SignedManifest
	identity      *core.Identity
	unlockedAdmin ed25519.PrivateKey
	devices       []deviceItem
	adminCount    int
	hubOnline     bool
	recentAudit   []core.AuditEntry
	busy          bool
	statusMsg     string
	wordsOnce     string
	activeTab     navTab
	selectedDev   int
	peerConns     map[string]*cachedConn

	// Sidebar & header & dashboard buttons
	themeBtn        widget.Clickable
	sidebarThemeBtn widget.Clickable
	refreshBtn      widget.Clickable
	copyGroupBtn     widget.Clickable
	avatarBtn        widget.Clickable
	bannerDetailsBtn widget.Clickable
	seeAllAuditBtn   widget.Clickable
	qaFilesBtn       widget.Clickable
	qaTermBtn        widget.Clickable
	qaPermBtn        widget.Clickable
	qaActBtn         widget.Clickable
	navBtns          [8]widget.Clickable

	// Scroll list
	mainList widget.List

	// Onboarding
	cgHub, cgPin, cgName, cgPass, cgLock widget.Editor
	cgBtn                                widget.Clickable
	jgHub, jgPin, jgGroup, jgTok, jgName widget.Editor
	jgBtn                                widget.Clickable
	dismissWordsBtn                      widget.Clickable

	// Admin session unlock (unlock once -> 1-click invite/approve/grant)
	unlockPassEd widget.Editor
	unlockBtn    widget.Clickable
	lockAdminBtn widget.Clickable

	// Invite / Approve / Grant with checkboxes
	invOut                   string
	invBtn, reqBtn, grantBtn widget.Clickable
	joinReqs                 []joinReqRow
	gSrcIdx, gTgtIdx         int
	gSrcBtn, gTgtBtn         widget.Clickable
	permDevBtns              [8]widget.Clickable
	permSrcDropOpen          bool
	permTgtDropOpen          bool
	permSrcOptBtns           [8]widget.Clickable
	permTgtOptBtns           [8]widget.Clickable
	permInviteOpen           bool
	permInviteCloseBtn       widget.Clickable
	permCopyInvBtn           widget.Clickable
	revokeBtn                widget.Clickable
	revokeArmed              bool
	capOpts                  []permOption
	rootOpts                 []rootOption

	// Files (neon file manager workspace)
	currentPath      string
	backBtn          widget.Clickable
	browseBtn        widget.Clickable
	uploadBtn        widget.Clickable
	downloadBtn      widget.Clickable
	fileDevBtn       widget.Clickable
	breadHomeBtn     widget.Clickable
	breadRootBtn     widget.Clickable
	breadSegBtns     [8]widget.Clickable
	sharedFolderBtns [4]widget.Clickable
	sortNameBtn      widget.Clickable
	sortAsc          bool
	selectedFile     int
	filesTableList   widget.List
	fileRows         []fileRow
	fileStatus       string
	transferShow     bool
	transferKind     string
	transferTitle    string
	transferSub      string
	transferPct      float32
	transferDone     bool
	transferCloseBtn widget.Clickable
	onEnrolled       func()

	// Remote Terminal (live interactive QUIC PTY shell)
	termCmdEd       widget.Editor
	termRunBtn      widget.Clickable
	termEndBtn      widget.Clickable
	termDevBtn      widget.Clickable
	termExpandBtn   widget.Clickable
	termDevOptBtns  [8]widget.Clickable
	termDevDropOpen bool
	termExpanded    bool
	termStream      core.Stream
	termPeerID      string
	termLastActive  time.Time
	termConnecting  bool
	termLines       []termLine
	termOutList     widget.List

	// Actions & Audit & Destroy
	actIDEd             widget.Editor
	runActBtn           widget.Clickable
	actTargetDevBtn     widget.Clickable
	actSelectBtn        widget.Clickable
	actCopyBtn          widget.Clickable
	actCardBtns         [4]widget.Clickable
	actDevOptBtns       [8]widget.Clickable
	actMenuOptBtns      [5]widget.Clickable
	actDevDropOpen      bool
	actMenuOpen         bool
	selectedActionIdx   int
	actOutput           string
	actLastID           string
	actDuration         string
	actSuccess          bool
	actOutList          widget.List
	auditRows           []auditEntryView
	auditSearchEd       widget.Editor
	auditEventFilter    int
	auditDevFilter      int
	auditRangeFilter    int
	auditEventDrop      bool
	auditDevDrop        bool
	auditRangeDrop      bool
	auditEventBtn       widget.Clickable
	auditDevBtn         widget.Clickable
	auditRangeBtn       widget.Clickable
	auditEventOpts      [8]widget.Clickable
	auditDevOpts        [16]widget.Clickable
	auditRangeOpts      [4]widget.Clickable
	auditPage           int
	auditPrevBtn        widget.Clickable
	auditNextBtn        widget.Clickable
	auditPageBtns       [7]widget.Clickable
	auditPageTargets    [7]int
	auditTableList      widget.List
	auditLoading        bool
	lockPassEd          widget.Editor
	destroyBtn          widget.Clickable
	destroyConfirmArmed bool

	// Settings, About & Terminal polish actions
	settingsDarkBtn    widget.Clickable
	settingsLightBtn   widget.Clickable
	settingsCopyIDBtn  widget.Clickable
	settingsRefreshBtn widget.Clickable
	aboutCopyDiagBtn   widget.Clickable
	termClearBtn       widget.Clickable
}

// Run launches the native MyMesh desktop window and blocks until closed.
func Run(dataDir, hubAddr string, onEnrolled func()) error {
	a := &App{
		dataDir:       dataDir,
		hubAddr:       hubAddr,
		th:            material.NewTheme(),
		pal:           DarkPalette,
		onEnrolled:    onEnrolled,
		peerConns:     make(map[string]*cachedConn),
		sortAsc:           true,
		selectedFile:      -1,
		selectedActionIdx: -1,
		transferShow:      true,
		transferKind:  "upload",
		transferTitle: "Ready for file transfers",
		transferSub:   "Choose a shared folder to browse, upload, or download",
		capOpts: []permOption{
			{Cap: core.CapFilesList, Label: "Browse folders", Bool: widget.Bool{Value: true}},
			{Cap: core.CapFilesRead, Label: "Download files", Bool: widget.Bool{Value: true}},
			{Cap: core.CapFilesWrite, Label: "Upload new files", Bool: widget.Bool{Value: true}},
			{Cap: core.CapFilesOverwrite, Label: "Replace existing files"},
			{Cap: core.CapActionsRun, Label: "Run saved commands", Bool: widget.Bool{Value: true}},
			{Cap: core.CapShell, Label: "Interactive terminal (Linux)"},
			{Cap: core.CapAuditRead, Label: "Read audit log (Admin only)"},
		},
		rootOpts: []rootOption{
			{Alias: "home", Bool: widget.Bool{Value: true}},
			{Alias: "docs", Bool: widget.Bool{Value: true}},
			{Alias: "downloads", Bool: widget.Bool{Value: true}},
			{Alias: "desktop", Bool: widget.Bool{Value: true}},
		},
	}
	a.mainList.Axis = layout.Vertical
	a.filesTableList.Axis = layout.Vertical
	a.actOutList.Axis = layout.Vertical
	a.termOutList.Axis = layout.Vertical
	a.auditTableList.Axis = layout.Vertical
	a.termOutList.ScrollToEnd = true
	a.termCmdEd.Submit = true
	a.unlockPassEd.Submit = true
	a.cgPass.Mask = '•'
	a.cgLock.Mask = '•'
	a.unlockPassEd.Mask = '•'
	a.lockPassEd.Mask = '•'
	for _, ed := range []*widget.Editor{
		&a.cgHub, &a.cgPin, &a.cgName, &a.cgPass, &a.cgLock,
		&a.jgHub, &a.jgPin, &a.jgGroup, &a.jgTok, &a.jgName,
		&a.unlockPassEd, &a.actIDEd, &a.lockPassEd, &a.termCmdEd, &a.auditSearchEd,
	} {
		ed.SingleLine = true
	}
	host, _ := os.Hostname()
	a.cgName.SetText(host)
	a.jgName.SetText(host)

	a.loadHubConfig()
	a.refreshState()

	a.win = new(app.Window)
	a.win.Option(
		app.Title("MyMesh — Encrypted Device Mesh"),
		app.Size(unit.Dp(1180), unit.Dp(690)),
		app.MinSize(unit.Dp(920), unit.Dp(580)),
	)

	var ops op.Ops
	for {
		switch e := a.win.Event().(type) {
		case app.DestroyEvent:
			a.closeAllPeerConns()
			return e.Err
		case app.FrameEvent:
			gtx := app.NewContext(&ops, e)
			a.handleEvents(gtx)
			a.layout(gtx)
			e.Frame(gtx.Ops)
		}
	}
}

func (a *App) closeAllPeerConns() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.termStream != nil {
		_ = a.termStream.Close()
		a.termStream = nil
	}
	for id, cc := range a.peerConns {
		_ = cc.conn.Close()
		_ = cc.tr.Close()
		delete(a.peerConns, id)
	}
}

func (a *App) loadHubConfig() {
	cfgPath := filepath.Join(a.dataDir, "ui.json")
	if a.hubAddr != "" {
		b, _ := json.Marshal(map[string]string{"hub_addr": a.hubAddr})
		_ = os.WriteFile(cfgPath, b, 0o600)
		return
	}
	if b, err := os.ReadFile(cfgPath); err == nil {
		var c struct {
			HubAddr string `json:"hub_addr"`
		}
		if json.Unmarshal(b, &c) == nil && c.HubAddr != "" {
			a.hubAddr = c.HubAddr
		}
	}
}

func (a *App) refreshState() {
	id, err := core.LoadIdentityKey(filepath.Join(a.dataDir, "identity.key"))
	if err != nil {
		a.prefillOnboarding()
		a.mu.Lock()
		a.enrolled = false
		a.mu.Unlock()
		return
	}
	sm, m, err := core.NewManifestStore(filepath.Join(a.dataDir, "manifest.json")).Load()
	if err != nil {
		a.prefillOnboarding()
		a.mu.Lock()
		a.enrolled = false
		a.mu.Unlock()
		return
	}

	seenMap := make(map[string]core.DeviceSeenInfo)
	hubOK := false
	if a.hubAddr != "" {
		if seen, err := core.NewHubClient(a.hubAddr, m.HubPin).GetDevicesSeen(m.GroupID, id); err == nil {
			hubOK = true
			for _, s := range seen {
				seenMap[s.DeviceID] = s
			}
		}
	}

	var recent []core.AuditEntry
	var localAudit []auditEntryView
	selfName := ""
	selfPlat := runtime.GOOS
	for _, d := range m.Devices {
		if d.ID == id.DeviceID {
			selfName = d.Name
			if d.Platform != "" {
				selfPlat = d.Platform
			}
			break
		}
	}
	if al, err := core.NewAuditLogger(filepath.Join(a.dataDir, "audit.log"), 0); err == nil {
		if entries, _, err := al.ReadPaged(0, 500); err == nil && len(entries) > 0 {
			for i := len(entries) - 1; i >= 0 && len(recent) < 3; i-- {
				recent = append(recent, entries[i])
			}
			for _, e := range entries {
				localAudit = append(localAudit, auditEntryView{
					Entry:            e,
					ParsedTime:       parseAuditTime(e.Time),
					TargetDeviceID:   id.DeviceID,
					TargetDeviceName: selfName,
					TargetPlatform:   selfPlat,
				})
			}
		}
	}

	adminCount := 0
	items := make([]deviceItem, 0, len(m.Devices))
	for _, d := range m.Devices {
		if d.Role == "admin" {
			adminCount++
		}
		var online bool
		var hint string
		if s, ok := seenMap[d.ID]; ok {
			hint = s.AddrHint
			if time.Since(time.Unix(s.LastSeen, 0)) < 2*time.Minute {
				online = true
			}
		}
		items = append(items, deviceItem{
			ID: d.ID, Name: d.Name, Role: d.Role, Platform: d.Platform, Online: online, AddrHint: hint,
		})
	}

	a.mu.Lock()
	a.enrolled = true
	a.identity = id
	a.signedM = sm
	a.manifest = m
	a.devices = items
	a.adminCount = adminCount
	a.hubOnline = hubOK
	if len(recent) > 0 {
		a.recentAudit = recent
	}
	if len(a.auditRows) == 0 && len(localAudit) > 0 {
		sortAuditViewsDesc(localAudit)
		a.auditRows = localAudit
	}
	if a.selectedDev >= len(items) {
		a.selectedDev = 0
	}
	if a.gSrcIdx >= len(items) {
		a.gSrcIdx = 0
	}
	if a.gTgtIdx >= len(items) {
		a.gTgtIdx = 0
	}
	if len(items) > 1 && a.gSrcIdx == a.gTgtIdx {
		a.gTgtIdx = (a.gSrcIdx + 1) % len(items)
	}
	a.mu.Unlock()
	a.syncPermsFromManifest()
}

func (a *App) prefillOnboarding() {
	defHub := a.hubAddr
	if defHub == "" {
		defHub = core.DetectAdvertiseIP() + ":8443"
	}
	if a.cgHub.Text() == "" {
		a.cgHub.SetText(defHub)
	}
	if a.jgHub.Text() == "" {
		a.jgHub.SetText(defHub)
	}
	if hubID, err := core.LoadIdentityKey(filepath.Join(a.dataDir, "hubdata", "hub.key")); err == nil {
		if a.cgPin.Text() == "" {
			a.cgPin.SetText(hubID.DeviceID)
		}
		if a.jgPin.Text() == "" {
			a.jgPin.SetText(hubID.DeviceID)
		}
	}
}

func (a *App) setBusy(b bool, msg string) {
	a.mu.Lock()
	a.busy = b
	if msg != "" {
		a.statusMsg = msg
	}
	a.mu.Unlock()
	if a.win != nil {
		a.win.Invalidate()
	}
}

func (a *App) handleEvents(gtx layout.Context) {
	if a.themeBtn.Clicked(gtx) || a.sidebarThemeBtn.Clicked(gtx) {
		if a.pal.Dark {
			a.pal = LightPalette
		} else {
			a.pal = DarkPalette
		}
	}
	if a.refreshBtn.Clicked(gtx) {
		a.setBusy(true, "Refreshing devices...")
		go func() {
			a.refreshState()
			a.setBusy(false, "Devices updated.")
		}()
	}
	if a.copyGroupBtn.Clicked(gtx) && a.manifest != nil {
		gtx.Execute(clipboard.WriteCmd{
			Type: "text/plain",
			Data: io.NopCloser(strings.NewReader(a.manifest.GroupID)),
		})
		a.setBusy(false, "Group ID copied to clipboard.")
	}
	if a.avatarBtn.Clicked(gtx) || a.bannerDetailsBtn.Clicked(gtx) {
		a.activeTab = tabSecurity
	}
	if a.seeAllAuditBtn.Clicked(gtx) {
		a.activeTab = tabAudit
		a.auditEventDrop = false
		a.auditDevDrop = false
		a.auditRangeDrop = false
		if a.enrolled {
			go a.doLoadAudit()
		}
	}
	if a.qaFilesBtn.Clicked(gtx) {
		a.activeTab = tabFiles
		if a.enrolled {
			a.currentPath = ""
			a.fileStatus = "Loading folders..."
			a.setBusy(true, "")
			go a.doListFiles()
		}
	}
	if a.qaTermBtn.Clicked(gtx) {
		a.activeTab = tabTerminal
	}
	if a.qaPermBtn.Clicked(gtx) {
		a.activeTab = tabJoinPerms
	}
	if a.qaActBtn.Clicked(gtx) {
		a.activeTab = tabActions
	}
	if a.termDevBtn.Clicked(gtx) {
		a.termDevDropOpen = !a.termDevDropOpen
	}
	if a.termExpandBtn.Clicked(gtx) {
		a.termExpanded = !a.termExpanded
	}
	for i := range a.termDevOptBtns {
		if a.termDevOptBtns[i].Clicked(gtx) && i < len(a.devices) {
			if a.selectedDev != i {
				a.closeTermSession("")
				a.selectedDev = i
			}
			a.termDevDropOpen = false
		}
	}
	if a.termEndBtn.Clicked(gtx) {
		a.closeTermSession("Session ended by user.")
	}
	if a.termClearBtn.Clicked(gtx) {
		a.mu.Lock()
		a.termLines = nil
		a.mu.Unlock()
	}
	if a.settingsDarkBtn.Clicked(gtx) {
		a.pal = DarkPalette
	}
	if a.settingsLightBtn.Clicked(gtx) {
		a.pal = LightPalette
	}
	if a.settingsCopyIDBtn.Clicked(gtx) && a.identity != nil {
		gtx.Execute(clipboard.WriteCmd{
			Type: "text/plain",
			Data: io.NopCloser(strings.NewReader(a.identity.DeviceID)),
		})
		a.setBusy(false, "Device ID copied to clipboard.")
	}
	if a.settingsRefreshBtn.Clicked(gtx) {
		a.setBusy(true, "Syncing mesh state...")
		go func() {
			a.refreshState()
			a.setBusy(false, "Mesh state synced.")
		}()
	}
	if a.aboutCopyDiagBtn.Clicked(gtx) {
		a.mu.Lock()
		m := a.manifest
		id := a.identity
		hubOK := a.hubOnline
		a.mu.Unlock()
		devID, devName, groupID, role := "none", "unknown", "none", "member"
		if id != nil {
			devID = id.DeviceID
		}
		if m != nil {
			groupID = m.GroupID
			for _, d := range m.Devices {
				if id != nil && d.ID == id.DeviceID {
					devName = d.Name
					role = d.Role
					break
				}
			}
		}
		diag := fmt.Sprintf("MyMesh v1.8.3\nDevice: %s (%s)\nDevice ID: %s\nGroup ID: %s\nRole: %s\nHub Online: %v\nTransport: QUIC + TLS 1.3 (Ed25519)",
			devName, runtime.GOOS, devID, groupID, role, hubOK)
		gtx.Execute(clipboard.WriteCmd{
			Type: "text/plain",
			Data: io.NopCloser(strings.NewReader(diag)),
		})
		a.setBusy(false, "Diagnostics copied to clipboard.")
	}
	termSubmitted := false
	for {
		ev, ok := a.termCmdEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			termSubmitted = true
		}
	}
	if a.termRunBtn.Clicked(gtx) || termSubmitted {
		cmd := strings.TrimSpace(a.termCmdEd.Text())
		if cmd != "" {
			a.termCmdEd.SetText("")
			a.termDevDropOpen = false
			go a.sendTermCommand(cmd)
		}
	}
	for i := range a.navBtns {
		if a.navBtns[i].Clicked(gtx) {
			a.activeTab = navTab(i)
			a.termDevDropOpen = false
			a.actDevDropOpen = false
			a.actMenuOpen = false
			a.permSrcDropOpen = false
			a.permTgtDropOpen = false
			a.auditEventDrop = false
			a.auditDevDrop = false
			a.auditRangeDrop = false
			if a.activeTab == tabFiles && a.enrolled {
				a.currentPath = ""
				a.fileStatus = "Loading folders..."
				a.setBusy(true, "")
				go a.doListFiles()
			} else if a.activeTab == tabAudit && a.enrolled {
				go a.doLoadAudit()
			}
		}
	}
	if a.dismissWordsBtn.Clicked(gtx) {
		a.wordsOnce = ""
		a.refreshState()
	}
	if a.cgBtn.Clicked(gtx) {
		a.setBusy(true, "Creating encrypted group...")
		go a.doCreateGroup()
	}
	if a.jgBtn.Clicked(gtx) {
		a.setBusy(true, "Submitting join request...")
		go a.doJoinGroup()
	}
	unlockSub := false
	for {
		ev, ok := a.unlockPassEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			unlockSub = true
		}
	}
	if a.unlockBtn.Clicked(gtx) || unlockSub {
		a.doUnlockAdmin()
	}
	if a.lockAdminBtn.Clicked(gtx) {
		a.mu.Lock()
		a.unlockedAdmin = nil
		a.mu.Unlock()
		a.setBusy(false, "Admin session locked.")
	}
	if a.invBtn.Clicked(gtx) {
		a.permInviteOpen = true
		a.setBusy(true, "Generating invite...")
		go a.doCreateInvite()
	}
	if a.reqBtn.Clicked(gtx) {
		a.permInviteOpen = true
		a.setBusy(true, "Loading pending requests...")
		go a.doLoadRequests()
	}
	if a.permInviteCloseBtn.Clicked(gtx) {
		a.permInviteOpen = false
	}
	if a.permCopyInvBtn.Clicked(gtx) && a.invOut != "" {
		gtx.Execute(clipboard.WriteCmd{
			Type: "text/plain",
			Data: io.NopCloser(strings.NewReader(a.invOut)),
		})
		a.setBusy(false, "Invite copied to clipboard.")
	}
	for i := range a.permDevBtns {
		if a.permDevBtns[i].Clicked(gtx) && i < len(a.devices) {
			a.gTgtIdx = i
			a.revokeArmed = false
			a.permSrcDropOpen = false
			a.permTgtDropOpen = false
			a.syncPermsFromManifest()
		}
	}
	if a.gSrcBtn.Clicked(gtx) {
		a.permSrcDropOpen = !a.permSrcDropOpen
		a.permTgtDropOpen = false
	}
	if a.gTgtBtn.Clicked(gtx) {
		a.permTgtDropOpen = !a.permTgtDropOpen
		a.permSrcDropOpen = false
	}
	for i := range a.permSrcOptBtns {
		if a.permSrcOptBtns[i].Clicked(gtx) && i < len(a.devices) {
			a.gSrcIdx = i
			a.permSrcDropOpen = false
			a.syncPermsFromManifest()
		}
	}
	for i := range a.permTgtOptBtns {
		if a.permTgtOptBtns[i].Clicked(gtx) && i < len(a.devices) {
			a.gTgtIdx = i
			a.revokeArmed = false
			a.permTgtDropOpen = false
			a.syncPermsFromManifest()
		}
	}
	if a.revokeBtn.Clicked(gtx) {
		if !a.revokeArmed {
			a.revokeArmed = true
			a.setBusy(false, "Click Revoke Access again to remove selected target device.")
		} else {
			a.revokeArmed = false
			a.setBusy(true, "Revoking device access...")
			go a.doRevokeDevice()
		}
	}
	if a.grantBtn.Clicked(gtx) {
		a.setBusy(true, "Saving permissions...")
		go a.doGrant()
	}
	if a.backBtn.Clicked(gtx) {
		if a.currentPath != "" {
			if idx := strings.LastIndex(a.currentPath, "/"); idx >= 0 {
				a.currentPath = a.currentPath[:idx]
			} else {
				a.currentPath = ""
			}
			a.fileStatus = "Loading..."
			a.setBusy(true, "")
			go a.doListFiles()
		}
	}
	if a.browseBtn.Clicked(gtx) {
		a.fileStatus = "Refreshing..."
		a.setBusy(true, "")
		go a.doListFiles()
	}
	if a.breadHomeBtn.Clicked(gtx) || a.breadRootBtn.Clicked(gtx) {
		a.currentPath = ""
		a.selectedFile = -1
		a.fileStatus = "Loading shared folders..."
		a.setBusy(true, "")
		go a.doListFiles()
	}
	if a.currentPath != "" {
		segs := strings.Split(a.currentPath, "/")
		for i := 0; i < len(segs) && i < len(a.breadSegBtns); i++ {
			if a.breadSegBtns[i].Clicked(gtx) {
				a.currentPath = strings.Join(segs[:i+1], "/")
				a.selectedFile = -1
				a.fileStatus = "Loading..."
				a.setBusy(true, "")
				go a.doListFiles()
			}
		}
	}
	sharedAliases := [4]string{"docs", "downloads", "desktop", "home"}
	for i := range a.sharedFolderBtns {
		if a.sharedFolderBtns[i].Clicked(gtx) {
			a.currentPath = sharedAliases[i]
			a.selectedFile = -1
			a.fileStatus = "Opening " + formatRootLabel(sharedAliases[i]) + "..."
			a.setBusy(true, "")
			go a.doListFiles()
		}
	}
	if a.fileDevBtn.Clicked(gtx) && len(a.devices) > 0 {
		a.selectedDev = (a.selectedDev + 1) % len(a.devices)
		a.currentPath = ""
		a.selectedFile = -1
		a.fileStatus = "Connecting to " + a.devices[a.selectedDev].Name + "..."
		a.setBusy(true, "")
		go a.doListFiles()
	}
	if a.sortNameBtn.Clicked(gtx) {
		a.sortAsc = !a.sortAsc
		a.mu.Lock()
		sortFileRows(a.fileRows, a.sortAsc)
		a.mu.Unlock()
	}
	if a.transferCloseBtn.Clicked(gtx) {
		a.transferShow = false
	}
	if a.uploadBtn.Clicked(gtx) {
		go a.doUploadWithPicker()
	}
	if a.downloadBtn.Clicked(gtx) {
		a.mu.Lock()
		sel := a.selectedFile
		var target *core.FileEntry
		if sel >= 0 && sel < len(a.fileRows) && !a.fileRows[sel].Entry.IsDir {
			cp := a.fileRows[sel].Entry
			target = &cp
		} else {
			for k := range a.fileRows {
				if !a.fileRows[k].Entry.IsDir {
					cp := a.fileRows[k].Entry
					target = &cp
					a.selectedFile = k
					break
				}
			}
		}
		a.mu.Unlock()
		if target != nil {
			full := target.Name
			if a.currentPath != "" {
				full = a.currentPath + "/" + target.Name
			}
			a.setBusy(true, "")
			go a.doDownload(full, target.Name)
		} else {
			a.mu.Lock()
			a.fileStatus = "Open a folder containing files to download."
			a.mu.Unlock()
		}
	}
	if a.actTargetDevBtn.Clicked(gtx) {
		a.actDevDropOpen = !a.actDevDropOpen
		a.actMenuOpen = false
	}
	if a.actSelectBtn.Clicked(gtx) {
		a.actMenuOpen = !a.actMenuOpen
		a.actDevDropOpen = false
	}
	for i := range a.actDevOptBtns {
		if a.actDevOptBtns[i].Clicked(gtx) && i < len(a.devices) {
			a.selectedDev = i
			a.actDevDropOpen = false
		}
	}
	actionMenuIDs := []string{"disk", "uptime", "memory", "status", "ip"}
	for i := range a.actMenuOptBtns {
		if a.actMenuOptBtns[i].Clicked(gtx) && i < len(actionMenuIDs) {
			a.actIDEd.SetText(actionMenuIDs[i])
			a.selectedActionIdx = i
			a.actMenuOpen = false
		}
	}
	for i := range a.actCardBtns {
		if a.actCardBtns[i].Clicked(gtx) && i < len(savedActionPresets) {
			a.selectedActionIdx = i
			a.actIDEd.SetText(savedActionPresets[i].ID)
			a.actDevDropOpen = false
			a.actMenuOpen = false
			a.setBusy(true, "Running "+savedActionPresets[i].ID+"...")
			go a.doRunAction()
		}
	}
	if a.actCopyBtn.Clicked(gtx) && a.actOutput != "" {
		gtx.Execute(clipboard.WriteCmd{
			Type: "text/plain",
			Data: io.NopCloser(strings.NewReader(a.actOutput)),
		})
		a.setBusy(false, "Output copied to clipboard.")
	}
	if a.runActBtn.Clicked(gtx) {
		if strings.TrimSpace(a.actIDEd.Text()) == "" {
			a.actIDEd.SetText("disk")
			a.selectedActionIdx = 0
		}
		a.actDevDropOpen = false
		a.actMenuOpen = false
		a.setBusy(true, "Running action...")
		go a.doRunAction()
	}
	for {
		ev, ok := a.auditSearchEd.Update(gtx)
		if !ok {
			break
		}
		if _, changed := ev.(widget.ChangeEvent); changed {
			a.auditPage = 0
		}
	}
	if a.auditEventBtn.Clicked(gtx) {
		a.auditEventDrop = !a.auditEventDrop
		a.auditDevDrop = false
		a.auditRangeDrop = false
	}
	if a.auditDevBtn.Clicked(gtx) {
		a.auditDevDrop = !a.auditDevDrop
		a.auditEventDrop = false
		a.auditRangeDrop = false
	}
	if a.auditRangeBtn.Clicked(gtx) {
		a.auditRangeDrop = !a.auditRangeDrop
		a.auditEventDrop = false
		a.auditDevDrop = false
	}
	for i := range a.auditEventOpts {
		if a.auditEventOpts[i].Clicked(gtx) {
			a.auditEventFilter = i
			a.auditEventDrop = false
			a.auditPage = 0
		}
	}
	for i := range a.auditDevOpts {
		if a.auditDevOpts[i].Clicked(gtx) {
			a.auditDevFilter = i
			a.auditDevDrop = false
			a.auditPage = 0
		}
	}
	for i := range a.auditRangeOpts {
		if a.auditRangeOpts[i].Clicked(gtx) {
			a.auditRangeFilter = i
			a.auditRangeDrop = false
			a.auditPage = 0
		}
	}
	if a.auditPrevBtn.Clicked(gtx) {
		if a.auditPage > 0 {
			a.auditPage--
		}
	}
	if a.auditNextBtn.Clicked(gtx) {
		a.auditPage++
	}
	for i := range a.auditPageBtns {
		if a.auditPageBtns[i].Clicked(gtx) {
			target := a.auditPageTargets[i]
			if target >= 0 {
				a.auditPage = target
			}
		}
	}
	if a.destroyBtn.Clicked(gtx) {
		if !a.destroyConfirmArmed {
			a.destroyConfirmArmed = true
			a.setBusy(false, "Click Destroy again to permanently wipe this group.")
		} else {
			a.destroyConfirmArmed = false
			a.setBusy(true, "Destroying group...")
			go a.doDestroy()
		}
	}

	a.mu.Lock()
	devs := a.devices
	reqs := a.joinReqs
	rows := a.fileRows
	a.mu.Unlock()

	for i := range devs {
		if devs[i].SelectBtn.Clicked(gtx) {
			a.selectedDev = i
		}
		if devs[i].FilesBtn.Clicked(gtx) {
			a.selectedDev = i
			a.currentPath = ""
			a.activeTab = tabFiles
			a.fileStatus = "Connecting..."
			a.setBusy(true, "")
			go a.doListFiles()
		}
		if devs[i].ActBtn.Clicked(gtx) {
			a.selectedDev = i
			a.activeTab = tabActions
		}
	}
	for i := range reqs {
		if reqs[i].Approve.Clicked(gtx) {
			reqID := reqs[i].Info.ID
			a.setBusy(true, "Approving device...")
			go a.doApprove(reqID)
		}
	}
	for i := range rows {
		if rows[i].RowBtn.Clicked(gtx) || rows[i].MoreBtn.Clicked(gtx) {
			a.selectedFile = i
			row := rows[i].Entry
			full := row.Name
			if a.currentPath != "" {
				full = a.currentPath + "/" + row.Name
			}
			if row.IsDir {
				a.currentPath = full
				a.selectedFile = -1
				a.fileStatus = "Opening " + row.Name + "..."
				a.setBusy(true, "")
				go a.doListFiles()
			} else {
				a.setBusy(true, "")
				go a.doDownload(full, row.Name)
			}
		}
	}
}

func (a *App) layout(gtx layout.Context) layout.Dimensions {
	applyPalette(a.th, a.pal)
	paintAuroraBackground(gtx, a.pal.Dark)

	return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min.X = gtx.Dp(204)
			gtx.Constraints.Max.X = gtx.Dp(204)
			return a.layoutSidebar(gtx)
		}),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					a.mu.Lock()
					busy := a.busy
					a.mu.Unlock()
					return animatedPulseBar(gtx, a.pal, busy)
				}),
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Top: unit.Dp(18), Bottom: unit.Dp(18), Left: unit.Dp(28), Right: unit.Dp(28)}.Layout(gtx, a.layoutMain)
				}),
			)
		}),
	)
}

func (a *App) layoutSidebar(gtx layout.Context) layout.Dimensions {
	return layout.Stack{}.Layout(gtx,
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			sz := gtx.Constraints.Min
			if sz.X > 0 && sz.Y > 0 {
				bgOp := cachedImageOp(cacheKey{kind: "sidebar_emerald_glass", w: sz.X, h: sz.Y, flag: a.pal.Dark}, func(cw, ch int) *image.NRGBA {
					img := image.NewNRGBA(image.Rect(0, 0, cw, ch))
					fw, fh := float64(cw), float64(ch)
					for y := 0; y < ch; y++ {
						v := float64(y) / fh
						for x := 0; x < cw; x++ {
							u := float64(x) / fw
							// Deep obsidian-emerald glass base matching the aurora backdrop
							r := 7.0 + 2.0*u
							g := 13.0 + 4.0*v + 3.0*u
							b := 16.0 + 3.0*v + 2.0*u
							// Subtle top emerald halo behind MyMesh logo
							dxT := (u - 0.50) / 0.55
							dyT := (v - 0.08) / 0.16
							haloTop := math.Exp(-(dxT*dxT + dyT*dyT)) * 0.42
							// Bottom-left emerald aurora bleed into sidebar card
							dxB := (u - 0.35) / 0.65
							dyB := (v - 0.94) / 0.16
							haloBot := math.Exp(-(dxB*dxB + dyB*dyB)) * 0.45
							glow := haloTop + haloBot
							r += glow * 10.0
							g += glow * 64.0
							b += glow * 46.0
							idx := img.PixOffset(x, y)
							img.Pix[idx] = uint8(min(255, r))
							img.Pix[idx+1] = uint8(min(255, g))
							img.Pix[idx+2] = uint8(min(255, b))
							img.Pix[idx+3] = 242
						}
					}
					return img
				})
				defer clip.Rect{Max: sz}.Push(gtx.Ops).Pop()
				bgOp.Add(gtx.Ops)
				paint.PaintOp{}.Add(gtx.Ops)
			} else {
				paint.FillShape(gtx.Ops, a.pal.Sidebar, clip.Rect{Max: sz}.Op())
			}
			// Subtle emerald-tinted right border separator
			paint.FillShape(gtx.Ops, color.NRGBA{R: 0x1E, G: 0x45, B: 0x3A, A: 0x88}, clip.Rect{
				Min: image.Pt(max(0, sz.X-1), 0),
				Max: sz,
			}.Op())
			return layout.Dimensions{Size: sz}
		}),
		layout.Stacked(func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(20), Bottom: unit.Dp(14), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				primaryNav := []struct {
					icon  string
					label string
				}{
					{"home", "Home"},
					{"files", "Files"},
					{"actions", "Actions"},
					{"terminal", "Terminal"},
					{"shield", "Permissions"},
					{"audit", "Audit Log"},
				}
				secondaryNav := []struct {
					icon  string
					label string
					idx   int
				}{
					{"settings", "Settings", 6},
					{"info", "About", 7},
				}

				children := []layout.FlexChild{
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Inset{Bottom: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return drawMeshLogo(gtx, a.pal.Primary, unit.Dp(50))
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									t := material.H6(a.th, "MyMesh")
									t.Color = a.pal.SidebarText
									t.TextSize = unit.Sp(19)
									t.Font.Weight = font.SemiBold
									return t.Layout(gtx)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									t := material.Caption(a.th, "Your Devices. Your Control.")
									t.Color = a.pal.SidebarMuted
									t.TextSize = unit.Sp(10.5)
									return t.Layout(gtx)
								}),
							)
						})
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Inset{Bottom: unit.Dp(14), Left: unit.Dp(6), Right: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							w := gtx.Constraints.Max.X
							h := gtx.Dp(1)
							paint.FillShape(gtx.Ops, color.NRGBA{R: 0x1E, G: 0x45, B: 0x3A, A: 0x70}, clip.Rect{Max: image.Pt(w, h)}.Op())
							return layout.Dimensions{Size: image.Pt(w, h)}
						})
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Inset{Bottom: unit.Dp(6), Left: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							l := material.Caption(a.th, "WORKSPACE")
							l.Color = color.NRGBA{R: 0x64, G: 0x7D, B: 0x78, A: 0xFF}
							l.TextSize = unit.Sp(10)
							l.Font.Weight = font.SemiBold
							return l.Layout(gtx)
						})
					}),
				}
				for i, item := range primaryNav {
					idx := i
					it := item
					children = append(children, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return sidebarNavButton(gtx, a.th, a.pal, &a.navBtns[idx], it.icon, it.label, a.enrolled && a.activeTab == navTab(idx))
					}))
				}
				children = append(children,
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						return layout.Dimensions{Size: gtx.Constraints.Min}
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Inset{Bottom: unit.Dp(6), Left: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							l := material.Caption(a.th, "SYSTEM")
							l.Color = color.NRGBA{R: 0x64, G: 0x7D, B: 0x78, A: 0xFF}
							l.TextSize = unit.Sp(10)
							l.Font.Weight = font.SemiBold
							return l.Layout(gtx)
						})
					}),
				)
				for _, item := range secondaryNav {
					it := item
					children = append(children, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return sidebarNavButton(gtx, a.th, a.pal, &a.navBtns[it.idx], it.icon, it.label, a.enrolled && a.activeTab == navTab(it.idx))
					}))
				}
				children = append(children,
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						title := "Mesh Secure"
						sub := "End-to-End Encrypted"
						dotCol := a.pal.Primary
						if !a.enrolled {
							title = "Setup Required"
							sub = "Create or join a group"
							dotCol = a.pal.WarnFg
						}
						return fillBox(gtx, a.pal.SidebarCard, a.pal.SidebarBorder, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
							return layout.Inset{Top: unit.Dp(10), Bottom: unit.Dp(10), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										bg := color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 36}
										br := color.NRGBA{R: 0x34, G: 0xD3, B: 0x99, A: 80}
										return fillBox(gtx, bg, br, unit.Dp(8), func(gtx layout.Context) layout.Dimensions {
											sz := gtx.Dp(30)
											gtx.Constraints.Min = image.Pt(sz, sz)
											return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
												return drawNavIcon(gtx, "shield", a.pal.Primary, unit.Dp(15))
											})
										})
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(9)}.Layout),
									layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														l := material.Body2(a.th, title)
														l.Color = a.pal.SidebarText
														l.TextSize = unit.Sp(12)
														l.Font.Weight = font.SemiBold
														return l.Layout(gtx)
													}),
													layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														sz := gtx.Dp(6)
														rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(sz, sz)}, sz/2)
														paint.FillShape(gtx.Ops, dotCol, rr.Op(gtx.Ops))
														return layout.Dimensions{Size: image.Pt(sz, sz)}
													}),
												)
											}),
											layout.Rigid(layout.Spacer{Height: unit.Dp(1)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Caption(a.th, sub)
												l.Color = a.pal.SidebarMuted
												l.TextSize = unit.Sp(10)
												return l.Layout(gtx)
											}),
										)
									}),
								)
							})
						})
					}),
				)
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
			})
		}),
	)
}

func (a *App) layoutTopBar(gtx layout.Context) layout.Dimensions {
	a.mu.Lock()
	m := a.manifest
	id := a.identity
	hubOK := a.hubOnline
	a.mu.Unlock()

	groupShort := "—"
	if m != nil && m.GroupID != "" {
		if len(m.GroupID) > 10 {
			groupShort = strings.ToUpper(m.GroupID[:4] + "-" + m.GroupID[4:8])
		} else {
			groupShort = strings.ToUpper(m.GroupID)
		}
	}

	initials := "VN"
	if m != nil && id != nil {
		for _, d := range m.Devices {
			if d.ID == id.DeviceID && len(d.Name) > 0 {
				parts := strings.Fields(d.Name)
				if len(parts) >= 2 {
					initials = strings.ToUpper(parts[0][:1] + parts[1][:1])
				} else if len(d.Name) >= 2 {
					initials = strings.ToUpper(d.Name[:2])
				} else {
					initials = strings.ToUpper(d.Name[:1])
				}
				break
			}
		}
	}

	hubText := "Hub Connected"
	hubDot := a.pal.Primary
	if !hubOK {
		hubText = "Hub Offline"
		hubDot = a.pal.WarnFg
	}

	return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				if a.activeTab == tabJoinPerms {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return fillBox(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
								sz := gtx.Dp(42)
								gtx.Constraints.Min = image.Pt(sz, sz)
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawNavIcon(gtx, "shield", a.pal.Primary, unit.Dp(22))
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									h := material.H5(a.th, "Permissions")
									h.Color = a.pal.Text
									h.TextSize = unit.Sp(23)
									h.Font.Weight = font.SemiBold
									return h.Layout(gtx)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Caption(a.th, "Manage device permissions and access controls")
									l.Color = a.pal.Muted
									l.TextSize = unit.Sp(12)
									return l.Layout(gtx)
								}),
							)
						}),
					)
				}
				if a.activeTab == tabTerminal {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return fillBox(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
								sz := gtx.Dp(42)
								gtx.Constraints.Min = image.Pt(sz, sz)
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawNavIcon(gtx, "terminal", a.pal.Primary, unit.Dp(21))
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									h := material.H5(a.th, "Remote Terminal")
									h.Color = a.pal.Text
									h.TextSize = unit.Sp(23)
									h.Font.Weight = font.SemiBold
									return h.Layout(gtx)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Caption(a.th, "Access Linux devices with an interactive terminal")
									l.Color = a.pal.Muted
									l.TextSize = unit.Sp(12)
									return l.Layout(gtx)
								}),
							)
						}),
					)
				}
				if a.activeTab == tabActions {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return fillBox(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
								sz := gtx.Dp(42)
								gtx.Constraints.Min = image.Pt(sz, sz)
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawNavIcon(gtx, "actions", a.pal.Primary, unit.Dp(21))
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									h := material.H5(a.th, "Saved Actions")
									h.Color = a.pal.Text
									h.TextSize = unit.Sp(23)
									h.Font.Weight = font.SemiBold
									return h.Layout(gtx)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Caption(a.th, "Run pre-approved commands on your devices")
									l.Color = a.pal.Muted
									l.TextSize = unit.Sp(12)
									return l.Layout(gtx)
								}),
							)
						}),
					)
				}
				if a.activeTab == tabFiles {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return fillBox(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
								sz := gtx.Dp(42)
								gtx.Constraints.Min = image.Pt(sz, sz)
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawNavIcon(gtx, "files", a.pal.Primary, unit.Dp(21))
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									h := material.H5(a.th, "File Manager")
									h.Color = a.pal.Text
									h.TextSize = unit.Sp(23)
									h.Font.Weight = font.SemiBold
									return h.Layout(gtx)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Caption(a.th, "Browse and manage files across your devices")
									l.Color = a.pal.Muted
									l.TextSize = unit.Sp(12)
									return l.Layout(gtx)
								}),
							)
						}),
					)
				}
				if a.activeTab == tabAudit {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return fillBox(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
								sz := gtx.Dp(42)
								gtx.Constraints.Min = image.Pt(sz, sz)
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawNavIcon(gtx, "audit_shield", a.pal.Primary, unit.Dp(22))
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									h := material.H5(a.th, "Audit Log")
									h.Color = a.pal.Text
									h.TextSize = unit.Sp(23)
									h.Font.Weight = font.SemiBold
									return h.Layout(gtx)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Caption(a.th, "View and verify all group activities")
									l.Color = a.pal.Muted
									l.TextSize = unit.Sp(12)
									return l.Layout(gtx)
								}),
							)
						}),
					)
				}
				if a.activeTab == tabSecurity {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return fillBox(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
								sz := gtx.Dp(42)
								gtx.Constraints.Min = image.Pt(sz, sz)
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawNavIcon(gtx, "settings", a.pal.Primary, unit.Dp(21))
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									h := material.H5(a.th, "Settings")
									h.Color = a.pal.Text
									h.TextSize = unit.Sp(23)
									h.Font.Weight = font.SemiBold
									return h.Layout(gtx)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Caption(a.th, "Group security and emergency lock controls")
									l.Color = a.pal.Muted
									l.TextSize = unit.Sp(12)
									return l.Layout(gtx)
								}),
							)
						}),
					)
				}
				if a.activeTab == tabAbout {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return fillBox(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
								sz := gtx.Dp(42)
								gtx.Constraints.Min = image.Pt(sz, sz)
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawNavIcon(gtx, "info", a.pal.Primary, unit.Dp(21))
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									h := material.H5(a.th, "About MyMesh")
									h.Color = a.pal.Text
									h.TextSize = unit.Sp(23)
									h.Font.Weight = font.SemiBold
									return h.Layout(gtx)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Caption(a.th, "Zero-trust encrypted peer-to-peer mesh")
									l.Color = a.pal.Muted
									l.TextSize = unit.Sp(12)
									return l.Layout(gtx)
								}),
							)
						}),
					)
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						h := material.H5(a.th, "MyMesh")
						h.Color = a.pal.Text
						h.TextSize = unit.Sp(23)
						h.Font.Weight = font.SemiBold
						return h.Layout(gtx)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Caption(a.th, "Group: "+groupShort)
								l.Color = a.pal.Muted
								l.TextSize = unit.Sp(12.5)
								return l.Layout(gtx)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return a.copyGroupBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return layout.UniformInset(unit.Dp(2)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return drawNavIcon(gtx, "copy", a.pal.Muted, unit.Dp(14))
									})
								})
							}),
						)
					}),
				)
			}),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								sz := gtx.Dp(8)
								rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(sz, sz)}, sz/2)
								paint.FillShape(gtx.Ops, hubDot, rr.Op(gtx.Ops))
								return layout.Dimensions{Size: image.Pt(sz, sz)}
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(7)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, hubText)
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12.5)
								return l.Layout(gtx)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						w := gtx.Dp(1)
						h := gtx.Dp(18)
						paint.FillShape(gtx.Ops, color.NRGBA{R: 0x36, G: 0x46, B: 0x54, A: 0xE5}, clip.Rect{Max: image.Pt(w, h)}.Op())
						return layout.Dimensions{Size: image.Pt(w, h)}
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Caption(a.th, "v1.8.3")
								l.Color = a.pal.Muted
								l.TextSize = unit.Sp(12)
								return l.Layout(gtx)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return pillButton(gtx, a.pal.Surface2, a.pal.Border, unit.Dp(14), &a.themeBtn, func(gtx layout.Context) layout.Dimensions {
							return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(7), Right: unit.Dp(5)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								if a.pal.Dark {
									return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return drawNavIcon(gtx, "moon", a.pal.Text, unit.Dp(14))
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(7)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											sz := gtx.Dp(16)
											rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(sz, sz)}, sz/2)
											paint.FillShape(gtx.Ops, a.pal.Text, rr.Op(gtx.Ops))
											return layout.Dimensions{Size: image.Pt(sz, sz)}
										}),
									)
								}
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										sz := gtx.Dp(16)
										rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(sz, sz)}, sz/2)
										paint.FillShape(gtx.Ops, a.pal.PrimaryDark, rr.Op(gtx.Ops))
										return layout.Dimensions{Size: image.Pt(sz, sz)}
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(7)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return drawNavIcon(gtx, "sun", color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 0xFF}, unit.Dp(14))
									}),
								)
							})
						})
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return pillButton(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(16), &a.avatarBtn, func(gtx layout.Context) layout.Dimensions {
							sz := gtx.Dp(32)
							gtx.Constraints.Min = image.Pt(sz, sz)
							return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								l := material.Caption(a.th, initials)
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12)
								return l.Layout(gtx)
							})
						})
					}),
				)
			}),
		)
	})
}

func (a *App) layoutMain(gtx layout.Context) layout.Dimensions {
	if a.wordsOnce != "" {
		return fillBox(gtx, a.pal.Surface, a.pal.Primary, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
			return layout.UniformInset(unit.Dp(22)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(material.H6(a.th, "Save Your 24 Emergency Recovery Words Offline").Layout),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						l := material.Body1(a.th, a.wordsOnce)
						l.Color = a.pal.Secondary
						return l.Layout(gtx)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(16)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return actionBtn(gtx, a.th, &a.dismissWordsBtn, "I Wrote Them Down", a.pal.PrimaryDark, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
					}),
				)
			})
		})
	}

	if !a.enrolled {
		return a.layoutOnboarding(gtx)
	}

	if a.activeTab == tabFiles {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(a.layoutTopBar),
			layout.Flexed(1, a.layoutFilesWorkspace),
		)
	}
	if a.activeTab == tabActions {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(a.layoutTopBar),
			layout.Flexed(1, a.layoutActionsWorkspace),
		)
	}
	if a.activeTab == tabTerminal {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(a.layoutTopBar),
			layout.Flexed(1, a.layoutTerminalWorkspace),
		)
	}
	if a.activeTab == tabJoinPerms {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(a.layoutTopBar),
			layout.Flexed(1, a.layoutPermsWorkspace),
		)
	}
	if a.activeTab == tabAudit {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(a.layoutTopBar),
			layout.Flexed(1, a.layoutAuditWorkspace),
		)
	}
	if a.activeTab == tabSecurity {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(a.layoutTopBar),
			layout.Flexed(1, a.layoutSettingsWorkspace),
		)
	}
	if a.activeTab == tabAbout {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(a.layoutTopBar),
			layout.Flexed(1, a.layoutAboutWorkspace),
		)
	}

	sections := []func(layout.Context) layout.Dimensions{
		a.layoutTopBar,
	}
	a.mu.Lock()
	statusMsg := a.statusMsg
	a.mu.Unlock()
	if statusMsg != "" {
		sections = append(sections, func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return pillBadge(gtx, a.th, statusMsg, a.pal.Surface2, a.pal.Secondary)
			})
		})
	}

	switch a.activeTab {
	case tabDevices:
		sections = append(sections, a.layoutDevicesTab()...)
	}

	return material.List(a.th, &a.mainList).Layout(gtx, len(sections), func(gtx layout.Context, i int) layout.Dimensions {
		return sections[i](gtx)
	})
}

func (a *App) layoutOnboarding(gtx layout.Context) layout.Dimensions {
	items := []func(layout.Context) layout.Dimensions{
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, material.H5(a.th, "Welcome to MyMesh").Layout)
		},
		func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
						return layout.UniformInset(unit.Dp(18)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(material.Subtitle1(a.th, "Create New Group (Admin)").Layout),
								layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labeledInput(gtx, a.th, a.pal, "Hub Address", &a.cgHub, "100.x.y.z:8443")
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labeledInput(gtx, a.th, a.pal, "Hub PIN", &a.cgPin, "auto-filled")
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labeledInput(gtx, a.th, a.pal, "Device Name", &a.cgName, "my-laptop")
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labeledInput(gtx, a.th, a.pal, "Admin Passphrase (min 12 chars)", &a.cgPass, "")
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labeledInput(gtx, a.th, a.pal, "Lock Passphrase (min 12 chars)", &a.cgLock, "")
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return actionBtn(gtx, a.th, &a.cgBtn, "Create Group", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
								}),
							)
						})
					})
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
						return layout.UniformInset(unit.Dp(18)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(material.Subtitle1(a.th, "Join Existing Group").Layout),
								layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labeledInput(gtx, a.th, a.pal, "Hub Address", &a.jgHub, "100.x.y.z:8443")
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labeledInput(gtx, a.th, a.pal, "Hub PIN", &a.jgPin, "")
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labeledInput(gtx, a.th, a.pal, "Group ID", &a.jgGroup, "")
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labeledInput(gtx, a.th, a.pal, "Invite Token", &a.jgTok, "")
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labeledInput(gtx, a.th, a.pal, "Device Name", &a.jgName, "")
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return actionBtn(gtx, a.th, &a.jgBtn, "Request Join", a.pal.Secondary, color.NRGBA{R: 11, G: 15, B: 23, A: 255})
								}),
							)
						})
					})
				}),
			)
		},
	}
	if a.statusMsg != "" {
		items = append([]func(layout.Context) layout.Dimensions{func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return pillBadge(gtx, a.th, a.statusMsg, a.pal.Surface2, a.pal.Secondary)
			})
		}}, items...)
	}
	return material.List(a.th, &a.mainList).Layout(gtx, len(items), func(gtx layout.Context, i int) layout.Dimensions {
		return items[i](gtx)
	})
}

func (a *App) layoutDevicesTab() []func(layout.Context) layout.Dimensions {
	a.mu.Lock()
	devs := a.devices
	hubOK := a.hubOnline
	recent := append([]core.AuditEntry(nil), a.recentAudit...)
	sel := a.selectedDev
	a.mu.Unlock()

	onlineCount := 0
	for _, d := range devs {
		if d.Online {
			onlineCount++
		}
	}

	out := []func(layout.Context) layout.Dimensions{
		// 1. Security Status Banner
		func(gtx layout.Context) layout.Dimensions {
			warn := !hubOK && len(devs) > 0
			iconCol := a.pal.Primary
			title := "All systems are secure"
			sub := "Your devices are connected and ready to use."
			if warn {
				iconCol = a.pal.WarnFg
				title = "Hub connection offline"
				sub = fmt.Sprintf("%d devices enrolled · Waiting for Hub (%s)", len(devs), a.hubAddr)
			} else if len(devs) > 0 && onlineCount < len(devs) {
				sub = fmt.Sprintf("Your devices are connected and ready to use (%d/%d online).", onlineCount, len(devs))
			}
			return layout.Inset{Bottom: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return paintBannerGlass(gtx, a.pal, warn, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Top: unit.Dp(12), Bottom: unit.Dp(12), Left: unit.Dp(18), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return drawNavIcon(gtx, "shield", iconCol, unit.Dp(26))
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Body1(a.th, title)
												l.Color = a.pal.Text
												l.TextSize = unit.Sp(14)
												return l.Layout(gtx)
											}),
											layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Caption(a.th, sub)
												l.Color = a.pal.Muted
												l.TextSize = unit.Sp(11.5)
												return l.Layout(gtx)
											}),
										)
									}),
								)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								bg := color.NRGBA{R: 0x16, G: 0x33, B: 0x2B, A: 0xE5}
								br := color.NRGBA{R: 0x2E, G: 0x5B, B: 0x4C, A: 0xFF}
								if !a.pal.Dark {
									bg = a.pal.Surface
									br = a.pal.Border
								}
								if a.bannerDetailsBtn.Hovered() {
									bg = color.NRGBA{R: 0x1F, G: 0x47, B: 0x3C, A: 0xFF}
								}
								return pillButton(gtx, bg, br, unit.Dp(18), &a.bannerDetailsBtn, func(gtx layout.Context) layout.Dimensions {
									return layout.Inset{Top: unit.Dp(7), Bottom: unit.Dp(7), Left: unit.Dp(14), Right: unit.Dp(13)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Body2(a.th, "View Details")
												l.Color = a.pal.Text
												l.TextSize = unit.Sp(12)
												return l.Layout(gtx)
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return drawNavIcon(gtx, "arrow_right", a.pal.Text, unit.Dp(12.5))
											}),
										)
									})
								})
							}),
						)
					})
				})
			})
		},
		// 2. My Devices Section Header
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return drawNavIcon(gtx, "monitor", a.pal.Text, unit.Dp(18))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(9)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								h := material.Subtitle1(a.th, "My Devices")
								h.Color = a.pal.Text
								h.TextSize = unit.Sp(15.5)
								h.Font.Weight = font.SemiBold
								return h.Layout(gtx)
							}),
						)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return outlineIconBtn(gtx, a.th, a.pal, &a.refreshBtn, "refresh", "Refresh", "")
					}),
				)
			})
		},
	}

	// 3. Device Cards Grid (3 columns per row)
	for start := 0; start < len(devs); start += 3 {
		end := start + 3
		if end > len(devs) {
			end = len(devs)
		}
		rowStart, rowEnd := start, end
		out = append(out, func(gtx layout.Context) layout.Dimensions {
			var cols []layout.FlexChild
			for idx := rowStart; idx < rowEnd; idx++ {
				if idx > rowStart {
					cols = append(cols, layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout))
				}
				devIdx := idx
				cols = append(cols, layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					d := &a.devices[devIdx]
					return a.layoutDeviceCard(gtx, d, devIdx == sel)
				}))
			}
			for pad := rowEnd - rowStart; pad < 3; pad++ {
				cols = append(cols,
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						return layout.Dimensions{}
					}),
				)
			}
			return layout.Inset{Bottom: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Start}.Layout(gtx, cols...)
			})
		})
	}

	// 4. Bottom Two-Column Row: Recent Activity + Quick Actions
	out = append(out, func(gtx layout.Context) layout.Dimensions {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Start}.Layout(gtx,
			layout.Flexed(10, func(gtx layout.Context) layout.Dimensions {
				return a.layoutRecentActivityCard(gtx, recent)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
			layout.Flexed(12, func(gtx layout.Context) layout.Dimensions {
				return a.layoutQuickActionsCard(gtx)
			}),
		)
	})
	return out
}

func (a *App) layoutDeviceCard(gtx layout.Context, d *deviceItem, highlighted bool) layout.Dimensions {
	statusTxt := "Offline"
	badgeBg := a.pal.Surface2
	badgeBorder := a.pal.Border
	dotCol := a.pal.Offline
	fg := a.pal.Text
	if !d.Online {
		fg = a.pal.Muted
	} else {
		statusTxt = "Online"
		badgeBg = a.pal.PrimaryBg
		badgeBorder = a.pal.PrimaryBorder
		dotCol = a.pal.Primary
		fg = a.pal.Text
		if !a.pal.Dark {
			fg = a.pal.PrimaryDark
		}
	}
	sub := formatPlatformName(d.Platform) + "  •  " + formatRoleName(d.Role)

	return paintDeviceGlassCard(gtx, a.pal, unit.Dp(14), highlighted, func(gtx layout.Context) layout.Dimensions {
		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx layout.Context) layout.Dimensions {
				return d.SelectBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Dimensions{Size: gtx.Constraints.Min}
				})
			}),
			layout.Stacked(func(gtx layout.Context) layout.Dimensions {
				gtx.Constraints.Min.X = gtx.Constraints.Max.X
				return layout.Inset{Top: unit.Dp(16), Bottom: unit.Dp(15), Left: unit.Dp(18), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							gtx.Constraints.Min.X = gtx.Constraints.Max.X
							return layout.Flex{Alignment: layout.Start, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return drawDeviceHardware(gtx, d.Platform)
								}),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return dotPillBadge(gtx, a.th, statusTxt, badgeBg, badgeBorder, dotCol, fg)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return d.ActBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
												return layout.UniformInset(unit.Dp(4)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
													return drawNavIcon(gtx, "dots", a.pal.Muted, unit.Dp(14))
												})
											})
										}),
									)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							l := material.Subtitle1(a.th, d.Name)
							l.Color = a.pal.Text
							if !d.Online {
								l.Color = a.pal.Muted
							}
							l.TextSize = unit.Sp(15.5)
							l.Font.Weight = font.SemiBold
							l.MaxLines = 1
							return l.Layout(gtx)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return drawSmallOSGlyph(gtx, d.Platform)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(7)}.Layout),
								layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
									l := material.Caption(a.th, sub)
									l.Color = a.pal.Muted
									l.TextSize = unit.Sp(12)
									l.MaxLines = 1
									return l.Layout(gtx)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							gtx.Constraints.Min.X = gtx.Constraints.Max.X
							return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceStart}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									bg := a.pal.Surface2
									br := a.pal.Border
									if highlighted && a.pal.Dark {
										bg = color.NRGBA{R: 0x13, G: 0x26, B: 0x21, A: 0xEB}
										br = color.NRGBA{R: 0x28, G: 0x56, B: 0x46, A: 0xFF}
									}
									if d.FilesBtn.Hovered() {
										bg = a.pal.PrimaryBg
									}
									return pillButton(gtx, bg, br, unit.Dp(16), &d.FilesBtn, func(gtx layout.Context) layout.Dimensions {
										return layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(16), Right: unit.Dp(13)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
											return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													l := material.Body2(a.th, "Open")
													l.Color = a.pal.Text
													l.TextSize = unit.Sp(12.5)
													return l.Layout(gtx)
												}),
												layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													return drawNavIcon(gtx, "arrow_right", a.pal.Text, unit.Dp(12.5))
												}),
											)
										})
									})
								}),
							)
						}),
					)
				})
			}),
		)
	})
}

func (a *App) layoutRecentActivityCard(gtx layout.Context, recent []core.AuditEntry) layout.Dimensions {
	return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(192))
		return layout.UniformInset(unit.Dp(18)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			rows := []layout.FlexChild{
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return drawNavIcon(gtx, "clock", a.pal.Text, unit.Dp(17))
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(9)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										l := material.Subtitle1(a.th, "Recent Activity")
										l.Color = a.pal.Text
										l.TextSize = unit.Sp(15)
										l.Font.Weight = font.SemiBold
										return l.Layout(gtx)
									}),
								)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return a.seeAllAuditBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											l := material.Body2(a.th, "See All")
											l.Color = a.pal.Secondary
											l.TextSize = unit.Sp(12)
											return l.Layout(gtx)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return drawNavIcon(gtx, "arrow_right", a.pal.Secondary, unit.Dp(12))
										}),
									)
								})
							}),
						)
					})
				}),
			}

			if len(recent) == 0 {
				rows = append(rows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						l := material.Body2(a.th, "No recent activity yet. Browse files or run an action.")
						l.Color = a.pal.Muted
						l.TextSize = unit.Sp(12.5)
						return l.Layout(gtx)
					})
				}))
			} else {
				for i, entry := range recent {
					e := entry
					idx := i
					rows = append(rows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return a.layoutActivityRow(gtx, e, idx < len(recent)-1)
					}))
				}
			}
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
		})
	})
}

func (a *App) layoutActivityRow(gtx layout.Context, e core.AuditEntry, divider bool) layout.Dimensions {
	iconKind := "terminal"
	iconBg := a.pal.PurpleBg
	iconFg := a.pal.Purple
	switch {
	case strings.Contains(e.Capability, "write"), strings.Contains(e.Capability, "upload"):
		iconKind = "upload"
		iconBg = a.pal.PrimaryBg
		iconFg = a.pal.Primary
	case strings.Contains(e.Capability, "read"), strings.Contains(e.Capability, "list"):
		iconKind = "download"
		iconBg = a.pal.SecondaryBg
		iconFg = a.pal.Secondary
	}
	desc := formatAuditSummary(e)
	ago := formatRelativeTime(e.Time)

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(7), Bottom: unit.Dp(7)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return fillBox(gtx, iconBg, iconBg, unit.Dp(99), func(gtx layout.Context) layout.Dimensions {
									sz := gtx.Dp(26)
									gtx.Constraints.Min = image.Pt(sz, sz)
									return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return drawNavIcon(gtx, iconKind, iconFg, unit.Dp(13))
									})
								})
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(11)}.Layout),
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, desc)
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12.5)
								l.MaxLines = 1
								return l.Layout(gtx)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						l := material.Caption(a.th, ago)
						l.Color = a.pal.Muted
						l.TextSize = unit.Sp(11.5)
						return l.Layout(gtx)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			if !divider {
				return layout.Dimensions{}
			}
			h := gtx.Dp(1)
			w := gtx.Constraints.Max.X
			paint.FillShape(gtx.Ops, a.pal.Border, clip.Rect{Max: image.Pt(w, h)}.Op())
			return layout.Dimensions{Size: image.Pt(w, h)}
		}),
	)
}

func (a *App) layoutQuickActionsCard(gtx layout.Context) layout.Dimensions {
	return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(192))
		return layout.UniformInset(unit.Dp(18)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return drawNavIcon(gtx, "actions", color.NRGBA{R: 0xFB, G: 0xBF, B: 0x24, A: 0xFF}, unit.Dp(17))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Subtitle1(a.th, "Quick Actions")
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(15)
								l.Font.Weight = font.SemiBold
								return l.Layout(gtx)
							}),
						)
					})
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
							return a.layoutQuickTile(gtx, &a.qaFilesBtn, "files_tile",
								color.NRGBA{R: 0x16, G: 0x2C, B: 0x47, A: 0xEB},
								color.NRGBA{R: 0x0E, G: 0x1A, B: 0x2B, A: 0xEB},
								color.NRGBA{R: 0x27, G: 0x4C, B: 0x7A, A: 0xFF},
								"files_filled", color.NRGBA{R: 0x3B, G: 0x82, B: 0xF6, A: 0xFF}, "Browse\nFiles")
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
						layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
							return a.layoutQuickTile(gtx, &a.qaTermBtn, "term_tile",
								color.NRGBA{R: 0x22, G: 0x1A, B: 0x42, A: 0xEB},
								color.NRGBA{R: 0x14, G: 0x10, B: 0x28, A: 0xEB},
								color.NRGBA{R: 0x3D, G: 0x2D, B: 0x73, A: 0xFF},
								"terminal_box", color.NRGBA{R: 0x8B, G: 0x5C, B: 0xF6, A: 0xFF}, "Open\nTerminal")
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
						layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
							return a.layoutQuickTile(gtx, &a.qaPermBtn, "perm_tile",
								color.NRGBA{R: 0x10, G: 0x34, B: 0x27, A: 0xEB},
								color.NRGBA{R: 0x0B, G: 0x1F, B: 0x18, A: 0xEB},
								color.NRGBA{R: 0x1E, G: 0x5A, B: 0x45, A: 0xFF},
								"shield", color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 0xFF}, "Manage\nPermissions")
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
						layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
							return a.layoutQuickTile(gtx, &a.qaActBtn, "act_tile",
								color.NRGBA{R: 0x31, G: 0x24, B: 0x13, A: 0xEB},
								color.NRGBA{R: 0x1E, G: 0x16, B: 0x0C, A: 0xEB},
								color.NRGBA{R: 0x56, G: 0x3E, B: 0x1E, A: 0xFF},
								"play", color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 0xFF}, "Run\nAction")
						}),
					)
				}),
			)
		})
	})
}

func (a *App) layoutQuickTile(gtx layout.Context, btn *widget.Clickable, keyName string, topC, botC, borderC color.NRGBA, iconKind string, iconFg color.NRGBA, label string) layout.Dimensions {
	if !a.pal.Dark {
		topC = a.pal.Surface2
		botC = a.pal.Surface
		borderC = a.pal.Border
	}
	return paintTileGlass(gtx, keyName, topC, botC, borderC, btn.Hovered(), func(gtx layout.Context) layout.Dimensions {
		return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(114))
			return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(16), Bottom: unit.Dp(14), Left: unit.Dp(6), Right: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							badgeBg := color.NRGBA{R: iconFg.R, G: iconFg.G, B: iconFg.B, A: 34}
							badgeBr := color.NRGBA{R: iconFg.R, G: iconFg.G, B: iconFg.B, A: 72}
							return fillBox(gtx, badgeBg, badgeBr, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
								sz := gtx.Dp(42)
								gtx.Constraints.Min = image.Pt(sz, sz)
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawNavIcon(gtx, iconKind, iconFg, unit.Dp(20))
								})
							})
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							l := material.Body2(a.th, label)
							l.Color = a.pal.Text
							l.TextSize = unit.Sp(12)
							l.Alignment = text.Middle
							l.MaxLines = 2
							return l.Layout(gtx)
						}),
					)
				})
			})
		})
	})
}

func (a *App) layoutTerminalWorkspace(gtx layout.Context) layout.Dimensions {
	a.mu.Lock()
	devs := a.devices
	selDev := a.selectedDev
	hasSess := a.termStream != nil
	connecting := a.termConnecting
	lastAct := a.termLastActive
	lines := append([]termLine(nil), a.termLines...)
	dropOpen := a.termDevDropOpen
	expanded := a.termExpanded
	a.mu.Unlock()

	var curDev deviceItem
	if selDev >= 0 && selDev < len(devs) {
		curDev = devs[selDev]
	}
	devName := "linux"
	if curDev.Name != "" {
		devName = curDev.Name
	}
	promptPrefix := strings.ToLower(strings.ReplaceAll(devName, " ", "-")) + "@mesh:~$ "

	idleTxt := "Idle: --"
	sessTxt := "0 / 3 sessions"
	sessDot := a.pal.Offline
	if hasSess {
		sessTxt = "1 / 3 sessions"
		sessDot = a.pal.Primary
		rem := int((core.ShellIdleTimeout - time.Since(lastAct)).Minutes())
		if rem < 0 {
			rem = 0
		}
		idleTxt = fmt.Sprintf("Idle: %d min", rem)
	} else if connecting {
		sessTxt = "Connecting..."
		sessDot = a.pal.WarnFg
	}

	var rows []layout.FlexChild
	if !expanded {
		rows = append(rows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return a.layoutTerminalControlBar(gtx, curDev, sessDot, sessTxt)
			})
		}))
	}
	rows = append(rows, layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
		return a.layoutTerminalConsoleCard(gtx, devName, promptPrefix, idleTxt, hasSess, connecting, lines)
	}))

	return layout.Stack{}.Layout(gtx,
		layout.Stacked(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
		}),
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			if !dropOpen || expanded || len(devs) == 0 {
				return layout.Dimensions{}
			}
			return layout.Inset{Top: unit.Dp(102)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				gtx.Constraints.Max.X = min(gtx.Constraints.Max.X, gtx.Dp(420))
				return fillBox(gtx, color.NRGBA{R: 0x0F, G: 0x17, B: 0x1E, A: 0xFA}, a.pal.PrimaryBorder, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(8)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						var items []layout.FlexChild
						for i := range devs {
							if i >= len(a.termDevOptBtns) {
								break
							}
							idx := i
							d := devs[idx]
							items = append(items, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								bg := color.NRGBA{}
								if idx == selDev {
									bg = a.pal.PrimaryBg
								} else if a.termDevOptBtns[idx].Hovered() {
									bg = a.pal.Surface2
								}
								return fillBox(gtx, bg, bg, unit.Dp(8), func(gtx layout.Context) layout.Dimensions {
									return a.termDevOptBtns[idx].Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										gtx.Constraints.Min.X = gtx.Constraints.Max.X
										return layout.Inset{Top: unit.Dp(8), Bottom: unit.Dp(8), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
											return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													l := material.Body2(a.th, d.Name+"  ·  "+formatPlatformName(d.Platform))
													l.Color = a.pal.Text
													l.TextSize = unit.Sp(12.5)
													return l.Layout(gtx)
												}),
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													st := "Offline"
													col := a.pal.Offline
													if d.Online {
														st = "Online"
														col = a.pal.Primary
													}
													l := material.Caption(a.th, st)
													l.Color = col
													return l.Layout(gtx)
												}),
											)
										})
									})
								})
							}))
						}
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx, items...)
					})
				})
			})
		}),
	)
}

func (a *App) layoutTerminalControlBar(gtx layout.Context, d deviceItem, sessDot color.NRGBA, sessTxt string) layout.Dimensions {
	name := "No device"
	sub := "—"
	if d.Name != "" {
		name = d.Name
		sub = formatPlatformName(d.Platform) + "  •  " + formatRoleName(d.Role)
	}
	statusTxt := "Offline"
	badgeBg := a.pal.Surface2
	badgeBorder := a.pal.Border
	dotCol := a.pal.Offline
	fg := a.pal.Muted
	if d.Online {
		statusTxt = "Online"
		badgeBg = a.pal.PrimaryBg
		badgeBorder = a.pal.PrimaryBorder
		dotCol = a.pal.Primary
		fg = a.pal.Text
		if !a.pal.Dark {
			fg = a.pal.PrimaryDark
		}
	}

	return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min.X = gtx.Constraints.Max.X
		return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14), Left: unit.Dp(18), Right: unit.Dp(18)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				// Left: Target Device selector (spacious, full-proportion card)
				layout.Flexed(5, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Inset{Bottom: unit.Dp(7)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								l := material.Caption(a.th, "Target Device")
								l.Color = a.pal.Muted
								l.TextSize = unit.Sp(12)
								l.Font.Weight = font.Medium
								return l.Layout(gtx)
							})
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							boxBg := color.NRGBA{R: 0x0B, G: 0x11, B: 0x15, A: 0xEB}
							boxBr := a.pal.Border
							if !a.pal.Dark {
								boxBg = a.pal.Surface2
							}
							if a.termDevBtn.Hovered() {
								boxBg = a.pal.Surface2
								boxBr = a.pal.PrimaryBorder
							}
							return pillButton(gtx, boxBg, boxBr, unit.Dp(11), &a.termDevBtn, func(gtx layout.Context) layout.Dimensions {
								gtx.Constraints.Min.X = gtx.Constraints.Max.X
								gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(58))
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									gtx.Constraints.Min.X = gtx.Constraints.Max.X
									return layout.Inset{Left: unit.Dp(14), Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										gtx.Constraints.Min.X = gtx.Constraints.Max.X
										return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return drawDeviceHardwareBox(gtx, d.Platform, 50, 34)
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
											layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
												return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														l := material.Body2(a.th, name)
														l.Color = a.pal.Text
														l.TextSize = unit.Sp(14.5)
														l.Font.Weight = font.SemiBold
														l.MaxLines = 1
														return l.Layout(gtx)
													}),
													layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														l := material.Caption(a.th, sub)
														l.Color = a.pal.Muted
														l.TextSize = unit.Sp(11.5)
														l.MaxLines = 1
														return l.Layout(gtx)
													}),
												)
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return dotPillBadge(gtx, a.th, statusTxt, badgeBg, badgeBorder, dotCol, fg)
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return drawNavIcon(gtx, "chevron_down", a.pal.Muted, unit.Dp(12))
											}),
										)
									})
								})
							})
						}),
					)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(20)}.Layout),
				// Vertical separator
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					w := gtx.Dp(1)
					h := gtx.Dp(62)
					paint.FillShape(gtx.Ops, a.pal.Border, clip.Rect{Max: image.Pt(w, h)}.Op())
					return layout.Dimensions{Size: image.Pt(w, h)}
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(20)}.Layout),
				// Middle: Session status + protocol badge
				layout.Flexed(3, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										l := material.Caption(a.th, "Session Status")
										l.Color = a.pal.Muted
										l.TextSize = unit.Sp(12)
										l.Font.Weight = font.Medium
										return l.Layout(gtx)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return pillBadge(gtx, a.th, "QUIC PTY", a.pal.PrimaryBg, a.pal.Primary)
									}),
								)
							})
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									sz := gtx.Dp(9)
									rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(sz, sz)}, sz/2)
									paint.FillShape(gtx.Ops, sessDot, rr.Op(gtx.Ops))
									return layout.Dimensions{Size: image.Pt(sz, sz)}
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(9)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Body2(a.th, sessTxt)
									l.Color = a.pal.Text
									l.TextSize = unit.Sp(14)
									l.Font.Weight = font.Medium
									return l.Layout(gtx)
								}),
							)
						}),
					)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
				// Right: Clear & End Session controls
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return outlineIconBtn(gtx, a.th, a.pal, &a.termClearBtn, "broom", "Clear", "")
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return outlineIconBtn(gtx, a.th, a.pal, &a.termEndBtn, "logout", "End Session", "")
						}),
					)
				}),
			)
		})
	})
}

func (a *App) layoutTerminalConsoleCard(gtx layout.Context, devName, promptPrefix, idleTxt string, hasSess, connecting bool, lines []termLine) layout.Dimensions {
	connLabel := "Ready to connect: " + devName
	connDot := a.pal.Offline
	if hasSess {
		connLabel = "Connected to: " + devName
		connDot = a.pal.Primary
	} else if connecting {
		connLabel = "Connecting to: " + devName + "..."
		connDot = a.pal.WarnFg
	}

	return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// Header bar
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										sz := gtx.Dp(9)
										rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(sz, sz)}, sz/2)
										paint.FillShape(gtx.Ops, connDot, rr.Op(gtx.Ops))
										return layout.Dimensions{Size: image.Pt(sz, sz)}
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(9)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										l := material.Body2(a.th, connLabel)
										l.Color = a.pal.Text
										l.TextSize = unit.Sp(13)
										return l.Layout(gtx)
									}),
								)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return drawNavIcon(gtx, "clock", a.pal.Muted, unit.Dp(14))
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										l := material.Caption(a.th, idleTxt)
										l.Color = a.pal.Muted
										l.TextSize = unit.Sp(12)
										return l.Layout(gtx)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return a.termExpandBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
											return layout.UniformInset(unit.Dp(3)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
												return drawNavIcon(gtx, "fullscreen", a.pal.Muted, unit.Dp(15))
											})
										})
									}),
								)
							}),
						)
					})
				}),
				// Black interactive terminal viewport
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					termBg := color.NRGBA{R: 0x05, G: 0x08, B: 0x0B, A: 0xF5}
					gtx.Constraints.Min = gtx.Constraints.Max
					return fillBox(gtx, termBg, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
						gtx.Constraints.Min = gtx.Constraints.Max
						return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							total := len(lines) + 1
							return material.List(a.th, &a.termOutList).Layout(gtx, total, func(gtx layout.Context, idx int) layout.Dimensions {
								if idx == len(lines) {
									// Live bottom prompt + white block cursor
									return layout.Inset{Top: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Body2(a.th, promptPrefix)
												l.Color = a.pal.Primary
												l.TextSize = unit.Sp(13)
												return l.Layout(gtx)
											}),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												cw := gtx.Dp(7)
												ch := gtx.Dp(14)
												paint.FillShape(gtx.Ops, color.NRGBA{R: 0xF8, G: 0xFA, B: 0xFC, A: 0xFF}, clip.Rect{Max: image.Pt(cw, ch)}.Op())
												return layout.Dimensions{Size: image.Pt(cw, ch)}
											}),
										)
									})
								}
								ln := lines[idx]
								return layout.Inset{Bottom: unit.Dp(3)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									if ln.Prompt != "" {
										return layout.Flex{Alignment: layout.Baseline}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Body2(a.th, ln.Prompt)
												l.Color = a.pal.Primary
												l.TextSize = unit.Sp(13)
												return l.Layout(gtx)
											}),
											layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
												l := material.Body2(a.th, ln.Text)
												l.Color = color.NRGBA{R: 0xF8, G: 0xFA, B: 0xFC, A: 0xFF}
												l.TextSize = unit.Sp(13)
												return l.Layout(gtx)
											}),
										)
									}
									col := color.NRGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF}
									if ln.IsErr {
										col = a.pal.Danger
									}
									l := material.Body2(a.th, ln.Text)
									l.Color = col
									l.TextSize = unit.Sp(12.5)
									return l.Layout(gtx)
								})
							})
						})
					})
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
				// Bottom command bar
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
							boxBg := color.NRGBA{R: 0x09, G: 0x0E, B: 0x13, A: 0xEB}
							if !a.pal.Dark {
								boxBg = a.pal.Surface2
							}
							return fillBox(gtx, boxBg, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
								gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(44))
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									gtx.Constraints.Min.X = gtx.Constraints.Max.X
									return layout.Inset{Left: unit.Dp(14), Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return drawNavIcon(gtx, "chevron_right", a.pal.Muted, unit.Dp(13))
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
											layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
												e := material.Editor(a.th, &a.termCmdEd, "Type a command...")
												e.Color = a.pal.Text
												e.HintColor = a.pal.Muted
												e.TextSize = unit.Sp(13)
												return e.Layout(gtx)
											}),
										)
									})
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							bg := color.NRGBA{R: 0x10, G: 0x9E, B: 0x6D, A: 0xFF}
							br := color.NRGBA{R: 0x34, G: 0xD3, B: 0x99, A: 0xFF}
							if a.termRunBtn.Hovered() {
								bg = color.NRGBA{R: 0x14, G: 0xB8, B: 0x80, A: 0xFF}
							}
							fg := color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
							return pillButton(gtx, bg, br, unit.Dp(10), &a.termRunBtn, func(gtx layout.Context) layout.Dimensions {
								gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(44))
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return layout.Inset{Left: unit.Dp(18), Right: unit.Dp(20)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return drawNavIcon(gtx, "play", fg, unit.Dp(14))
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Body2(a.th, "Run")
												l.Color = fg
												l.TextSize = unit.Sp(13.5)
												return l.Layout(gtx)
											}),
										)
									})
								})
							})
						}),
					)
				}),
			)
		})
	})
}

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07`)

func stripANSI(s string) string {
	s = ansiEscapeRe.ReplaceAllString(s, "")
	return strings.ReplaceAll(s, "\r", "")
}

func (a *App) closeTermSession(reason string) {
	a.mu.Lock()
	s := a.termStream
	a.termStream = nil
	a.termPeerID = ""
	a.termConnecting = false
	if reason != "" {
		a.termLines = append(a.termLines, termLine{Text: reason, IsErr: false})
	}
	a.mu.Unlock()
	if s != nil {
		_ = s.Close()
	}
	if a.win != nil {
		a.win.Invalidate()
	}
}

func (a *App) sendTermCommand(cmd string) {
	a.mu.Lock()
	devs := a.devices
	sel := a.selectedDev
	s := a.termStream
	openPeer := a.termPeerID
	a.mu.Unlock()

	devName := "linux"
	targetID := ""
	if sel >= 0 && sel < len(devs) {
		devName = devs[sel].Name
		targetID = devs[sel].ID
	}
	promptPrefix := strings.ToLower(strings.ReplaceAll(devName, " ", "-")) + "@mesh:~$ "

	a.mu.Lock()
	a.termLines = append(a.termLines, termLine{Prompt: promptPrefix, Text: cmd})
	if s != nil && openPeer == targetID {
		a.termLastActive = time.Now()
		a.mu.Unlock()
		if err := core.WriteFrame(s, []byte(cmd+"\n"), core.MaxControlFrameBytes); err != nil {
			a.closeTermSession("Write failed: " + err.Error())
		}
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	a.termConnecting = true
	a.mu.Unlock()
	if s != nil && openPeer != targetID {
		a.closeTermSession("")
	}
	if a.win != nil {
		a.win.Invalidate()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, peerID, err := a.getOrDialPeer(ctx)
	if err != nil {
		a.mu.Lock()
		a.termConnecting = false
		a.termLines = append(a.termLines, termLine{Text: err.Error(), IsErr: true})
		a.mu.Unlock()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	ns, err := conn.OpenStreamSync(ctx)
	if err == nil {
		if werr := core.WriteStreamHeader(ns, core.StreamShell); werr != nil {
			_ = ns.Close()
			err = werr
		}
	}
	if err != nil {
		a.dropCachedPeer(peerID)
		a.mu.Lock()
		a.termConnecting = false
		a.termLines = append(a.termLines, termLine{Text: err.Error(), IsErr: true})
		a.mu.Unlock()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	ack, err := core.ReadFrame(ns, core.MaxControlFrameBytes)
	if err != nil {
		_ = ns.Close()
		a.mu.Lock()
		a.termConnecting = false
		a.termLines = append(a.termLines, termLine{Text: "Shell handshake failed: " + err.Error(), IsErr: true})
		a.mu.Unlock()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	if string(ack) != "OK" {
		_ = ns.Close()
		a.mu.Lock()
		a.termConnecting = false
		a.termLines = append(a.termLines, termLine{Text: string(ack), IsErr: true})
		a.mu.Unlock()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}

	a.mu.Lock()
	a.termStream = ns
	a.termPeerID = peerID
	a.termConnecting = false
	a.termLastActive = time.Now()
	a.mu.Unlock()

	a.recordActivity(core.CapShell, devName, "ok")
	go a.readShellLoop(ns, peerID)

	if err := core.WriteFrame(ns, []byte(cmd+"\n"), core.MaxControlFrameBytes); err != nil {
		a.closeTermSession("Write failed: " + err.Error())
		return
	}
	if a.win != nil {
		a.win.Invalidate()
	}
}

func (a *App) readShellLoop(s core.Stream, peerID string) {
	for {
		data, err := core.ReadFrame(s, core.MaxControlFrameBytes)
		if err != nil {
			a.mu.Lock()
			if a.termStream == s {
				a.termStream = nil
				a.termPeerID = ""
				if err != io.EOF {
					a.termLines = append(a.termLines, termLine{Text: "Session closed: " + err.Error(), IsErr: true})
				}
			}
			a.mu.Unlock()
			if a.win != nil {
				a.win.Invalidate()
			}
			return
		}
		clean := stripANSI(string(data))
		if clean == "" {
			continue
		}
		a.mu.Lock()
		a.termLastActive = time.Now()
		for _, ln := range strings.Split(strings.TrimSuffix(clean, "\n"), "\n") {
			if strings.TrimSpace(ln) == "" && len(a.termLines) > 0 && a.termLines[len(a.termLines)-1].Text == "" {
				continue
			}
			a.termLines = append(a.termLines, termLine{Text: ln})
		}
		if len(a.termLines) > 400 {
			a.termLines = a.termLines[len(a.termLines)-400:]
		}
		a.mu.Unlock()
		if a.win != nil {
			a.win.Invalidate()
		}
	}
}

func (a *App) layoutAboutWorkspace(gtx layout.Context) layout.Dimensions {
	a.mu.Lock()
	m := a.manifest
	id := a.identity
	hubOK := a.hubOnline
	statusMsg := a.statusMsg
	a.mu.Unlock()

	devID := "Not enrolled"
	devName := "Local Device"
	role := "Member"
	if id != nil {
		devID = id.DeviceID
	}
	groupID := "—"
	if m != nil {
		groupID = m.GroupID
		for _, d := range m.Devices {
			if id != nil && d.ID == id.DeviceID {
				devName = d.Name
				role = formatRoleName(d.Role)
				break
			}
		}
	}
	hubTxt := "Connected"
	hubCol := a.pal.Primary
	if !hubOK {
		hubTxt = "Offline"
		hubCol = a.pal.WarnFg
	}

	subBg := color.NRGBA{R: 0x0A, G: 0x10, B: 0x14, A: 0xCC}
	if !a.pal.Dark {
		subBg = a.pal.Surface2
	}

	diagRow := func(label, val string, valCol color.NRGBA) layout.FlexChild {
		return layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(8), Bottom: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				gtx.Constraints.Min.X = gtx.Constraints.Max.X
				return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						l := material.Body2(a.th, label)
						l.Color = a.pal.Muted
						l.TextSize = unit.Sp(12.5)
						return l.Layout(gtx)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						l := material.Body2(a.th, val)
						l.Color = valCol
						l.TextSize = unit.Sp(12.5)
						l.Font.Weight = font.Medium
						l.Alignment = text.End
						l.MaxLines = 1
						return l.Layout(gtx)
					}),
				)
			})
		})
	}
	dividerRow := func() layout.FlexChild {
		return layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			w := gtx.Constraints.Max.X
			h := gtx.Dp(1)
			paint.FillShape(gtx.Ops, a.pal.Border, clip.Rect{Max: image.Pt(w, h)}.Op())
			return layout.Dimensions{Size: image.Pt(w, h)}
		})
	}
	pillarCard := func(iconKind string, accent color.NRGBA, title, body string) layout.Dimensions {
		return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			return layout.UniformInset(unit.Dp(18)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						bg := color.NRGBA{R: accent.R, G: accent.G, B: accent.B, A: 30}
						br := color.NRGBA{R: accent.R, G: accent.G, B: accent.B, A: 75}
						return fillBox(gtx, bg, br, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
							sz := gtx.Dp(40)
							gtx.Constraints.Min = image.Pt(sz, sz)
							return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								return drawNavIcon(gtx, iconKind, accent, unit.Dp(18))
							})
						})
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						l := material.Subtitle1(a.th, title)
						l.Color = a.pal.Text
						l.TextSize = unit.Sp(14.5)
						l.Font.Weight = font.SemiBold
						return l.Layout(gtx)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(5)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						l := material.Caption(a.th, body)
						l.Color = a.pal.Muted
						l.TextSize = unit.Sp(12)
						return l.Layout(gtx)
					}),
				)
			})
		})
	}

	var rows []layout.FlexChild
	if statusMsg != "" {
		rows = append(rows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return pillBadge(gtx, a.th, statusMsg, a.pal.PrimaryBg, a.pal.Primary)
			})
		}))
	}
	// 1. Hero Banner Glass Card
	rows = append(rows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return paintBannerGlass(gtx, a.pal, false, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
				gtx.Constraints.Min.X = gtx.Constraints.Max.X
				return layout.Inset{Top: unit.Dp(20), Bottom: unit.Dp(20), Left: unit.Dp(22), Right: unit.Dp(22)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return fillBox(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
								sz := gtx.Dp(64)
								gtx.Constraints.Min = image.Pt(sz, sz)
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawMeshLogo(gtx, a.pal.Primary, unit.Dp(46))
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(18)}.Layout),
						layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											h := material.H6(a.th, "MyMesh Encrypted Device Mesh")
											h.Color = a.pal.Text
											h.TextSize = unit.Sp(19)
											h.Font.Weight = font.Bold
											return h.Layout(gtx)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return pillBadge(gtx, a.th, "v1.8.3", a.pal.PrimaryBg, a.pal.Primary)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return pillBadge(gtx, a.th, "Zero-Trust Mesh", a.pal.SecondaryBg, a.pal.Secondary)
										}),
									)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Body2(a.th, "Zero-trust peer-to-peer file transfer, saved remote actions, interactive PTY terminal, and capability-gated device management across Windows, Linux, and Android.")
									l.Color = a.pal.Muted
									l.TextSize = unit.Sp(12.5)
									return l.Layout(gtx)
								}),
							)
						}),
					)
				})
			})
		})
	}))
	// 2. Three Architecture Pillar Cards
	rows = append(rows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return pillarCard("shield", a.pal.Primary, "Mutual TLS 1.3 + QUIC",
						"Every peer stream is encrypted end-to-end with Ed25519 device identities and pinned group trust.")
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return pillarCard("lock", a.pal.Secondary, "Capability-Gated Access",
						"Explicit per-device & shared-folder grants enforced by admins before any remote action or file read.")
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return pillarCard("audit_shield", a.pal.Purple, "Verifiable Audit Trail",
						"Every folder browse, transfer, command, and shell session is logged with controller, target, and status.")
				}),
			)
		})
	}))
	// 3. Node & Protocol Diagnostics Card
	rows = append(rows, layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
		return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(16), Bottom: unit.Dp(16), Left: unit.Dp(20), Right: unit.Dp(20)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						gtx.Constraints.Min.X = gtx.Constraints.Max.X
						return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return drawNavIcon(gtx, "server", a.pal.Primary, unit.Dp(17))
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											l := material.Subtitle1(a.th, "Node & Protocol Diagnostics")
											l.Color = a.pal.Text
											l.TextSize = unit.Sp(15)
											l.Font.Weight = font.SemiBold
											return l.Layout(gtx)
										}),
									)
								}),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return outlineIconBtn(gtx, a.th, a.pal, &a.aboutCopyDiagBtn, "copy", "Copy Diagnostics", "")
								}),
							)
						})
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return fillBox(gtx, subBg, a.pal.Border, unit.Dp(11), func(gtx layout.Context) layout.Dimensions {
							gtx.Constraints.Min.X = gtx.Constraints.Max.X
							return layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
									diagRow("Local Device", devName+"  ("+role+")", a.pal.Text),
									dividerRow(),
									diagRow("Platform & Runtime", formatPlatformName(runtime.GOOS)+" / "+runtime.GOARCH, a.pal.Text),
									dividerRow(),
									diagRow("Device ID", devID, a.pal.Muted),
									dividerRow(),
									diagRow("Group ID", groupID, a.pal.Muted),
									dividerRow(),
									diagRow("Hub Status", hubTxt, hubCol),
									dividerRow(),
									diagRow("Transport Stack", "QUIC + TLS 1.3 (Ed25519 mutual authentication)", a.pal.Primary),
								)
							})
						})
					}),
				)
			})
		})
	}))

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
}

func formatPlatformName(p string) string {
	switch strings.ToLower(p) {
	case "windows":
		return "Windows 11"
	case "linux":
		return "Linux"
	case "android":
		return "Android"
	default:
		if p == "" {
			return "Device"
		}
		return strings.ToUpper(p[:1]) + p[1:]
	}
}

func formatRoleName(r string) string {
	switch strings.ToLower(r) {
	case "admin":
		return "Admin"
	case "member":
		return "Member"
	default:
		if r == "" {
			return "Member"
		}
		return strings.ToUpper(r[:1]) + r[1:]
	}
}

func formatAuditSummary(e core.AuditEntry) string {
	switch {
	case strings.Contains(e.Capability, "write"):
		return "Uploaded " + filepath.Base(e.Target)
	case strings.Contains(e.Capability, "read"):
		return "Downloaded " + filepath.Base(e.Target)
	case strings.Contains(e.Capability, "list"):
		if e.Target == "" {
			return "Browsed shared folders"
		}
		return "Browsed " + e.Target
	case strings.Contains(e.Capability, "actions"):
		return "Ran action: " + e.Target
	default:
		if e.Target != "" {
			return e.Capability + ": " + e.Target
		}
		return e.Capability
	}
}

func formatRelativeTime(ts string) string {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return ""
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d hr ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%d d ago", int(d.Hours()/24))
	}
}

func (a *App) recordActivity(capability, target, result string) {
	entry := core.AuditEntry{
		Time:       time.Now().UTC().Format(time.RFC3339),
		Capability: capability,
		Target:     target,
		Result:     result,
	}
	a.mu.Lock()
	a.recentAudit = append([]core.AuditEntry{entry}, a.recentAudit...)
	if len(a.recentAudit) > 3 {
		a.recentAudit = a.recentAudit[:3]
	}
	a.mu.Unlock()
}

func (a *App) layoutFilesWorkspace(gtx layout.Context) layout.Dimensions {
	a.mu.Lock()
	peerName := "-"
	if a.selectedDev < len(a.devices) {
		peerName = a.devices[a.selectedDev].Name
	}
	curPath := a.currentPath
	fstatus := a.fileStatus
	tShow := a.transferShow
	tKind := a.transferKind
	tTitle := a.transferTitle
	tSub := a.transferSub
	tPct := a.transferPct
	tDone := a.transferDone
	a.mu.Unlock()

	children := []layout.FlexChild{
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return a.layoutFilesBreadcrumb(gtx, peerName, curPath)
			})
		}),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Dp(192)
					gtx.Constraints.Max.X = gtx.Dp(192)
					return a.layoutSharedFoldersCard(gtx, curPath)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							gtx.Constraints.Min.X = gtx.Constraints.Max.X
							return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										if fstatus == "" {
											return layout.Dimensions{}
										}
										l := material.Caption(a.th, fstatus)
										l.Color = a.pal.Muted
										l.TextSize = unit.Sp(11.5)
										return l.Layout(gtx)
									}),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return outlineIconBtn(gtx, a.th, a.pal, &a.uploadBtn, "upload", "Upload File", "")
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												bg := color.NRGBA{R: 0x10, G: 0x9E, B: 0x6D, A: 0xFF}
												br := color.NRGBA{R: 0x34, G: 0xD3, B: 0x99, A: 0xFF}
												if a.downloadBtn.Hovered() {
													bg = color.NRGBA{R: 0x14, G: 0xB8, B: 0x80, A: 0xFF}
												}
												fg := color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
												return pillButton(gtx, bg, br, unit.Dp(9), &a.downloadBtn, func(gtx layout.Context) layout.Dimensions {
													return layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(13), Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
														return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
															layout.Rigid(func(gtx layout.Context) layout.Dimensions {
																return drawNavIcon(gtx, "download", fg, unit.Dp(13.5))
															}),
															layout.Rigid(layout.Spacer{Width: unit.Dp(7)}.Layout),
															layout.Rigid(func(gtx layout.Context) layout.Dimensions {
																l := material.Body2(a.th, "Download")
																l.Color = fg
																l.TextSize = unit.Sp(12.5)
																return l.Layout(gtx)
															}),
														)
													})
												})
											}),
										)
									}),
								)
							})
						}),
						layout.Flexed(1, a.layoutFilesTableCard),
					)
				}),
			)
		}),
	}
	if tShow {
		children = append(children, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return a.layoutTransferBar(gtx, tKind, tTitle, tSub, tPct, tDone)
			})
		}))
	}
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
}

func (a *App) layoutFilesBreadcrumb(gtx layout.Context, peerName, curPath string) layout.Dimensions {
	return paintGlassCard(gtx, a.pal, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min.X = gtx.Constraints.Max.X
		return layout.Inset{Top: unit.Dp(8), Bottom: unit.Dp(8), Left: unit.Dp(14), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			var segs []string
			if curPath != "" {
				segs = strings.Split(curPath, "/")
			}
			crumbs := []layout.FlexChild{
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return a.breadHomeBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.UniformInset(unit.Dp(3)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return drawNavIcon(gtx, "home", a.pal.Text, unit.Dp(15))
						})
					})
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return drawNavIcon(gtx, "chevron_right", a.pal.Muted, unit.Dp(11))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return a.breadRootBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						col := a.pal.Text
						if len(segs) == 0 {
							col = a.pal.Primary
						}
						l := material.Body2(a.th, "Shared")
						l.Color = col
						l.TextSize = unit.Sp(12.5)
						return l.Layout(gtx)
					})
				}),
			}
			for i, seg := range segs {
				if i >= len(a.breadSegBtns) {
					break
				}
				idx := i
				label := seg
				if idx == 0 {
					label = formatRootLabel(seg)
				}
				isLast := idx == len(segs)-1
				crumbs = append(crumbs,
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return drawNavIcon(gtx, "chevron_right", a.pal.Muted, unit.Dp(11))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return a.breadSegBtns[idx].Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							col := a.pal.Text
							if isLast {
								col = a.pal.Primary
							}
							l := material.Body2(a.th, label)
							l.Color = col
							l.TextSize = unit.Sp(12.5)
							return l.Layout(gtx)
						})
					}),
				)
			}

			return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx, crumbs...)
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							if peerName == "-" || peerName == "" {
								return layout.Dimensions{}
							}
							return outlineIconBtn(gtx, a.th, a.pal, &a.fileDevBtn, "monitor", peerName, "")
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return outlineIconBtn(gtx, a.th, a.pal, &a.browseBtn, "refresh", "Refresh", "")
						}),
					)
				}),
			)
		})
	})
}

func (a *App) layoutSharedFoldersCard(gtx layout.Context, curPath string) layout.Dimensions {
	activeRoot := ""
	if curPath != "" {
		activeRoot = strings.ToLower(strings.SplitN(curPath, "/", 2)[0])
	}
	roots := []struct {
		alias string
		label string
		icon  string
	}{
		{"docs", "Documents", "doc_outline"},
		{"downloads", "Downloads", "download"},
		{"desktop", "Desktop", "monitor"},
		{"home", "Home", "home_outline"},
	}

	return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
		return layout.UniformInset(unit.Dp(14)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			items := []layout.FlexChild{
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Bottom: unit.Dp(12), Left: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						l := material.Subtitle1(a.th, "Shared Folders")
						l.Color = a.pal.Text
						l.TextSize = unit.Sp(14.5)
						return l.Layout(gtx)
					})
				}),
			}
			for i, rt := range roots {
				idx := i
				r := rt
				selected := activeRoot == r.alias
				items = append(items, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Bottom: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						drawInner := func(gtx layout.Context) layout.Dimensions {
							return a.sharedFolderBtns[idx].Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								gtx.Constraints.Min.X = gtx.Constraints.Max.X
								iconCol := a.pal.Muted
								textCol := a.pal.Muted
								if selected || a.sharedFolderBtns[idx].Hovered() {
									iconCol = a.pal.Text
									textCol = a.pal.Text
								}
								return layout.Inset{Top: unit.Dp(9), Bottom: unit.Dp(9), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return drawNavIcon(gtx, r.icon, iconCol, unit.Dp(16))
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											l := material.Body2(a.th, r.label)
											l.Color = textCol
											l.TextSize = unit.Sp(13)
											return l.Layout(gtx)
										}),
									)
								})
							})
						}
						if selected {
							return paintDeviceGlassCard(gtx, a.pal, unit.Dp(10), true, drawInner)
						}
						if a.sharedFolderBtns[idx].Hovered() {
							return fillBox(gtx, a.pal.Surface2, a.pal.Surface2, unit.Dp(10), drawInner)
						}
						return drawInner(gtx)
					})
				}))
			}
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx, items...)
		})
	})
}

func (a *App) layoutFilesTableCard(gtx layout.Context) layout.Dimensions {
	a.mu.Lock()
	rows := a.fileRows
	selFile := a.selectedFile
	a.mu.Unlock()

	return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(12), Bottom: unit.Dp(10), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// Table Header Row
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Inset{Top: unit.Dp(2), Bottom: unit.Dp(10), Left: unit.Dp(6), Right: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(10, func(gtx layout.Context) layout.Dimensions {
								return a.sortNameBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											l := material.Body2(a.th, "Name")
											l.Color = a.pal.Text
											l.TextSize = unit.Sp(12.5)
											l.Font.Weight = font.Medium
											return l.Layout(gtx)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return drawNavIcon(gtx, "sort_chevrons", a.pal.Muted, unit.Dp(12))
										}),
									)
								})
							}),
							layout.Flexed(3, func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, "Size")
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12.5)
								l.Font.Weight = font.Medium
								return l.Layout(gtx)
							}),
							layout.Flexed(4, func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, "Modified")
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12.5)
								l.Font.Weight = font.Medium
								return l.Layout(gtx)
							}),
							layout.Flexed(4, func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, "Type")
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12.5)
								l.Font.Weight = font.Medium
								return l.Layout(gtx)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Dimensions{Size: image.Pt(gtx.Dp(28), gtx.Dp(1))}
							}),
						)
					})
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					w := gtx.Constraints.Max.X
					h := gtx.Dp(1)
					paint.FillShape(gtx.Ops, a.pal.Border, clip.Rect{Max: image.Pt(w, h)}.Op())
					return layout.Dimensions{Size: image.Pt(w, h)}
				}),
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					if len(rows) == 0 {
						return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							l := material.Body2(a.th, "This folder is empty.")
							l.Color = a.pal.Muted
							return l.Layout(gtx)
						})
					}
					return material.List(a.th, &a.filesTableList).Layout(gtx, len(rows), func(gtx layout.Context, idx int) layout.Dimensions {
						r := &a.fileRows[idx]
						sizeTxt := "-"
						if !r.Entry.IsDir {
							sizeTxt = formatBytesCompact(r.Entry.Size)
						}
						modTxt := formatFileModified(r.Entry.ModTime)
						typeTxt := formatFileType(r.Entry)

						rowBg := color.NRGBA{}
						if selFile == idx {
							rowBg = a.pal.PrimaryBg
						} else if r.RowBtn.Hovered() {
							rowBg = a.pal.Surface2
						}

						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								paintRow := func(gtx layout.Context) layout.Dimensions {
									return layout.Stack{}.Layout(gtx,
										layout.Expanded(func(gtx layout.Context) layout.Dimensions {
											return r.RowBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
												return layout.Dimensions{Size: gtx.Constraints.Min}
											})
										}),
										layout.Stacked(func(gtx layout.Context) layout.Dimensions {
											gtx.Constraints.Min.X = gtx.Constraints.Max.X
											return layout.Inset{Top: unit.Dp(10), Bottom: unit.Dp(10), Left: unit.Dp(6), Right: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
												return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
													layout.Flexed(10, func(gtx layout.Context) layout.Dimensions {
														return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
															layout.Rigid(func(gtx layout.Context) layout.Dimensions {
																if r.Entry.IsDir {
																	return drawNavIcon(gtx, "files_filled", a.pal.PrimaryDark, unit.Dp(18))
																}
																iconCol := color.NRGBA{R: 0xCB, G: 0xD5, B: 0xE1, A: 0xFF}
																ext := strings.ToLower(filepath.Ext(r.Entry.Name))
																if ext == ".fig" || ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".webp" || ext == ".svg" {
																	iconCol = color.NRGBA{R: 0x3B, G: 0x82, B: 0xF6, A: 0xFF}
																}
																return drawNavIcon(gtx, "doc_file", iconCol, unit.Dp(18))
															}),
															layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
															layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
																l := material.Body2(a.th, r.Entry.Name)
																l.Color = a.pal.Text
																l.TextSize = unit.Sp(13)
																l.MaxLines = 1
																return l.Layout(gtx)
															}),
														)
													}),
													layout.Flexed(3, func(gtx layout.Context) layout.Dimensions {
														l := material.Body2(a.th, sizeTxt)
														l.Color = a.pal.Muted
														l.TextSize = unit.Sp(12.5)
														return l.Layout(gtx)
													}),
													layout.Flexed(4, func(gtx layout.Context) layout.Dimensions {
														l := material.Body2(a.th, modTxt)
														l.Color = a.pal.Muted
														l.TextSize = unit.Sp(12.5)
														return l.Layout(gtx)
													}),
													layout.Flexed(4, func(gtx layout.Context) layout.Dimensions {
														l := material.Body2(a.th, typeTxt)
														l.Color = a.pal.Muted
														l.TextSize = unit.Sp(12.5)
														return l.Layout(gtx)
													}),
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														return r.MoreBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
															return layout.UniformInset(unit.Dp(4)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
																return drawNavIcon(gtx, "dots", a.pal.Muted, unit.Dp(14))
															})
														})
													}),
												)
											})
										}),
									)
								}
								if rowBg.A > 0 {
									return fillBox(gtx, rowBg, rowBg, unit.Dp(8), paintRow)
								}
								return paintRow(gtx)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								if idx == len(rows)-1 {
									return layout.Dimensions{}
								}
								w := gtx.Constraints.Max.X
								h := gtx.Dp(1)
								paint.FillShape(gtx.Ops, color.NRGBA{R: 0x36, G: 0x46, B: 0x54, A: 0xE5}, clip.Rect{Max: image.Pt(w, h)}.Op())
								return layout.Dimensions{Size: image.Pt(w, h)}
							}),
						)
					})
				}),
			)
		})
	})
}

func (a *App) layoutTransferBar(gtx layout.Context, kind, title, sub string, pct float32, done bool) layout.Dimensions {
	if pct < 0 {
		pct = 0
	} else if pct > 1 {
		pct = 1
	}
	return paintGlassCard(gtx, a.pal, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min.X = gtx.Constraints.Max.X
		return layout.Inset{Top: unit.Dp(10), Bottom: unit.Dp(10), Left: unit.Dp(16), Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return fillBox(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(18), func(gtx layout.Context) layout.Dimensions {
						sz := gtx.Dp(36)
						gtx.Constraints.Min = image.Pt(sz, sz)
						return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							ic := "upload"
							if kind == "download" {
								ic = "download"
							}
							return drawNavIcon(gtx, ic, a.pal.Primary, unit.Dp(16))
						})
					})
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							l := material.Body2(a.th, title)
							l.Color = a.pal.Text
							l.TextSize = unit.Sp(13)
							return l.Layout(gtx)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							l := material.Caption(a.th, sub)
							l.Color = a.pal.Muted
							l.TextSize = unit.Sp(11.5)
							return l.Layout(gtx)
						}),
					)
				}),
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Left: unit.Dp(28), Right: unit.Dp(20)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						w := gtx.Constraints.Max.X
						h := gtx.Dp(5)
						if w <= 0 {
							return layout.Dimensions{}
						}
						paint.FillShape(gtx.Ops, a.pal.Surface2, clip.UniformRRect(image.Rectangle{Max: image.Pt(w, h)}, h/2).Op(gtx.Ops))
						fw := int(float32(w) * pct)
						if fw > 0 {
							paint.FillShape(gtx.Ops, a.pal.Primary, clip.UniformRRect(image.Rectangle{Max: image.Pt(fw, h)}, h/2).Op(gtx.Ops))
						}
						return layout.Dimensions{Size: image.Pt(w, h)}
					})
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					txt := fmt.Sprintf("%d%%", int(pct*100))
					col := a.pal.Text
					if pct == 0 && !done {
						txt = "Idle"
						col = a.pal.Muted
					}
					l := material.Body2(a.th, txt)
					l.Color = col
					l.TextSize = unit.Sp(12.5)
					return l.Layout(gtx)
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					if !done {
						return layout.Dimensions{}
					}
					return layout.Inset{Left: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return drawNavIcon(gtx, "check_circle_filled", a.pal.PrimaryDark, unit.Dp(20))
					})
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					if pct == 0 && !done {
						return layout.Dimensions{}
					}
					return layout.Inset{Left: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return pillButton(gtx, a.pal.Surface2, a.pal.Border, unit.Dp(8), &a.transferCloseBtn, func(gtx layout.Context) layout.Dimensions {
							sz := gtx.Dp(24)
							gtx.Constraints.Min = image.Pt(sz, sz)
							return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								return drawNavIcon(gtx, "close", a.pal.Muted, unit.Dp(12))
							})
						})
					})
				}),
			)
		})
	})
}

func sortFileRows(rows []fileRow, asc bool) {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Entry.IsDir != rows[j].Entry.IsDir {
			return rows[i].Entry.IsDir
		}
		if asc {
			return strings.ToLower(rows[i].Entry.Name) < strings.ToLower(rows[j].Entry.Name)
		}
		return strings.ToLower(rows[i].Entry.Name) > strings.ToLower(rows[j].Entry.Name)
	})
}

func formatRootLabel(alias string) string {
	switch strings.ToLower(alias) {
	case "docs":
		return "Documents"
	case "downloads":
		return "Downloads"
	case "desktop":
		return "Desktop"
	case "home":
		return "Home"
	default:
		if alias == "" {
			return "Shared"
		}
		return strings.ToUpper(alias[:1]) + alias[1:]
	}
}

func formatBytesCompact(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatFileModified(modTime int64) string {
	if modTime <= 0 {
		return "-"
	}
	d := time.Since(time.Unix(modTime, 0))
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d hr ago", int(d.Hours()))
	case d < 30*24*time.Hour:
		days := int(d.Hours() / 24)
		if days == 1 {
			return "1 day ago"
		}
		return fmt.Sprintf("%d days ago", days)
	default:
		return time.Unix(modTime, 0).Format("Jan 2")
	}
}

func formatFileType(e core.FileEntry) string {
	if e.IsDir {
		return "Folder"
	}
	switch strings.ToLower(filepath.Ext(e.Name)) {
	case ".fig":
		return "Figma File"
	case ".md":
		return "Markdown"
	case ".exe", ".msi":
		return "Executable"
	case ".pdf":
		return "PDF File"
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg":
		return "Image"
	case ".mp4", ".mkv", ".mov", ".avi":
		return "Video"
	case ".zip", ".tar", ".gz", ".7z":
		return "Archive"
	case ".go", ".py", ".js", ".ts", ".json", ".yaml", ".yml":
		return "Code / Config"
	case ".txt", ".log":
		return "Text File"
	default:
		return "File"
	}
}

func formatBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func (a *App) syncPermsFromManifest() {
	a.mu.Lock()
	m := a.manifest
	devs := a.devices
	srcIdx := a.gSrcIdx
	tgtIdx := a.gTgtIdx
	a.mu.Unlock()
	if m == nil || srcIdx < 0 || srcIdx >= len(devs) || tgtIdx < 0 || tgtIdx >= len(devs) {
		return
	}
	srcID := devs[srcIdx].ID
	tgtID := devs[tgtIdx].ID
	var matched *core.PermissionRule
	for i := range m.Permissions {
		r := &m.Permissions[i]
		if r.Source == srcID && r.Target == tgtID {
			matched = r
		}
	}
	a.mu.Lock()
	for i := range a.capOpts {
		if matched == nil {
			a.capOpts[i].Bool.Value = false
			continue
		}
		has := false
		for _, c := range matched.Capabilities {
			if c == a.capOpts[i].Cap {
				has = true
				break
			}
		}
		a.capOpts[i].Bool.Value = has
	}
	for i := range a.rootOpts {
		if matched == nil {
			a.rootOpts[i].Bool.Value = false
			continue
		}
		has := false
		for _, rt := range matched.RootAliases {
			if rt == a.rootOpts[i].Alias {
				has = true
				break
			}
		}
		a.rootOpts[i].Bool.Value = has
	}
	a.mu.Unlock()
}

func (a *App) layoutPermsWorkspace(gtx layout.Context) layout.Dimensions {
	a.mu.Lock()
	unlocked := a.unlockedAdmin != nil
	devs := a.devices
	srcIdx := a.gSrcIdx
	tgtIdx := a.gTgtIdx
	admCount := a.adminCount
	srcDrop := a.permSrcDropOpen
	tgtDrop := a.permTgtDropOpen
	invOpen := a.permInviteOpen
	invOut := a.invOut
	reqs := a.joinReqs
	revArmed := a.revokeArmed
	a.mu.Unlock()

	var srcDev, tgtDev deviceItem
	if srcIdx >= 0 && srcIdx < len(devs) {
		srcDev = devs[srcIdx]
	}
	if tgtIdx >= 0 && tgtIdx < len(devs) {
		tgtDev = devs[tgtIdx]
	}

	return layout.Stack{}.Layout(gtx,
		layout.Stacked(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// 1. Admin Session Status Banner
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return a.layoutPermsAdminBanner(gtx, unlocked)
					})
				}),
				// 2. Main Split Workspace: Devices (left) + Permissions Matrix (right)
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							gtx.Constraints.Min.X = gtx.Dp(268)
							gtx.Constraints.Max.X = gtx.Dp(268)
							return a.layoutPermsDevicesCard(gtx, devs, tgtIdx)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
						layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
							return a.layoutPermsMatrixCard(gtx, srcDev, tgtDev)
						}),
					)
				}),
				// 3. Bottom Strip: Admin Warning/Invite + Revoke Access
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Top: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
							layout.Flexed(11, func(gtx layout.Context) layout.Dimensions {
								return a.layoutPermsAdminWarnCard(gtx, admCount)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
							layout.Flexed(5, func(gtx layout.Context) layout.Dimensions {
								return a.layoutPermsRevokeCard(gtx, tgtDev, revArmed)
							}),
						)
					})
				}),
			)
		}),
		// Floating Controller Device Dropdown
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			if !srcDrop || len(devs) == 0 {
				return layout.Dimensions{}
			}
			return layout.Inset{Top: unit.Dp(214), Left: unit.Dp(302)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return a.layoutPermsDevDropdown(gtx, devs, srcIdx, &a.permSrcOptBtns)
			})
		}),
		// Floating Target Device Dropdown
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			if !tgtDrop || len(devs) == 0 {
				return layout.Dimensions{}
			}
			return layout.Inset{Top: unit.Dp(214), Left: unit.Dp(606)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return a.layoutPermsDevDropdown(gtx, devs, tgtIdx, &a.permTgtOptBtns)
			})
		}),
		// Invite & Pending Join Requests Overlay Modal
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			if !invOpen {
				return layout.Dimensions{}
			}
			return a.layoutPermsInviteOverlay(gtx, invOut, reqs)
		}),
	)
}

func (a *App) layoutPermsAdminBanner(gtx layout.Context, unlocked bool) layout.Dimensions {
	warn := !unlocked
	return paintBannerGlass(gtx, a.pal, warn, unit.Dp(13), func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min.X = gtx.Constraints.Max.X
		return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14), Left: unit.Dp(18), Right: unit.Dp(18)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			if unlocked {
				return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return fillBox(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
									sz := gtx.Dp(40)
									gtx.Constraints.Min = image.Pt(sz, sz)
									return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return drawNavIcon(gtx, "lock_open", a.pal.Primary, unit.Dp(18))
									})
								})
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										l := material.Body1(a.th, "Admin Session Unlocked")
										l.Color = a.pal.Text
										l.TextSize = unit.Sp(15)
										l.Font.Weight = font.SemiBold
										return l.Layout(gtx)
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										l := material.Caption(a.th, "Permissions can be managed without re-entering your passphrase.")
										l.Color = a.pal.Muted
										l.TextSize = unit.Sp(12.5)
										return l.Layout(gtx)
									}),
								)
							}),
						)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return outlineIconBtn(gtx, a.th, a.pal, &a.lockAdminBtn, "lock", "Lock Session", "")
					}),
				)
			}
			return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							bg := color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 32}
							br := color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 85}
							return fillBox(gtx, bg, br, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
								sz := gtx.Dp(40)
								gtx.Constraints.Min = image.Pt(sz, sz)
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawNavIcon(gtx, "lock", a.pal.WarnFg, unit.Dp(18))
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Body1(a.th, "Admin Session Locked")
									l.Color = a.pal.Text
									l.TextSize = unit.Sp(15)
									l.Font.Weight = font.SemiBold
									return l.Layout(gtx)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Caption(a.th, "Unlock once in memory to manage permissions & invites.")
									l.Color = a.pal.Muted
									l.TextSize = unit.Sp(12.5)
									return l.Layout(gtx)
								}),
							)
						}),
					)
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							gtx.Constraints.Min.X = gtx.Dp(236)
							gtx.Constraints.Max.X = gtx.Dp(256)
							return fillBox(gtx, color.NRGBA{R: 0x0A, G: 0x0F, B: 0x13, A: 0xEB}, a.pal.Border, unit.Dp(9), func(gtx layout.Context) layout.Dimensions {
								return layout.Inset{Top: unit.Dp(9), Bottom: unit.Dp(9), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									e := material.Editor(a.th, &a.unlockPassEd, "Admin passphrase...")
									e.Color = a.pal.Text
									e.HintColor = a.pal.Muted
									e.TextSize = unit.Sp(13)
									return e.Layout(gtx)
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							bg := color.NRGBA{R: 0x10, G: 0x9E, B: 0x6D, A: 0xFF}
							br := color.NRGBA{R: 0x34, G: 0xD3, B: 0x99, A: 0xFF}
							fg := color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
							return pillButton(gtx, bg, br, unit.Dp(9), &a.unlockBtn, func(gtx layout.Context) layout.Dimensions {
								return layout.Inset{Top: unit.Dp(9), Bottom: unit.Dp(9), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									l := material.Body2(a.th, "Unlock")
									l.Color = fg
									l.TextSize = unit.Sp(13)
									l.Font.Weight = font.SemiBold
									return l.Layout(gtx)
								})
							})
						}),
					)
				}),
			)
		})
	})
}

func (a *App) layoutPermsDevicesCard(gtx layout.Context, devs []deviceItem, tgtIdx int) layout.Dimensions {
	return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
		return layout.UniformInset(unit.Dp(16)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			items := []layout.FlexChild{
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Inset{Bottom: unit.Dp(14), Left: unit.Dp(2)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Subtitle1(a.th, "Devices")
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(15.5)
								l.Font.Weight = font.SemiBold
								return l.Layout(gtx)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return outlineIconBtn(gtx, a.th, a.pal, &a.reqBtn, "", "Requests", "")
							}),
						)
					})
				}),
			}
			for i := range devs {
				if i >= len(a.permDevBtns) {
					break
				}
				idx := i
				d := devs[idx]
				selected := idx == tgtIdx
				items = append(items, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						inner := func(gtx layout.Context) layout.Dimensions {
							return a.permDevBtns[idx].Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								gtx.Constraints.Min.X = gtx.Constraints.Max.X
								return layout.Inset{Top: unit.Dp(12), Bottom: unit.Dp(12), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									gtx.Constraints.Min.X = gtx.Constraints.Max.X
									dotCol := a.pal.Offline
									stTxt := "Offline"
									if d.Online {
										dotCol = a.pal.Primary
										stTxt = "Online"
									}
									return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
										layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
											return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													return drawDeviceHardwareBox(gtx, d.Platform, 38, 26)
												}),
												layout.Rigid(layout.Spacer{Width: unit.Dp(11)}.Layout),
												layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
													return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
														layout.Rigid(func(gtx layout.Context) layout.Dimensions {
															l := material.Body2(a.th, d.Name)
															l.Color = a.pal.Text
															l.TextSize = unit.Sp(13.5)
															l.Font.Weight = font.Medium
															l.MaxLines = 1
															return l.Layout(gtx)
														}),
														layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
														layout.Rigid(func(gtx layout.Context) layout.Dimensions {
															return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
																layout.Rigid(func(gtx layout.Context) layout.Dimensions {
																	sz := gtx.Dp(6)
																	rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(sz, sz)}, sz/2)
																	paint.FillShape(gtx.Ops, dotCol, rr.Op(gtx.Ops))
																	return layout.Dimensions{Size: image.Pt(sz, sz)}
																}),
																layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
																layout.Rigid(func(gtx layout.Context) layout.Dimensions {
																	l := material.Caption(a.th, stTxt+" · "+formatRoleName(d.Role))
																	l.Color = a.pal.Muted
																	l.TextSize = unit.Sp(11.5)
																	l.MaxLines = 1
																	return l.Layout(gtx)
																}),
															)
														}),
													)
												}),
											)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return drawNavIcon(gtx, "chevron_right", a.pal.Muted, unit.Dp(12))
										}),
									)
								})
							})
						}
						if selected {
							return paintDeviceGlassCard(gtx, a.pal, unit.Dp(11), true, inner)
						}
						bg := color.NRGBA{R: 0x0C, G: 0x12, B: 0x17, A: 0xDF}
						if !a.pal.Dark {
							bg = a.pal.Surface2
						}
						if a.permDevBtns[idx].Hovered() {
							bg = a.pal.Surface2
						}
						return fillBox(gtx, bg, a.pal.Border, unit.Dp(11), inner)
					})
				}))
			}
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx, items...)
		})
	})
}

func (a *App) layoutPermsMatrixCard(gtx layout.Context, srcDev, tgtDev deviceItem) layout.Dimensions {
	srcName, tgtName := "-", "-"
	if srcDev.Name != "" {
		srcName = srcDev.Name
	}
	if tgtDev.Name != "" {
		tgtName = tgtDev.Name
	}
	capIcons := []string{"files_filled", "download", "upload", "refresh", "play", "terminal", "audit"}
	rootIcons := map[string]string{
		"home":      "home",
		"docs":      "doc_outline",
		"downloads": "download",
		"desktop":   "monitor",
	}

	return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(16), Bottom: unit.Dp(16), Left: unit.Dp(20), Right: unit.Dp(20)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// Header Row
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return fillBox(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
											sz := gtx.Dp(38)
											gtx.Constraints.Min = image.Pt(sz, sz)
											return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
												return drawNavIcon(gtx, "swap_arrows", a.pal.Primary, unit.Dp(17))
											})
										})
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Subtitle1(a.th, "Permissions Matrix")
												l.Color = a.pal.Text
												l.TextSize = unit.Sp(16)
												l.Font.Weight = font.SemiBold
												return l.Layout(gtx)
											}),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Caption(a.th, "Select controller & target device and configure allowed capabilities")
												l.Color = a.pal.Muted
												l.TextSize = unit.Sp(12)
												return l.Layout(gtx)
											}),
										)
									}),
								)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								bg := color.NRGBA{R: 0x10, G: 0x9E, B: 0x6D, A: 0xFF}
								br := color.NRGBA{R: 0x34, G: 0xD3, B: 0x99, A: 0xFF}
								if a.grantBtn.Hovered() {
									bg = color.NRGBA{R: 0x14, G: 0xB8, B: 0x80, A: 0xFF}
								}
								fg := color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
								return pillButton(gtx, bg, br, unit.Dp(9), &a.grantBtn, func(gtx layout.Context) layout.Dimensions {
									return layout.Inset{Top: unit.Dp(8), Bottom: unit.Dp(8), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return drawNavIcon(gtx, "check", fg, unit.Dp(13.5))
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(7)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Body2(a.th, "Save Grant")
												l.Color = fg
												l.TextSize = unit.Sp(13)
												l.Font.Weight = font.SemiBold
												return l.Layout(gtx)
											}),
										)
									})
								})
							}),
						)
					})
				}),
				// Controller Device -> Target Device Selector Row
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Bottom: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.End}.Layout(gtx,
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								return a.layoutPermsDeviceDropBox(gtx, "Controller Device", srcName, srcDev.Platform, &a.gSrcBtn)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Inset{Left: unit.Dp(14), Right: unit.Dp(14), Bottom: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawNavIcon(gtx, "arrow_right", a.pal.Primary, unit.Dp(16))
								})
							}),
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								return a.layoutPermsDeviceDropBox(gtx, "Target Device", tgtName, tgtDev.Platform, &a.gTgtBtn)
							}),
						)
					})
				}),
				// Two-Column Checkboxes: Capabilities (left) + Shared Folders (right)
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					subBg := color.NRGBA{R: 0x0A, G: 0x10, B: 0x14, A: 0xCC}
					if !a.pal.Dark {
						subBg = a.pal.Surface2
					}
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Start}.Layout(gtx,
						layout.Flexed(12, func(gtx layout.Context) layout.Dimensions {
							return fillBox(gtx, subBg, a.pal.Border, unit.Dp(11), func(gtx layout.Context) layout.Dimensions {
								gtx.Constraints.Min = gtx.Constraints.Max
								return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(10), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									var capRows []layout.FlexChild
									capRows = append(capRows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
											l := material.Body2(a.th, "Capabilities")
											l.Color = a.pal.Text
											l.TextSize = unit.Sp(14)
											l.Font.Weight = font.SemiBold
											return l.Layout(gtx)
										})
									}))
									for i := range a.capOpts {
										idx := i
										opt := &a.capOpts[idx]
										ic := "audit"
										if idx < len(capIcons) {
											ic = capIcons[idx]
										}
										capRows = append(capRows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													return layout.Inset{Top: unit.Dp(7), Bottom: unit.Dp(7)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
														gtx.Constraints.Min.X = gtx.Constraints.Max.X
														return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
															layout.Rigid(func(gtx layout.Context) layout.Dimensions {
																capIcCol := a.pal.Primary
																if !opt.Bool.Value {
																	capIcCol = a.pal.Muted
																}
																sz := gtx.Dp(22)
																gtx.Constraints.Min = image.Pt(sz, sz)
																return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
																	return drawNavIcon(gtx, ic, capIcCol, unit.Dp(15))
																})
															}),
															layout.Rigid(layout.Spacer{Width: unit.Dp(11)}.Layout),
															layout.Rigid(func(gtx layout.Context) layout.Dimensions {
																gtx.Constraints.Min.X = gtx.Dp(118)
																l := material.Body2(a.th, opt.Cap)
																l.Color = a.pal.Text
																l.TextSize = unit.Sp(13.5)
																l.Font.Weight = font.Medium
																return l.Layout(gtx)
															}),
															layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
																l := material.Caption(a.th, opt.Label)
																l.Color = a.pal.Muted
																l.TextSize = unit.Sp(12)
																l.MaxLines = 1
																return l.Layout(gtx)
															}),
															layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
															layout.Rigid(func(gtx layout.Context) layout.Dimensions {
																return emeraldCheckBox(gtx, a.pal, &opt.Bool)
															}),
														)
													})
												}),
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													if idx == len(a.capOpts)-1 {
														return layout.Dimensions{}
													}
													w := gtx.Constraints.Max.X
													h := gtx.Dp(1)
													paint.FillShape(gtx.Ops, color.NRGBA{R: 0x26, G: 0x33, B: 0x3D, A: 0x70}, clip.Rect{Max: image.Pt(w, h)}.Op())
													return layout.Dimensions{Size: image.Pt(w, h)}
												}),
											)
										}))
									}
									return layout.Flex{Axis: layout.Vertical}.Layout(gtx, capRows...)
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
						layout.Flexed(5, func(gtx layout.Context) layout.Dimensions {
							return fillBox(gtx, subBg, a.pal.Border, unit.Dp(11), func(gtx layout.Context) layout.Dimensions {
								gtx.Constraints.Min = gtx.Constraints.Max
								return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(12), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									var rootRows []layout.FlexChild
									rootRows = append(rootRows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
											l := material.Body2(a.th, "Shared Folders")
											l.Color = a.pal.Text
											l.TextSize = unit.Sp(14)
											l.Font.Weight = font.SemiBold
											return l.Layout(gtx)
										})
									}))
									for i := range a.rootOpts {
										idx := i
										ro := &a.rootOpts[idx]
										fic := rootIcons[ro.Alias]
										if fic == "" {
											fic = "files_filled"
										}
										rootRows = append(rootRows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
												return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														return emeraldCheckBox(gtx, a.pal, &ro.Bool)
													}),
													layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														col := a.pal.Muted
														if ro.Bool.Value {
															col = a.pal.Primary
														}
														return drawNavIcon(gtx, fic, col, unit.Dp(14))
													}),
													layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														l := material.Body2(a.th, formatRootLabel(ro.Alias))
														l.Color = a.pal.Text
														l.TextSize = unit.Sp(13.5)
														return l.Layout(gtx)
													}),
												)
											})
										}))
									}
									return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rootRows...)
								})
							})
						}),
					)
				}),
			)
		})
	})
}

func (a *App) layoutPermsDeviceDropBox(gtx layout.Context, title, name, platform string, btn *widget.Clickable) layout.Dimensions {
	boxBg := color.NRGBA{R: 0x0B, G: 0x11, B: 0x15, A: 0xEB}
	if !a.pal.Dark {
		boxBg = a.pal.Surface2
	}
	if btn.Hovered() {
		boxBg = a.pal.Surface2
	}
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				l := material.Caption(a.th, title)
				l.Color = a.pal.Muted
				l.TextSize = unit.Sp(12)
				return l.Layout(gtx)
			})
		}),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return pillButton(gtx, boxBg, a.pal.Border, unit.Dp(10), btn, func(gtx layout.Context) layout.Dimensions {
				gtx.Constraints.Min.X = gtx.Constraints.Max.X
				gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(48))
				return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Inset{Left: unit.Dp(12), Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						gtx.Constraints.Min.X = gtx.Constraints.Max.X
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return drawDeviceHardwareBox(gtx, platform, 36, 24)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(11)}.Layout),
									layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
										l := material.Body2(a.th, name)
										l.Color = a.pal.Text
										l.TextSize = unit.Sp(13.5)
										l.Font.Weight = font.Medium
										l.MaxLines = 1
										return l.Layout(gtx)
									}),
								)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return drawNavIcon(gtx, "chevron_down", a.pal.Muted, unit.Dp(12))
							}),
						)
					})
				})
			})
		}),
	)
}

func (a *App) layoutPermsDevDropdown(gtx layout.Context, devs []deviceItem, curIdx int, btns *[8]widget.Clickable) layout.Dimensions {
	gtx.Constraints.Max.X = min(gtx.Constraints.Max.X, gtx.Dp(260))
	return fillBox(gtx, color.NRGBA{R: 0x0F, G: 0x17, B: 0x1E, A: 0xFA}, a.pal.PrimaryBorder, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
		return layout.UniformInset(unit.Dp(6)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			var items []layout.FlexChild
			for i := range devs {
				if i >= len(*btns) {
					break
				}
				idx := i
				d := devs[idx]
				bg := color.NRGBA{}
				if idx == curIdx {
					bg = a.pal.PrimaryBg
				} else if btns[idx].Hovered() {
					bg = a.pal.Surface2
				}
				items = append(items, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return fillBox(gtx, bg, bg, unit.Dp(7), func(gtx layout.Context) layout.Dimensions {
						return btns[idx].Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							gtx.Constraints.Min.X = gtx.Constraints.Max.X
							return layout.Inset{Top: unit.Dp(7), Bottom: unit.Dp(7), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, d.Name+"  ·  "+formatPlatformName(d.Platform))
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12)
								return l.Layout(gtx)
							})
						})
					})
				}))
			}
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx, items...)
		})
	})
}

func (a *App) layoutPermsAdminWarnCard(gtx layout.Context, adminCount int) layout.Dimensions {
	bg := color.NRGBA{R: 0x26, G: 0x1D, B: 0x0D, A: 0xEB}
	br := color.NRGBA{R: 0x69, G: 0x4B, B: 0x17, A: 0xFF}
	title := "Only one admin in the group"
	sub := "Consider adding a 2nd admin for better security."
	if adminCount >= 2 {
		title = fmt.Sprintf("%d admins protect this group", adminCount)
		sub = "Invite new devices or manage pending join requests."
	}
	if !a.pal.Dark {
		bg = a.pal.WarnBg
		br = a.pal.WarnFg
	}
	return fillBox(gtx, bg, br, unit.Dp(13), func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min.X = gtx.Constraints.Max.X
		gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(70))
		return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			return layout.Inset{Top: unit.Dp(12), Bottom: unit.Dp(12), Left: unit.Dp(18), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								icBg := color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 32}
								icBr := color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 85}
								return fillBox(gtx, icBg, icBr, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
									sz := gtx.Dp(38)
									gtx.Constraints.Min = image.Pt(sz, sz)
									return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return drawNavIcon(gtx, "alert_circle", a.pal.WarnFg, unit.Dp(18))
									})
								})
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										l := material.Body2(a.th, title)
										l.Color = color.NRGBA{R: 0xFB, G: 0xBF, B: 0x24, A: 0xFF}
										if !a.pal.Dark {
											l.Color = a.pal.Text
										}
										l.TextSize = unit.Sp(14.5)
										l.Font.Weight = font.SemiBold
										return l.Layout(gtx)
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										l := material.Caption(a.th, sub)
										l.Color = a.pal.Muted
										l.TextSize = unit.Sp(12)
										return l.Layout(gtx)
									}),
								)
							}),
						)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						btnBg := color.NRGBA{R: 0x2A, G: 0x20, B: 0x10, A: 0xFF}
						btnBr := color.NRGBA{R: 0x9C, G: 0x70, B: 0x20, A: 0xFF}
						if a.invBtn.Hovered() {
							btnBg = color.NRGBA{R: 0x3D, G: 0x2D, B: 0x14, A: 0xFF}
						}
						return pillButton(gtx, btnBg, btnBr, unit.Dp(9), &a.invBtn, func(gtx layout.Context) layout.Dimensions {
							return layout.Inset{Top: unit.Dp(8), Bottom: unit.Dp(8), Left: unit.Dp(15), Right: unit.Dp(15)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, "Invite Admin")
								l.Color = color.NRGBA{R: 0xFB, G: 0xBF, B: 0x24, A: 0xFF}
								l.TextSize = unit.Sp(13)
								l.Font.Weight = font.Medium
								return l.Layout(gtx)
							})
						})
					}),
				)
			})
		})
	})
}

func (a *App) layoutPermsRevokeCard(gtx layout.Context, tgtDev deviceItem, armed bool) layout.Dimensions {
	bg := color.NRGBA{R: 0x29, G: 0x12, B: 0x18, A: 0xEB}
	br := color.NRGBA{R: 0x6E, G: 0x25, B: 0x32, A: 0xFF}
	if a.revokeBtn.Hovered() || armed {
		bg = color.NRGBA{R: 0x3D, G: 0x16, B: 0x20, A: 0xFF}
		br = a.pal.Danger
	}
	sub := "Remove device from group"
	if armed && tgtDev.Name != "" {
		sub = "Click again to remove " + tgtDev.Name
	}
	return pillButton(gtx, bg, br, unit.Dp(13), &a.revokeBtn, func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min.X = gtx.Constraints.Max.X
		gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(70))
		return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(12), Bottom: unit.Dp(12), Left: unit.Dp(18), Right: unit.Dp(18)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						icBg := color.NRGBA{R: 0xF4, G: 0x3F, B: 0x5E, A: 32}
						icBr := color.NRGBA{R: 0xF4, G: 0x3F, B: 0x5E, A: 85}
						return fillBox(gtx, icBg, icBr, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
							sz := gtx.Dp(38)
							gtx.Constraints.Min = image.Pt(sz, sz)
							return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								return drawNavIcon(gtx, "trash", a.pal.Danger, unit.Dp(17))
							})
						})
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, "Revoke Access")
								l.Color = a.pal.Danger
								l.TextSize = unit.Sp(14.5)
								l.Font.Weight = font.SemiBold
								return l.Layout(gtx)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Caption(a.th, sub)
								l.Color = color.NRGBA{R: 0xCB, G: 0xD5, B: 0xE1, A: 0xD0}
								l.TextSize = unit.Sp(12)
								return l.Layout(gtx)
							}),
						)
					}),
				)
			})
		})
	})
}

func (a *App) layoutPermsInviteOverlay(gtx layout.Context, invOut string, reqs []joinReqRow) layout.Dimensions {
	paint.FillShape(gtx.Ops, color.NRGBA{R: 0x04, G: 0x07, B: 0x0A, A: 0xB5}, clip.Rect{Max: gtx.Constraints.Max}.Op())
	return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Max.X = min(gtx.Constraints.Max.X, gtx.Dp(540))
		return fillBox(gtx, color.NRGBA{R: 0x10, G: 0x18, B: 0x1F, A: 0xFC}, a.pal.PrimaryBorder, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
			return layout.UniformInset(unit.Dp(20)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				rows := []layout.FlexChild{
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						gtx.Constraints.Min.X = gtx.Constraints.Max.X
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(material.Subtitle1(a.th, "Invite & Join Requests").Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return pillButton(gtx, a.pal.Surface2, a.pal.Border, unit.Dp(8), &a.permInviteCloseBtn, func(gtx layout.Context) layout.Dimensions {
									sz := gtx.Dp(26)
									gtx.Constraints.Min = image.Pt(sz, sz)
									return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return drawNavIcon(gtx, "close", a.pal.Muted, unit.Dp(12))
									})
								})
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						if invOut == "" {
							l := material.Caption(a.th, "Click Invite Admin to generate a one-time join code.")
							l.Color = a.pal.Muted
							return l.Layout(gtx)
						}
						return fillBox(gtx, a.pal.Sidebar, a.pal.Border, unit.Dp(9), func(gtx layout.Context) layout.Dimensions {
							return layout.UniformInset(unit.Dp(10)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
									layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
										l := material.Caption(a.th, invOut)
										l.Color = a.pal.Primary
										return l.Layout(gtx)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return outlineIconBtn(gtx, a.th, a.pal, &a.permCopyInvBtn, "copy", "Copy", "")
									}),
								)
							})
						})
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
				}
				if len(reqs) == 0 {
					rows = append(rows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						l := material.Caption(a.th, "No pending join requests loaded.")
						l.Color = a.pal.Muted
						return l.Layout(gtx)
					}))
				} else {
					for i := range reqs {
						idx := i
						q := &a.joinReqs[idx]
						rows = append(rows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Inset{Top: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								return fillBox(gtx, a.pal.Surface2, a.pal.Border, unit.Dp(9), func(gtx layout.Context) layout.Dimensions {
									return layout.UniformInset(unit.Dp(10)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
											layout.Rigid(material.Body2(a.th, fmt.Sprintf("%s (%s) · %s", q.Info.Name, q.Info.Platform, q.Info.Status)).Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												if q.Info.Status != "pending" {
													return layout.Dimensions{}
												}
												return actionBtn(gtx, a.th, &q.Approve, "Approve", a.pal.PrimaryDark, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
											}),
										)
									})
								})
							})
						}))
					}
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
			})
		})
	})
}

type actionPreset struct {
	ID      string
	Title   string
	Desc    string
	Icon    string
	CmdHint string
	Accent  color.NRGBA
}

var savedActionPresets = []actionPreset{
	{ID: "disk", Title: "Disk Usage", Desc: "Inspect mounted storage & free space", Icon: "disk_stack", CmdHint: "df -h", Accent: color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 0xFF}},
	{ID: "uptime", Title: "Uptime", Desc: "System boot duration & load average", Icon: "clock", CmdHint: "uptime", Accent: color.NRGBA{R: 0x38, G: 0xBD, B: 0xF8, A: 0xFF}},
	{ID: "memory", Title: "Memory", Desc: "Physical RAM & swap utilization", Icon: "refresh", CmdHint: "free -m", Accent: color.NRGBA{R: 0xA7, G: 0x8B, B: 0xFA, A: 0xFF}},
	{ID: "status", Title: "Status", Desc: "Mesh tunnel & agent health check", Icon: "shield", CmdHint: "meshctl", Accent: color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 0xFF}},
}

func (a *App) layoutActionsWorkspace(gtx layout.Context) layout.Dimensions {
	a.mu.Lock()
	devs := a.devices
	selDev := a.selectedDev
	selAct := a.selectedActionIdx
	actOut := a.actOutput
	lastID := a.actLastID
	actDur := a.actDuration
	actOK := a.actSuccess
	devDrop := a.actDevDropOpen
	actDrop := a.actMenuOpen
	a.mu.Unlock()

	var curDev deviceItem
	if selDev >= 0 && selDev < len(devs) {
		curDev = devs[selDev]
	}

	// Main stacked workspace (allows crisp floating dropdown overlays for Target Device & Action)
	return layout.Stack{}.Layout(gtx,
		layout.Stacked(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// 1. Top Selector Cards Row: Target Device (48%) + Action Picker (52%)
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Bottom: unit.Dp(18)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Start}.Layout(gtx,
							layout.Flexed(10, func(gtx layout.Context) layout.Dimensions {
								return a.layoutActionTargetCard(gtx, curDev)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
							layout.Flexed(11, func(gtx layout.Context) layout.Dimensions {
								return a.layoutActionPickerCard(gtx, selAct)
							}),
						)
					})
				}),
				// 2. Available Actions Header
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return drawNavIcon(gtx, "grid_4", a.pal.Primary, unit.Dp(16))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(9)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								h := material.Subtitle1(a.th, "Available Actions")
								h.Color = a.pal.Text
								h.TextSize = unit.Sp(15)
								return h.Layout(gtx)
							}),
						)
					})
				}),
				// 3. Available Actions 4-Card Row
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					var cols []layout.FlexChild
					for i, p := range savedActionPresets {
						if i > 0 {
							cols = append(cols, layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout))
						}
						idx := i
						preset := p
						cols = append(cols, layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
							return a.layoutActionPresetCard(gtx, &a.actCardBtns[idx], preset, selAct == idx)
						}))
					}
					return layout.Inset{Bottom: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Horizontal}.Layout(gtx, cols...)
					})
				}),
				// 4. Execution Output Console Card
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return a.layoutExecutionOutputCard(gtx, lastID, actOut, actDur, actOK)
				}),
			)
		}),
		// Floating Device Dropdown Overlay
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			if !devDrop || len(devs) == 0 {
				return layout.Dimensions{}
			}
			return layout.Inset{Top: unit.Dp(92)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				maxW := gtx.Dp(380)
				gtx.Constraints.Max.X = min(gtx.Constraints.Max.X, maxW)
				return fillBox(gtx, color.NRGBA{R: 0x0F, G: 0x17, B: 0x1E, A: 0xFA}, a.pal.PrimaryBorder, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(8)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						var items []layout.FlexChild
						for i := range devs {
							if i >= len(a.actDevOptBtns) {
								break
							}
							idx := i
							d := devs[idx]
							items = append(items, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								bg := color.NRGBA{}
								if idx == selDev {
									bg = a.pal.PrimaryBg
								} else if a.actDevOptBtns[idx].Hovered() {
									bg = a.pal.Surface2
								}
								return fillBox(gtx, bg, bg, unit.Dp(8), func(gtx layout.Context) layout.Dimensions {
									return a.actDevOptBtns[idx].Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										gtx.Constraints.Min.X = gtx.Constraints.Max.X
										return layout.Inset{Top: unit.Dp(8), Bottom: unit.Dp(8), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
											return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													l := material.Body2(a.th, d.Name+"  ·  "+formatPlatformName(d.Platform))
													l.Color = a.pal.Text
													l.TextSize = unit.Sp(12.5)
													return l.Layout(gtx)
												}),
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													st := "Offline"
													col := a.pal.Offline
													if d.Online {
														st = "Online"
														col = a.pal.Primary
													}
													l := material.Caption(a.th, st)
													l.Color = col
													return l.Layout(gtx)
												}),
											)
										})
									})
								})
							}))
						}
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx, items...)
					})
				})
			})
		}),
		// Floating Action Dropdown Overlay
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			if !actDrop {
				return layout.Dimensions{}
			}
			opts := []struct {
				id   string
				desc string
			}{
				{"disk", "disk  — Disk Usage"},
				{"uptime", "uptime  — System Uptime"},
				{"memory", "memory  — RAM Usage"},
				{"status", "status  — Mesh Status"},
				{"ip", "ip  — Tailscale / Mesh IP"},
			}
			return layout.Inset{Top: unit.Dp(92), Left: unit.Dp(430)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				gtx.Constraints.Max.X = min(gtx.Constraints.Max.X, gtx.Dp(320))
				return fillBox(gtx, color.NRGBA{R: 0x0F, G: 0x17, B: 0x1E, A: 0xFA}, a.pal.PrimaryBorder, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(8)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						var items []layout.FlexChild
						for i, o := range opts {
							idx := i
							opt := o
							items = append(items, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								bg := color.NRGBA{}
								if a.actMenuOptBtns[idx].Hovered() {
									bg = a.pal.Surface2
								}
								return fillBox(gtx, bg, bg, unit.Dp(8), func(gtx layout.Context) layout.Dimensions {
									return a.actMenuOptBtns[idx].Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										gtx.Constraints.Min.X = gtx.Constraints.Max.X
										return layout.Inset{Top: unit.Dp(8), Bottom: unit.Dp(8), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
											l := material.Body2(a.th, opt.desc)
											l.Color = a.pal.Text
											l.TextSize = unit.Sp(12.5)
											return l.Layout(gtx)
										})
									})
								})
							}))
						}
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx, items...)
					})
				})
			})
		}),
	)
}

func (a *App) layoutActionTargetCard(gtx layout.Context, d deviceItem) layout.Dimensions {
	name := "No device"
	sub := "—"
	if d.Name != "" {
		name = d.Name
		sub = formatPlatformName(d.Platform) + "  •  " + formatRoleName(d.Role)
	}
	statusTxt := "Offline"
	badgeBg := a.pal.Surface2
	badgeBorder := a.pal.Border
	dotCol := a.pal.Offline
	fg := a.pal.Muted
	if d.Online {
		statusTxt = "Online"
		badgeBg = a.pal.PrimaryBg
		badgeBorder = a.pal.PrimaryBorder
		dotCol = a.pal.Primary
		fg = a.pal.Text
		if !a.pal.Dark {
			fg = a.pal.PrimaryDark
		}
	}

	return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(108))
		return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						l := material.Caption(a.th, "Target Device")
						l.Color = a.pal.Muted
						l.TextSize = unit.Sp(12)
						return l.Layout(gtx)
					})
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					boxBg := color.NRGBA{R: 0x0B, G: 0x11, B: 0x15, A: 0xEB}
					if !a.pal.Dark {
						boxBg = a.pal.Surface2
					}
					if a.actTargetDevBtn.Hovered() {
						boxBg = a.pal.Surface2
					}
					return pillButton(gtx, boxBg, a.pal.Border, unit.Dp(10), &a.actTargetDevBtn, func(gtx layout.Context) layout.Dimensions {
						gtx.Constraints.Min.X = gtx.Constraints.Max.X
						gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(54))
						return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							gtx.Constraints.Min.X = gtx.Constraints.Max.X
							return layout.Inset{Top: unit.Dp(8), Bottom: unit.Dp(8), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								gtx.Constraints.Min.X = gtx.Constraints.Max.X
								return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return drawDeviceHardwareBox(gtx, d.Platform, 50, 32)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													l := material.Body1(a.th, name)
													l.Color = a.pal.Text
													l.TextSize = unit.Sp(14)
													return l.Layout(gtx)
												}),
												layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													l := material.Caption(a.th, sub)
													l.Color = a.pal.Muted
													l.TextSize = unit.Sp(11.5)
													return l.Layout(gtx)
												}),
											)
										}),
									)
								}),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return dotPillBadge(gtx, a.th, statusTxt, badgeBg, badgeBorder, dotCol, fg)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return drawNavIcon(gtx, "chevron_down", a.pal.Muted, unit.Dp(13))
										}),
									)
								}),
							)
						})
						})
					})
				}),
			)
		})
	})
}

func (a *App) layoutActionPickerCard(gtx layout.Context, selAct int) layout.Dimensions {
	label := strings.TrimSpace(a.actIDEd.Text())
	labelCol := a.pal.Text
	if label == "" {
		label = "Select an action..."
		labelCol = a.pal.Muted
	} else if selAct >= 0 && selAct < len(savedActionPresets) && savedActionPresets[selAct].ID == label {
		label = savedActionPresets[selAct].Title + "  (" + label + ")"
	}

	return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(108))
		return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						l := material.Caption(a.th, "Action")
						l.Color = a.pal.Muted
						l.TextSize = unit.Sp(12)
						return l.Layout(gtx)
					})
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
							boxBg := color.NRGBA{R: 0x0B, G: 0x11, B: 0x15, A: 0xEB}
							if !a.pal.Dark {
								boxBg = a.pal.Surface2
							}
							if a.actSelectBtn.Hovered() {
								boxBg = a.pal.Surface2
							}
							return pillButton(gtx, boxBg, a.pal.Border, unit.Dp(10), &a.actSelectBtn, func(gtx layout.Context) layout.Dimensions {
								gtx.Constraints.Min.X = gtx.Constraints.Max.X
								gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(54))
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									gtx.Constraints.Min.X = gtx.Constraints.Max.X
									return layout.Inset{Left: unit.Dp(14), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										gtx.Constraints.Min.X = gtx.Constraints.Max.X
										return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														return drawNavIcon(gtx, "terminal", a.pal.Muted, unit.Dp(16))
													}),
													layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														l := material.Body2(a.th, label)
														l.Color = labelCol
														l.TextSize = unit.Sp(13)
														return l.Layout(gtx)
													}),
												)
											}),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return drawNavIcon(gtx, "chevron_down", a.pal.Muted, unit.Dp(13))
											}),
										)
									})
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							bg := color.NRGBA{R: 0x10, G: 0x9E, B: 0x6D, A: 0xFF}
							br := color.NRGBA{R: 0x34, G: 0xD3, B: 0x99, A: 0xFF}
							if a.runActBtn.Hovered() {
								bg = color.NRGBA{R: 0x14, G: 0xB8, B: 0x80, A: 0xFF}
							}
							fg := color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
							return pillButton(gtx, bg, br, unit.Dp(10), &a.runActBtn, func(gtx layout.Context) layout.Dimensions {
								gtx.Constraints.Min.Y = max(gtx.Constraints.Min.Y, gtx.Dp(54))
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return layout.Inset{Left: unit.Dp(18), Right: unit.Dp(20)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return drawNavIcon(gtx, "play", fg, unit.Dp(15))
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Body2(a.th, "Run Action")
												l.Color = fg
												l.TextSize = unit.Sp(13.5)
												return l.Layout(gtx)
											}),
										)
									})
								})
							})
						}),
					)
				}),
			)
		})
	})
}

func (a *App) layoutActionPresetCard(gtx layout.Context, btn *widget.Clickable, p actionPreset, selected bool) layout.Dimensions {
	accent := p.Accent
	badgeBg := color.NRGBA{R: accent.R, G: accent.G, B: accent.B, A: 30}
	badgeBr := color.NRGBA{R: accent.R, G: accent.G, B: accent.B, A: 78}
	return paintDeviceGlassCard(gtx, a.pal, unit.Dp(13), selected, func(gtx layout.Context) layout.Dimensions {
		return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			return layout.Inset{Top: unit.Dp(15), Bottom: unit.Dp(14), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				gtx.Constraints.Min.X = gtx.Constraints.Max.X
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						gtx.Constraints.Min.X = gtx.Constraints.Max.X
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return fillBox(gtx, badgeBg, badgeBr, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
									sz := gtx.Dp(40)
									gtx.Constraints.Min = image.Pt(sz, sz)
									return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return drawNavIcon(gtx, p.Icon, accent, unit.Dp(18))
									})
								})
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								chipTxt := "Run"
								chipBg := a.pal.Surface2
								chipFg := a.pal.Muted
								if selected {
									chipTxt = "Selected"
									chipBg = a.pal.PrimaryBg
									chipFg = a.pal.Primary
								} else if btn.Hovered() {
									chipBg = badgeBg
									chipFg = accent
								}
								return pillBadge(gtx, a.th, chipTxt, chipBg, chipFg)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						l := material.Subtitle1(a.th, p.Title)
						l.Color = a.pal.Text
						l.TextSize = unit.Sp(15)
						l.Font.Weight = font.SemiBold
						l.MaxLines = 1
						return l.Layout(gtx)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						l := material.Caption(a.th, p.Desc)
						l.Color = a.pal.Muted
						l.TextSize = unit.Sp(11.5)
						l.MaxLines = 1
						return l.Layout(gtx)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						gtx.Constraints.Min.X = gtx.Constraints.Max.X
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return fillBox(gtx, a.pal.Surface2, a.pal.Border, unit.Dp(6), func(gtx layout.Context) layout.Dimensions {
									return layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										l := material.Caption(a.th, "$ "+p.CmdHint)
										l.Color = accent
										l.TextSize = unit.Sp(11)
										l.Font.Weight = font.Medium
										return l.Layout(gtx)
									})
								})
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								icCol := a.pal.Muted
								if btn.Hovered() || selected {
									icCol = accent
								}
								return drawNavIcon(gtx, "arrow_right", icCol, unit.Dp(12))
							}),
						)
					}),
				)
			})
		})
	})
}

func (a *App) layoutExecutionOutputCard(gtx layout.Context, actionID, rawOut, dur string, ok bool) layout.Dimensions {
	type consoleLine struct {
		text  string
		kind  string // "cmd", "normal", "ok", "err"
	}
	var lines []consoleLine
	if actionID == "" && rawOut == "" {
		lines = []consoleLine{
			{text: "$ Select a device and click Run Action or any action card above.", kind: "cmd"},
		}
	} else {
		if actionID != "" {
			lines = append(lines, consoleLine{text: "$ Running action: " + actionID, kind: "cmd"})
		}
		if rawOut != "" {
			for _, ln := range strings.Split(strings.TrimRight(rawOut, "\r\n"), "\n") {
				lines = append(lines, consoleLine{text: ln, kind: "normal"})
			}
		}
		if dur != "" {
			if ok {
				lines = append(lines, consoleLine{text: "✓ Action completed successfully.", kind: "ok"})
			} else {
				lines = append(lines, consoleLine{text: "✕ Action finished with errors.", kind: "err"})
			}
		}
	}

	return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// Header row
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return drawNavIcon(gtx, "terminal_box", a.pal.Primary, unit.Dp(20))
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(9)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										l := material.Subtitle1(a.th, "Execution Output")
										l.Color = a.pal.Text
										l.TextSize = unit.Sp(14.5)
										return l.Layout(gtx)
									}),
								)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										if dur == "" {
											return layout.Dimensions{}
										}
										badgeCol := a.pal.PrimaryDark
										statusWord := "Completed"
										if !ok {
											badgeCol = a.pal.Danger
											statusWord = "Failed"
										}
										return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												ic := "check_circle_filled"
												if !ok {
													ic = "alert_circle"
												}
												return drawNavIcon(gtx, ic, badgeCol, unit.Dp(16))
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(7)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Body2(a.th, statusWord)
												l.Color = a.pal.Primary
												if !ok {
													l.Color = a.pal.Danger
												}
												l.TextSize = unit.Sp(12.5)
												return l.Layout(gtx)
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(7)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Caption(a.th, dur)
												l.Color = a.pal.Muted
												l.TextSize = unit.Sp(12)
												return l.Layout(gtx)
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
										)
									}),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return a.actCopyBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
											return layout.UniformInset(unit.Dp(3)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
												return drawNavIcon(gtx, "copy", a.pal.Muted, unit.Dp(16))
											})
										})
									}),
								)
							}),
						)
					})
				}),
				// Dark numbered terminal output inset
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					termBg := color.NRGBA{R: 0x07, G: 0x0B, B: 0x0E, A: 0xEB}
					if !a.pal.Dark {
						termBg = a.pal.Sidebar
					}
					gtx.Constraints.Min = gtx.Constraints.Max
					return fillBox(gtx, termBg, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
						gtx.Constraints.Min = gtx.Constraints.Max
						return layout.Inset{Top: unit.Dp(12), Bottom: unit.Dp(12), Left: unit.Dp(14), Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return material.List(a.th, &a.actOutList).Layout(gtx, len(lines), func(gtx layout.Context, idx int) layout.Dimensions {
								ln := lines[idx]
								txtCol := color.NRGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF}
								switch ln.kind {
								case "cmd":
									txtCol = a.pal.Primary
								case "ok":
									txtCol = a.pal.Primary
								case "err":
									txtCol = a.pal.Danger
								}
								return layout.Inset{Bottom: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return layout.Flex{Alignment: layout.Baseline}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											gtx.Constraints.Min.X = gtx.Dp(26)
											l := material.Caption(a.th, fmt.Sprintf("%d", idx+1))
											l.Color = color.NRGBA{R: 0x47, G: 0x55, B: 0x69, A: 0xFF}
											l.TextSize = unit.Sp(12)
											return l.Layout(gtx)
										}),
										layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
											if ln.kind == "cmd" && strings.HasPrefix(ln.text, "$ Running action: ") {
												act := strings.TrimPrefix(ln.text, "$ Running action: ")
												return layout.Flex{Alignment: layout.Baseline}.Layout(gtx,
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														l := material.Body2(a.th, "$ Running action: ")
														l.Color = color.NRGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF}
														l.TextSize = unit.Sp(12.5)
														return l.Layout(gtx)
													}),
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														l := material.Body2(a.th, act)
														l.Color = a.pal.Primary
														l.TextSize = unit.Sp(12.5)
														return l.Layout(gtx)
													}),
												)
											}
											l := material.Body2(a.th, ln.text)
											l.Color = txtCol
											l.TextSize = unit.Sp(12.5)
											return l.Layout(gtx)
										}),
									)
								})
							})
						})
					})
				}),
			)
		})
	})
}

const auditPageSize = 6

var auditEventFilterLabels = [8]string{
	"All Events",
	"Browse Files",
	"Upload File",
	"Download File",
	"Run Command",
	"Change Permissions",
	"Lock Group",
	"Failed Only",
}

var auditRangeFilterLabels = [4]string{
	"Last 30 Days",
	"Last 24 Hours",
	"Last 7 Days",
	"All Time",
}

func (a *App) layoutAuditWorkspace(gtx layout.Context) layout.Dimensions {
	a.mu.Lock()
	rawRows := append([]auditEntryView(nil), a.auditRows...)
	devs := append([]deviceItem(nil), a.devices...)
	var selfID string
	if a.identity != nil {
		selfID = a.identity.DeviceID
	}
	evFilter := a.auditEventFilter
	devFilter := a.auditDevFilter
	rangeFilter := a.auditRangeFilter
	evDrop := a.auditEventDrop
	devDrop := a.auditDevDrop
	rangeDrop := a.auditRangeDrop
	curPage := a.auditPage
	a.mu.Unlock()

	if devFilter > len(devs) {
		devFilter = 0
	}

	devByID := make(map[string]deviceItem, len(devs))
	for _, d := range devs {
		devByID[d.ID] = d
	}

	searchQuery := strings.ToLower(strings.TrimSpace(a.auditSearchEd.Text()))
	filtered := filterAuditRows(rawRows, evFilter, devFilter, rangeFilter, searchQuery, devs, devByID, selfID)
	kpis := computeAuditMetrics(rawRows, evFilter, devFilter, rangeFilter, searchQuery, devs, devByID, selfID, filtered)

	totalEvents := len(filtered)
	totalPages := 1
	if totalEvents > 0 {
		totalPages = (totalEvents + auditPageSize - 1) / auditPageSize
	}
	if curPage < 0 {
		curPage = 0
	}
	if curPage >= totalPages {
		curPage = totalPages - 1
	}
	a.auditPage = curPage

	startIdx := curPage * auditPageSize
	endIdx := min(totalEvents, startIdx+auditPageSize)
	var pageRows []auditEntryView
	if startIdx < endIdx {
		pageRows = filtered[startIdx:endIdx]
	}

	evLabel := auditEventFilterLabels[0]
	if evFilter >= 0 && evFilter < len(auditEventFilterLabels) {
		evLabel = auditEventFilterLabels[evFilter]
	}
	devLabel := "All Devices"
	if devFilter > 0 && devFilter <= len(devs) {
		devLabel = devs[devFilter-1].Name
	}
	rangeLabel := auditRangeFilterLabels[0]
	if rangeFilter >= 0 && rangeFilter < len(auditRangeFilterLabels) {
		rangeLabel = auditRangeFilterLabels[rangeFilter]
	}

	return layout.Stack{}.Layout(gtx,
		layout.Stacked(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// 1. Filter dropdowns + Search logs input
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						gtx.Constraints.Min.X = gtx.Constraints.Max.X
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return a.auditFilterPill(gtx, &a.auditEventBtn, evLabel, 132)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return a.auditFilterPill(gtx, &a.auditDevBtn, devLabel, 134)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return a.auditFilterPill(gtx, &a.auditRangeBtn, rangeLabel, 140)
									}),
								)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								w := gtx.Dp(252)
								h := gtx.Dp(36)
								bg := a.pal.Surface
								if !a.pal.Dark {
									bg = a.pal.Surface
								}
								return fillBox(gtx, bg, a.pal.Border, unit.Dp(9), func(gtx layout.Context) layout.Dimensions {
									gtx.Constraints.Min = image.Pt(w, h)
									gtx.Constraints.Max.X = w
									return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return layout.Inset{Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
											return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													return drawNavIcon(gtx, "search", a.pal.Muted, unit.Dp(14))
												}),
												layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
												layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
													e := material.Editor(a.th, &a.auditSearchEd, "Search logs...")
													e.Color = a.pal.Text
													e.HintColor = a.pal.Muted
													e.TextSize = unit.Sp(12.5)
													return e.Layout(gtx)
												}),
											)
										})
									})
								})
							}),
						)
					})
				}),
				// 2. Four Summary KPI Cards Row
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								return a.auditKpiCard(gtx, "Total Events", strconv.Itoa(kpis.TotalEvents),
									kpis.TotalTrend, kpis.TotalTrendUp, false, "audit", false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								return a.auditKpiCard(gtx, "Active Devices",
									fmt.Sprintf("%d / %d", kpis.OnlineDevices, kpis.TotalDevices),
									"", kpis.OnlineDevices > 0, true, "users", false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								return a.auditKpiCard(gtx, "Successful Actions", fmt.Sprintf("%d%%", kpis.SuccessPct),
									kpis.SuccessTrend, kpis.SuccessTrendUp, false, "check_circle", false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								return a.auditKpiCard(gtx, "Failed Actions", fmt.Sprintf("%d%%", kpis.FailedPct),
									kpis.FailedTrend, kpis.FailedTrendGood, false, "alert_circle", true)
							}),
						)
					})
				}),
				// 3. Main Audit Table Glass Card
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return a.layoutAuditTableCard(gtx, pageRows, startIdx, endIdx, totalEvents, curPage, totalPages, devByID, selfID)
				}),
			)
		}),
		// Floating Dropdown 1: All Events
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			if !evDrop {
				return layout.Dimensions{}
			}
			return layout.Inset{Top: unit.Dp(42)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return a.layoutAuditDropdown(gtx, auditEventFilterLabels[:], evFilter, a.auditEventOpts[:], 188)
			})
		}),
		// Floating Dropdown 2: All Devices
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			if !devDrop {
				return layout.Dimensions{}
			}
			labels := make([]string, 0, len(devs)+1)
			labels = append(labels, "All Devices")
			for i, d := range devs {
				if i+1 >= len(a.auditDevOpts) {
					break
				}
				labels = append(labels, d.Name)
			}
			return layout.Inset{Top: unit.Dp(42), Left: unit.Dp(142)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return a.layoutAuditDropdown(gtx, labels, devFilter, a.auditDevOpts[:], 210)
			})
		}),
		// Floating Dropdown 3: Time Range
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			if !rangeDrop {
				return layout.Dimensions{}
			}
			return layout.Inset{Top: unit.Dp(42), Left: unit.Dp(286)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return a.layoutAuditDropdown(gtx, auditRangeFilterLabels[:], rangeFilter, a.auditRangeOpts[:], 172)
			})
		}),
	)
}

func (a *App) auditFilterPill(gtx layout.Context, btn *widget.Clickable, label string, minWidthDp int) layout.Dimensions {
	bg := a.pal.Surface
	if btn.Hovered() {
		bg = a.pal.Surface2
	}
	return pillButton(gtx, bg, a.pal.Border, unit.Dp(9), btn, func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min.X = gtx.Dp(unit.Dp(minWidthDp))
		gtx.Constraints.Min.Y = gtx.Dp(36)
		return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min.X = gtx.Dp(unit.Dp(minWidthDp))
			return layout.Inset{Left: unit.Dp(14), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						l := material.Body2(a.th, label)
						l.Color = a.pal.Text
						l.TextSize = unit.Sp(12.5)
						l.MaxLines = 1
						return l.Layout(gtx)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return drawNavIcon(gtx, "chevron_down", a.pal.Muted, unit.Dp(12))
					}),
				)
			})
		})
	})
}

func (a *App) layoutAuditDropdown(gtx layout.Context, labels []string, activeIdx int, btns []widget.Clickable, widthDp int) layout.Dimensions {
	maxW := gtx.Dp(unit.Dp(widthDp))
	gtx.Constraints.Max.X = min(gtx.Constraints.Max.X, maxW)
	popBg := color.NRGBA{R: 0x0F, G: 0x17, B: 0x1E, A: 0xFA}
	if !a.pal.Dark {
		popBg = a.pal.Surface
	}
	return fillBox(gtx, popBg, a.pal.PrimaryBorder, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
		return layout.UniformInset(unit.Dp(6)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			var items []layout.FlexChild
			for i, lbl := range labels {
				if i >= len(btns) {
					break
				}
				idx := i
				textLbl := lbl
				bg := color.NRGBA{}
				if idx == activeIdx {
					bg = a.pal.PrimaryBg
				} else if btns[idx].Hovered() {
					bg = a.pal.Surface2
				}
				items = append(items, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return fillBox(gtx, bg, bg, unit.Dp(7), func(gtx layout.Context) layout.Dimensions {
						return btns[idx].Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							gtx.Constraints.Min.X = gtx.Constraints.Max.X
							return layout.Inset{Top: unit.Dp(7), Bottom: unit.Dp(7), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, textLbl)
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12.5)
								l.MaxLines = 1
								return l.Layout(gtx)
							})
						})
					})
				}))
			}
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx, items...)
		})
	})
}

func (a *App) auditKpiCard(gtx layout.Context, title, value, trend string, trendPositive, showDot bool, iconKind string, warnTone bool) layout.Dimensions {
	iconBoxBg := color.NRGBA{R: 0x0C, G: 0x2B, B: 0x22, A: 0xEB}
	iconBoxBorder := color.NRGBA{R: 0x18, G: 0x4A, B: 0x39, A: 0xFF}
	iconFg := color.NRGBA{R: 0x10, G: 0xD0, B: 0x8F, A: 0xFF}
	if !a.pal.Dark {
		iconBoxBg = a.pal.PrimaryBg
		iconBoxBorder = a.pal.PrimaryBorder
		iconFg = a.pal.PrimaryDark
	}
	if warnTone {
		if a.pal.Dark {
			iconBoxBg = color.NRGBA{R: 0x2B, G: 0x21, B: 0x0E, A: 0xEB}
			iconBoxBorder = color.NRGBA{R: 0x56, G: 0x40, B: 0x19, A: 0xFF}
			iconFg = color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 0xFF}
		} else {
			iconBoxBg = a.pal.WarnBg
			iconBoxBorder = a.pal.WarnFg
			iconFg = a.pal.WarnFg
		}
	}

	return paintGlassCard(gtx, a.pal, unit.Dp(13), func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min.X = gtx.Constraints.Max.X
		return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14), Left: unit.Dp(16), Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return fillBox(gtx, iconBoxBg, iconBoxBorder, unit.Dp(11), func(gtx layout.Context) layout.Dimensions {
						sz := gtx.Dp(44)
						gtx.Constraints.Min = image.Pt(sz, sz)
						return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return drawNavIcon(gtx, iconKind, iconFg, unit.Dp(22))
						})
					})
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							l := material.Caption(a.th, title)
							l.Color = a.pal.Muted
							l.TextSize = unit.Sp(12)
							l.MaxLines = 1
							return l.Layout(gtx)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							var rowParts []layout.FlexChild
							rowParts = append(rowParts, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								v := material.H6(a.th, value)
								v.Color = a.pal.Text
								v.TextSize = unit.Sp(21)
								v.Font.Weight = font.Bold
								return v.Layout(gtx)
							}))
							if showDot {
								dotCol := a.pal.Primary
								if !trendPositive {
									dotCol = a.pal.Offline
								}
								rowParts = append(rowParts,
									layout.Rigid(layout.Spacer{Width: unit.Dp(9)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										sz := gtx.Dp(8)
										rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(sz, sz)}, sz/2)
										paint.FillShape(gtx.Ops, dotCol, rr.Op(gtx.Ops))
										return layout.Dimensions{Size: image.Pt(sz, sz)}
									}),
								)
							} else if trend != "" {
								displayTrend := trend
								trendCol := a.pal.Primary
								if !trendPositive {
									trendCol = a.pal.Danger
								}
								if trend == "↑ 0%" || trend == "↓ 0%" {
									displayTrend = "— 0%"
									trendCol = a.pal.Muted
								}
								rowParts = append(rowParts,
									layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										t := material.Caption(a.th, displayTrend)
										t.Color = trendCol
										t.TextSize = unit.Sp(11.5)
										t.Font.Weight = font.Medium
										return t.Layout(gtx)
									}),
								)
							}
							return layout.Flex{Alignment: layout.Middle}.Layout(gtx, rowParts...)
						}),
					)
				}),
			)
		})
	})
}

func (a *App) layoutAuditTableCard(gtx layout.Context, pageRows []auditEntryView, startIdx, endIdx, totalEvents, curPage, totalPages int, devByID map[string]deviceItem, selfID string) layout.Dimensions {
	slots := buildAuditPageSlots(curPage, totalPages)
	btnIdx := 0
	for i := range a.auditPageTargets {
		a.auditPageTargets[i] = -1
	}

	return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(12), Left: unit.Dp(20), Right: unit.Dp(20)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// Table Column Headers
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Inset{Top: unit.Dp(2), Bottom: unit.Dp(10), Left: unit.Dp(4), Right: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						hdr := func(txt string) layout.Widget {
							return func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, txt)
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12.5)
								l.Font.Weight = font.Medium
								return l.Layout(gtx)
							}
						}
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(21, hdr("Time")),
							layout.Flexed(18, hdr("Controller")),
							layout.Flexed(18, hdr("Action")),
							layout.Flexed(18, hdr("Target Device")),
							layout.Flexed(22, hdr("Details")),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								w := gtx.Dp(96)
								gtx.Constraints.Min.X = w
								gtx.Constraints.Max.X = w
								return hdr("Result")(gtx)
							}),
						)
					})
				}),
				// Header Divider
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					w := gtx.Constraints.Max.X
					h := gtx.Dp(1)
					paint.FillShape(gtx.Ops, a.pal.Border, clip.Rect{Max: image.Pt(w, h)}.Op())
					return layout.Dimensions{Size: image.Pt(w, h)}
				}),
				// Table Body
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					if len(pageRows) == 0 {
						return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							msg := "No audit events recorded yet."
							if strings.TrimSpace(a.auditSearchEd.Text()) != "" || a.auditEventFilter != 0 || a.auditDevFilter != 0 {
								msg = "No audit events match the active filters."
							}
							l := material.Body2(a.th, msg)
							l.Color = a.pal.Muted
							l.TextSize = unit.Sp(13)
							return l.Layout(gtx)
						})
					}
					return material.List(a.th, &a.auditTableList).Layout(gtx, len(pageRows), func(gtx layout.Context, idx int) layout.Dimensions {
						return a.layoutAuditRow(gtx, pageRows[idx], idx < len(pageRows)-1, devByID, selfID)
					})
				}),
				// Pagination Footer
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Inset{Top: unit.Dp(10), Left: unit.Dp(4), Right: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						showingTxt := "Showing 0 of 0 events"
						if totalEvents > 0 {
							showingTxt = fmt.Sprintf("Showing %d–%d of %d events", startIdx+1, endIdx, totalEvents)
						}
						var pageWidgets []layout.FlexChild
						pageWidgets = append(pageWidgets, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return a.auditNavIconPageBtn(gtx, &a.auditPrevBtn, "chevron_left", curPage > 0)
						}))
						for _, slot := range slots {
							if slot < 0 {
								pageWidgets = append(pageWidgets,
									layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return layout.Inset{Left: unit.Dp(2), Right: unit.Dp(2)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
											l := material.Caption(a.th, "...")
											l.Color = a.pal.Muted
											l.TextSize = unit.Sp(12)
											return l.Layout(gtx)
										})
									}),
								)
								continue
							}
							if btnIdx >= len(a.auditPageBtns) {
								continue
							}
							bIdx := btnIdx
							btnIdx++
							pNum := slot
							a.auditPageTargets[bIdx] = pNum
							pageWidgets = append(pageWidgets,
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return a.auditNumPageBtn(gtx, &a.auditPageBtns[bIdx], strconv.Itoa(pNum+1), pNum == curPage)
								}),
							)
						}
						pageWidgets = append(pageWidgets,
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return a.auditNavIconPageBtn(gtx, &a.auditNextBtn, "chevron_right", curPage+1 < totalPages)
							}),
						)

						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Caption(a.th, showingTxt)
								l.Color = a.pal.Muted
								l.TextSize = unit.Sp(12)
								return l.Layout(gtx)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx, pageWidgets...)
							}),
						)
					})
				}),
			)
		})
	})
}

func (a *App) auditNavIconPageBtn(gtx layout.Context, btn *widget.Clickable, iconKind string, enabled bool) layout.Dimensions {
	bg := a.pal.Surface2
	if btn.Hovered() && enabled {
		bg = a.pal.PrimaryBg
	}
	fg := a.pal.Text
	if !enabled {
		fg = a.pal.Muted
	}
	return pillButton(gtx, bg, a.pal.Border, unit.Dp(7), btn, func(gtx layout.Context) layout.Dimensions {
		sz := gtx.Dp(28)
		gtx.Constraints.Min = image.Pt(sz, sz)
		return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return drawNavIcon(gtx, iconKind, fg, unit.Dp(12))
		})
	})
}

func (a *App) auditNumPageBtn(gtx layout.Context, btn *widget.Clickable, label string, active bool) layout.Dimensions {
	bg := a.pal.Surface2
	br := a.pal.Border
	fg := a.pal.Text
	if active {
		bg = color.NRGBA{R: 0x10, G: 0xD0, B: 0x8F, A: 0xFF}
		br = color.NRGBA{R: 0x34, G: 0xD3, B: 0x99, A: 0xFF}
		fg = color.NRGBA{R: 0x06, G: 0x20, B: 0x16, A: 0xFF}
	} else if btn.Hovered() {
		bg = a.pal.PrimaryBg
	}
	return pillButton(gtx, bg, br, unit.Dp(7), btn, func(gtx layout.Context) layout.Dimensions {
		sz := gtx.Dp(28)
		gtx.Constraints.Min = image.Pt(sz, sz)
		return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				l := material.Caption(a.th, label)
				l.Color = fg
				l.TextSize = unit.Sp(12)
				if active {
					l.Font.Weight = font.Bold
				}
				return l.Layout(gtx)
			})
		})
	})
}

func (a *App) layoutAuditRow(gtx layout.Context, row auditEntryView, divider bool, devByID map[string]deviceItem, selfID string) layout.Dimensions {
	meta := auditRowMeta(row, devByID, selfID)
	if !a.pal.Dark {
		if meta.ActionIcon == "upload" || meta.ActionIcon == "download" || meta.ActionIcon == "terminal" {
			meta.ActionIconCol = a.pal.Text
		}
		if meta.ControllerIcon == "phone" || meta.ControllerIcon == "server" || meta.ControllerIcon == "users" {
			meta.ControllerIconCol = a.pal.Muted
		}
		if meta.TargetIcon == "phone" || meta.TargetIcon == "server" || meta.TargetIcon == "users" {
			meta.TargetIconCol = a.pal.Muted
		}
	}
	divCol := color.NRGBA{R: 0x26, G: 0x33, B: 0x3D, A: 0xB5}
	if !a.pal.Dark {
		divCol = a.pal.Border
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			return layout.Inset{Top: unit.Dp(12), Bottom: unit.Dp(12), Left: unit.Dp(4), Right: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
					// 1. Time
					layout.Flexed(21, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return drawNavIcon(gtx, meta.TimeIcon, meta.TimeIconCol, unit.Dp(18))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, meta.TimeText)
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12.5)
								l.MaxLines = 1
								return l.Layout(gtx)
							}),
						)
					}),
					// 2. Controller
					layout.Flexed(18, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								if meta.ControllerIsSelf {
									sz := gtx.Dp(12)
									rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(sz, sz)}, sz/2)
									paint.FillShape(gtx.Ops, a.pal.PrimaryDark, rr.Op(gtx.Ops))
									return layout.Dimensions{Size: image.Pt(sz, sz)}
								}
								return drawNavIcon(gtx, meta.ControllerIcon, meta.ControllerIconCol, unit.Dp(15))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(9)}.Layout),
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, meta.ControllerName)
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12.5)
								l.MaxLines = 1
								return l.Layout(gtx)
							}),
						)
					}),
					// 3. Action
					layout.Flexed(18, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return drawNavIcon(gtx, meta.ActionIcon, meta.ActionIconCol, unit.Dp(15))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(9)}.Layout),
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, meta.ActionLabel)
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12.5)
								l.MaxLines = 1
								return l.Layout(gtx)
							}),
						)
					}),
					// 4. Target Device
					layout.Flexed(18, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return drawNavIcon(gtx, meta.TargetIcon, meta.TargetIconCol, unit.Dp(15))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(9)}.Layout),
							layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, meta.TargetName)
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12.5)
								l.MaxLines = 1
								return l.Layout(gtx)
							}),
						)
					}),
					// 5. Details
					layout.Flexed(22, func(gtx layout.Context) layout.Dimensions {
						return layout.Inset{Right: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							l := material.Body2(a.th, meta.Details)
							l.Color = a.pal.Text
							l.TextSize = unit.Sp(12.5)
							l.MaxLines = 1
							return l.Layout(gtx)
						})
					}),
					// 6. Result Pill
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						w := gtx.Dp(96)
						gtx.Constraints.Min.X = w
						gtx.Constraints.Max.X = w
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return a.auditResultPill(gtx, meta.Success)
							}),
						)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			if !divider {
				return layout.Dimensions{}
			}
			w := gtx.Constraints.Max.X
			h := gtx.Dp(1)
			paint.FillShape(gtx.Ops, divCol, clip.Rect{Max: image.Pt(w, h)}.Op())
			return layout.Dimensions{Size: image.Pt(w, h)}
		}),
	)
}

func (a *App) auditResultPill(gtx layout.Context, success bool) layout.Dimensions {
	if success {
		bg := color.NRGBA{R: 0x10, G: 0x4B, B: 0x36, A: 0xEB}
		br := color.NRGBA{R: 0x1F, G: 0x7A, B: 0x57, A: 0xFF}
		dot := color.NRGBA{R: 0x22, G: 0xC5, B: 0x5E, A: 0xFF}
		fg := color.NRGBA{R: 0xA7, G: 0xF3, B: 0xD0, A: 0xFF}
		if !a.pal.Dark {
			bg = a.pal.PrimaryBg
			br = a.pal.PrimaryBorder
			dot = a.pal.Primary
			fg = a.pal.PrimaryDark
		}
		return fillBox(gtx, bg, br, unit.Dp(99), func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(7), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return drawNavIcon(gtx, "check_circle_filled", dot, unit.Dp(13))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						l := material.Caption(a.th, "Success")
						l.Color = fg
						l.TextSize = unit.Sp(11.5)
						l.Font.Weight = font.Medium
						return l.Layout(gtx)
					}),
				)
			})
		})
	}
	bg := color.NRGBA{R: 0x45, G: 0x16, B: 0x1E, A: 0xEB}
	br := color.NRGBA{R: 0x88, G: 0x28, B: 0x36, A: 0xFF}
	dot := color.NRGBA{R: 0xEF, G: 0x44, B: 0x44, A: 0xFF}
	fg := color.NRGBA{R: 0xFE, G: 0xCA, B: 0xCA, A: 0xFF}
	if !a.pal.Dark {
		bg = a.pal.DangerBg
		br = a.pal.Danger
		dot = a.pal.Danger
		fg = a.pal.Danger
	}
	return fillBox(gtx, bg, br, unit.Dp(99), func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(7), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return drawNavIcon(gtx, "alert_circle", dot, unit.Dp(13))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					l := material.Caption(a.th, "Failed")
					l.Color = fg
					l.TextSize = unit.Sp(11.5)
					l.Font.Weight = font.Medium
					return l.Layout(gtx)
				}),
			)
		})
	})
}

type auditRowPresentation struct {
	TimeIcon          string
	TimeIconCol       color.NRGBA
	TimeText          string
	ControllerIsSelf  bool
	ControllerIcon    string
	ControllerIconCol color.NRGBA
	ControllerName    string
	ActionIcon        string
	ActionIconCol     color.NRGBA
	ActionLabel       string
	TargetIcon        string
	TargetIconCol     color.NRGBA
	TargetName        string
	Details           string
	Success           bool
}

type auditKPIs struct {
	TotalEvents     int
	TotalTrend      string
	TotalTrendUp    bool
	OnlineDevices   int
	TotalDevices    int
	SuccessPct      int
	SuccessTrend    string
	SuccessTrendUp  bool
	FailedPct       int
	FailedTrend     string
	FailedTrendGood bool
}

func isAuditSuccess(result string) bool {
	r := strings.ToLower(strings.TrimSpace(result))
	return r == "ok" || r == "success" || r == "session_start" || r == "session_end"
}

func parseAuditTime(ts string) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t
	}
	return time.Time{}
}

func sortAuditViewsDesc(rows []auditEntryView) {
	sort.SliceStable(rows, func(i, j int) bool {
		ti, tj := rows[i].ParsedTime, rows[j].ParsedTime
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return rows[i].Entry.Time > rows[j].Entry.Time
	})
}

func formatAuditTimestamp(t time.Time, raw string) string {
	if !t.IsZero() {
		return t.Local().Format("Jan 02, 15:04:05")
	}
	if len(raw) > 19 {
		return raw[:19]
	}
	return raw
}

func auditDeviceIconFor(name, platform string) (string, color.NRGBA) {
	p := strings.ToLower(platform)
	n := strings.ToLower(name)
	switch {
	case p == "all" || strings.Contains(n, "all devices"):
		return "users", color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF}
	case strings.Contains(p, "android") || strings.Contains(n, "phone"):
		return "phone", color.NRGBA{R: 0xCB, G: 0xD5, B: 0xE1, A: 0xFF}
	case strings.Contains(n, "server") || strings.Contains(p, "linux"):
		return "server", color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF}
	default:
		return "monitor", color.NRGBA{R: 0x60, G: 0xA5, B: 0xFA, A: 0xFF}
	}
}

func auditRowMeta(row auditEntryView, devByID map[string]deviceItem, selfID string) auditRowPresentation {
	e := row.Entry
	ok := isAuditSuccess(e.Result)
	capLower := strings.ToLower(e.Capability)

	// Action label & icon
	actionIcon := "terminal"
	actionIconCol := color.NRGBA{R: 0xCB, G: 0xD5, B: 0xE1, A: 0xFF}
	actionLabel := e.Capability
	details := e.Target
	timeIcon := "clock_filled"
	timeIconCol := color.NRGBA{R: 0x14, G: 0xB8, B: 0xA6, A: 0xFF}

	switch {
	case capLower == core.CapFilesList:
		actionIcon = "files_filled"
		actionIconCol = color.NRGBA{R: 0x14, G: 0xB8, B: 0xA6, A: 0xFF}
		actionLabel = "Browse Files"
		if strings.TrimSpace(e.Target) == "" {
			details = "Accessed shared folders"
		} else {
			details = "Accessed /" + strings.TrimPrefix(e.Target, "/")
		}
	case capLower == core.CapFilesWrite || capLower == core.CapFilesOverwrite:
		actionIcon = "upload"
		actionIconCol = color.NRGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF}
		actionLabel = "Upload File"
		if capLower == core.CapFilesOverwrite {
			actionLabel = "Replace File"
		}
		timeIcon = "files_filled"
		timeIconCol = color.NRGBA{R: 0x25, G: 0x63, B: 0xEB, A: 0xFF}
		base := filepath.Base(e.Target)
		if base == "." || base == "/" || base == "" {
			details = "Uploaded file"
		} else {
			details = "Uploaded " + base
		}
	case capLower == core.CapFilesRead:
		actionIcon = "download"
		actionIconCol = color.NRGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF}
		actionLabel = "Download File"
		base := filepath.Base(e.Target)
		if base == "." || base == "/" || base == "" {
			details = "Downloaded file"
		} else {
			details = "Downloaded " + base
		}
	case capLower == core.CapActionsRun:
		actionIcon = "terminal"
		actionIconCol = color.NRGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF}
		actionLabel = "Run Command"
		timeIcon = "terminal_box"
		timeIconCol = color.NRGBA{R: 0x25, G: 0x63, B: 0xEB, A: 0xFF}
		if details == "" {
			details = "Ran saved command"
		}
	case capLower == core.CapShell:
		actionIcon = "terminal"
		actionIconCol = color.NRGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF}
		actionLabel = "Run Command"
		timeIcon = "terminal_box"
		timeIconCol = color.NRGBA{R: 0x25, G: 0x63, B: 0xEB, A: 0xFF}
		switch strings.ToLower(e.Result) {
		case "session_start":
			details = "Started shell session"
		case "session_end":
			details = "Ended shell session"
		default:
			details = "Shell access"
		}
	case capLower == core.CapAuditRead:
		actionIcon = "lock"
		actionIconCol = color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 0xFF}
		actionLabel = "Read Audit Log"
		details = "Verified audit log"
	case strings.Contains(capLower, "perm") || strings.Contains(capLower, "grant"):
		actionIcon = "lock"
		actionIconCol = color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 0xFF}
		actionLabel = "Change Permissions"
		if details == "" {
			details = "Updated permissions"
		}
	case strings.Contains(capLower, "destroy") || strings.Contains(capLower, "lock"):
		actionIcon = "shield"
		actionIconCol = color.NRGBA{R: 0x34, G: 0xD3, B: 0x99, A: 0xFF}
		actionLabel = "Lock Group"
		if details == "" {
			details = "Group locked"
		}
	}

	if !ok {
		timeIcon = "alert_circle"
		timeIconCol = color.NRGBA{R: 0xEF, G: 0x44, B: 0x44, A: 0xFF}
		if strings.HasPrefix(strings.ToLower(e.Result), "denied") && details != "" {
			details = details + " (denied)"
		}
	}

	// Controller display name + icon
	ctrlID := e.ControllerID
	isSelf := ctrlID == "" || (selfID != "" && ctrlID == selfID)
	ctrlName := "Unknown Device"
	ctrlPlat := ""
	if isSelf {
		if d, ok := devByID[selfID]; ok && d.Name != "" {
			ctrlName = d.Name + " (You)"
			ctrlPlat = d.Platform
		} else {
			ctrlName = "You"
		}
	} else if d, ok := devByID[ctrlID]; ok {
		ctrlName = d.Name
		ctrlPlat = d.Platform
	} else if len(ctrlID) > 10 {
		ctrlName = ctrlID[:10] + "..."
	} else if ctrlID != "" {
		ctrlName = ctrlID
	}
	ctrlIcon, ctrlIconCol := auditDeviceIconFor(ctrlName, ctrlPlat)

	// Target device display name + icon
	tgtName := row.TargetDeviceName
	tgtPlat := row.TargetPlatform
	if tgtName == "" && row.TargetDeviceID != "" {
		if d, ok := devByID[row.TargetDeviceID]; ok {
			tgtName = d.Name
			tgtPlat = d.Platform
		} else if len(row.TargetDeviceID) > 10 {
			tgtName = row.TargetDeviceID[:10] + "..."
		} else {
			tgtName = row.TargetDeviceID
		}
	}
	if tgtName == "" {
		if d, ok := devByID[selfID]; ok {
			tgtName = d.Name
			tgtPlat = d.Platform
		} else {
			tgtName = "Local Device"
		}
	}
	tgtIcon, tgtIconCol := auditDeviceIconFor(tgtName, tgtPlat)

	return auditRowPresentation{
		TimeIcon:          timeIcon,
		TimeIconCol:       timeIconCol,
		TimeText:          formatAuditTimestamp(row.ParsedTime, e.Time),
		ControllerIsSelf:  isSelf,
		ControllerIcon:    ctrlIcon,
		ControllerIconCol: ctrlIconCol,
		ControllerName:    ctrlName,
		ActionIcon:        actionIcon,
		ActionIconCol:     actionIconCol,
		ActionLabel:       actionLabel,
		TargetIcon:        tgtIcon,
		TargetIconCol:     tgtIconCol,
		TargetName:        tgtName,
		Details:           details,
		Success:           ok,
	}
}

func auditWindowDuration(rangeFilter int) time.Duration {
	switch rangeFilter {
	case 1:
		return 24 * time.Hour
	case 2:
		return 7 * 24 * time.Hour
	case 0:
		return 30 * 24 * time.Hour
	default:
		return 0
	}
}

func matchAuditNonTimeFilters(row auditEntryView, evFilter, devFilter int, searchQuery string, devs []deviceItem, devByID map[string]deviceItem, selfID string) bool {
	capLower := strings.ToLower(row.Entry.Capability)
	ok := isAuditSuccess(row.Entry.Result)

	switch evFilter {
	case 1:
		if capLower != core.CapFilesList {
			return false
		}
	case 2:
		if capLower != core.CapFilesWrite && capLower != core.CapFilesOverwrite {
			return false
		}
	case 3:
		if capLower != core.CapFilesRead {
			return false
		}
	case 4:
		if capLower != core.CapActionsRun && capLower != core.CapShell {
			return false
		}
	case 5:
		if capLower != core.CapAuditRead && !strings.Contains(capLower, "perm") && !strings.Contains(capLower, "grant") {
			return false
		}
	case 6:
		if !strings.Contains(capLower, "destroy") && !strings.Contains(capLower, "lock") {
			return false
		}
	case 7:
		if ok {
			return false
		}
	}

	if devFilter > 0 && devFilter <= len(devs) {
		wantID := devs[devFilter-1].ID
		ctrlID := row.Entry.ControllerID
		if ctrlID == "" {
			ctrlID = selfID
		}
		if row.TargetDeviceID != wantID && ctrlID != wantID {
			return false
		}
	}

	if searchQuery != "" {
		meta := auditRowMeta(row, devByID, selfID)
		resLabel := "success"
		if !meta.Success {
			resLabel = "failed"
		}
		haystack := strings.ToLower(strings.Join([]string{
			meta.TimeText,
			meta.ControllerName,
			meta.ActionLabel,
			meta.TargetName,
			meta.Details,
			row.Entry.Capability,
			row.Entry.Target,
			row.Entry.Result,
			resLabel,
		}, " "))
		if !strings.Contains(haystack, searchQuery) {
			return false
		}
	}

	return true
}

func filterAuditRows(rows []auditEntryView, evFilter, devFilter, rangeFilter int, searchQuery string, devs []deviceItem, devByID map[string]deviceItem, selfID string) []auditEntryView {
	win := auditWindowDuration(rangeFilter)
	now := time.Now()
	var out []auditEntryView
	for _, r := range rows {
		if win > 0 && !r.ParsedTime.IsZero() && now.Sub(r.ParsedTime) > win {
			continue
		}
		if !matchAuditNonTimeFilters(r, evFilter, devFilter, searchQuery, devs, devByID, selfID) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func computeAuditMetrics(allRows []auditEntryView, evFilter, devFilter, rangeFilter int, searchQuery string, devs []deviceItem, devByID map[string]deviceItem, selfID string, filtered []auditEntryView) auditKPIs {
	online := 0
	for _, d := range devs {
		if d.Online {
			online++
		}
	}
	total := len(filtered)
	succ := 0
	for _, r := range filtered {
		if isAuditSuccess(r.Entry.Result) {
			succ++
		}
	}
	succPct, failPct := 0, 0
	if total > 0 {
		succPct = int(math.Round(float64(succ) * 100.0 / float64(total)))
		failPct = 100 - succPct
	}

	// Compare with previous period of equal length if a bounded time range is active.
	totalTrend, totalUp := "↑ 0%", true
	succTrend, succUp := "↑ 0%", true
	failTrend, failGood := "↓ 0%", true

	win := auditWindowDuration(rangeFilter)
	if win > 0 {
		now := time.Now()
		prevStart := now.Add(-2 * win)
		prevEnd := now.Add(-win)
		prevTotal, prevSucc := 0, 0
		for _, r := range allRows {
			if r.ParsedTime.IsZero() || r.ParsedTime.Before(prevStart) || !r.ParsedTime.Before(prevEnd) {
				continue
			}
			if !matchAuditNonTimeFilters(r, evFilter, devFilter, searchQuery, devs, devByID, selfID) {
				continue
			}
			prevTotal++
			if isAuditSuccess(r.Entry.Result) {
				prevSucc++
			}
		}
		if prevTotal > 0 {
			delta := int(math.Round(float64(total-prevTotal) * 100.0 / float64(prevTotal)))
			if delta >= 0 {
				totalTrend = fmt.Sprintf("↑ %d%%", delta)
				totalUp = true
			} else {
				totalTrend = fmt.Sprintf("↓ %d%%", -delta)
				totalUp = false
			}
			prevSuccPct := int(math.Round(float64(prevSucc) * 100.0 / float64(prevTotal)))
			prevFailPct := 100 - prevSuccPct
			sd := succPct - prevSuccPct
			if sd >= 0 {
				succTrend = fmt.Sprintf("↑ %d%%", sd)
				succUp = true
			} else {
				succTrend = fmt.Sprintf("↓ %d%%", -sd)
				succUp = false
			}
			fd := failPct - prevFailPct
			if fd <= 0 {
				failTrend = fmt.Sprintf("↓ %d%%", -fd)
				failGood = false
			} else {
				failTrend = fmt.Sprintf("↑ %d%%", fd)
				failGood = false
			}
		}
	}

	return auditKPIs{
		TotalEvents:     total,
		TotalTrend:      totalTrend,
		TotalTrendUp:    totalUp,
		OnlineDevices:   online,
		TotalDevices:    len(devs),
		SuccessPct:      succPct,
		SuccessTrend:    succTrend,
		SuccessTrendUp:  succUp,
		FailedPct:       failPct,
		FailedTrend:     failTrend,
		FailedTrendGood: failGood,
	}
}

// buildAuditPageSlots returns 0-based page indices and -1 for ellipsis markers.
func buildAuditPageSlots(curPage, totalPages int) []int {
	if totalPages <= 5 {
		out := make([]int, totalPages)
		for i := 0; i < totalPages; i++ {
			out[i] = i
		}
		return out
	}
	if curPage <= 2 {
		return []int{0, 1, 2, -1, totalPages - 1}
	}
	if curPage >= totalPages-3 {
		return []int{0, -1, totalPages - 3, totalPages - 2, totalPages - 1}
	}
	return []int{0, -1, curPage - 1, curPage, curPage + 1, -1, totalPages - 1}
}

func (a *App) layoutSettingsWorkspace(gtx layout.Context) layout.Dimensions {
	a.mu.Lock()
	m := a.manifest
	id := a.identity
	hubOK := a.hubOnline
	unlocked := a.unlockedAdmin != nil
	statusMsg := a.statusMsg
	a.mu.Unlock()

	devName, devID, groupID, role := "Local Device", "Not enrolled", "—", "Member"
	if id != nil {
		devID = id.DeviceID
	}
	if m != nil {
		groupID = m.GroupID
		for _, d := range m.Devices {
			if id != nil && d.ID == id.DeviceID {
				devName = d.Name
				role = formatRoleName(d.Role)
				break
			}
		}
	}
	hubTxt := "Hub Connected"
	hubCol := a.pal.Primary
	if !hubOK {
		hubTxt = "Hub Offline"
		hubCol = a.pal.WarnFg
	}

	subBg := color.NRGBA{R: 0x0A, G: 0x10, B: 0x14, A: 0xCC}
	if !a.pal.Dark {
		subBg = a.pal.Surface2
	}

	themeOptionCard := func(btn *widget.Clickable, iconKind string, iconCol color.NRGBA, title, desc string, selected bool) layout.Dimensions {
		return paintDeviceGlassCard(gtx, a.pal, unit.Dp(12), selected, func(gtx layout.Context) layout.Dimensions {
			return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				gtx.Constraints.Min.X = gtx.Constraints.Max.X
				return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14), Left: unit.Dp(14), Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							bg := color.NRGBA{R: iconCol.R, G: iconCol.G, B: iconCol.B, A: 30}
							br := color.NRGBA{R: iconCol.R, G: iconCol.G, B: iconCol.B, A: 75}
							return fillBox(gtx, bg, br, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
								sz := gtx.Dp(38)
								gtx.Constraints.Min = image.Pt(sz, sz)
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawNavIcon(gtx, iconKind, iconCol, unit.Dp(17))
								})
							})
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
						layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Body2(a.th, title)
									l.Color = a.pal.Text
									l.TextSize = unit.Sp(13.5)
									l.Font.Weight = font.SemiBold
									return l.Layout(gtx)
								}),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									l := material.Caption(a.th, desc)
									l.Color = a.pal.Muted
									l.TextSize = unit.Sp(11.5)
									return l.Layout(gtx)
								}),
							)
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							if !selected {
								return layout.Dimensions{}
							}
							return drawNavIcon(gtx, "check_circle_filled", a.pal.Primary, unit.Dp(18))
						}),
					)
				})
			})
		})
	}

	idFieldRow := func(label, val string, copyBtn *widget.Clickable) layout.Dimensions {
		return fillBox(gtx, subBg, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			return layout.Inset{Top: unit.Dp(10), Bottom: unit.Dp(10), Left: unit.Dp(14), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Caption(a.th, label)
								l.Color = a.pal.Muted
								l.TextSize = unit.Sp(11)
								return l.Layout(gtx)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(a.th, val)
								l.Color = a.pal.Text
								l.TextSize = unit.Sp(12.5)
								l.MaxLines = 1
								return l.Layout(gtx)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return outlineIconBtn(gtx, a.th, a.pal, copyBtn, "copy", "Copy", "")
					}),
				)
			})
		})
	}

	var topChildren []layout.FlexChild
	if statusMsg != "" {
		topChildren = append(topChildren, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return pillBadge(gtx, a.th, statusMsg, a.pal.PrimaryBg, a.pal.Primary)
			})
		}))
	}

	topChildren = append(topChildren, layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Start}.Layout(gtx,
			// Left Column: Appearance + Node Identity
			layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					// Card 1: Appearance
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
								return layout.UniformInset(unit.Dp(18)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													return fillBox(gtx, a.pal.PrimaryBg, a.pal.PrimaryBorder, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
														sz := gtx.Dp(38)
														gtx.Constraints.Min = image.Pt(sz, sz)
														return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
															ic := "moon"
															if !a.pal.Dark {
																ic = "sun"
															}
															return drawNavIcon(gtx, ic, a.pal.Primary, unit.Dp(17))
														})
													})
												}),
												layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
														layout.Rigid(func(gtx layout.Context) layout.Dimensions {
															l := material.Subtitle1(a.th, "Appearance")
															l.Color = a.pal.Text
															l.TextSize = unit.Sp(15.5)
															l.Font.Weight = font.SemiBold
															return l.Layout(gtx)
														}),
														layout.Rigid(func(gtx layout.Context) layout.Dimensions {
															l := material.Caption(a.th, "Select your preferred MyMesh surface theme")
															l.Color = a.pal.Muted
															l.TextSize = unit.Sp(12)
															return l.Layout(gtx)
														}),
													)
												}),
											)
										}),
										layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
												layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
													return themeOptionCard(&a.settingsDarkBtn, "moon", a.pal.Primary, "Emerald Dark", "Aurora glass theme", a.pal.Dark)
												}),
												layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
												layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
													return themeOptionCard(&a.settingsLightBtn, "sun", color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 0xFF}, "Crisp Light", "High-contrast daylight", !a.pal.Dark)
												}),
											)
										}),
									)
								})
							})
						})
					}),
					// Card 2: Node & Mesh Identity
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
							return layout.UniformInset(unit.Dp(18)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										gtx.Constraints.Min.X = gtx.Constraints.Max.X
										return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														return fillBox(gtx, a.pal.SecondaryBg, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
															sz := gtx.Dp(38)
															gtx.Constraints.Min = image.Pt(sz, sz)
															return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
																return drawNavIcon(gtx, "monitor", a.pal.Secondary, unit.Dp(17))
															})
														})
													}),
													layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
															layout.Rigid(func(gtx layout.Context) layout.Dimensions {
																l := material.Subtitle1(a.th, devName)
																l.Color = a.pal.Text
																l.TextSize = unit.Sp(15.5)
																l.Font.Weight = font.SemiBold
																return l.Layout(gtx)
															}),
															layout.Rigid(func(gtx layout.Context) layout.Dimensions {
																l := material.Caption(a.th, formatPlatformName(runtime.GOOS)+" · "+role)
																l.Color = a.pal.Muted
																l.TextSize = unit.Sp(12)
																return l.Layout(gtx)
															}),
														)
													}),
												)
											}),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return outlineIconBtn(gtx, a.th, a.pal, &a.settingsRefreshBtn, "refresh", "Sync Mesh", "")
											}),
										)
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return idFieldRow("Group ID", groupID, &a.copyGroupBtn)
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return idFieldRow("Local Device ID", devID, &a.settingsCopyIDBtn)
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return dotPillBadge(gtx, a.th, hubTxt, a.pal.Surface2, a.pal.Border, hubCol, a.pal.Text)
											}),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												l := material.Caption(a.th, "QUIC + Ed25519 Identity Active")
												l.Color = a.pal.Muted
												l.TextSize = unit.Sp(11.5)
												return l.Layout(gtx)
											}),
										)
									}),
								)
							})
						})
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
			// Right Column: Admin Session + Danger Zone
			layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					// Card 3: Admin Session & Security
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return paintGlassCard(gtx, a.pal, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
								return layout.UniformInset(unit.Dp(18)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									sessTitle := "Admin Session Locked"
									sessSub := "Unlock in memory to approve invites and update permissions."
									sessIc := "lock"
									sessCol := a.pal.WarnFg
									if unlocked {
										sessTitle = "Admin Session Unlocked"
										sessSub = "Active in memory — permissions & invites are enabled."
										sessIc = "lock_open"
										sessCol = a.pal.Primary
									}
									return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													bg := color.NRGBA{R: sessCol.R, G: sessCol.G, B: sessCol.B, A: 30}
													br := color.NRGBA{R: sessCol.R, G: sessCol.G, B: sessCol.B, A: 80}
													return fillBox(gtx, bg, br, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
														sz := gtx.Dp(38)
														gtx.Constraints.Min = image.Pt(sz, sz)
														return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
															return drawNavIcon(gtx, sessIc, sessCol, unit.Dp(17))
														})
													})
												}),
												layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
												layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
													return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
														layout.Rigid(func(gtx layout.Context) layout.Dimensions {
															l := material.Subtitle1(a.th, sessTitle)
															l.Color = a.pal.Text
															l.TextSize = unit.Sp(15.5)
															l.Font.Weight = font.SemiBold
															return l.Layout(gtx)
														}),
														layout.Rigid(func(gtx layout.Context) layout.Dimensions {
															l := material.Caption(a.th, sessSub)
															l.Color = a.pal.Muted
															l.TextSize = unit.Sp(12)
															return l.Layout(gtx)
														}),
													)
												}),
											)
										}),
										layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											if unlocked {
												return outlineIconBtn(gtx, a.th, a.pal, &a.lockAdminBtn, "lock", "Lock Admin Session", "")
											}
											return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
												layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
													return fillBox(gtx, subBg, a.pal.Border, unit.Dp(9), func(gtx layout.Context) layout.Dimensions {
														return layout.Inset{Top: unit.Dp(9), Bottom: unit.Dp(9), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
															e := material.Editor(a.th, &a.unlockPassEd, "Enter admin passphrase...")
															e.Color = a.pal.Text
															e.HintColor = a.pal.Muted
															e.TextSize = unit.Sp(13)
															return e.Layout(gtx)
														})
													})
												}),
												layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													return actionBtn(gtx, a.th, &a.unlockBtn, "Unlock", a.pal.PrimaryDark, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
												}),
											)
										}),
									)
								})
							})
						})
					}),
					// Card 4: Danger Zone — Emergency Destroy
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						dangerBg := color.NRGBA{R: 0x1E, G: 0x0E, B: 0x14, A: 0xE2}
						dangerBr := color.NRGBA{R: 0x7A, G: 0x24, B: 0x35, A: 0xFF}
						if !a.pal.Dark {
							dangerBg = a.pal.DangerBg
							dangerBr = a.pal.Danger
						}
						return fillBox(gtx, dangerBg, dangerBr, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
							gtx.Constraints.Min = gtx.Constraints.Max
							return layout.UniformInset(unit.Dp(18)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												bg := color.NRGBA{R: 0xF4, G: 0x3F, B: 0x5E, A: 36}
												br := color.NRGBA{R: 0xF4, G: 0x3F, B: 0x5E, A: 90}
												return fillBox(gtx, bg, br, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
													sz := gtx.Dp(38)
													gtx.Constraints.Min = image.Pt(sz, sz)
													return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
														return drawNavIcon(gtx, "alert_circle", a.pal.Danger, unit.Dp(18))
													})
												})
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														t := material.Subtitle1(a.th, "Emergency Destroy (Lock Group)")
														t.Color = a.pal.Danger
														t.TextSize = unit.Sp(15.5)
														t.Font.Weight = font.SemiBold
														return t.Layout(gtx)
													}),
													layout.Rigid(func(gtx layout.Context) layout.Dimensions {
														c := material.Caption(a.th, "Irreversible security action — requires lock passphrase")
														c.Color = a.pal.Muted
														c.TextSize = unit.Sp(12)
														return c.Layout(gtx)
													}),
												)
											}),
										)
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										l := material.Body2(a.th, "Permanently wipes local keys and manifest, records a tombstone, and refuses this group_id forever.")
										l.Color = a.pal.Text
										l.TextSize = unit.Sp(12.5)
										return l.Layout(gtx)
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return labeledInput(gtx, a.th, a.pal, "Lock Passphrase", &a.lockPassEd, "Enter lock passphrase...")
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return actionBtn(gtx, a.th, &a.destroyBtn, "Destroy Group", a.pal.Danger, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
									}),
								)
							})
						})
					}),
				)
			}),
		)
	}))

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx, topChildren...)
}

func (a *App) getOrDialPeer(ctx context.Context) (core.Conn, string, error) {
	a.mu.Lock()
	if a.selectedDev >= len(a.devices) {
		a.mu.Unlock()
		return nil, "", fmt.Errorf("no peer selected")
	}
	target := a.devices[a.selectedDev]
	a.mu.Unlock()
	conn, err := a.getOrDialDevice(ctx, target, "")
	if err != nil {
		return nil, "", err
	}
	return conn, target.ID, nil
}

func (a *App) getOrDialDevice(ctx context.Context, target deviceItem, addrHint string) (core.Conn, error) {
	a.mu.Lock()
	id := a.identity
	m := a.manifest
	hub := a.hubAddr
	cached := a.peerConns[target.ID]
	a.mu.Unlock()

	if cached != nil {
		return cached.conn, nil
	}

	addr := addrHint
	if addr == "" && hub != "" {
		seen, err := core.NewHubClient(hub, m.HubPin).GetDevicesSeen(m.GroupID, id)
		if err != nil {
			return nil, err
		}
		for _, s := range seen {
			if s.DeviceID == target.ID {
				addr = s.AddrHint
				break
			}
		}
	}
	if addr == "" {
		addr = target.AddrHint
	}
	if addr == "" {
		return nil, fmt.Errorf("peer %s is offline", target.Name)
	}
	tlsConf, err := core.MutualTLSConfig(id, core.PeerSetFromManifest(m))
	if err != nil {
		return nil, err
	}
	tr, err := core.NewQUICTransport(tlsConf)
	if err != nil {
		return nil, err
	}
	conn, err := tr.Dial(ctx, addr)
	if err != nil {
		_ = tr.Close()
		return nil, err
	}
	a.mu.Lock()
	a.peerConns[target.ID] = &cachedConn{tr: tr, conn: conn}
	a.mu.Unlock()
	return conn, nil
}

func (a *App) dropCachedPeer(peerID string) {
	a.mu.Lock()
	if cc, ok := a.peerConns[peerID]; ok {
		_ = cc.conn.Close()
		_ = cc.tr.Close()
		delete(a.peerConns, peerID)
	}
	a.mu.Unlock()
}

func (a *App) requireAdminKey() (ed25519.PrivateKey, error) {
	a.mu.Lock()
	k := a.unlockedAdmin
	a.mu.Unlock()
	if k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("unlock Admin Session first in Join & Permissions")
}

func (a *App) doUnlockAdmin() {
	priv, _, err := core.LoadEncryptedAdminKey(filepath.Join(a.dataDir, "admin.key"), a.unlockPassEd.Text())
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	a.mu.Lock()
	a.unlockedAdmin = priv
	a.mu.Unlock()
	a.unlockPassEd.SetText("")
	a.setBusy(false, "Admin session unlocked!")
}

func (a *App) doCreateGroup() {
	hub := strings.TrimSpace(a.cgHub.Text())
	pin := strings.TrimSpace(a.cgPin.Text())
	name := strings.TrimSpace(a.cgName.Text())
	pass := a.cgPass.Text()
	lockPass := a.cgLock.Text()

	id, err := core.GenerateIdentity(core.AlgEd25519)
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	if err := core.SaveIdentityKey(filepath.Join(a.dataDir, "identity.key"), id); err != nil {
		a.setBusy(false, err.Error())
		return
	}
	admPub, admPriv, _ := ed25519.GenerateKey(rand.Reader)
	if err := core.SaveEncryptedAdminKey(filepath.Join(a.dataDir, "admin.key"), admPriv, pass); err != nil {
		a.setBusy(false, err.Error())
		return
	}
	words, _, recPub, err := core.GenerateEmergencyKey()
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	_, lockPub, err := core.DeriveLockKey(lockPass, salt, core.DefaultArgon2Passes, core.DefaultArgon2MemoryKiB, core.DefaultArgon2Lanes)
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	gidBytes := make([]byte, 16)
	_, _ = rand.Read(gidBytes)
	groupID := hex.EncodeToString(gidBytes)
	m := core.Manifest{
		V: 1, GroupID: groupID, Version: 1, CreatedAt: time.Now().UTC().Format(time.RFC3339),
		State: core.ManifestStateActive, Kind: core.ManifestKindNormal, HubPin: pin,
		Devices: []core.ManifestDevice{{
			ID: id.DeviceID, Name: name, IdentityPub: hex.EncodeToString(id.PubBytes),
			IdentityAlg: id.Alg, AdminPub: hex.EncodeToString(admPub), AdminAlg: core.AlgEd25519,
			Role: "admin", Platform: runtime.GOOS,
		}},
		Permissions: []core.PermissionRule{}, RecoveryPub: hex.EncodeToString(recPub),
		Lock: core.LockConfig{
			Pub: hex.EncodeToString(lockPub), SaltHex: hex.EncodeToString(salt),
			MemoryKiB: core.DefaultArgon2MemoryKiB, Passes: core.DefaultArgon2Passes, Lanes: core.DefaultArgon2Lanes,
		},
	}
	payload, _ := json.Marshal(m)
	sig, _ := core.SignManifestPayload(payload, id.DeviceID, core.AlgEd25519, admPriv)
	sm := &core.SignedManifest{Payload: payload, Signatures: []core.ManifestSignature{sig}}

	if err := core.NewHubClient(hub, pin).CreateGroup(sm); err != nil {
		a.setBusy(false, err.Error())
		return
	}
	if _, _, err := core.NewManifestStore(filepath.Join(a.dataDir, "manifest.json")).AcceptChain([]*core.SignedManifest{sm}); err != nil {
		a.setBusy(false, err.Error())
		return
	}
	a.mu.Lock()
	a.unlockedAdmin = admPriv
	a.mu.Unlock()
	a.hubAddr = hub
	a.loadHubConfig()
	if a.onEnrolled != nil {
		a.onEnrolled()
	} else {
		core.StartAgentBackground(a.dataDir, a.hubAddr)
	}
	a.wordsOnce = words
	a.setBusy(false, "Group created!")
}

func (a *App) doJoinGroup() {
	hub := strings.TrimSpace(a.jgHub.Text())
	pin := strings.TrimSpace(a.jgPin.Text())
	gid := strings.TrimSpace(a.jgGroup.Text())
	tok := strings.TrimSpace(a.jgTok.Text())
	name := strings.TrimSpace(a.jgName.Text())

	id, err := core.LoadIdentityKey(filepath.Join(a.dataDir, "identity.key"))
	if os.IsNotExist(err) {
		id, err = core.GenerateIdentity(core.AlgEd25519)
		if err == nil {
			err = core.SaveIdentityKey(filepath.Join(a.dataDir, "identity.key"), id)
		}
	}
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	hc := core.NewHubClient(hub, pin)
	_, code, err := hc.SubmitJoinRequest(gid, tok, id, name, runtime.GOOS)
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	a.hubAddr = hub
	a.loadHubConfig()
	a.setBusy(true, "Compare 6-digit code with Admin: "+code+" (waiting for approval...)")

	store := core.NewManifestStore(filepath.Join(a.dataDir, "manifest.json"))
	for range 120 {
		if chain, err := hc.GetManifests(gid, 1, id.DeviceID, id.Alg, id.Signer); err == nil && len(chain) > 0 {
			if _, _, err := store.AcceptChain(chain); err == nil {
				if a.onEnrolled != nil {
					a.onEnrolled()
				} else {
					core.StartAgentBackground(a.dataDir, a.hubAddr)
				}
				a.refreshState()
				a.setBusy(false, "Joined group!")
				return
			}
		}
		time.Sleep(2 * time.Second)
	}
	a.setBusy(false, "Timed out waiting for approval.")
}

func (a *App) doCreateInvite() {
	admPriv, err := a.requireAdminKey()
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	tok, err := core.NewHubClient(a.hubAddr, a.manifest.HubPin).CreateInvite(a.manifest.GroupID, a.identity.DeviceID, core.AlgEd25519, admPriv)
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	a.mu.Lock()
	a.invOut = fmt.Sprintf("Hub: %s\nHub PIN: %s\nGroup ID: %s\nToken: %s", a.hubAddr, a.manifest.HubPin, a.manifest.GroupID, tok)
	a.mu.Unlock()
	a.setBusy(false, "Invite generated (valid 10 min).")
}

func (a *App) doLoadRequests() {
	admPriv, err := a.requireAdminKey()
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	reqs, err := core.NewHubClient(a.hubAddr, a.manifest.HubPin).ListJoinRequests(a.manifest.GroupID, a.identity.DeviceID, core.AlgEd25519, admPriv)
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	rows := make([]joinReqRow, len(reqs))
	for i, r := range reqs {
		rows[i] = joinReqRow{Info: r}
	}
	a.mu.Lock()
	a.joinReqs = rows
	a.mu.Unlock()
	a.setBusy(false, fmt.Sprintf("Loaded %d join request(s).", len(rows)))
}

func (a *App) doApprove(reqID string) {
	admPriv, err := a.requireAdminKey()
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	hc := core.NewHubClient(a.hubAddr, a.manifest.HubPin)
	if err := hc.ApproveJoinRequest(a.manifest.GroupID, reqID, a.identity.DeviceID, core.AlgEd25519, admPriv); err != nil {
		a.setBusy(false, err.Error())
		return
	}
	var target *core.JoinRequestInfo
	a.mu.Lock()
	for i := range a.joinReqs {
		if a.joinReqs[i].Info.ID == reqID {
			target = &a.joinReqs[i].Info
			break
		}
	}
	a.mu.Unlock()
	if target == nil {
		a.setBusy(false, "")
		return
	}
	pubBytes, _ := hex.DecodeString(target.NewIdentityPub)
	newDev := core.ManifestDevice{
		ID: core.ComputeDeviceID(target.Alg, pubBytes), Name: target.Name,
		IdentityPub: target.NewIdentityPub, IdentityAlg: target.Alg, Role: "member", Platform: target.Platform,
	}
	prevSum := sha256.Sum256(a.signedM.Payload)
	nextM := *a.manifest
	nextM.Version = a.manifest.Version + 1
	nextM.PrevHash = hex.EncodeToString(prevSum[:])
	nextM.Devices = append(append([]core.ManifestDevice{}, a.manifest.Devices...), newDev)
	pNext, _ := json.Marshal(nextM)
	sigNext, _ := core.SignManifestPayload(pNext, a.identity.DeviceID, core.AlgEd25519, admPriv)
	smNext := &core.SignedManifest{Payload: pNext, Signatures: []core.ManifestSignature{sigNext}}
	if err := hc.PutManifest(a.manifest.GroupID, smNext, a.identity.DeviceID, core.AlgEd25519, admPriv); err != nil {
		a.setBusy(false, err.Error())
		return
	}
	_, _, _ = core.NewManifestStore(filepath.Join(a.dataDir, "manifest.json")).AcceptChain([]*core.SignedManifest{smNext})
	a.refreshState()
	a.doLoadRequests()
	a.setBusy(false, "Approved "+newDev.Name+"!")
}

func (a *App) doGrant() {
	if a.gSrcIdx >= len(a.devices) || a.gTgtIdx >= len(a.devices) {
		a.setBusy(false, "")
		return
	}
	admPriv, err := a.requireAdminKey()
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	var caps []string
	for _, c := range a.capOpts {
		if c.Bool.Value {
			caps = append(caps, c.Cap)
		}
	}
	var roots []string
	for _, r := range a.rootOpts {
		if r.Bool.Value {
			roots = append(roots, r.Alias)
		}
	}
	prevSum := sha256.Sum256(a.signedM.Payload)
	nextM := *a.manifest
	nextM.Version = a.manifest.Version + 1
	nextM.PrevHash = hex.EncodeToString(prevSum[:])
	srcID := a.devices[a.gSrcIdx].ID
	tgtID := a.devices[a.gTgtIdx].ID
	rule := core.PermissionRule{
		Target: tgtID, Source: srcID,
		Capabilities: caps, RootAliases: roots,
	}
	filtered := make([]core.PermissionRule, 0, len(a.manifest.Permissions)+1)
	for _, r := range a.manifest.Permissions {
		if r.Source == srcID && r.Target == tgtID {
			continue
		}
		filtered = append(filtered, r)
	}
	nextM.Permissions = append(filtered, rule)
	pNext, _ := json.Marshal(nextM)
	sigNext, _ := core.SignManifestPayload(pNext, a.identity.DeviceID, core.AlgEd25519, admPriv)
	smNext := &core.SignedManifest{Payload: pNext, Signatures: []core.ManifestSignature{sigNext}}
	if err := core.NewHubClient(a.hubAddr, a.manifest.HubPin).PutManifest(a.manifest.GroupID, smNext, a.identity.DeviceID, core.AlgEd25519, admPriv); err != nil {
		a.setBusy(false, err.Error())
		return
	}
	_, _, _ = core.NewManifestStore(filepath.Join(a.dataDir, "manifest.json")).AcceptChain([]*core.SignedManifest{smNext})
	a.refreshState()
	a.setBusy(false, "Permissions saved (manifest updated)!")
}

func (a *App) doRevokeDevice() {
	if a.gTgtIdx < 0 || a.gTgtIdx >= len(a.devices) {
		a.setBusy(false, "")
		return
	}
	tgt := a.devices[a.gTgtIdx]
	if a.identity != nil && tgt.ID == a.identity.DeviceID {
		a.setBusy(false, "Cannot revoke this active admin device directly.")
		return
	}
	admPriv, err := a.requireAdminKey()
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	prevSum := sha256.Sum256(a.signedM.Payload)
	nextM := *a.manifest
	nextM.Version = a.manifest.Version + 1
	nextM.PrevHash = hex.EncodeToString(prevSum[:])
	nextDevs := make([]core.ManifestDevice, 0, len(a.manifest.Devices))
	for _, d := range a.manifest.Devices {
		if d.ID != tgt.ID {
			nextDevs = append(nextDevs, d)
		}
	}
	nextPerms := make([]core.PermissionRule, 0, len(a.manifest.Permissions))
	for _, r := range a.manifest.Permissions {
		if r.Source != tgt.ID && r.Target != tgt.ID {
			nextPerms = append(nextPerms, r)
		}
	}
	nextM.Devices = nextDevs
	nextM.Permissions = nextPerms
	pNext, _ := json.Marshal(nextM)
	sigNext, _ := core.SignManifestPayload(pNext, a.identity.DeviceID, core.AlgEd25519, admPriv)
	smNext := &core.SignedManifest{Payload: pNext, Signatures: []core.ManifestSignature{sigNext}}
	if err := core.NewHubClient(a.hubAddr, a.manifest.HubPin).PutManifest(a.manifest.GroupID, smNext, a.identity.DeviceID, core.AlgEd25519, admPriv); err != nil {
		a.setBusy(false, err.Error())
		return
	}
	_, _, _ = core.NewManifestStore(filepath.Join(a.dataDir, "manifest.json")).AcceptChain([]*core.SignedManifest{smNext})
	a.refreshState()
	a.setBusy(false, "Revoked device access for "+tgt.Name+".")
}

func (a *App) doListFiles() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, peerID, err := a.getOrDialPeer(ctx)
	if err != nil {
		a.mu.Lock()
		a.fileStatus = err.Error()
		a.mu.Unlock()
		a.setBusy(false, "")
		return
	}
	entries, _, err := core.RemoteList(ctx, conn, a.currentPath, 0, 5000)
	if err != nil {
		// Retry once with a fresh QUIC connection in case cached connection closed.
		a.dropCachedPeer(peerID)
		conn, _, err = a.getOrDialPeer(ctx)
		if err == nil {
			entries, _, err = core.RemoteList(ctx, conn, a.currentPath, 0, 5000)
		}
	}
	if err != nil {
		a.mu.Lock()
		a.fileStatus = err.Error()
		a.mu.Unlock()
		a.setBusy(false, "")
		return
	}
	rows := make([]fileRow, len(entries))
	for i, e := range entries {
		rows[i] = fileRow{Entry: e}
	}
	sortFileRows(rows, a.sortAsc)
	a.mu.Lock()
	a.fileRows = rows
	a.fileStatus = fmt.Sprintf("%d items", len(rows))
	a.mu.Unlock()
	a.setBusy(false, "")
}

func (a *App) doDownload(vpath, baseName string) {
	home, _ := os.UserHomeDir()
	dest := filepath.Join(home, "Downloads", "MyMesh", baseName)
	a.mu.Lock()
	a.fileStatus = "Downloading " + baseName + "..."
	a.transferShow = true
	a.transferKind = "download"
	a.transferTitle = "Downloading 1 file..."
	a.transferSub = baseName + "  •  Starting..."
	a.transferPct = 0.25
	a.transferDone = false
	a.mu.Unlock()
	a.win.Invalidate()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	conn, peerID, err := a.getOrDialPeer(ctx)
	if err != nil {
		a.mu.Lock()
		a.fileStatus = err.Error()
		a.transferTitle = "Download failed"
		a.transferSub = err.Error()
		a.transferPct = 0
		a.mu.Unlock()
		a.setBusy(false, "")
		return
	}
	n, _, err := core.RemoteDownload(ctx, conn, vpath, dest)
	if err != nil {
		a.dropCachedPeer(peerID)
		a.mu.Lock()
		a.fileStatus = err.Error()
		a.transferTitle = "Download failed"
		a.transferSub = err.Error()
		a.transferPct = 0
		a.mu.Unlock()
	} else {
		a.recordActivity(core.CapFilesRead, baseName, "ok")
		szTxt := formatBytesCompact(n)
		a.mu.Lock()
		a.fileStatus = fmt.Sprintf("Downloaded %s -> %s", formatBytes(n), dest)
		a.transferTitle = "Download complete"
		a.transferSub = fmt.Sprintf("%s  •  %s / %s", baseName, szTxt, szTxt)
		a.transferPct = 1.0
		a.transferDone = true
		a.mu.Unlock()
	}
	a.setBusy(false, "")
}

func (a *App) doUploadWithPicker() {
	if a.currentPath == "" {
		a.mu.Lock()
		a.fileStatus = "Open a shared folder first before uploading."
		a.mu.Unlock()
		a.win.Invalidate()
		return
	}
	localPath, err := pickLocalFile()
	if err != nil || localPath == "" {
		if err != nil {
			a.mu.Lock()
			a.fileStatus = err.Error()
			a.mu.Unlock()
			a.win.Invalidate()
		}
		return
	}
	base := filepath.Base(localPath)
	var totalBytes int64
	if st, statErr := os.Stat(localPath); statErr == nil {
		totalBytes = st.Size()
	}
	remotePath := a.currentPath + "/" + base
	a.mu.Lock()
	a.fileStatus = "Uploading " + base + "..."
	a.transferShow = true
	a.transferKind = "upload"
	a.transferTitle = "Uploading 1 file..."
	a.transferSub = fmt.Sprintf("%s  •  0 KB / %s", base, formatBytesCompact(totalBytes))
	a.transferPct = 0.25
	a.transferDone = false
	a.mu.Unlock()
	a.setBusy(true, "")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	conn, peerID, err := a.getOrDialPeer(ctx)
	if err != nil {
		a.mu.Lock()
		a.fileStatus = err.Error()
		a.transferTitle = "Upload failed"
		a.transferSub = err.Error()
		a.transferPct = 0
		a.mu.Unlock()
		a.setBusy(false, "")
		return
	}
	if _, err := core.RemoteUpload(ctx, conn, localPath, remotePath, core.Phase0ChunkSize, false, 0); err != nil {
		a.dropCachedPeer(peerID)
		a.mu.Lock()
		a.fileStatus = err.Error()
		a.transferTitle = "Upload failed"
		a.transferSub = err.Error()
		a.transferPct = 0
		a.mu.Unlock()
		a.setBusy(false, "")
	} else {
		a.recordActivity(core.CapFilesWrite, base, "ok")
		szTxt := formatBytesCompact(totalBytes)
		a.mu.Lock()
		a.fileStatus = "Uploaded -> " + remotePath
		a.transferTitle = "Upload complete"
		a.transferSub = fmt.Sprintf("%s  •  %s / %s", base, szTxt, szTxt)
		a.transferPct = 1.0
		a.transferDone = true
		a.mu.Unlock()
		a.doListFiles()
	}
}

func (a *App) doRunAction() {
	start := time.Now()
	actionID := strings.TrimSpace(a.actIDEd.Text())
	a.mu.Lock()
	a.actLastID = actionID
	a.actDuration = ""
	a.actOutput = "Running on device..."
	a.mu.Unlock()
	a.win.Invalidate()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, peerID, err := a.getOrDialPeer(ctx)
	if err != nil {
		a.mu.Lock()
		a.actOutput = err.Error()
		a.actDuration = fmt.Sprintf("in %.1fs", time.Since(start).Seconds())
		a.actSuccess = false
		a.mu.Unlock()
		a.setBusy(false, "")
		return
	}
	res, err := core.RemoteRunAction(ctx, conn, actionID, nil)
	dur := fmt.Sprintf("in %.1fs", time.Since(start).Seconds())
	if err != nil {
		a.dropCachedPeer(peerID)
		a.mu.Lock()
		a.actOutput = err.Error()
		a.actDuration = dur
		a.actSuccess = false
		a.mu.Unlock()
	} else {
		a.recordActivity(core.CapActionsRun, actionID, "ok")
		a.mu.Lock()
		out := strings.TrimSpace(res.Output)
		if res.ExitCode != 0 {
			out = fmt.Sprintf("Exit code: %d\n%s", res.ExitCode, out)
		}
		a.actOutput = out
		a.actDuration = dur
		a.actSuccess = res.ExitCode == 0
		a.mu.Unlock()
	}
	a.setBusy(false, "")
}

func (a *App) doLoadAudit() {
	a.mu.Lock()
	if a.auditLoading {
		a.mu.Unlock()
		return
	}
	a.auditLoading = true
	dataDir := a.dataDir
	id := a.identity
	m := a.manifest
	hubAddr := a.hubAddr
	devs := append([]deviceItem(nil), a.devices...)
	recent := append([]core.AuditEntry(nil), a.recentAudit...)
	selDevIdx := a.selectedDev
	a.mu.Unlock()

	defer func() {
		a.mu.Lock()
		a.auditLoading = false
		a.mu.Unlock()
		if a.win != nil {
			a.win.Invalidate()
		}
	}()

	var selfID, selfName, selfPlat string
	if id != nil {
		selfID = id.DeviceID
	}
	selfPlat = runtime.GOOS
	for _, d := range devs {
		if d.ID == selfID {
			selfName = d.Name
			if d.Platform != "" {
				selfPlat = d.Platform
			}
			break
		}
	}

	var mu sync.Mutex
	var combined []auditEntryView
	seenKeys := make(map[string]struct{})
	addEntry := func(e core.AuditEntry, tgtID, tgtName, tgtPlat string) {
		key := e.Hash
		if key == "" {
			key = e.Time + "|" + e.ControllerID + "|" + e.Capability + "|" + e.Target + "|" + e.Result + "|" + tgtID
		}
		mu.Lock()
		if _, exists := seenKeys[key]; !exists {
			seenKeys[key] = struct{}{}
			combined = append(combined, auditEntryView{
				Entry:            e,
				ParsedTime:       parseAuditTime(e.Time),
				TargetDeviceID:   tgtID,
				TargetDeviceName: tgtName,
				TargetPlatform:   tgtPlat,
			})
		}
		mu.Unlock()
	}

	// 1. Read local node's tamper-evident audit.log
	if al, err := core.NewAuditLogger(filepath.Join(dataDir, "audit.log"), 0); err == nil {
		cursor := 0
		for page := 0; page < 4; page++ {
			entries, next, err := al.ReadPaged(cursor, 500)
			if err != nil || len(entries) == 0 {
				break
			}
			for _, e := range entries {
				addEntry(e, selfID, selfName, selfPlat)
			}
			if next <= cursor || len(entries) < 500 {
				break
			}
			cursor = next
		}
	}

	// 2. Fetch seen hints once and query online peers concurrently
	addrByID := make(map[string]string)
	if hubAddr != "" && m != nil && id != nil {
		if seen, err := core.NewHubClient(hubAddr, m.HubPin).GetDevicesSeen(m.GroupID, id); err == nil {
			for _, s := range seen {
				if s.AddrHint != "" {
					addrByID[s.DeviceID] = s.AddrHint
				}
			}
		}
	}

	var wg sync.WaitGroup
	for _, dev := range devs {
		if dev.ID == selfID {
			continue
		}
		hint := addrByID[dev.ID]
		if hint == "" {
			hint = dev.AddrHint
		}
		if !dev.Online && hint == "" {
			continue
		}
		d := dev
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			conn, err := a.getOrDialDevice(ctx, d, hint)
			if err != nil {
				return
			}
			cursor := 0
			for page := 0; page < 4; page++ {
				entries, next, err := core.RemoteAuditRead(ctx, conn, cursor, 500)
				if err != nil {
					if page == 0 {
						a.dropCachedPeer(d.ID)
					}
					break
				}
				if len(entries) == 0 {
					break
				}
				for _, e := range entries {
					addEntry(e, d.ID, d.Name, d.Platform)
				}
				if next <= cursor || len(entries) < 500 {
					break
				}
				cursor = next
			}
		}()
	}
	wg.Wait()

	// 3. Fallback merge any recent local UI actions if not yet reflected
	var fallbackTgt deviceItem
	if selDevIdx >= 0 && selDevIdx < len(devs) {
		fallbackTgt = devs[selDevIdx]
	}
	for _, e := range recent {
		if e.ControllerID == "" {
			e.ControllerID = selfID
		}
		addEntry(e, fallbackTgt.ID, fallbackTgt.Name, fallbackTgt.Platform)
	}

	sortAuditViewsDesc(combined)
	a.mu.Lock()
	a.auditRows = combined
	a.mu.Unlock()
}

func (a *App) doDestroy() {
	salt, _ := hex.DecodeString(a.manifest.Lock.SaltHex)
	lockPriv, _, err := core.DeriveLockKey(a.lockPassEd.Text(), salt, a.manifest.Lock.Passes, a.manifest.Lock.MemoryKiB, a.manifest.Lock.Lanes)
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	dm, err := core.BuildDestroyMessage(a.manifest.GroupID, lockPriv)
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	if err := core.NewHubClient(a.hubAddr, a.manifest.HubPin).PostTombstone(dm); err != nil {
		a.setBusy(false, err.Error())
		return
	}
	_ = core.NewTombstoneStore(filepath.Join(a.dataDir, "tombstones.json")).AcceptDestroy(a.manifest, dm, filepath.Join(a.dataDir, "manifest.json"))
	a.refreshState()
	a.setBusy(false, "Group destroyed and tombstone recorded.")
}
