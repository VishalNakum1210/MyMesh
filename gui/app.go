package gui

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image/color"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"gioui.org/app"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"mymesh/core"
)

type navTab int

const (
	tabDevices navTab = iota
	tabFiles
	tabJoinPerms
	tabActions
	tabAudit
	tabSecurity
)

type deviceItem struct {
	ID       string
	Name     string
	Role     string
	Platform string
	Online   bool
	AddrHint string
	FilesBtn widget.Clickable
	ActBtn   widget.Clickable
}

type fileRow struct {
	Entry  core.FileEntry
	RowBtn widget.Clickable
}

type joinReqRow struct {
	Info    core.JoinRequestInfo
	Approve widget.Clickable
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
	busy          bool
	statusMsg     string
	wordsOnce     string
	activeTab     navTab
	selectedDev   int
	peerConns     map[string]*cachedConn

	// Sidebar & header buttons
	themeBtn   widget.Clickable
	refreshBtn widget.Clickable
	navBtns    [6]widget.Clickable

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
	capOpts                  []permOption
	rootOpts                 []rootOption

	// Files (snappy clickable file manager)
	currentPath string
	backBtn     widget.Clickable
	browseBtn   widget.Clickable
	uploadBtn   widget.Clickable
	fileRows    []fileRow
	fileStatus  string
	onEnrolled  func()

	// Actions & Audit & Destroy
	actIDEd             widget.Editor
	runActBtn           widget.Clickable
	actOutput           string
	loadAudBtn          widget.Clickable
	auditRows           []core.AuditEntry
	lockPassEd          widget.Editor
	destroyBtn          widget.Clickable
	destroyConfirmArmed bool
}

// Run launches the native MyMesh desktop window and blocks until closed.
func Run(dataDir, hubAddr string, onEnrolled func()) error {
	a := &App{
		dataDir:    dataDir,
		hubAddr:    hubAddr,
		th:         material.NewTheme(),
		pal:        DarkPalette,
		onEnrolled: onEnrolled,
		peerConns:  make(map[string]*cachedConn),
		capOpts: []permOption{
			{Cap: core.CapFilesList, Label: "files.list  — Browse folders", Bool: widget.Bool{Value: true}},
			{Cap: core.CapFilesRead, Label: "files.read  — Download files", Bool: widget.Bool{Value: true}},
			{Cap: core.CapFilesWrite, Label: "files.write — Upload new files", Bool: widget.Bool{Value: true}},
			{Cap: core.CapFilesOverwrite, Label: "files.overwrite — Replace existing files"},
			{Cap: core.CapActionsRun, Label: "actions.run — Run saved commands", Bool: widget.Bool{Value: true}},
			{Cap: core.CapShell, Label: "shell — Interactive terminal (Linux)"},
			{Cap: core.CapAuditRead, Label: "audit.read — Read audit log (Admin)"},
		},
		rootOpts: []rootOption{
			{Alias: "home", Bool: widget.Bool{Value: true}},
			{Alias: "docs", Bool: widget.Bool{Value: true}},
			{Alias: "downloads", Bool: widget.Bool{Value: true}},
			{Alias: "desktop", Bool: widget.Bool{Value: true}},
		},
	}
	a.mainList.Axis = layout.Vertical
	a.cgPass.Mask = '•'
	a.cgLock.Mask = '•'
	a.unlockPassEd.Mask = '•'
	a.lockPassEd.Mask = '•'
	for _, ed := range []*widget.Editor{
		&a.cgHub, &a.cgPin, &a.cgName, &a.cgPass, &a.cgLock,
		&a.jgHub, &a.jgPin, &a.jgGroup, &a.jgTok, &a.jgName,
		&a.unlockPassEd, &a.actIDEd, &a.lockPassEd,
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
		app.Size(unit.Dp(1120), unit.Dp(740)),
		app.MinSize(unit.Dp(860), unit.Dp(560)),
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
	if a.hubAddr != "" {
		if seen, err := core.NewHubClient(a.hubAddr, m.HubPin).GetDevicesSeen(m.GroupID, id); err == nil {
			for _, s := range seen {
				seenMap[s.DeviceID] = s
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
	if a.selectedDev >= len(items) {
		a.selectedDev = 0
	}
	if a.gSrcIdx >= len(items) {
		a.gSrcIdx = 0
	}
	if a.gTgtIdx >= len(items) {
		a.gTgtIdx = 0
	}
	a.mu.Unlock()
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
	if a.themeBtn.Clicked(gtx) {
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
	for i := range a.navBtns {
		if a.navBtns[i].Clicked(gtx) {
			a.activeTab = navTab(i)
			if a.activeTab == tabFiles && a.enrolled {
				a.currentPath = ""
				a.fileStatus = "Loading folders..."
				a.setBusy(true, "")
				go a.doListFiles()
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
	if a.unlockBtn.Clicked(gtx) {
		a.doUnlockAdmin()
	}
	if a.lockAdminBtn.Clicked(gtx) {
		a.mu.Lock()
		a.unlockedAdmin = nil
		a.mu.Unlock()
		a.setBusy(false, "Admin session locked.")
	}
	if a.invBtn.Clicked(gtx) {
		a.setBusy(true, "Generating invite...")
		go a.doCreateInvite()
	}
	if a.reqBtn.Clicked(gtx) {
		a.setBusy(true, "Loading pending requests...")
		go a.doLoadRequests()
	}
	if a.gSrcBtn.Clicked(gtx) && len(a.devices) > 0 {
		a.gSrcIdx = (a.gSrcIdx + 1) % len(a.devices)
	}
	if a.gTgtBtn.Clicked(gtx) && len(a.devices) > 0 {
		a.gTgtIdx = (a.gTgtIdx + 1) % len(a.devices)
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
	if a.uploadBtn.Clicked(gtx) {
		go a.doUploadWithPicker()
	}
	if a.runActBtn.Clicked(gtx) {
		a.setBusy(true, "Running action...")
		go a.doRunAction()
	}
	if a.loadAudBtn.Clicked(gtx) {
		a.setBusy(true, "Loading audit log...")
		go a.doLoadAudit()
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
		if rows[i].RowBtn.Clicked(gtx) {
			row := rows[i].Entry
			full := row.Name
			if a.currentPath != "" {
				full = a.currentPath + "/" + row.Name
			}
			if row.IsDir {
				a.currentPath = full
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
	paint.Fill(gtx.Ops, a.pal.Bg)

	return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min.X = gtx.Dp(235)
			gtx.Constraints.Max.X = gtx.Dp(235)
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
					return layout.UniformInset(unit.Dp(24)).Layout(gtx, a.layoutMain)
				}),
			)
		}),
	)
}

func (a *App) layoutSidebar(gtx layout.Context) layout.Dimensions {
	return fillBox(gtx, a.pal.Sidebar, a.pal.Border, 0, func(gtx layout.Context) layout.Dimensions {
		return layout.UniformInset(unit.Dp(16)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			labels := []string{"Devices", "Files", "Join & Permissions", "Actions", "Audit Log", "Group & Lock"}
			children := []layout.FlexChild{
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							t := material.H6(a.th, "MyMesh")
							t.Color = a.pal.Primary
							return t.Layout(gtx)
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							mode := "Light"
							if !a.pal.Dark {
								mode = "Dark"
							}
							return actionBtn(gtx, a.th, &a.themeBtn, mode, a.pal.Surface2, a.pal.Text)
						}),
					)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(18)}.Layout),
			}
			for i, name := range labels {
				idx := i
				children = append(children, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return navButton(gtx, a.th, a.pal, &a.navBtns[idx], name, a.enrolled && a.activeTab == navTab(idx))
				}))
			}
			children = append(children,
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions { return layout.Dimensions{Size: gtx.Constraints.Min} }),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					a.mu.Lock()
					unlocked := a.unlockedAdmin != nil
					enrolled := a.enrolled
					a.mu.Unlock()
					if !enrolled {
						return layout.Dimensions{}
					}
					if unlocked {
						return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return pillBadge(gtx, a.th, "Admin Unlocked", a.pal.PrimaryBg, a.pal.Primary)
						})
					}
					return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return pillBadge(gtx, a.th, "Admin Locked", a.pal.Surface2, a.pal.Muted)
					})
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					hubTxt := "Not enrolled"
					if a.enrolled {
						hubTxt = "Hub: " + a.hubAddr
					}
					return fillBox(gtx, a.pal.Surface2, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
						return layout.UniformInset(unit.Dp(10)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							l := material.Caption(a.th, hubTxt)
							l.Color = a.pal.Muted
							return l.Layout(gtx)
						})
					})
				}),
			)
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
		})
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
						return actionBtn(gtx, a.th, &a.dismissWordsBtn, "I Wrote Them Down", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
					}),
				)
			})
		})
	}

	if !a.enrolled {
		return a.layoutOnboarding(gtx)
	}

	var sections []func(layout.Context) layout.Dimensions
	if a.adminCount < 2 {
		sections = append(sections, func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, a.pal.WarnBg, a.pal.WarnFg, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(11)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						l := material.Body2(a.th, "Single admin only — add a 2nd admin or back up your 24 recovery words.")
						l.Color = a.pal.WarnFg
						return l.Layout(gtx)
					})
				})
			})
		})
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
	case tabFiles:
		sections = append(sections, a.layoutFilesTab()...)
	case tabJoinPerms:
		sections = append(sections, a.layoutJoinPermsTab()...)
	case tabActions:
		sections = append(sections, a.layoutActionsTab()...)
	case tabAudit:
		sections = append(sections, a.layoutAuditTab()...)
	case tabSecurity:
		sections = append(sections, a.layoutSecurityTab()...)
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
	a.mu.Unlock()

	out := []func(layout.Context) layout.Dimensions{
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(material.H5(a.th, fmt.Sprintf("Devices (%d)", len(devs))).Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return actionBtn(gtx, a.th, &a.refreshBtn, "Refresh", a.pal.Surface2, a.pal.Text)
					}),
				)
			})
		},
	}
	for i := range devs {
		idx := i
		out = append(out, func(gtx layout.Context) layout.Dimensions {
			d := &a.devices[idx]
			return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(14), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(16)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						status := "Offline"
						badgeBg := a.pal.Surface2
						badgeFg := a.pal.Offline
						if d.Online {
							status = "Online"
							badgeBg = a.pal.PrimaryBg
							badgeFg = a.pal.Primary
						}
						shortID := d.ID
						if len(shortID) > 18 {
							shortID = shortID[:12] + "..." + shortID[len(shortID)-6:]
						}
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(material.Subtitle1(a.th, d.Name).Layout),
											layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return pillBadge(gtx, a.th, status, badgeBg, badgeFg)
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return pillBadge(gtx, a.th, d.Platform+" · "+d.Role, a.pal.Surface2, a.pal.Muted)
											}),
										)
									}),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return layout.Flex{}.Layout(gtx,
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return actionBtn(gtx, a.th, &d.FilesBtn, "Files", a.pal.PrimaryBg, a.pal.Primary)
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												return actionBtn(gtx, a.th, &d.ActBtn, "Actions", a.pal.Surface2, a.pal.Text)
											}),
										)
									}),
								)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Caption(a.th, "ID: "+shortID)
								l.Color = a.pal.Muted
								return l.Layout(gtx)
							}),
						)
					})
				})
			})
		})
	}
	return out
}

func (a *App) layoutFilesTab() []func(layout.Context) layout.Dimensions {
	a.mu.Lock()
	peerName := "-"
	if a.selectedDev < len(a.devices) {
		peerName = a.devices[a.selectedDev].Name
	}
	rows := a.fileRows
	fstatus := a.fileStatus
	curPath := a.currentPath
	a.mu.Unlock()

	breadcrumb := "Root (Shared Folders)"
	if curPath != "" {
		breadcrumb = "Root / " + strings.ReplaceAll(curPath, "/", " / ")
	}
	out := []func(layout.Context) layout.Dimensions{
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(material.H5(a.th, "Files — "+peerName).Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return actionBtn(gtx, a.th, &a.backBtn, "<- Back", a.pal.Surface2, a.pal.Text)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return actionBtn(gtx, a.th, &a.browseBtn, "Refresh", a.pal.Surface2, a.pal.Text)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return actionBtn(gtx, a.th, &a.uploadBtn, "Upload File", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
							}),
						)
					}),
				)
			})
		},
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, a.pal.Surface2, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(10)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						l := material.Body2(a.th, breadcrumb)
						l.Color = a.pal.Secondary
						return l.Layout(gtx)
					})
				})
			})
		},
	}
	if fstatus != "" {
		out = append(out, func(gtx layout.Context) layout.Dimensions {
			l := material.Caption(a.th, fstatus)
			l.Color = a.pal.Muted
			return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, l.Layout)
		})
	}
	for i := range rows {
		idx := i
		out = append(out, func(gtx layout.Context) layout.Dimensions {
			r := &a.fileRows[idx]
			btnLbl := "Download"
			tag := "[FILE]"
			tagCol := a.pal.Muted
			sizeStr := formatBytes(r.Entry.Size)
			if r.Entry.IsDir {
				btnLbl = "Open"
				tag = "[DIR]"
				tagCol = a.pal.Secondary
				sizeStr = ""
			}
			bg := a.pal.Surface
			if r.RowBtn.Hovered() {
				bg = a.pal.Surface2
			}
			return layout.Inset{Top: unit.Dp(5)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, bg, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
					return r.RowBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.UniformInset(unit.Dp(12)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											l := material.Caption(a.th, tag)
											l.Color = tagCol
											return l.Layout(gtx)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
										layout.Rigid(material.Body2(a.th, r.Entry.Name).Layout),
										layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											if sizeStr == "" {
												return layout.Dimensions{}
											}
											l := material.Caption(a.th, sizeStr)
											l.Color = a.pal.Muted
											return l.Layout(gtx)
										}),
									)
								}),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return pillBadge(gtx, a.th, btnLbl, a.pal.Surface2, a.pal.Secondary)
								}),
							)
						})
					})
				})
			})
		})
	}
	return out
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

func (a *App) layoutJoinPermsTab() []func(layout.Context) layout.Dimensions {
	a.mu.Lock()
	unlocked := a.unlockedAdmin != nil
	devs := a.devices
	reqs := a.joinReqs
	invOut := a.invOut
	a.mu.Unlock()

	srcName, tgtName := "-", "-"
	if a.gSrcIdx < len(devs) {
		srcName = devs[a.gSrcIdx].Name
	}
	if a.gTgtIdx < len(devs) {
		tgtName = devs[a.gTgtIdx].Name
	}

	out := []func(layout.Context) layout.Dimensions{
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, material.H5(a.th, "Join & Permissions").Layout)
		},
		// 1. Admin Session Unlock card (unlock once -> zero password prompts for Approve/Invite/Grant)
		func(gtx layout.Context) layout.Dimensions {
			return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
				return layout.UniformInset(unit.Dp(16)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					if unlocked {
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return pillBadge(gtx, a.th, "Admin Unlocked — 1-click Approve, Invite & Grant enabled", a.pal.PrimaryBg, a.pal.Primary)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return actionBtn(gtx, a.th, &a.lockAdminBtn, "Lock Admin", a.pal.Surface2, a.pal.Text)
							}),
						)
					}
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(material.Subtitle1(a.th, "Unlock Admin Session (enter once)").Layout),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labeledInput(gtx, a.th, a.pal, "Admin Passphrase", &a.unlockPassEd, "unlocked in memory only until you close or lock")
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return actionBtn(gtx, a.th, &a.unlockBtn, "Unlock Admin", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
						}),
					)
				})
			})
		},
		// 2. Invite & Join Requests
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(16)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(material.Subtitle1(a.th, "Add Device (1-Click Invite & Approve)").Layout),
							layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return actionBtn(gtx, a.th, &a.invBtn, "Generate Invite", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return actionBtn(gtx, a.th, &a.reqBtn, "Load Pending Requests", a.pal.Surface2, a.pal.Text)
									}),
								)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								if invOut == "" {
									return layout.Dimensions{}
								}
								l := material.Caption(a.th, invOut)
								l.Color = a.pal.Secondary
								return layout.Inset{Top: unit.Dp(10)}.Layout(gtx, l.Layout)
							}),
						)
					})
				})
			})
		},
	}

	for i := range reqs {
		idx := i
		out = append(out, func(gtx layout.Context) layout.Dimensions {
			q := &a.joinReqs[idx]
			return layout.Inset{Top: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(12)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(material.Body2(a.th, fmt.Sprintf("%s (%s) · Code: %s · %s", q.Info.Name, q.Info.Platform, q.Info.Code, q.Info.Status)).Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								if q.Info.Status != "pending" {
									return layout.Dimensions{}
								}
								return actionBtn(gtx, a.th, &q.Approve, "Approve (1-Click)", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
							}),
						)
					})
				})
			})
		})
	}

	// 3. Checkbox-based Permissions editor
	out = append(out, func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
				return layout.UniformInset(unit.Dp(16)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					children := []layout.FlexChild{
						layout.Rigid(material.Subtitle1(a.th, "Permissions (Checkboxes)").Layout),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return actionBtn(gtx, a.th, &a.gSrcBtn, "Controller: "+srcName, a.pal.Surface2, a.pal.Text)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return actionBtn(gtx, a.th, &a.gTgtBtn, "Target: "+tgtName, a.pal.Surface2, a.pal.Text)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							l := material.Body2(a.th, "Capabilities:")
							l.Color = a.pal.Muted
							return l.Layout(gtx)
						}),
					}
					for i := range a.capOpts {
						opt := &a.capOpts[i]
						children = append(children, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							cb := material.CheckBox(a.th, &opt.Bool, opt.Label)
							cb.Color = a.pal.Text
							cb.IconColor = a.pal.Primary
							return layout.Inset{Top: unit.Dp(2)}.Layout(gtx, cb.Layout)
						}))
					}
					children = append(children,
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							l := material.Body2(a.th, "Allowed Shared Folders:")
							l.Color = a.pal.Muted
							return l.Layout(gtx)
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							var rootWidgets []layout.FlexChild
							for i := range a.rootOpts {
								ro := &a.rootOpts[i]
								rootWidgets = append(rootWidgets, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									cb := material.CheckBox(a.th, &ro.Bool, ro.Alias)
									cb.Color = a.pal.Text
									cb.IconColor = a.pal.Secondary
									return layout.Inset{Right: unit.Dp(14)}.Layout(gtx, cb.Layout)
								}))
							}
							return layout.Flex{}.Layout(gtx, rootWidgets...)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return actionBtn(gtx, a.th, &a.grantBtn, "Save Grant", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
						}),
					)
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
				})
			})
		})
	})
	return out
}

func (a *App) layoutActionsTab() []func(layout.Context) layout.Dimensions {
	a.mu.Lock()
	peerName := "-"
	if a.selectedDev < len(a.devices) {
		peerName = a.devices[a.selectedDev].Name
	}
	actOut := a.actOutput
	a.mu.Unlock()

	return []func(layout.Context) layout.Dimensions{
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, material.H5(a.th, "Saved Actions — "+peerName).Layout)
		},
		func(gtx layout.Context) layout.Dimensions {
			return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
				return layout.UniformInset(unit.Dp(16)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labeledInput(gtx, a.th, a.pal, "Action ID", &a.actIDEd, "disk")
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return actionBtn(gtx, a.th, &a.runActBtn, "Run Action", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							if actOut == "" {
								return layout.Dimensions{}
							}
							return layout.Inset{Top: unit.Dp(12)}.Layout(gtx, material.Body2(a.th, actOut).Layout)
						}),
					)
				})
			})
		},
	}
}

func (a *App) layoutAuditTab() []func(layout.Context) layout.Dimensions {
	a.mu.Lock()
	peerName := "-"
	if a.selectedDev < len(a.devices) {
		peerName = a.devices[a.selectedDev].Name
	}
	rows := a.auditRows
	a.mu.Unlock()

	out := []func(layout.Context) layout.Dimensions{
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(material.H5(a.th, "Audit Log — "+peerName).Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return actionBtn(gtx, a.th, &a.loadAudBtn, "Load Audit", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
					}),
				)
			})
		},
	}
	for _, e := range rows {
		entry := e
		out = append(out, func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(10)).Layout(gtx, material.Caption(a.th,
						fmt.Sprintf("%s | %s | %s | %s", entry.Time, entry.Capability, entry.Target, entry.Result),
					).Layout)
				})
			})
		})
	}
	return out
}

func (a *App) layoutSecurityTab() []func(layout.Context) layout.Dimensions {
	return []func(layout.Context) layout.Dimensions{
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, material.H5(a.th, "Group & Lock").Layout)
		},
		func(gtx layout.Context) layout.Dimensions {
			return fillBox(gtx, a.pal.Surface, a.pal.Danger, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
				return layout.UniformInset(unit.Dp(18)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							t := material.Subtitle1(a.th, "Emergency Destroy (Lock Group)")
							t.Color = a.pal.Danger
							return t.Layout(gtx)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
						layout.Rigid(material.Body2(a.th, "Permanently wipes keys and manifest, records a tombstone, and refuses this group_id forever.").Layout),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labeledInput(gtx, a.th, a.pal, "Lock Passphrase", &a.lockPassEd, "")
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return actionBtn(gtx, a.th, &a.destroyBtn, "Destroy Group", a.pal.Danger, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
						}),
					)
				})
			})
		},
	}
}

func (a *App) getOrDialPeer(ctx context.Context) (core.Conn, string, error) {
	a.mu.Lock()
	if a.selectedDev >= len(a.devices) {
		a.mu.Unlock()
		return nil, "", fmt.Errorf("no peer selected")
	}
	target := a.devices[a.selectedDev]
	id := a.identity
	m := a.manifest
	hub := a.hubAddr
	cached := a.peerConns[target.ID]
	a.mu.Unlock()

	if cached != nil {
		return cached.conn, target.ID, nil
	}

	seen, err := core.NewHubClient(hub, m.HubPin).GetDevicesSeen(m.GroupID, id)
	if err != nil {
		return nil, "", err
	}
	var addr string
	for _, s := range seen {
		if s.DeviceID == target.ID {
			addr = s.AddrHint
			break
		}
	}
	if addr == "" {
		return nil, "", fmt.Errorf("peer %s is offline", target.Name)
	}
	tlsConf, err := core.MutualTLSConfig(id, core.PeerSetFromManifest(m))
	if err != nil {
		return nil, "", err
	}
	tr, err := core.NewQUICTransport(tlsConf)
	if err != nil {
		return nil, "", err
	}
	conn, err := tr.Dial(ctx, addr)
	if err != nil {
		_ = tr.Close()
		return nil, "", err
	}
	a.mu.Lock()
	a.peerConns[target.ID] = &cachedConn{tr: tr, conn: conn}
	a.mu.Unlock()
	return conn, target.ID, nil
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
	rule := core.PermissionRule{
		Target: a.devices[a.gTgtIdx].ID, Source: a.devices[a.gSrcIdx].ID,
		Capabilities: caps, RootAliases: roots,
	}
	nextM.Permissions = append(append([]core.PermissionRule{}, a.manifest.Permissions...), rule)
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
	a.mu.Unlock()
	a.win.Invalidate()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	conn, peerID, err := a.getOrDialPeer(ctx)
	if err != nil {
		a.mu.Lock()
		a.fileStatus = err.Error()
		a.mu.Unlock()
		a.setBusy(false, "")
		return
	}
	n, _, err := core.RemoteDownload(ctx, conn, vpath, dest)
	if err != nil {
		a.dropCachedPeer(peerID)
		a.mu.Lock()
		a.fileStatus = err.Error()
		a.mu.Unlock()
	} else {
		a.mu.Lock()
		a.fileStatus = fmt.Sprintf("Downloaded %s -> %s", formatBytes(n), dest)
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
	remotePath := a.currentPath + "/" + filepath.Base(localPath)
	a.mu.Lock()
	a.fileStatus = "Uploading " + filepath.Base(localPath) + "..."
	a.mu.Unlock()
	a.setBusy(true, "")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	conn, peerID, err := a.getOrDialPeer(ctx)
	if err != nil {
		a.mu.Lock()
		a.fileStatus = err.Error()
		a.mu.Unlock()
		a.setBusy(false, "")
		return
	}
	if _, err := core.RemoteUpload(ctx, conn, localPath, remotePath, core.Phase0ChunkSize, false, 0); err != nil {
		a.dropCachedPeer(peerID)
		a.mu.Lock()
		a.fileStatus = err.Error()
		a.mu.Unlock()
		a.setBusy(false, "")
	} else {
		a.mu.Lock()
		a.fileStatus = "Uploaded -> " + remotePath
		a.mu.Unlock()
		a.doListFiles()
	}
}

func (a *App) doRunAction() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, peerID, err := a.getOrDialPeer(ctx)
	if err != nil {
		a.mu.Lock()
		a.actOutput = err.Error()
		a.mu.Unlock()
		a.setBusy(false, "")
		return
	}
	res, err := core.RemoteRunAction(ctx, conn, strings.TrimSpace(a.actIDEd.Text()), nil)
	if err != nil {
		a.dropCachedPeer(peerID)
		a.mu.Lock()
		a.actOutput = err.Error()
		a.mu.Unlock()
	} else {
		a.mu.Lock()
		a.actOutput = fmt.Sprintf("Exit: %d\n\n%s", res.ExitCode, res.Output)
		a.mu.Unlock()
	}
	a.setBusy(false, "")
}

func (a *App) doLoadAudit() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, peerID, err := a.getOrDialPeer(ctx)
	if err != nil {
		a.setBusy(false, err.Error())
		return
	}
	entries, _, err := core.RemoteAuditRead(ctx, conn, 0, 100)
	if err != nil {
		a.dropCachedPeer(peerID)
		a.setBusy(false, err.Error())
		return
	}
	a.mu.Lock()
	a.auditRows = entries
	a.mu.Unlock()
	a.setBusy(false, fmt.Sprintf("Loaded %d audit entries.", len(entries)))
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
