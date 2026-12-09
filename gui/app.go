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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"gioui.org/app"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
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
	Action widget.Clickable
}

type joinReqRow struct {
	Info    core.JoinRequestInfo
	Approve widget.Clickable
}

// App is the native Gio Desktop GUI for MyMesh.
type App struct {
	dataDir string
	hubAddr string
	win     *app.Window
	th      *material.Theme
	pal     Palette

	mu          sync.Mutex
	enrolled    bool
	manifest    *core.Manifest
	signedM     *core.SignedManifest
	identity    *core.Identity
	devices     []deviceItem
	adminCount  int
	statusMsg   string
	wordsOnce   string
	activeTab   navTab
	selectedDev int

	// Sidebar & header buttons
	themeBtn   widget.Clickable
	refreshBtn widget.Clickable
	navBtns    [6]widget.Clickable

	// Scroll lists
	mainList widget.List

	// Onboarding editors & buttons
	cgHub, cgPin, cgName, cgPass, cgLock widget.Editor
	cgBtn                                widget.Clickable
	jgHub, jgPin, jgGroup, jgTok, jgName widget.Editor
	jgBtn                                widget.Clickable
	dismissWordsBtn                      widget.Clickable

	// Invite / Approve / Grant
	invPass, reqPass, gCaps, gRoots, gPass widget.Editor
	invOut                                 string
	invBtn, reqBtn, grantBtn               widget.Clickable
	joinReqs                               []joinReqRow
	gSrcIdx, gTgtIdx                       int
	gSrcBtn, gTgtBtn                       widget.Clickable

	// Files (clickable file manager)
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
	}
	a.mainList.Axis = layout.Vertical
	a.cgPass.Mask = '•'
	a.cgLock.Mask = '•'
	a.invPass.Mask = '•'
	a.reqPass.Mask = '•'
	a.gPass.Mask = '•'
	a.lockPassEd.Mask = '•'
	for _, ed := range []*widget.Editor{
		&a.cgHub, &a.cgPin, &a.cgName, &a.cgPass, &a.cgLock,
		&a.jgHub, &a.jgPin, &a.jgGroup, &a.jgTok, &a.jgName,
		&a.invPass, &a.reqPass, &a.gCaps, &a.gRoots, &a.gPass,
		&a.actIDEd, &a.lockPassEd,
	} {
		ed.SingleLine = true
	}
	a.gCaps.SetText("files.list,files.read,files.write,actions.run")
	a.gRoots.SetText("home,docs,downloads,desktop")
	host, _ := os.Hostname()
	a.cgName.SetText(host)
	a.jgName.SetText(host)

	a.loadHubConfig()
	a.refreshState()
	if a.enrolled {
		core.StartAgentBackground(a.dataDir, a.hubAddr)
	}

	a.win = new(app.Window)
	a.win.Option(
		app.Title("MyMesh — Encrypted Device Mesh"),
		app.Size(unit.Dp(1080), unit.Dp(700)),
		app.MinSize(unit.Dp(820), unit.Dp(540)),
	)

	var ops op.Ops
	for {
		switch e := a.win.Event().(type) {
		case app.DestroyEvent:
			return e.Err
		case app.FrameEvent:
			gtx := app.NewContext(&ops, e)
			a.handleEvents(gtx)
			a.layout(gtx)
			e.Frame(gtx.Ops)
		}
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

func (a *App) handleEvents(gtx layout.Context) {
	if a.themeBtn.Clicked(gtx) {
		if a.pal.Dark {
			a.pal = LightPalette
		} else {
			a.pal = DarkPalette
		}
	}
	if a.refreshBtn.Clicked(gtx) {
		go func() {
			a.refreshState()
			a.win.Invalidate()
		}()
	}
	for i := range a.navBtns {
		if a.navBtns[i].Clicked(gtx) {
			a.activeTab = navTab(i)
			if a.activeTab == tabFiles && a.enrolled {
				a.currentPath = ""
				go a.doListFiles()
			}
		}
	}
	if a.dismissWordsBtn.Clicked(gtx) {
		a.wordsOnce = ""
		a.refreshState()
	}
	if a.cgBtn.Clicked(gtx) {
		go a.doCreateGroup()
	}
	if a.jgBtn.Clicked(gtx) {
		go a.doJoinGroup()
	}
	if a.invBtn.Clicked(gtx) {
		go a.doCreateInvite()
	}
	if a.reqBtn.Clicked(gtx) {
		go a.doLoadRequests()
	}
	if a.gSrcBtn.Clicked(gtx) && len(a.devices) > 0 {
		a.gSrcIdx = (a.gSrcIdx + 1) % len(a.devices)
	}
	if a.gTgtBtn.Clicked(gtx) && len(a.devices) > 0 {
		a.gTgtIdx = (a.gTgtIdx + 1) % len(a.devices)
	}
	if a.grantBtn.Clicked(gtx) {
		go a.doGrant()
	}
	if a.backBtn.Clicked(gtx) {
		if a.currentPath != "" {
			if idx := strings.LastIndex(a.currentPath, "/"); idx >= 0 {
				a.currentPath = a.currentPath[:idx]
			} else {
				a.currentPath = ""
			}
			go a.doListFiles()
		}
	}
	if a.browseBtn.Clicked(gtx) {
		go a.doListFiles()
	}
	if a.uploadBtn.Clicked(gtx) {
		go a.doUploadWithPicker()
	}
	if a.runActBtn.Clicked(gtx) {
		go a.doRunAction()
	}
	if a.loadAudBtn.Clicked(gtx) {
		go a.doLoadAudit()
	}
	if a.destroyBtn.Clicked(gtx) {
		if !a.destroyConfirmArmed {
			a.destroyConfirmArmed = true
			a.statusMsg = "Click Destroy again to permanently wipe this group."
		} else {
			a.destroyConfirmArmed = false
			go a.doDestroy()
		}
	}
	for i := range a.devices {
		if a.devices[i].FilesBtn.Clicked(gtx) {
			a.selectedDev = i
			a.currentPath = ""
			a.activeTab = tabFiles
			go a.doListFiles()
		}
		if a.devices[i].ActBtn.Clicked(gtx) {
			a.selectedDev = i
			a.activeTab = tabActions
		}
	}
	for i := range a.joinReqs {
		if a.joinReqs[i].Approve.Clicked(gtx) {
			reqID := a.joinReqs[i].Info.ID
			go a.doApprove(reqID)
		}
	}
	for i := range a.fileRows {
		if a.fileRows[i].Action.Clicked(gtx) {
			row := a.fileRows[i].Entry
			full := row.Name
			if a.currentPath != "" {
				full = a.currentPath + "/" + row.Name
			}
			if row.IsDir {
				a.currentPath = full
				go a.doListFiles()
			} else {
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
			gtx.Constraints.Min.X = gtx.Dp(225)
			gtx.Constraints.Max.X = gtx.Dp(225)
			return a.layoutSidebar(gtx)
		}),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			return layout.UniformInset(unit.Dp(22)).Layout(gtx, a.layoutMain)
		}),
	)
}

func (a *App) layoutSidebar(gtx layout.Context) layout.Dimensions {
	return fillBox(gtx, a.pal.Surface, a.pal.Border, 0, func(gtx layout.Context) layout.Dimensions {
		return layout.UniformInset(unit.Dp(14)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			labels := []string{"Devices", "Files", "Join & Perms", "Actions", "Audit Log", "Group & Lock"}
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
				layout.Rigid(layout.Spacer{Height: unit.Dp(16)}.Layout),
			}
			for i, name := range labels {
				idx := i
				children = append(children, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					bg := a.pal.Surface
					fg := a.pal.Muted
					if a.enrolled && a.activeTab == navTab(idx) {
						bg = a.pal.Surface2
						fg = a.pal.Primary
					}
					return layout.Inset{Bottom: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						gtx.Constraints.Min.X = gtx.Constraints.Max.X
						return actionBtn(gtx, a.th, &a.navBtns[idx], name, bg, fg)
					})
				}))
			}
			children = append(children,
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions { return layout.Dimensions{Size: gtx.Constraints.Min} }),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					hubTxt := "Not enrolled"
					if a.enrolled {
						hubTxt = "Hub: " + a.hubAddr
					}
					return fillBox(gtx, a.pal.Surface2, a.pal.Border, unit.Dp(8), func(gtx layout.Context) layout.Dimensions {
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
		return fillBox(gtx, a.pal.Surface, a.pal.Primary, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
			return layout.UniformInset(unit.Dp(20)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(material.H6(a.th, "Save Your 24 Emergency Recovery Words Offline").Layout),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						l := material.Body1(a.th, a.wordsOnce)
						l.Color = a.pal.Secondary
						return l.Layout(gtx)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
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
				return fillBox(gtx, a.pal.WarnBg, a.pal.WarnFg, unit.Dp(8), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(10)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						l := material.Body2(a.th, "Single admin only — add a 2nd admin or back up your 24 recovery words.")
						l.Color = a.pal.WarnFg
						return l.Layout(gtx)
					})
				})
			})
		})
	}
	if a.statusMsg != "" {
		sections = append(sections, func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				l := material.Body2(a.th, a.statusMsg)
				l.Color = a.pal.Secondary
				return l.Layout(gtx)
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
			return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
				return layout.UniformInset(unit.Dp(16)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(material.Subtitle1(a.th, "Create New Group (Admin)").Layout),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labeledInput(gtx, a.th, a.pal, "Hub Address", &a.cgHub, "100.x.y.z:8443")
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labeledInput(gtx, a.th, a.pal, "Hub PIN (64 hex)", &a.cgPin, "auto-detected if local hub")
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
						layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return actionBtn(gtx, a.th, &a.cgBtn, "Create Group", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
						}),
					)
				})
			})
		},
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(12), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(16)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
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
							layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return actionBtn(gtx, a.th, &a.jgBtn, "Request Join", a.pal.Secondary, color.NRGBA{R: 13, G: 17, B: 23, A: 255})
							}),
						)
					})
				})
			})
		},
	}
	if a.statusMsg != "" {
		items = append([]func(layout.Context) layout.Dimensions{func(gtx layout.Context) layout.Dimensions {
			l := material.Body2(a.th, a.statusMsg)
			l.Color = a.pal.Secondary
			return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, l.Layout)
		}}, items...)
	}
	return material.List(a.th, &a.mainList).Layout(gtx, len(items), func(gtx layout.Context, i int) layout.Dimensions {
		return items[i](gtx)
	})
}

func (a *App) layoutDevicesTab() []func(layout.Context) layout.Dimensions {
	out := []func(layout.Context) layout.Dimensions{
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(material.H5(a.th, fmt.Sprintf("Devices (%d)", len(a.devices))).Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return actionBtn(gtx, a.th, &a.refreshBtn, "Refresh", a.pal.Surface2, a.pal.Text)
					}),
				)
			})
		},
	}
	for i := range a.devices {
		idx := i
		out = append(out, func(gtx layout.Context) layout.Dimensions {
			d := &a.devices[idx]
			return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(14)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						status := "Offline"
						dotCol := a.pal.Offline
						if d.Online {
							status = "Online"
							dotCol = a.pal.Primary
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
											layout.Rigid(func(gtx layout.Context) layout.Dimensions {
												sz := gtx.Dp(9)
												rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(sz, sz)}, sz/2)
												paint.FillShape(gtx.Ops, dotCol, rr.Op(gtx.Ops))
												return layout.Dimensions{Size: image.Pt(sz, sz)}
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
											layout.Rigid(material.Subtitle1(a.th, d.Name).Layout),
										)
									}),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										l := material.Caption(a.th, fmt.Sprintf("%s · %s · %s", status, d.Role, d.Platform))
										l.Color = a.pal.Muted
										return l.Layout(gtx)
									}),
								)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Caption(a.th, "ID: "+shortID)
								l.Color = a.pal.Muted
								return l.Layout(gtx)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return layout.Flex{}.Layout(gtx,
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return actionBtn(gtx, a.th, &d.FilesBtn, "Files", a.pal.Surface2, a.pal.Secondary)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return actionBtn(gtx, a.th, &d.ActBtn, "Actions", a.pal.Surface2, a.pal.Text)
									}),
								)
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
	peerName := "-"
	if a.selectedDev < len(a.devices) {
		peerName = a.devices[a.selectedDev].Name
	}
	breadcrumb := "Root (Shared Folders)"
	if a.currentPath != "" {
		breadcrumb = "Root / " + strings.ReplaceAll(a.currentPath, "/", " / ")
	}
	out := []func(layout.Context) layout.Dimensions{
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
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
				return fillBox(gtx, a.pal.Surface2, a.pal.Border, unit.Dp(8), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(10)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						l := material.Body2(a.th, breadcrumb)
						l.Color = a.pal.Secondary
						return l.Layout(gtx)
					})
				})
			})
		},
	}
	if a.fileStatus != "" {
		out = append(out, func(gtx layout.Context) layout.Dimensions {
			l := material.Body2(a.th, a.fileStatus)
			l.Color = a.pal.Secondary
			return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, l.Layout)
		})
	}
	for i := range a.fileRows {
		idx := i
		out = append(out, func(gtx layout.Context) layout.Dimensions {
			r := &a.fileRows[idx]
			btnLbl := "Download"
			tag := "[FILE]"
			sizeStr := formatBytes(r.Entry.Size)
			if r.Entry.IsDir {
				btnLbl = "Open"
				tag = "[DIR]"
				sizeStr = ""
			}
			label := fmt.Sprintf("%s  %s", tag, r.Entry.Name)
			if sizeStr != "" {
				label += fmt.Sprintf("  (%s)", sizeStr)
			}
			return layout.Inset{Top: unit.Dp(5)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(8), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(10)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(material.Body2(a.th, label).Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return actionBtn(gtx, a.th, &r.Action, btnLbl, a.pal.Surface2, a.pal.Secondary)
							}),
						)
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
	srcName, tgtName := "-", "-"
	if a.gSrcIdx < len(a.devices) {
		srcName = a.devices[a.gSrcIdx].Name
	}
	if a.gTgtIdx < len(a.devices) {
		tgtName = a.devices[a.gTgtIdx].Name
	}
	out := []func(layout.Context) layout.Dimensions{
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, material.H5(a.th, "Join & Permissions").Layout)
		},
		func(gtx layout.Context) layout.Dimensions {
			return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
				return layout.UniformInset(unit.Dp(14)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(material.Subtitle1(a.th, "Create 10-Minute Invite").Layout),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labeledInput(gtx, a.th, a.pal, "Admin Passphrase", &a.invPass, "")
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return actionBtn(gtx, a.th, &a.invBtn, "Generate Invite", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							if a.invOut == "" {
								return layout.Dimensions{}
							}
							l := material.Caption(a.th, a.invOut)
							l.Color = a.pal.Secondary
							return layout.Inset{Top: unit.Dp(8)}.Layout(gtx, l.Layout)
						}),
					)
				})
			})
		},
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(14)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(material.Subtitle1(a.th, "Pending Join Requests").Layout),
							layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return labeledInput(gtx, a.th, a.pal, "Admin Passphrase", &a.reqPass, "")
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return actionBtn(gtx, a.th, &a.reqBtn, "Load Requests", a.pal.Surface2, a.pal.Text)
							}),
						)
					})
				})
			})
		},
	}
	for i := range a.joinReqs {
		idx := i
		out = append(out, func(gtx layout.Context) layout.Dimensions {
			q := &a.joinReqs[idx]
			return layout.Inset{Top: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(8), func(gtx layout.Context) layout.Dimensions {
					return layout.UniformInset(unit.Dp(10)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(material.Body2(a.th, fmt.Sprintf("%s (%s) · Code: %s · %s", q.Info.Name, q.Info.Platform, q.Info.Code, q.Info.Status)).Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								if q.Info.Status != "pending" {
									return layout.Dimensions{}
								}
								return actionBtn(gtx, a.th, &q.Approve, "Approve", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
							}),
						)
					})
				})
			})
		})
	}
	out = append(out, func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
				return layout.UniformInset(unit.Dp(14)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(material.Subtitle1(a.th, "Grant Permissions").Layout),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return actionBtn(gtx, a.th, &a.gSrcBtn, "Source: "+srcName, a.pal.Surface2, a.pal.Text)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return actionBtn(gtx, a.th, &a.gTgtBtn, "Target: "+tgtName, a.pal.Surface2, a.pal.Text)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labeledInput(gtx, a.th, a.pal, "Capabilities", &a.gCaps, "files.list,files.read,files.write")
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labeledInput(gtx, a.th, a.pal, "Root Aliases", &a.gRoots, "docs")
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labeledInput(gtx, a.th, a.pal, "Admin Passphrase", &a.gPass, "")
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return actionBtn(gtx, a.th, &a.grantBtn, "Save Grant", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
						}),
					)
				})
			})
		})
	})
	return out
}

func (a *App) layoutActionsTab() []func(layout.Context) layout.Dimensions {
	peerName := "-"
	if a.selectedDev < len(a.devices) {
		peerName = a.devices[a.selectedDev].Name
	}
	return []func(layout.Context) layout.Dimensions{
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, material.H5(a.th, "Saved Actions — "+peerName).Layout)
		},
		func(gtx layout.Context) layout.Dimensions {
			return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
				return layout.UniformInset(unit.Dp(14)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labeledInput(gtx, a.th, a.pal, "Action ID", &a.actIDEd, "disk_status")
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return actionBtn(gtx, a.th, &a.runActBtn, "Run Action", a.pal.Primary, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							if a.actOutput == "" {
								return layout.Dimensions{}
							}
							return layout.Inset{Top: unit.Dp(12)}.Layout(gtx, material.Body2(a.th, a.actOutput).Layout)
						}),
					)
				})
			})
		},
	}
}

func (a *App) layoutAuditTab() []func(layout.Context) layout.Dimensions {
	peerName := "-"
	if a.selectedDev < len(a.devices) {
		peerName = a.devices[a.selectedDev].Name
	}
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
	for _, e := range a.auditRows {
		entry := e
		out = append(out, func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return fillBox(gtx, a.pal.Surface, a.pal.Border, unit.Dp(8), func(gtx layout.Context) layout.Dimensions {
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
			return fillBox(gtx, a.pal.Surface, a.pal.Danger, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
				return layout.UniformInset(unit.Dp(16)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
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

func (a *App) setStatus(msg string) {
	a.mu.Lock()
	a.statusMsg = msg
	a.mu.Unlock()
	a.win.Invalidate()
}

func (a *App) dialSelected(ctx context.Context) (core.Conn, func(), error) {
	a.mu.Lock()
	if a.selectedDev >= len(a.devices) {
		a.mu.Unlock()
		return nil, nil, fmt.Errorf("no peer selected")
	}
	target := a.devices[a.selectedDev]
	id := a.identity
	m := a.manifest
	hub := a.hubAddr
	a.mu.Unlock()

	seen, err := core.NewHubClient(hub, m.HubPin).GetDevicesSeen(m.GroupID, id)
	if err != nil {
		return nil, nil, err
	}
	var addr string
	for _, s := range seen {
		if s.DeviceID == target.ID {
			addr = s.AddrHint
			break
		}
	}
	if addr == "" {
		return nil, nil, fmt.Errorf("peer %s is offline", target.Name)
	}
	tlsConf, err := core.MutualTLSConfig(id, core.PeerSetFromManifest(m))
	if err != nil {
		return nil, nil, err
	}
	tr, err := core.NewQUICTransport(tlsConf)
	if err != nil {
		return nil, nil, err
	}
	conn, err := tr.Dial(ctx, addr)
	if err != nil {
		_ = tr.Close()
		return nil, nil, err
	}
	return conn, func() { _ = conn.Close(); _ = tr.Close() }, nil
}

func (a *App) doCreateGroup() {
	hub := strings.TrimSpace(a.cgHub.Text())
	pin := strings.TrimSpace(a.cgPin.Text())
	name := strings.TrimSpace(a.cgName.Text())
	pass := a.cgPass.Text()
	lockPass := a.cgLock.Text()

	id, err := core.GenerateIdentity(core.AlgEd25519)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	if err := core.SaveIdentityKey(filepath.Join(a.dataDir, "identity.key"), id); err != nil {
		a.setStatus(err.Error())
		return
	}
	admPub, admPriv, _ := ed25519.GenerateKey(rand.Reader)
	if err := core.SaveEncryptedAdminKey(filepath.Join(a.dataDir, "admin.key"), admPriv, pass); err != nil {
		a.setStatus(err.Error())
		return
	}
	words, _, recPub, err := core.GenerateEmergencyKey()
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	_, lockPub, err := core.DeriveLockKey(lockPass, salt, core.DefaultArgon2Passes, core.DefaultArgon2MemoryKiB, core.DefaultArgon2Lanes)
	if err != nil {
		a.setStatus(err.Error())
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
		a.setStatus(err.Error())
		return
	}
	if _, _, err := core.NewManifestStore(filepath.Join(a.dataDir, "manifest.json")).AcceptChain([]*core.SignedManifest{sm}); err != nil {
		a.setStatus(err.Error())
		return
	}
	a.hubAddr = hub
	a.loadHubConfig()
	if a.onEnrolled != nil {
		a.onEnrolled()
	} else {
		core.StartAgentBackground(a.dataDir, a.hubAddr)
	}
	a.wordsOnce = words
	a.setStatus("Group created!")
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
		a.setStatus(err.Error())
		return
	}
	hc := core.NewHubClient(hub, pin)
	_, code, err := hc.SubmitJoinRequest(gid, tok, id, name, runtime.GOOS)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	a.hubAddr = hub
	a.loadHubConfig()
	a.setStatus("Compare 6-digit code with Admin: " + code + " (waiting for approval...)")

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
				a.setStatus("Joined group!")
				return
			}
		}
		time.Sleep(2 * time.Second)
	}
}

func (a *App) doCreateInvite() {
	admPriv, _, err := core.LoadEncryptedAdminKey(filepath.Join(a.dataDir, "admin.key"), a.invPass.Text())
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	tok, err := core.NewHubClient(a.hubAddr, a.manifest.HubPin).CreateInvite(a.manifest.GroupID, a.identity.DeviceID, core.AlgEd25519, admPriv)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	a.invOut = fmt.Sprintf("Hub: %s\nHub PIN: %s\nGroup ID: %s\nToken: %s", a.hubAddr, a.manifest.HubPin, a.manifest.GroupID, tok)
	a.win.Invalidate()
}

func (a *App) doLoadRequests() {
	admPriv, _, err := core.LoadEncryptedAdminKey(filepath.Join(a.dataDir, "admin.key"), a.reqPass.Text())
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	reqs, err := core.NewHubClient(a.hubAddr, a.manifest.HubPin).ListJoinRequests(a.manifest.GroupID, a.identity.DeviceID, core.AlgEd25519, admPriv)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	rows := make([]joinReqRow, len(reqs))
	for i, r := range reqs {
		rows[i] = joinReqRow{Info: r}
	}
	a.joinReqs = rows
	a.win.Invalidate()
}

func (a *App) doApprove(reqID string) {
	admPriv, _, err := core.LoadEncryptedAdminKey(filepath.Join(a.dataDir, "admin.key"), a.reqPass.Text())
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	hc := core.NewHubClient(a.hubAddr, a.manifest.HubPin)
	if err := hc.ApproveJoinRequest(a.manifest.GroupID, reqID, a.identity.DeviceID, core.AlgEd25519, admPriv); err != nil {
		a.setStatus(err.Error())
		return
	}
	var target *core.JoinRequestInfo
	for i := range a.joinReqs {
		if a.joinReqs[i].Info.ID == reqID {
			target = &a.joinReqs[i].Info
			break
		}
	}
	if target == nil {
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
		a.setStatus(err.Error())
		return
	}
	_, _, _ = core.NewManifestStore(filepath.Join(a.dataDir, "manifest.json")).AcceptChain([]*core.SignedManifest{smNext})
	a.refreshState()
	a.doLoadRequests()
	a.setStatus("Approved " + newDev.Name)
}

func (a *App) doGrant() {
	if a.gSrcIdx >= len(a.devices) || a.gTgtIdx >= len(a.devices) {
		return
	}
	admPriv, _, err := core.LoadEncryptedAdminKey(filepath.Join(a.dataDir, "admin.key"), a.gPass.Text())
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	prevSum := sha256.Sum256(a.signedM.Payload)
	nextM := *a.manifest
	nextM.Version = a.manifest.Version + 1
	nextM.PrevHash = hex.EncodeToString(prevSum[:])
	rule := core.PermissionRule{
		Target: a.devices[a.gTgtIdx].ID, Source: a.devices[a.gSrcIdx].ID,
		Capabilities: strings.Split(strings.TrimSpace(a.gCaps.Text()), ","),
		RootAliases:  strings.Split(strings.TrimSpace(a.gRoots.Text()), ","),
	}
	nextM.Permissions = append(append([]core.PermissionRule{}, a.manifest.Permissions...), rule)
	pNext, _ := json.Marshal(nextM)
	sigNext, _ := core.SignManifestPayload(pNext, a.identity.DeviceID, core.AlgEd25519, admPriv)
	smNext := &core.SignedManifest{Payload: pNext, Signatures: []core.ManifestSignature{sigNext}}
	if err := core.NewHubClient(a.hubAddr, a.manifest.HubPin).PutManifest(a.manifest.GroupID, smNext, a.identity.DeviceID, core.AlgEd25519, admPriv); err != nil {
		a.setStatus(err.Error())
		return
	}
	_, _, _ = core.NewManifestStore(filepath.Join(a.dataDir, "manifest.json")).AcceptChain([]*core.SignedManifest{smNext})
	a.refreshState()
	a.setStatus("Permissions updated!")
}

func (a *App) doListFiles() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, done, err := a.dialSelected(ctx)
	if err != nil {
		a.fileStatus = err.Error()
		a.win.Invalidate()
		return
	}
	defer done()
	entries, _, err := core.RemoteList(ctx, conn, a.currentPath, 0, 5000)
	if err != nil {
		a.fileStatus = err.Error()
		a.win.Invalidate()
		return
	}
	rows := make([]fileRow, len(entries))
	for i, e := range entries {
		rows[i] = fileRow{Entry: e}
	}
	a.fileRows = rows
	a.fileStatus = fmt.Sprintf("%d items", len(rows))
	a.win.Invalidate()
}

func (a *App) doDownload(vpath, baseName string) {
	home, _ := os.UserHomeDir()
	dest := filepath.Join(home, "Downloads", "MyMesh", baseName)
	a.fileStatus = "Downloading " + baseName + "..."
	a.win.Invalidate()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	conn, done, err := a.dialSelected(ctx)
	if err != nil {
		a.fileStatus = err.Error()
		a.win.Invalidate()
		return
	}
	defer done()
	n, _, err := core.RemoteDownload(ctx, conn, vpath, dest)
	if err != nil {
		a.fileStatus = err.Error()
	} else {
		a.fileStatus = fmt.Sprintf("Downloaded %d bytes -> %s", n, dest)
	}
	a.win.Invalidate()
}

func (a *App) doUploadWithPicker() {
	if a.currentPath == "" {
		a.fileStatus = "Open a shared folder first before uploading."
		a.win.Invalidate()
		return
	}
	localPath, err := pickLocalFile()
	if err != nil || localPath == "" {
		if err != nil {
			a.fileStatus = err.Error()
			a.win.Invalidate()
		}
		return
	}
	remotePath := a.currentPath + "/" + filepath.Base(localPath)
	a.fileStatus = "Uploading " + filepath.Base(localPath) + "..."
	a.win.Invalidate()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	conn, done, err := a.dialSelected(ctx)
	if err != nil {
		a.fileStatus = err.Error()
		a.win.Invalidate()
		return
	}
	defer done()
	if _, err := core.RemoteUpload(ctx, conn, localPath, remotePath, core.Phase0ChunkSize, false, 0); err != nil {
		a.fileStatus = err.Error()
	} else {
		a.fileStatus = "Uploaded -> " + remotePath
		a.doListFiles()
	}
	a.win.Invalidate()
}

func (a *App) doRunAction() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, done, err := a.dialSelected(ctx)
	if err != nil {
		a.actOutput = err.Error()
		a.win.Invalidate()
		return
	}
	defer done()
	res, err := core.RemoteRunAction(ctx, conn, strings.TrimSpace(a.actIDEd.Text()), nil)
	if err != nil {
		a.actOutput = err.Error()
	} else {
		a.actOutput = fmt.Sprintf("Exit: %d\n\n%s", res.ExitCode, res.Output)
	}
	a.win.Invalidate()
}

func (a *App) doLoadAudit() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, done, err := a.dialSelected(ctx)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	defer done()
	entries, _, err := core.RemoteAuditRead(ctx, conn, 0, 100)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	a.auditRows = entries
	a.win.Invalidate()
}

func (a *App) doDestroy() {
	salt, _ := hex.DecodeString(a.manifest.Lock.SaltHex)
	lockPriv, _, err := core.DeriveLockKey(a.lockPassEd.Text(), salt, a.manifest.Lock.Passes, a.manifest.Lock.MemoryKiB, a.manifest.Lock.Lanes)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	dm, err := core.BuildDestroyMessage(a.manifest.GroupID, lockPriv)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	if err := core.NewHubClient(a.hubAddr, a.manifest.HubPin).PostTombstone(dm); err != nil {
		a.setStatus(err.Error())
		return
	}
	_ = core.NewTombstoneStore(filepath.Join(a.dataDir, "tombstones.json")).AcceptDestroy(a.manifest, dm, filepath.Join(a.dataDir, "manifest.json"))
	a.refreshState()
	a.setStatus("Group destroyed and tombstone recorded.")
}
