package gui

import (
	"image"
	"image/color"
	"math"
	"strings"
	"time"

	"gioui.org/f32"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"
)

// Palette holds the MyMesh desktop theme colors.
type Palette struct {
	Dark          bool
	Bg            color.NRGBA
	Sidebar       color.NRGBA
	SidebarActive color.NRGBA
	SidebarCard   color.NRGBA
	SidebarBorder color.NRGBA
	SidebarText   color.NRGBA
	SidebarMuted  color.NRGBA
	Surface       color.NRGBA
	Surface2      color.NRGBA
	Border        color.NRGBA
	Text          color.NRGBA
	Muted         color.NRGBA
	Primary       color.NRGBA
	PrimaryDark   color.NRGBA
	PrimaryBg     color.NRGBA
	PrimaryBorder color.NRGBA
	Secondary     color.NRGBA
	SecondaryBg   color.NRGBA
	Purple        color.NRGBA
	PurpleBg      color.NRGBA
	WarnBg        color.NRGBA
	WarnFg        color.NRGBA
	Danger        color.NRGBA
	DangerBg      color.NRGBA
	Offline       color.NRGBA
}

var LightPalette = Palette{
	Dark:          false,
	Bg:            color.NRGBA{R: 0xF5, G: 0xF7, B: 0xFA, A: 0xFF},
	Sidebar:       color.NRGBA{R: 0x0F, G: 0x17, B: 0x1A, A: 0xFF},
	SidebarActive: color.NRGBA{R: 0x10, G: 0x32, B: 0x27, A: 0xFF},
	SidebarCard:   color.NRGBA{R: 0x0E, G: 0x2A, B: 0x22, A: 0xFF},
	SidebarBorder: color.NRGBA{R: 0x18, G: 0x44, B: 0x36, A: 0xFF},
	SidebarText:   color.NRGBA{R: 0xF8, G: 0xFA, B: 0xFC, A: 0xFF},
	SidebarMuted:  color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF},
	Surface:       color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	Surface2:      color.NRGBA{R: 0xF1, G: 0xF5, B: 0xF9, A: 0xFF},
	Border:        color.NRGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF},
	Text:          color.NRGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0xFF},
	Muted:         color.NRGBA{R: 0x64, G: 0x74, B: 0x8B, A: 0xFF},
	Primary:       color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 0xFF},
	PrimaryDark:   color.NRGBA{R: 0x05, G: 0x96, B: 0x69, A: 0xFF},
	PrimaryBg:     color.NRGBA{R: 0xE8, G: 0xF8, B: 0xF0, A: 0xFF},
	PrimaryBorder: color.NRGBA{R: 0xCB, G: 0xEE, B: 0xDB, A: 0xFF},
	Secondary:     color.NRGBA{R: 0x25, G: 0x63, B: 0xEB, A: 0xFF},
	SecondaryBg:   color.NRGBA{R: 0xDB, G: 0xEA, B: 0xFE, A: 0xFF},
	Purple:        color.NRGBA{R: 0x7C, G: 0x3A, B: 0xED, A: 0xFF},
	PurpleBg:      color.NRGBA{R: 0xED, G: 0xE9, B: 0xFE, A: 0xFF},
	WarnBg:        color.NRGBA{R: 0xFE, G: 0xF3, B: 0xC7, A: 0xFF},
	WarnFg:        color.NRGBA{R: 0xB4, G: 0x53, B: 0x09, A: 0xFF},
	Danger:        color.NRGBA{R: 0xE1, G: 0x1D, B: 0x48, A: 0xFF},
	DangerBg:      color.NRGBA{R: 0xFF, G: 0xE4, B: 0xE6, A: 0xFF},
	Offline:       color.NRGBA{R: 0x64, G: 0x74, B: 0x8B, A: 0xFF},
}

var DarkPalette = Palette{
	Dark:          true,
	Bg:            color.NRGBA{R: 0x0B, G: 0x0F, B: 0x17, A: 0xFF},
	Sidebar:       color.NRGBA{R: 0x0F, G: 0x14, B: 0x1D, A: 0xFF},
	SidebarActive: color.NRGBA{R: 0x10, G: 0x32, B: 0x27, A: 0xFF},
	SidebarCard:   color.NRGBA{R: 0x0E, G: 0x2A, B: 0x22, A: 0xFF},
	SidebarBorder: color.NRGBA{R: 0x18, G: 0x44, B: 0x36, A: 0xFF},
	SidebarText:   color.NRGBA{R: 0xF8, G: 0xFA, B: 0xFC, A: 0xFF},
	SidebarMuted:  color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF},
	Surface:       color.NRGBA{R: 0x14, G: 0x1B, B: 0x26, A: 0xFF},
	Surface2:      color.NRGBA{R: 0x1C, G: 0x25, B: 0x33, A: 0xFF},
	Border:        color.NRGBA{R: 0x25, G: 0x30, B: 0x42, A: 0xFF},
	Text:          color.NRGBA{R: 0xF8, G: 0xFA, B: 0xFC, A: 0xFF},
	Muted:         color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF},
	Primary:       color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 0xFF},
	PrimaryDark:   color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 0xFF},
	PrimaryBg:     color.NRGBA{R: 0x0E, G: 0x2E, B: 0x25, A: 0xFF},
	PrimaryBorder: color.NRGBA{R: 0x18, G: 0x44, B: 0x36, A: 0xFF},
	Secondary:     color.NRGBA{R: 0x38, G: 0xBD, B: 0xF8, A: 0xFF},
	SecondaryBg:   color.NRGBA{R: 0x13, G: 0x2A, B: 0x45, A: 0xFF},
	Purple:        color.NRGBA{R: 0xA7, G: 0x8B, B: 0xFA, A: 0xFF},
	PurpleBg:      color.NRGBA{R: 0x25, G: 0x1B, B: 0x42, A: 0xFF},
	WarnBg:        color.NRGBA{R: 0x2B, G: 0x20, B: 0x0E, A: 0xFF},
	WarnFg:        color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 0xFF},
	Danger:        color.NRGBA{R: 0xF4, G: 0x3F, B: 0x5E, A: 0xFF},
	DangerBg:      color.NRGBA{R: 0x2D, G: 0x12, B: 0x19, A: 0xFF},
	Offline:       color.NRGBA{R: 0x64, G: 0x74, B: 0x8B, A: 0xFF},
}

func applyPalette(th *material.Theme, p Palette) {
	th.Palette.Bg = p.Bg
	th.Palette.Fg = p.Text
	th.Palette.ContrastBg = p.PrimaryDark
	th.Palette.ContrastFg = color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
}

func fillBox(gtx layout.Context, bg, border color.NRGBA, radius unit.Dp, w layout.Widget) layout.Dimensions {
	return layout.Background{}.Layout(gtx,
		func(gtx layout.Context) layout.Dimensions {
			r := gtx.Dp(radius)
			rr := clip.UniformRRect(image.Rectangle{Max: gtx.Constraints.Min}, r)
			paint.FillShape(gtx.Ops, border, rr.Op(gtx.Ops))
			inner := image.Rectangle{
				Min: image.Pt(1, 1),
				Max: image.Pt(max(1, gtx.Constraints.Min.X-1), max(1, gtx.Constraints.Min.Y-1)),
			}
			irr := clip.UniformRRect(inner, max(0, r-1))
			paint.FillShape(gtx.Ops, bg, irr.Op(gtx.Ops))
			return layout.Dimensions{Size: gtx.Constraints.Min}
		},
		w,
	)
}

func pillBadge(gtx layout.Context, th *material.Theme, text string, bg, fg color.NRGBA) layout.Dimensions {
	return fillBox(gtx, bg, bg, unit.Dp(99), func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			l := material.Caption(th, text)
			l.Color = fg
			l.TextSize = unit.Sp(11)
			return l.Layout(gtx)
		})
	})
}

func dotPillBadge(gtx layout.Context, th *material.Theme, text string, bg, border, dotCol, fg color.NRGBA) layout.Dimensions {
	return fillBox(gtx, bg, border, unit.Dp(99), func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					sz := gtx.Dp(7)
					rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(sz, sz)}, sz/2)
					paint.FillShape(gtx.Ops, dotCol, rr.Op(gtx.Ops))
					return layout.Dimensions{Size: image.Pt(sz, sz)}
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					l := material.Caption(th, text)
					l.Color = fg
					l.TextSize = unit.Sp(11.5)
					return l.Layout(gtx)
				}),
			)
		})
	})
}

func labeledInput(gtx layout.Context, th *material.Theme, p Palette, label string, ed *widget.Editor, hint string) layout.Dimensions {
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			lbl := material.Body2(th, label)
			lbl.Color = p.Muted
			lbl.TextSize = unit.Sp(12)
			return layout.Inset{Bottom: unit.Dp(4)}.Layout(gtx, lbl.Layout)
		}),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return fillBox(gtx, p.Surface2, p.Border, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
				return layout.UniformInset(unit.Dp(10)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					e := material.Editor(th, ed, hint)
					e.Color = p.Text
					e.HintColor = p.Muted
					e.TextSize = unit.Sp(13)
					return e.Layout(gtx)
				})
			})
		}),
	)
}

func actionBtn(gtx layout.Context, th *material.Theme, btn *widget.Clickable, text string, bg, fg color.NRGBA) layout.Dimensions {
	b := material.Button(th, btn, text)
	b.Background = bg
	b.Color = fg
	b.CornerRadius = unit.Dp(10)
	b.TextSize = unit.Sp(13)
	b.Inset = layout.Inset{Top: unit.Dp(9), Bottom: unit.Dp(9), Left: unit.Dp(16), Right: unit.Dp(16)}
	return b.Layout(gtx)
}

func outlineBtn(gtx layout.Context, th *material.Theme, p Palette, btn *widget.Clickable, text string) layout.Dimensions {
	bg := p.Surface
	if btn.Hovered() {
		bg = p.Surface2
	}
	return fillBox(gtx, bg, p.Border, unit.Dp(9), func(gtx layout.Context) layout.Dimensions {
		return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(7), Bottom: unit.Dp(7), Left: unit.Dp(13), Right: unit.Dp(13)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				l := material.Body2(th, text)
				l.Color = p.Text
				l.TextSize = unit.Sp(12.5)
				return l.Layout(gtx)
			})
		})
	})
}

func sidebarNavButton(gtx layout.Context, th *material.Theme, p Palette, btn *widget.Clickable, iconKind, text string, active bool) layout.Dimensions {
	bg := p.Sidebar
	fg := p.SidebarMuted
	iconCol := p.SidebarMuted
	if active {
		bg = p.SidebarActive
		fg = p.SidebarText
		iconCol = p.SidebarText
	} else if btn.Hovered() {
		bg = color.NRGBA{R: 0x19, G: 0x23, B: 0x28, A: 0xFF}
		fg = p.SidebarText
		iconCol = p.SidebarText
	}
	return layout.Inset{Bottom: unit.Dp(3)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx layout.Context) layout.Dimensions {
				r := gtx.Dp(9)
				rr := clip.UniformRRect(image.Rectangle{Max: gtx.Constraints.Min}, r)
				paint.FillShape(gtx.Ops, bg, rr.Op(gtx.Ops))
				if active {
					bar := clip.UniformRRect(image.Rectangle{
						Min: image.Pt(0, gtx.Dp(6)),
						Max: image.Pt(gtx.Dp(3), max(gtx.Dp(12), gtx.Constraints.Min.Y-gtx.Dp(6))),
					}, gtx.Dp(2))
					paint.FillShape(gtx.Ops, p.Primary, bar.Op(gtx.Ops))
				}
				return layout.Dimensions{Size: gtx.Constraints.Min}
			}),
			layout.Stacked(func(gtx layout.Context) layout.Dimensions {
				return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Inset{Top: unit.Dp(9), Bottom: unit.Dp(9), Left: unit.Dp(14), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return drawNavIcon(gtx, iconKind, iconCol, unit.Dp(16))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(11)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(th, text)
								l.Color = fg
								l.TextSize = unit.Sp(13.5)
								return l.Layout(gtx)
							}),
						)
					})
				})
			}),
		)
	})
}

func animatedPulseBar(gtx layout.Context, p Palette, active bool) layout.Dimensions {
	h := gtx.Dp(3)
	w := gtx.Constraints.Max.X
	if !active || w <= 0 {
		return layout.Dimensions{Size: image.Pt(w, h)}
	}
	gtx.Execute(op.InvalidateCmd{At: gtx.Now.Add(16 * time.Millisecond)})
	t := float64(gtx.Now.UnixMilli()%1200) / 1200.0
	pos := 0.5 - 0.5*math.Cos(t*2*math.Pi)
	barW := max(60, w/4)
	x := int(pos * float64(w-barW))

	rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(w, h)}, h/2)
	paint.FillShape(gtx.Ops, p.Surface2, rr.Op(gtx.Ops))

	bar := clip.UniformRRect(image.Rectangle{Min: image.Pt(x, 0), Max: image.Pt(x+barW, h)}, h/2)
	paint.FillShape(gtx.Ops, p.Primary, bar.Op(gtx.Ops))
	return layout.Dimensions{Size: image.Pt(w, h)}
}

// drawMeshLogo renders the 3-node green M-shaped MyMesh logo.
func drawMeshLogo(gtx layout.Context, col color.NRGBA, size unit.Dp) layout.Dimensions {
	s := float32(gtx.Dp(size))
	stroke := max(float32(2.2), s*0.11)

	pts := []f32.Point{
		f32.Pt(s*0.16, s*0.78),
		f32.Pt(s*0.16, s*0.26),
		f32.Pt(s*0.50, s*0.58),
		f32.Pt(s*0.84, s*0.26),
		f32.Pt(s*0.84, s*0.78),
	}
	var p clip.Path
	p.Begin(gtx.Ops)
	p.MoveTo(pts[0])
	for _, pt := range pts[1:] {
		p.LineTo(pt)
	}
	paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: stroke}.Op())

	r := s * 0.12
	for _, c := range []f32.Point{pts[0], pts[1], pts[2], pts[3], pts[4]} {
		rect := image.Rectangle{
			Min: image.Pt(int(c.X-r), int(c.Y-r)),
			Max: image.Pt(int(c.X+r), int(c.Y+r)),
		}
		rr := clip.UniformRRect(rect, int(r)+1)
		paint.FillShape(gtx.Ops, col, rr.Op(gtx.Ops))
	}
	return layout.Dimensions{Size: image.Pt(int(s), int(s))}
}

// drawNavIcon draws crisp vector icons for sidebar, cards, and quick actions.
func drawNavIcon(gtx layout.Context, kind string, col color.NRGBA, size unit.Dp) layout.Dimensions {
	s := float32(gtx.Dp(size))
	sw := max(float32(1.5), s*0.095)

	switch kind {
	case "home":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.50, s*0.12))
		p.LineTo(f32.Pt(s*0.88, s*0.44))
		p.LineTo(f32.Pt(s*0.80, s*0.44))
		p.LineTo(f32.Pt(s*0.80, s*0.86))
		p.LineTo(f32.Pt(s*0.60, s*0.86))
		p.LineTo(f32.Pt(s*0.60, s*0.58))
		p.LineTo(f32.Pt(s*0.40, s*0.58))
		p.LineTo(f32.Pt(s*0.40, s*0.86))
		p.LineTo(f32.Pt(s*0.20, s*0.86))
		p.LineTo(f32.Pt(s*0.20, s*0.44))
		p.LineTo(f32.Pt(s*0.12, s*0.44))
		p.Close()
		paint.FillShape(gtx.Ops, col, clip.Outline{Path: p.End()}.Op())
	case "files":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.12, s*0.22))
		p.LineTo(f32.Pt(s*0.42, s*0.22))
		p.LineTo(f32.Pt(s*0.50, s*0.32))
		p.LineTo(f32.Pt(s*0.88, s*0.32))
		p.LineTo(f32.Pt(s*0.88, s*0.80))
		p.LineTo(f32.Pt(s*0.12, s*0.80))
		p.Close()
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "actions":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.56, s*0.10))
		p.LineTo(f32.Pt(s*0.22, s*0.54))
		p.LineTo(f32.Pt(s*0.50, s*0.54))
		p.LineTo(f32.Pt(s*0.42, s*0.90))
		p.LineTo(f32.Pt(s*0.78, s*0.44))
		p.LineTo(f32.Pt(s*0.50, s*0.44))
		p.Close()
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "terminal":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.18, s*0.28))
		p.LineTo(f32.Pt(s*0.44, s*0.50))
		p.LineTo(f32.Pt(s*0.18, s*0.72))
		p.MoveTo(f32.Pt(s*0.50, s*0.74))
		p.LineTo(f32.Pt(s*0.82, s*0.74))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "shield":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.50, s*0.10))
		p.LineTo(f32.Pt(s*0.84, s*0.24))
		p.LineTo(f32.Pt(s*0.84, s*0.52))
		p.QuadTo(f32.Pt(s*0.84, s*0.78), f32.Pt(s*0.50, s*0.90))
		p.QuadTo(f32.Pt(s*0.16, s*0.78), f32.Pt(s*0.16, s*0.52))
		p.LineTo(f32.Pt(s*0.16, s*0.24))
		p.Close()
		paint.FillShape(gtx.Ops, col, clip.Outline{Path: p.End()}.Op())
		// Inner white check
		var chk clip.Path
		chk.Begin(gtx.Ops)
		chk.MoveTo(f32.Pt(s*0.35, s*0.51))
		chk.LineTo(f32.Pt(s*0.46, s*0.62))
		chk.LineTo(f32.Pt(s*0.66, s*0.40))
		paint.FillShape(gtx.Ops, color.NRGBA{R: 255, G: 255, B: 255, A: 255}, clip.Stroke{Path: chk.End(), Width: sw}.Op())
	case "audit":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.22, s*0.14))
		p.LineTo(f32.Pt(s*0.64, s*0.14))
		p.LineTo(f32.Pt(s*0.78, s*0.28))
		p.LineTo(f32.Pt(s*0.78, s*0.86))
		p.LineTo(f32.Pt(s*0.22, s*0.86))
		p.Close()
		p.MoveTo(f32.Pt(s*0.34, s*0.46))
		p.LineTo(f32.Pt(s*0.66, s*0.46))
		p.MoveTo(f32.Pt(s*0.34, s*0.64))
		p.LineTo(f32.Pt(s*0.66, s*0.64))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "settings":
		rr := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.24), int(s*0.24)),
			Max: image.Pt(int(s*0.76), int(s*0.76)),
		}, int(s*0.26))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: rr.Path(gtx.Ops), Width: sw * 1.4}.Op())
		dot := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.42), int(s*0.42)),
			Max: image.Pt(int(s*0.58), int(s*0.58)),
		}, int(s*0.08))
		paint.FillShape(gtx.Ops, col, dot.Op(gtx.Ops))
	case "info":
		rr := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.14), int(s*0.14)),
			Max: image.Pt(int(s*0.86), int(s*0.86)),
		}, int(s*0.36))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: rr.Path(gtx.Ops), Width: sw}.Op())
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.50, s*0.44))
		p.LineTo(f32.Pt(s*0.50, s*0.70))
		p.MoveTo(f32.Pt(s*0.50, s*0.30))
		p.LineTo(f32.Pt(s*0.50, s*0.34))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw * 1.2}.Op())
	case "moon":
		rr := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.20), int(s*0.20)),
			Max: image.Pt(int(s*0.80), int(s*0.80)),
		}, int(s*0.30))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: rr.Path(gtx.Ops), Width: sw * 1.1}.Op())
	case "upload":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.50, s*0.76))
		p.LineTo(f32.Pt(s*0.50, s*0.24))
		p.MoveTo(f32.Pt(s*0.28, s*0.44))
		p.LineTo(f32.Pt(s*0.50, s*0.22))
		p.LineTo(f32.Pt(s*0.72, s*0.44))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "download":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.50, s*0.22))
		p.LineTo(f32.Pt(s*0.50, s*0.74))
		p.MoveTo(f32.Pt(s*0.28, s*0.54))
		p.LineTo(f32.Pt(s*0.50, s*0.76))
		p.LineTo(f32.Pt(s*0.72, s*0.54))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "play":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.28, s*0.20))
		p.LineTo(f32.Pt(s*0.78, s*0.50))
		p.LineTo(f32.Pt(s*0.28, s*0.80))
		p.Close()
		paint.FillShape(gtx.Ops, col, clip.Outline{Path: p.End()}.Op())
	}
	return layout.Dimensions{Size: image.Pt(int(s), int(s))}
}

// drawOSBadge renders the 42x42dp soft-tinted platform icon tile for device cards.
func drawOSBadge(gtx layout.Context, p Palette, platform string) layout.Dimensions {
	plat := strings.ToLower(platform)
	boxBg := p.SecondaryBg
	fg := p.Secondary
	switch {
	case strings.Contains(plat, "linux"), strings.Contains(plat, "ubuntu"):
		boxBg = p.PurpleBg
		fg = p.Purple
	case strings.Contains(plat, "android"):
		boxBg = p.PrimaryBg
		fg = p.PrimaryDark
	}
	return fillBox(gtx, boxBg, boxBg, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
		sz := gtx.Dp(42)
		gtx.Constraints.Min = image.Pt(sz, sz)
		return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			s := float32(gtx.Dp(20))
			switch {
			case strings.Contains(plat, "windows"):
				// 4-pane Windows grid
				gap := int(s * 0.10)
				half := int(s*0.44)
				for row := 0; row < 2; row++ {
					for col := 0; col < 2; col++ {
						x0 := col * (half + gap)
						y0 := row * (half + gap)
						rr := clip.UniformRRect(image.Rectangle{
							Min: image.Pt(x0, y0),
							Max: image.Pt(x0+half, y0+half),
						}, 1)
						paint.FillShape(gtx.Ops, fg, rr.Op(gtx.Ops))
					}
				}
				return layout.Dimensions{Size: image.Pt(int(s), int(s))}
			case strings.Contains(plat, "android"):
				// Android head dome + eyes
				dome := clip.UniformRRect(image.Rectangle{
					Min: image.Pt(int(s*0.14), int(s*0.32)),
					Max: image.Pt(int(s*0.86), int(s*0.82)),
				}, int(s*0.26))
				paint.FillShape(gtx.Ops, fg, dome.Op(gtx.Ops))
				var ant clip.Path
				ant.Begin(gtx.Ops)
				ant.MoveTo(f32.Pt(s*0.34, s*0.34))
				ant.LineTo(f32.Pt(s*0.24, s*0.16))
				ant.MoveTo(f32.Pt(s*0.66, s*0.34))
				ant.LineTo(f32.Pt(s*0.76, s*0.16))
				paint.FillShape(gtx.Ops, fg, clip.Stroke{Path: ant.End(), Width: max(float32(1.6), s*0.09)}.Op())
				return layout.Dimensions{Size: image.Pt(int(s), int(s))}
			default:
				// Linux penguin/terminal badge
				body := clip.UniformRRect(image.Rectangle{
					Min: image.Pt(int(s*0.20), int(s*0.12)),
					Max: image.Pt(int(s*0.80), int(s*0.88)),
				}, int(s*0.28))
				paint.FillShape(gtx.Ops, color.NRGBA{R: 0x1E, G: 0x29, B: 0x3B, A: 0xFF}, body.Op(gtx.Ops))
				belly := clip.UniformRRect(image.Rectangle{
					Min: image.Pt(int(s*0.32), int(s*0.42)),
					Max: image.Pt(int(s*0.68), int(s*0.82)),
				}, int(s*0.16))
				paint.FillShape(gtx.Ops, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}, belly.Op(gtx.Ops))
				beak := clip.UniformRRect(image.Rectangle{
					Min: image.Pt(int(s*0.42), int(s*0.30)),
					Max: image.Pt(int(s*0.58), int(s*0.40)),
				}, int(s*0.05))
				paint.FillShape(gtx.Ops, color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 0xFF}, beak.Op(gtx.Ops))
				return layout.Dimensions{Size: image.Pt(int(s), int(s))}
			}
		})
	})
}
