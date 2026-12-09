package gui

import (
	"image"
	"image/color"
	"math"
	"time"

	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"
)

// Palette holds the modern Obsidian / Midnight Slate & Signal Emerald theme.
type Palette struct {
	Dark      bool
	Bg        color.NRGBA
	Sidebar   color.NRGBA
	Surface   color.NRGBA
	Surface2  color.NRGBA
	Border    color.NRGBA
	Text      color.NRGBA
	Muted     color.NRGBA
	Primary   color.NRGBA
	PrimaryBg color.NRGBA
	Secondary color.NRGBA
	WarnBg    color.NRGBA
	WarnFg    color.NRGBA
	Danger    color.NRGBA
	DangerBg  color.NRGBA
	Offline   color.NRGBA
}

var DarkPalette = Palette{
	Dark:      true,
	Bg:        color.NRGBA{R: 0x0B, G: 0x0F, B: 0x17, A: 0xFF},
	Sidebar:   color.NRGBA{R: 0x0F, G: 0x14, B: 0x1F, A: 0xFF},
	Surface:   color.NRGBA{R: 0x14, G: 0x1B, B: 0x26, A: 0xFF},
	Surface2:  color.NRGBA{R: 0x1C, G: 0x25, B: 0x33, A: 0xFF},
	Border:    color.NRGBA{R: 0x25, G: 0x30, B: 0x42, A: 0xFF},
	Text:      color.NRGBA{R: 0xF8, G: 0xFA, B: 0xFC, A: 0xFF},
	Muted:     color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF},
	Primary:   color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 0xFF},
	PrimaryBg: color.NRGBA{R: 0x0E, G: 0x2E, B: 0x25, A: 0xFF},
	Secondary: color.NRGBA{R: 0x38, G: 0xBD, B: 0xF8, A: 0xFF},
	WarnBg:    color.NRGBA{R: 0x2B, G: 0x20, B: 0x0E, A: 0xFF},
	WarnFg:    color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 0xFF},
	Danger:    color.NRGBA{R: 0xF4, G: 0x3F, B: 0x5E, A: 0xFF},
	DangerBg:  color.NRGBA{R: 0x2D, G: 0x12, B: 0x19, A: 0xFF},
	Offline:   color.NRGBA{R: 0x64, G: 0x74, B: 0x8B, A: 0xFF},
}

var LightPalette = Palette{
	Dark:      false,
	Bg:        color.NRGBA{R: 0xF4, G: 0xF7, B: 0xFB, A: 0xFF},
	Sidebar:   color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	Surface:   color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	Surface2:  color.NRGBA{R: 0xEE, G: 0xF2, B: 0xF7, A: 0xFF},
	Border:    color.NRGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF},
	Text:      color.NRGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0xFF},
	Muted:     color.NRGBA{R: 0x47, G: 0x55, B: 0x69, A: 0xFF},
	Primary:   color.NRGBA{R: 0x05, G: 0x96, B: 0x69, A: 0xFF},
	PrimaryBg: color.NRGBA{R: 0xDC, G: 0xFC, B: 0xE7, A: 0xFF},
	Secondary: color.NRGBA{R: 0x02, G: 0x84, B: 0xC7, A: 0xFF},
	WarnBg:    color.NRGBA{R: 0xFE, G: 0xF3, B: 0xC7, A: 0xFF},
	WarnFg:    color.NRGBA{R: 0xB4, G: 0x53, B: 0x09, A: 0xFF},
	Danger:    color.NRGBA{R: 0xE1, G: 0x1D, B: 0x48, A: 0xFF},
	DangerBg:  color.NRGBA{R: 0xFF, G: 0xE4, B: 0xE6, A: 0xFF},
	Offline:   color.NRGBA{R: 0x64, G: 0x74, B: 0x8B, A: 0xFF},
}

func applyPalette(th *material.Theme, p Palette) {
	th.Palette.Bg = p.Bg
	th.Palette.Fg = p.Text
	th.Palette.ContrastBg = p.Primary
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

func navButton(gtx layout.Context, th *material.Theme, p Palette, btn *widget.Clickable, text string, active bool) layout.Dimensions {
	bg := p.Sidebar
	fg := p.Muted
	if active {
		bg = p.PrimaryBg
		fg = p.Primary
	} else if btn.Hovered() {
		bg = p.Surface2
		fg = p.Text
	}
	return layout.Inset{Bottom: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return fillBox(gtx, bg, bg, unit.Dp(10), func(gtx layout.Context) layout.Dimensions {
			return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				gtx.Constraints.Min.X = gtx.Constraints.Max.X
				return layout.Inset{Top: unit.Dp(10), Bottom: unit.Dp(10), Left: unit.Dp(14), Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					l := material.Body2(th, text)
					l.Color = fg
					l.TextSize = unit.Sp(14)
					return l.Layout(gtx)
				})
			})
		})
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
