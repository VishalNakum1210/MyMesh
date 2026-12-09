package gui

import (
	"image"
	"image/color"

	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"
)

// Palette holds Obsidian & Signal Emerald colors for Dark and Light themes.
type Palette struct {
	Dark      bool
	Bg        color.NRGBA
	Surface   color.NRGBA
	Surface2  color.NRGBA
	Border    color.NRGBA
	Text      color.NRGBA
	Muted     color.NRGBA
	Primary   color.NRGBA
	Secondary color.NRGBA
	WarnBg    color.NRGBA
	WarnFg    color.NRGBA
	Danger    color.NRGBA
	Offline   color.NRGBA
}

var DarkPalette = Palette{
	Dark:      true,
	Bg:        color.NRGBA{R: 0x0D, G: 0x11, B: 0x17, A: 0xFF},
	Surface:   color.NRGBA{R: 0x16, G: 0x1B, B: 0x22, A: 0xFF},
	Surface2:  color.NRGBA{R: 0x1C, G: 0x22, B: 0x2B, A: 0xFF},
	Border:    color.NRGBA{R: 0x26, G: 0x2C, B: 0x36, A: 0xFF},
	Text:      color.NRGBA{R: 0xF1, G: 0xF5, B: 0xF9, A: 0xFF},
	Muted:     color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF},
	Primary:   color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 0xFF},
	Secondary: color.NRGBA{R: 0x22, G: 0xD3, B: 0xEE, A: 0xFF},
	WarnBg:    color.NRGBA{R: 0x2A, G: 0x1F, B: 0x0D, A: 0xFF},
	WarnFg:    color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 0xFF},
	Danger:    color.NRGBA{R: 0xEF, G: 0x44, B: 0x44, A: 0xFF},
	Offline:   color.NRGBA{R: 0x64, G: 0x74, B: 0x8B, A: 0xFF},
}

var LightPalette = Palette{
	Dark:      false,
	Bg:        color.NRGBA{R: 0xF8, G: 0xFA, B: 0xFC, A: 0xFF},
	Surface:   color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	Surface2:  color.NRGBA{R: 0xF1, G: 0xF5, B: 0xF9, A: 0xFF},
	Border:    color.NRGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF},
	Text:      color.NRGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0xFF},
	Muted:     color.NRGBA{R: 0x47, G: 0x55, B: 0x69, A: 0xFF},
	Primary:   color.NRGBA{R: 0x05, G: 0x96, B: 0x69, A: 0xFF},
	Secondary: color.NRGBA{R: 0x08, G: 0x91, B: 0xB2, A: 0xFF},
	WarnBg:    color.NRGBA{R: 0xFE, G: 0xF3, B: 0xC7, A: 0xFF},
	WarnFg:    color.NRGBA{R: 0xB4, G: 0x53, B: 0x09, A: 0xFF},
	Danger:    color.NRGBA{R: 0xDC, G: 0x26, B: 0x26, A: 0xFF},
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

func labeledInput(gtx layout.Context, th *material.Theme, p Palette, label string, ed *widget.Editor, hint string) layout.Dimensions {
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			lbl := material.Body2(th, label)
			lbl.Color = p.Muted
			lbl.TextSize = unit.Sp(12)
			return layout.Inset{Bottom: unit.Dp(4)}.Layout(gtx, lbl.Layout)
		}),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return fillBox(gtx, p.Surface2, p.Border, unit.Dp(8), func(gtx layout.Context) layout.Dimensions {
				return layout.UniformInset(unit.Dp(9)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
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
	b.CornerRadius = unit.Dp(8)
	b.TextSize = unit.Sp(13)
	b.Inset = layout.Inset{Top: unit.Dp(8), Bottom: unit.Dp(8), Left: unit.Dp(14), Right: unit.Dp(14)}
	return b.Layout(gtx)
}
