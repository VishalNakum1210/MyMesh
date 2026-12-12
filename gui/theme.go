package gui

import (
	"image"
	"image/color"
	"math"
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

var DarkPalette = Palette{
	Dark:          true,
	Bg:            color.NRGBA{R: 0x07, G: 0x0C, B: 0x10, A: 0xFF},
	Sidebar:       color.NRGBA{R: 0x0A, G: 0x0F, B: 0x14, A: 0xCE},
	SidebarActive: color.NRGBA{R: 0x13, G: 0x52, B: 0x3D, A: 0xFF},
	SidebarCard:   color.NRGBA{R: 0x0C, G: 0x28, B: 0x20, A: 0xDE},
	SidebarBorder: color.NRGBA{R: 0x1E, G: 0x55, B: 0x42, A: 0xFF},
	SidebarText:   color.NRGBA{R: 0xF8, G: 0xFA, B: 0xFC, A: 0xFF},
	SidebarMuted:  color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF},
	Surface:       color.NRGBA{R: 0x0F, G: 0x16, B: 0x1C, A: 0xD6},
	Surface2:      color.NRGBA{R: 0x17, G: 0x21, B: 0x28, A: 0xEB},
	Border:        color.NRGBA{R: 0x26, G: 0x33, B: 0x3D, A: 0xFF},
	Text:          color.NRGBA{R: 0xF8, G: 0xFA, B: 0xFC, A: 0xFF},
	Muted:         color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF},
	Primary:       color.NRGBA{R: 0x34, G: 0xD3, B: 0x99, A: 0xFF},
	PrimaryDark:   color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 0xFF},
	PrimaryBg:     color.NRGBA{R: 0x12, G: 0x3B, B: 0x2E, A: 0xFF},
	PrimaryBorder: color.NRGBA{R: 0x22, G: 0x5E, B: 0x49, A: 0xFF},
	Secondary:     color.NRGBA{R: 0x38, G: 0xBD, B: 0xF8, A: 0xFF},
	SecondaryBg:   color.NRGBA{R: 0x12, G: 0x2C, B: 0x47, A: 0xFF},
	Purple:        color.NRGBA{R: 0xA7, G: 0x8B, B: 0xFA, A: 0xFF},
	PurpleBg:      color.NRGBA{R: 0x23, G: 0x1A, B: 0x42, A: 0xFF},
	WarnBg:        color.NRGBA{R: 0x2C, G: 0x21, B: 0x12, A: 0xFF},
	WarnFg:        color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 0xFF},
	Danger:        color.NRGBA{R: 0xF4, G: 0x3F, B: 0x5E, A: 0xFF},
	DangerBg:      color.NRGBA{R: 0x2D, G: 0x12, B: 0x19, A: 0xFF},
	Offline:       color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF},
}

var LightPalette = Palette{
	Dark:          false,
	Bg:            color.NRGBA{R: 0xF3, G: 0xF7, B: 0xF6, A: 0xFF},
	Sidebar:       color.NRGBA{R: 0x0E, G: 0x16, B: 0x1A, A: 0xFA},
	SidebarActive: color.NRGBA{R: 0x13, G: 0x52, B: 0x3D, A: 0xFF},
	SidebarCard:   color.NRGBA{R: 0x0E, G: 0x2A, B: 0x22, A: 0xFF},
	SidebarBorder: color.NRGBA{R: 0x1E, G: 0x55, B: 0x42, A: 0xFF},
	SidebarText:   color.NRGBA{R: 0xF8, G: 0xFA, B: 0xFC, A: 0xFF},
	SidebarMuted:  color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF},
	Surface:       color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xF5},
	Surface2:      color.NRGBA{R: 0xEE, G: 0xF2, B: 0xF6, A: 0xFF},
	Border:        color.NRGBA{R: 0xD9, G: 0xE2, B: 0xEC, A: 0xFF},
	Text:          color.NRGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0xFF},
	Muted:         color.NRGBA{R: 0x64, G: 0x74, B: 0x8B, A: 0xFF},
	Primary:       color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 0xFF},
	PrimaryDark:   color.NRGBA{R: 0x05, G: 0x96, B: 0x69, A: 0xFF},
	PrimaryBg:     color.NRGBA{R: 0xE6, G: 0xF7, B: 0xEF, A: 0xFF},
	PrimaryBorder: color.NRGBA{R: 0xBB, G: 0xE9, B: 0xD3, A: 0xFF},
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

func applyPalette(th *material.Theme, p Palette) {
	th.Palette.Bg = p.Bg
	th.Palette.Fg = p.Text
	th.Palette.ContrastBg = p.PrimaryDark
	th.Palette.ContrastFg = color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
}

func fillBox(gtx layout.Context, bg, border color.NRGBA, radius unit.Dp, w layout.Widget) layout.Dimensions {
	return layout.Background{}.Layout(gtx,
		func(gtx layout.Context) layout.Dimensions {
			sz := gtx.Constraints.Min
			if sz.X <= 0 || sz.Y <= 0 {
				return layout.Dimensions{Size: sz}
			}
			r := min(gtx.Dp(radius), min(sz.X, sz.Y)/2)
			rect := image.Rectangle{Max: sz}
			rr := clip.UniformRRect(rect, r)
			if bg.A > 0 {
				paint.FillShape(gtx.Ops, bg, rr.Op(gtx.Ops))
			}
			if border.A > 0 && border != bg {
				paint.FillShape(gtx.Ops, border, clip.Stroke{Path: rr.Path(gtx.Ops), Width: 1.15}.Op())
			}
			return layout.Dimensions{Size: sz}
		},
		w,
	)
}

func pillButton(gtx layout.Context, bg, border color.NRGBA, radius unit.Dp, btn *widget.Clickable, w layout.Widget) layout.Dimensions {
	return fillBox(gtx, bg, border, radius, func(gtx layout.Context) layout.Dimensions {
		return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			sz := gtx.Constraints.Min
			dims := w(gtx)
			if sz.X > dims.Size.X {
				dims.Size.X = sz.X
			}
			return dims
		})
	})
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
		return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(9), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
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

func outlineIconBtn(gtx layout.Context, th *material.Theme, p Palette, btn *widget.Clickable, leftIcon, text, rightIcon string) layout.Dimensions {
	bg := p.Surface2
	if btn.Hovered() {
		bg = p.PrimaryBg
	}
	return pillButton(gtx, bg, p.Border, unit.Dp(9), btn, func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			var parts []layout.FlexChild
			if leftIcon != "" {
				parts = append(parts,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return drawNavIcon(gtx, leftIcon, p.Text, unit.Dp(13))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				)
			}
			if text != "" {
				parts = append(parts, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					l := material.Body2(th, text)
					l.Color = p.Text
					l.TextSize = unit.Sp(12.5)
					return l.Layout(gtx)
				}))
			}
			if rightIcon != "" {
				if text != "" {
					parts = append(parts, layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout))
				}
				parts = append(parts, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return drawNavIcon(gtx, rightIcon, p.Text, unit.Dp(13))
				}))
			}
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx, parts...)
		})
	})
}

func sidebarNavButton(gtx layout.Context, th *material.Theme, p Palette, btn *widget.Clickable, iconKind, text string, active bool) layout.Dimensions {
	fg := p.SidebarMuted
	iconCol := p.SidebarMuted
	if active {
		fg = p.SidebarText
		iconCol = p.SidebarText
	} else if btn.Hovered() {
		fg = p.SidebarText
		iconCol = p.SidebarText
	}
	return layout.Inset{Bottom: unit.Dp(3)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx layout.Context) layout.Dimensions {
				sz := gtx.Constraints.Min
				if active && sz.X > 0 && sz.Y > 0 {
					// Smooth emerald left-to-right active gradient pill + radiant left emerald bar.
					pillOp := cachedImageOp(cacheKey{kind: "nav_active", w: sz.X, h: sz.Y}, func(cw, ch int) *image.NRGBA {
						img := image.NewNRGBA(image.Rect(0, 0, cw, ch))
						rad := float64(gtx.Dp(9))
						for y := 0; y < ch; y++ {
							for x := 0; x < cw; x++ {
								d := rrectSDF(float64(x)+0.5, float64(y)+0.5, 0, 0, float64(cw), float64(ch), rad)
								if d <= 0 {
									t := float64(x) / float64(cw)
									alpha := uint8(175.0 * (1.0 - 0.65*t))
									blendPixel(img, x, y, color.NRGBA{R: 24, G: 96, B: 70, A: alpha})
									if d > -1.0 {
										blendPixel(img, x, y, color.NRGBA{R: 48, G: 168, B: 122, A: uint8(120.0 * (1.0 - t))})
									}
								}
							}
						}
						return img
					})
					defer clip.Rect{Max: sz}.Push(gtx.Ops).Pop()
					pillOp.Add(gtx.Ops)
					paint.PaintOp{}.Add(gtx.Ops)

					bar := clip.UniformRRect(image.Rectangle{
						Min: image.Pt(0, 0),
						Max: image.Pt(gtx.Dp(4), sz.Y),
					}, gtx.Dp(2))
					paint.FillShape(gtx.Ops, p.Primary, bar.Op(gtx.Ops))
				} else if btn.Hovered() {
					rr := clip.UniformRRect(image.Rectangle{Max: sz}, gtx.Dp(9))
					paint.FillShape(gtx.Ops, color.NRGBA{R: 0x1A, G: 0x26, B: 0x2D, A: 0xC0}, rr.Op(gtx.Ops))
				}
				return layout.Dimensions{Size: sz}
			}),
			layout.Stacked(func(gtx layout.Context) layout.Dimensions {
				return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Inset{Top: unit.Dp(9), Bottom: unit.Dp(9), Left: unit.Dp(16), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								k := iconKind
								if k == "home" && !active {
									k = "home_outline"
								} else if k == "files" && active {
									k = "files_filled"
								} else if k == "actions" && active {
									k = "actions_filled"
								}
								return drawNavIcon(gtx, k, iconCol, unit.Dp(16))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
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
	h := gtx.Dp(2)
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

// drawMeshLogo renders the glowing emerald 5-node M-shaped MyMesh logo matching the mockup.
func drawMeshLogo(gtx layout.Context, col color.NRGBA, size unit.Dp) layout.Dimensions {
	s := float32(gtx.Dp(size))
	si := int(s)
	imgOp := cachedImageOp(cacheKey{kind: "brand_logo", w: si, h: si}, func(cw, ch int) *image.NRGBA {
		img := image.NewNRGBA(image.Rect(0, 0, cw, ch))
		fw, fh := float64(cw), float64(ch)
		pts := [][2]float64{
			{fw * 0.22, fh * 0.78},
			{fw * 0.22, fh * 0.26},
			{fw * 0.50, fh * 0.54},
			{fw * 0.78, fh * 0.26},
			{fw * 0.78, fh * 0.78},
		}
		// Soft ambient emerald halo behind the M
		for y := 0; y < ch; y++ {
			for x := 0; x < cw; x++ {
				dx := (float64(x) - fw*0.5) / (fw * 0.42)
				dy := (float64(y) - fh*0.52) / (fh * 0.42)
				glow := math.Exp(-(dx*dx + dy*dy)) * 0.34
				if glow > 0.01 {
					blendPixel(img, x, y, color.NRGBA{R: 16, G: 205, B: 140, A: uint8(glow * 255)})
				}
			}
		}
		// Smooth connecting thick lines
		for i := 0; i < len(pts)-1; i++ {
			x0, y0 := pts[i][0], pts[i][1]
			x1, y1 := pts[i+1][0], pts[i+1][1]
			for t := 0.0; t <= 1.0; t += 0.025 {
				px := x0 + (x1-x0)*t
				py := y0 + (y1-y0)*t
				drawSmoothCircle(img, px, py, max(1.8, fw*0.072), mixNRGBA(color.NRGBA{R: 52, G: 211, B: 153, A: 255}, color.NRGBA{R: 16, G: 185, B: 129, A: 255}, t))
			}
		}
		// Glowing vertex circles
		for _, pt := range pts {
			drawSmoothCircle(img, pt[0], pt[1], max(3.0, fw*0.13), color.NRGBA{R: 52, G: 211, B: 153, A: 95})
			drawSmoothCircle(img, pt[0], pt[1], max(2.2, fw*0.095), color.NRGBA{R: 74, G: 222, B: 168, A: 255})
		}
		return img
	})
	defer clip.Rect{Max: image.Pt(si, si)}.Push(gtx.Ops).Pop()
	imgOp.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
	return layout.Dimensions{Size: image.Pt(si, si)}
}

// drawNavIcon draws crisp vector icons for sidebar, headers, cards, and quick actions.
func drawNavIcon(gtx layout.Context, kind string, col color.NRGBA, size unit.Dp) layout.Dimensions {
	s := float32(gtx.Dp(size))
	sw := max(float32(1.4), s*0.092)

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
	case "home_outline":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.50, s*0.14))
		p.LineTo(f32.Pt(s*0.86, s*0.44))
		p.LineTo(f32.Pt(s*0.78, s*0.44))
		p.LineTo(f32.Pt(s*0.78, s*0.85))
		p.LineTo(f32.Pt(s*0.59, s*0.85))
		p.LineTo(f32.Pt(s*0.59, s*0.58))
		p.LineTo(f32.Pt(s*0.41, s*0.58))
		p.LineTo(f32.Pt(s*0.41, s*0.85))
		p.LineTo(f32.Pt(s*0.22, s*0.85))
		p.LineTo(f32.Pt(s*0.22, s*0.44))
		p.LineTo(f32.Pt(s*0.14, s*0.44))
		p.Close()
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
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
	case "files_filled":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.12, s*0.20))
		p.LineTo(f32.Pt(s*0.42, s*0.20))
		p.LineTo(f32.Pt(s*0.50, s*0.30))
		p.LineTo(f32.Pt(s*0.88, s*0.30))
		p.LineTo(f32.Pt(s*0.88, s*0.82))
		p.LineTo(f32.Pt(s*0.12, s*0.82))
		p.Close()
		paint.FillShape(gtx.Ops, col, clip.Outline{Path: p.End()}.Op())
	case "actions_filled":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.58, s*0.08))
		p.LineTo(f32.Pt(s*0.20, s*0.54))
		p.LineTo(f32.Pt(s*0.48, s*0.54))
		p.LineTo(f32.Pt(s*0.40, s*0.92))
		p.LineTo(f32.Pt(s*0.80, s*0.44))
		p.LineTo(f32.Pt(s*0.52, s*0.44))
		p.Close()
		paint.FillShape(gtx.Ops, col, clip.Outline{Path: p.End()}.Op())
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
	case "terminal_box":
		rr := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.10), int(s*0.16)),
			Max: image.Pt(int(s*0.90), int(s*0.84)),
		}, int(s*0.14))
		paint.FillShape(gtx.Ops, col, rr.Op(gtx.Ops))
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.26, s*0.36))
		p.LineTo(f32.Pt(s*0.45, s*0.50))
		p.LineTo(f32.Pt(s*0.26, s*0.64))
		p.MoveTo(f32.Pt(s*0.52, s*0.64))
		p.LineTo(f32.Pt(s*0.74, s*0.64))
		paint.FillShape(gtx.Ops, color.NRGBA{R: 255, G: 255, B: 255, A: 255}, clip.Stroke{Path: p.End(), Width: sw}.Op())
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
		var chk clip.Path
		chk.Begin(gtx.Ops)
		chk.MoveTo(f32.Pt(s*0.35, s*0.51))
		chk.LineTo(f32.Pt(s*0.46, s*0.62))
		chk.LineTo(f32.Pt(s*0.66, s*0.40))
		paint.FillShape(gtx.Ops, color.NRGBA{R: 12, G: 24, B: 20, A: 255}, clip.Stroke{Path: chk.End(), Width: sw * 1.1}.Op())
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
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: rr.Path(gtx.Ops), Width: sw * 1.35}.Op())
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
	case "sun":
		dot := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.32), int(s*0.32)),
			Max: image.Pt(int(s*0.68), int(s*0.68)),
		}, int(s*0.18))
		paint.FillShape(gtx.Ops, col, dot.Op(gtx.Ops))
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.50, s*0.10))
		p.LineTo(f32.Pt(s*0.50, s*0.22))
		p.MoveTo(f32.Pt(s*0.50, s*0.78))
		p.LineTo(f32.Pt(s*0.50, s*0.90))
		p.MoveTo(f32.Pt(s*0.10, s*0.50))
		p.LineTo(f32.Pt(s*0.22, s*0.50))
		p.MoveTo(f32.Pt(s*0.78, s*0.50))
		p.LineTo(f32.Pt(s*0.90, s*0.50))
		p.MoveTo(f32.Pt(s*0.22, s*0.22))
		p.LineTo(f32.Pt(s*0.30, s*0.30))
		p.MoveTo(f32.Pt(s*0.70, s*0.70))
		p.LineTo(f32.Pt(s*0.78, s*0.78))
		p.MoveTo(f32.Pt(s*0.78, s*0.22))
		p.LineTo(f32.Pt(s*0.70, s*0.30))
		p.MoveTo(f32.Pt(s*0.30, s*0.70))
		p.LineTo(f32.Pt(s*0.22, s*0.78))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "moon":
		si := int(s)
		moonOp := cachedImageOp(cacheKey{kind: "moon_crescent", w: si, h: si, flag: col.R > 128}, func(cw, ch int) *image.NRGBA {
			img := image.NewNRGBA(image.Rect(0, 0, cw, ch))
			fw, fh := float64(cw), float64(ch)
			cx, cy, rOuter := fw*0.48, fh*0.50, fw*0.38
			cutX, cutY, rCut := fw*0.64, fh*0.38, fw*0.32
			for y := 0; y < ch; y++ {
				for x := 0; x < cw; x++ {
					fx, fy := float64(x)+0.5, float64(y)+0.5
					d1 := math.Hypot(fx-cx, fy-cy) - rOuter
					d2 := math.Hypot(fx-cutX, fy-cutY) - rCut
					// Crescent SDF = max(d1, -d2)
					d := max(d1, -d2)
					if d < 0.7 {
						cov := 1.0
						if d > -0.7 {
							cov = (0.7 - d) / 1.4
						}
						cc := col
						cc.A = uint8(float64(col.A) * cov)
						img.SetNRGBA(x, y, cc)
					}
				}
			}
			return img
		})
		defer clip.Rect{Max: image.Pt(si, si)}.Push(gtx.Ops).Pop()
		moonOp.Add(gtx.Ops)
		paint.PaintOp{}.Add(gtx.Ops)
	case "copy":
		var p clip.Path
		p.Begin(gtx.Ops)
		// Front rect
		p.MoveTo(f32.Pt(s*0.34, s*0.34))
		p.LineTo(f32.Pt(s*0.84, s*0.34))
		p.LineTo(f32.Pt(s*0.84, s*0.86))
		p.LineTo(f32.Pt(s*0.34, s*0.86))
		p.Close()
		// Back overlapping corner
		p.MoveTo(f32.Pt(s*0.18, s*0.66))
		p.LineTo(f32.Pt(s*0.18, s*0.16))
		p.LineTo(f32.Pt(s*0.66, s*0.16))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "monitor":
		rr := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.10), int(s*0.16)),
			Max: image.Pt(int(s*0.90), int(s*0.72)),
		}, int(s*0.08))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: rr.Path(gtx.Ops), Width: sw}.Op())
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.50, s*0.72))
		p.LineTo(f32.Pt(s*0.50, s*0.86))
		p.MoveTo(f32.Pt(s*0.30, s*0.86))
		p.LineTo(f32.Pt(s*0.70, s*0.86))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "clock":
		rr := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.12), int(s*0.12)),
			Max: image.Pt(int(s*0.88), int(s*0.88)),
		}, int(s*0.38))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: rr.Path(gtx.Ops), Width: sw}.Op())
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.50, s*0.30))
		p.LineTo(f32.Pt(s*0.50, s*0.52))
		p.LineTo(f32.Pt(s*0.68, s*0.62))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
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
	case "dots":
		r := max(1, int(s*0.10))
		for _, fx := range []float32{0.22, 0.50, 0.78} {
			cx, cy := int(s*fx), int(s*0.50)
			rr := clip.UniformRRect(image.Rectangle{
				Min: image.Pt(cx-r, cy-r),
				Max: image.Pt(cx+r, cy+r),
			}, r)
			paint.FillShape(gtx.Ops, col, rr.Op(gtx.Ops))
		}
	case "arrow_right":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.16, s*0.50))
		p.LineTo(f32.Pt(s*0.80, s*0.50))
		p.MoveTo(f32.Pt(s*0.56, s*0.24))
		p.LineTo(f32.Pt(s*0.82, s*0.50))
		p.LineTo(f32.Pt(s*0.56, s*0.76))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "arrow_left":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.84, s*0.50))
		p.LineTo(f32.Pt(s*0.20, s*0.50))
		p.MoveTo(f32.Pt(s*0.44, s*0.24))
		p.LineTo(f32.Pt(s*0.18, s*0.50))
		p.LineTo(f32.Pt(s*0.44, s*0.76))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "refresh":
		// Crisp double-arc refresh loop with directional arrowheads
		var p clip.Path
		p.Begin(gtx.Ops)
		cx, cy, r := s*0.50, s*0.50, s*0.32
		// Top arc: 205 deg -> 25 deg
		for deg := 205.0; deg <= 345.0; deg += 15.0 {
			rad := deg * math.Pi / 180.0
			pt := f32.Pt(cx+r*float32(math.Cos(rad)), cy+r*float32(math.Sin(rad)))
			if deg == 205.0 {
				p.MoveTo(pt)
			} else {
				p.LineTo(pt)
			}
		}
		// Bottom arc: 25 deg -> 165 deg
		for deg := 25.0; deg <= 165.0; deg += 15.0 {
			rad := deg * math.Pi / 180.0
			pt := f32.Pt(cx+r*float32(math.Cos(rad)), cy+r*float32(math.Sin(rad)))
			if deg == 25.0 {
				p.MoveTo(pt)
			} else {
				p.LineTo(pt)
			}
		}
		// Arrowhead on top-right
		p.MoveTo(f32.Pt(s*0.72, s*0.22))
		p.LineTo(f32.Pt(s*0.82, s*0.40))
		p.LineTo(f32.Pt(s*0.64, s*0.42))
		// Arrowhead on bottom-left
		p.MoveTo(f32.Pt(s*0.28, s*0.78))
		p.LineTo(f32.Pt(s*0.18, s*0.60))
		p.LineTo(f32.Pt(s*0.36, s*0.58))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "files_outline_emerald":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.12, s*0.22))
		p.LineTo(f32.Pt(s*0.44, s*0.22))
		p.LineTo(f32.Pt(s*0.52, s*0.34))
		p.LineTo(f32.Pt(s*0.88, s*0.34))
		p.LineTo(f32.Pt(s*0.88, s*0.80))
		p.LineTo(f32.Pt(s*0.12, s*0.80))
		p.Close()
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: max(float32(2.2), s*0.10)}.Op())
	case "chevron_right":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.36, s*0.22))
		p.LineTo(f32.Pt(s*0.68, s*0.50))
		p.LineTo(f32.Pt(s*0.36, s*0.78))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "sort_chevrons":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.28, s*0.38))
		p.LineTo(f32.Pt(s*0.50, s*0.18))
		p.LineTo(f32.Pt(s*0.72, s*0.38))
		p.MoveTo(f32.Pt(s*0.28, s*0.62))
		p.LineTo(f32.Pt(s*0.50, s*0.82))
		p.LineTo(f32.Pt(s*0.72, s*0.62))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: max(float32(1.2), sw*0.85)}.Op())
	case "doc_outline":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.24, s*0.14))
		p.LineTo(f32.Pt(s*0.62, s*0.14))
		p.LineTo(f32.Pt(s*0.78, s*0.30))
		p.LineTo(f32.Pt(s*0.78, s*0.86))
		p.LineTo(f32.Pt(s*0.24, s*0.86))
		p.Close()
		p.MoveTo(f32.Pt(s*0.38, s*0.48))
		p.LineTo(f32.Pt(s*0.64, s*0.48))
		p.MoveTo(f32.Pt(s*0.38, s*0.65))
		p.LineTo(f32.Pt(s*0.64, s*0.65))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "doc_file":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.22, s*0.12))
		p.LineTo(f32.Pt(s*0.62, s*0.12))
		p.LineTo(f32.Pt(s*0.80, s*0.30))
		p.LineTo(f32.Pt(s*0.80, s*0.88))
		p.LineTo(f32.Pt(s*0.22, s*0.88))
		p.Close()
		paint.FillShape(gtx.Ops, col, clip.Outline{Path: p.End()}.Op())
		var lines clip.Path
		lines.Begin(gtx.Ops)
		lines.MoveTo(f32.Pt(s*0.36, s*0.48))
		lines.LineTo(f32.Pt(s*0.66, s*0.48))
		lines.MoveTo(f32.Pt(s*0.36, s*0.66))
		lines.LineTo(f32.Pt(s*0.60, s*0.66))
		paint.FillShape(gtx.Ops, color.NRGBA{R: 15, G: 22, B: 28, A: 210}, clip.Stroke{Path: lines.End(), Width: max(float32(1.2), s*0.08)}.Op())
	case "check":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.22, s*0.52))
		p.LineTo(f32.Pt(s*0.42, s*0.72))
		p.LineTo(f32.Pt(s*0.78, s*0.30))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: max(float32(1.8), sw*1.1)}.Op())
	case "close":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.26, s*0.26))
		p.LineTo(f32.Pt(s*0.74, s*0.74))
		p.MoveTo(f32.Pt(s*0.74, s*0.26))
		p.LineTo(f32.Pt(s*0.26, s*0.74))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "chevron_down":
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.22, s*0.36))
		p.LineTo(f32.Pt(s*0.50, s*0.66))
		p.LineTo(f32.Pt(s*0.78, s*0.36))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "grid_4":
		half := int(s * 0.36)
		gap := int(s * 0.14)
		off := int(s * 0.08)
		r := max(1, int(s*0.08))
		for row := 0; row < 2; row++ {
			for c := 0; c < 2; c++ {
				x0 := off + c*(half+gap)
				y0 := off + row*(half+gap)
				rr := clip.UniformRRect(image.Rectangle{
					Min: image.Pt(x0, y0),
					Max: image.Pt(x0+half, y0+half),
				}, r)
				paint.FillShape(gtx.Ops, col, rr.Op(gtx.Ops))
			}
		}
	case "disk_stack":
		// Crisp cylinder database stack (top oval cap + 2 curved layers)
		topCap := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.18), int(s*0.14)),
			Max: image.Pt(int(s*0.82), int(s*0.36)),
		}, int(s*0.11))
		paint.FillShape(gtx.Ops, col, topCap.Op(gtx.Ops))
		for i := 0; i < 2; i++ {
			y0 := int(s * (0.42 + float32(i)*0.22))
			y1 := y0 + int(s*0.16)
			band := clip.UniformRRect(image.Rectangle{
				Min: image.Pt(int(s*0.18), y0),
				Max: image.Pt(int(s*0.82), y1),
			}, int(s*0.07))
			paint.FillShape(gtx.Ops, col, band.Op(gtx.Ops))
		}
	case "broom":
		// Angled handle + collar + wide flared broom head
		var handle clip.Path
		handle.Begin(gtx.Ops)
		handle.MoveTo(f32.Pt(s*0.76, s*0.14))
		handle.LineTo(f32.Pt(s*0.52, s*0.44))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: handle.End(), Width: max(float32(2.0), sw*1.25)}.Op())
		var collar clip.Path
		collar.Begin(gtx.Ops)
		collar.MoveTo(f32.Pt(s*0.36, s*0.38))
		collar.LineTo(f32.Pt(s*0.66, s*0.50))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: collar.End(), Width: max(float32(2.4), sw*1.5)}.Op())
		var head clip.Path
		head.Begin(gtx.Ops)
		head.MoveTo(f32.Pt(s*0.35, s*0.44))
		head.LineTo(f32.Pt(s*0.63, s*0.55))
		head.LineTo(f32.Pt(s*0.54, s*0.84))
		head.LineTo(f32.Pt(s*0.16, s*0.72))
		head.Close()
		paint.FillShape(gtx.Ops, col, clip.Outline{Path: head.End()}.Op())
	case "logout":
		var p clip.Path
		p.Begin(gtx.Ops)
		// Door frame on left
		p.MoveTo(f32.Pt(s*0.52, s*0.18))
		p.LineTo(f32.Pt(s*0.20, s*0.18))
		p.LineTo(f32.Pt(s*0.20, s*0.82))
		p.LineTo(f32.Pt(s*0.52, s*0.82))
		// Arrow pointing right out
		p.MoveTo(f32.Pt(s*0.42, s*0.50))
		p.LineTo(f32.Pt(s*0.86, s*0.50))
		p.MoveTo(f32.Pt(s*0.66, s*0.30))
		p.LineTo(f32.Pt(s*0.86, s*0.50))
		p.LineTo(f32.Pt(s*0.66, s*0.70))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "fullscreen":
		var p clip.Path
		p.Begin(gtx.Ops)
		// Top-left bracket
		p.MoveTo(f32.Pt(s*0.14, s*0.36))
		p.LineTo(f32.Pt(s*0.14, s*0.14))
		p.LineTo(f32.Pt(s*0.36, s*0.14))
		// Top-right bracket
		p.MoveTo(f32.Pt(s*0.64, s*0.14))
		p.LineTo(f32.Pt(s*0.86, s*0.14))
		p.LineTo(f32.Pt(s*0.86, s*0.36))
		// Bottom-right bracket
		p.MoveTo(f32.Pt(s*0.86, s*0.64))
		p.LineTo(f32.Pt(s*0.86, s*0.86))
		p.LineTo(f32.Pt(s*0.64, s*0.86))
		// Bottom-left bracket
		p.MoveTo(f32.Pt(s*0.36, s*0.86))
		p.LineTo(f32.Pt(s*0.14, s*0.86))
		p.LineTo(f32.Pt(s*0.14, s*0.64))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "lock", "lock_open":
		// Rounded body
		body := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.20), int(s*0.44)),
			Max: image.Pt(int(s*0.80), int(s*0.88)),
		}, int(s*0.10))
		paint.FillShape(gtx.Ops, col, body.Op(gtx.Ops))
		// Keyhole
		paint.FillShape(gtx.Ops, color.NRGBA{R: 10, G: 24, B: 18, A: 230}, clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.44), int(s*0.58)),
			Max: image.Pt(int(s*0.56), int(s*0.74)),
		}, int(s*0.05)).Op(gtx.Ops))
		// Shackle
		var sh clip.Path
		sh.Begin(gtx.Ops)
		if kind == "lock" {
			sh.MoveTo(f32.Pt(s*0.32, s*0.44))
			sh.LineTo(f32.Pt(s*0.32, s*0.28))
			sh.QuadTo(f32.Pt(s*0.50, s*0.10), f32.Pt(s*0.68, s*0.28))
			sh.LineTo(f32.Pt(s*0.68, s*0.44))
		} else {
			sh.MoveTo(f32.Pt(s*0.32, s*0.44))
			sh.LineTo(f32.Pt(s*0.32, s*0.26))
			sh.QuadTo(f32.Pt(s*0.50, s*0.08), f32.Pt(s*0.68, s*0.26))
		}
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: sh.End(), Width: max(float32(1.8), sw*1.1)}.Op())
	case "swap_arrows":
		var p clip.Path
		p.Begin(gtx.Ops)
		// Top arrow right ->
		p.MoveTo(f32.Pt(s*0.16, s*0.34))
		p.LineTo(f32.Pt(s*0.82, s*0.34))
		p.MoveTo(f32.Pt(s*0.64, s*0.18))
		p.LineTo(f32.Pt(s*0.84, s*0.34))
		p.LineTo(f32.Pt(s*0.64, s*0.50))
		// Bottom arrow <- left
		p.MoveTo(f32.Pt(s*0.84, s*0.68))
		p.LineTo(f32.Pt(s*0.18, s*0.68))
		p.MoveTo(f32.Pt(s*0.36, s*0.52))
		p.LineTo(f32.Pt(s*0.16, s*0.68))
		p.LineTo(f32.Pt(s*0.36, s*0.84))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	case "alert_circle":
		rr := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.10), int(s*0.10)),
			Max: image.Pt(int(s*0.90), int(s*0.90)),
		}, int(s*0.40))
		paint.FillShape(gtx.Ops, col, rr.Op(gtx.Ops))
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(s*0.50, s*0.28))
		p.LineTo(f32.Pt(s*0.50, s*0.56))
		p.MoveTo(f32.Pt(s*0.50, s*0.68))
		p.LineTo(f32.Pt(s*0.50, s*0.74))
		paint.FillShape(gtx.Ops, color.NRGBA{R: 20, G: 18, B: 12, A: 245}, clip.Stroke{Path: p.End(), Width: max(float32(2.0), sw*1.2)}.Op())
	case "trash":
		var p clip.Path
		p.Begin(gtx.Ops)
		// Lid
		p.MoveTo(f32.Pt(s*0.18, s*0.28))
		p.LineTo(f32.Pt(s*0.82, s*0.28))
		p.MoveTo(f32.Pt(s*0.38, s*0.28))
		p.LineTo(f32.Pt(s*0.38, s*0.16))
		p.LineTo(f32.Pt(s*0.62, s*0.16))
		p.LineTo(f32.Pt(s*0.62, s*0.28))
		// Bin body
		p.MoveTo(f32.Pt(s*0.26, s*0.32))
		p.LineTo(f32.Pt(s*0.32, s*0.86))
		p.LineTo(f32.Pt(s*0.68, s*0.86))
		p.LineTo(f32.Pt(s*0.74, s*0.32))
		// Inner slats
		p.MoveTo(f32.Pt(s*0.44, s*0.44))
		p.LineTo(f32.Pt(s*0.44, s*0.74))
		p.MoveTo(f32.Pt(s*0.56, s*0.44))
		p.LineTo(f32.Pt(s*0.56, s*0.74))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	}
	return layout.Dimensions{Size: image.Pt(int(s), int(s))}
}

func emeraldCheckBox(gtx layout.Context, p Palette, b *widget.Bool) layout.Dimensions {
	return b.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		sz := gtx.Dp(18)
		bg := color.NRGBA{R: 0x0B, G: 0x11, B: 0x15, A: 0xFF}
		br := p.Border
		if b.Value {
			bg = p.PrimaryDark
			br = p.Primary
		}
		return fillBox(gtx, bg, br, unit.Dp(4.5), func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min = image.Pt(sz, sz)
			if !b.Value {
				return layout.Dimensions{Size: image.Pt(sz, sz)}
			}
			return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return drawNavIcon(gtx, "check", color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}, unit.Dp(12))
			})
		})
	})
}
