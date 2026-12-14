package gui

import (
	"image"
	"image/color"
	"math"
	"time"

	"gioui.org/font"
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
	Sidebar:       color.NRGBA{R: 0x06, G: 0x0D, B: 0x10, A: 0xE6},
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
		iconCol = p.Primary
	} else if btn.Hovered() {
		fg = p.SidebarText
		iconCol = p.SidebarText
	}
	return layout.Inset{Bottom: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx layout.Context) layout.Dimensions {
				sz := gtx.Constraints.Min
				if active && sz.X > 0 && sz.Y > 0 {
					pillOp := cachedImageOp(cacheKey{kind: "nav_active_v2", w: sz.X, h: sz.Y}, func(cw, ch int) *image.NRGBA {
						img := image.NewNRGBA(image.Rect(0, 0, cw, ch))
						rad := float64(gtx.Dp(10))
						for y := 0; y < ch; y++ {
							for x := 0; x < cw; x++ {
								d := rrectSDF(float64(x)+0.5, float64(y)+0.5, 0, 0, float64(cw), float64(ch), rad)
								if d <= 0 {
									t := float64(x) / float64(cw)
									c := mixNRGBA(
										color.NRGBA{R: 16, G: 68, B: 50, A: 215},
										color.NRGBA{R: 11, G: 34, B: 28, A: 140},
										t,
									)
									blendPixel(img, x, y, c)
									if d > -1.15 {
										borderC := mixNRGBA(
											color.NRGBA{R: 52, G: 211, B: 153, A: 165},
											color.NRGBA{R: 30, G: 85, B: 66, A: 90},
											t,
										)
										blendPixel(img, x, y, borderC)
									}
								}
							}
						}
						return img
					})
					defer clip.Rect{Max: sz}.Push(gtx.Ops).Pop()
					pillOp.Add(gtx.Ops)
					paint.PaintOp{}.Add(gtx.Ops)

					barPad := gtx.Dp(6)
					bar := clip.UniformRRect(image.Rectangle{
						Min: image.Pt(gtx.Dp(2), barPad),
						Max: image.Pt(gtx.Dp(5), max(barPad+4, sz.Y-barPad)),
					}, gtx.Dp(2))
					paint.FillShape(gtx.Ops, p.Primary, bar.Op(gtx.Ops))
				} else if btn.Hovered() {
					rr := clip.UniformRRect(image.Rectangle{Max: sz}, gtx.Dp(10))
					paint.FillShape(gtx.Ops, color.NRGBA{R: 0x13, G: 0x24, B: 0x29, A: 0xCC}, rr.Op(gtx.Ops))
					paint.FillShape(gtx.Ops, color.NRGBA{R: 0x22, G: 0x3C, B: 0x42, A: 0xB0}, clip.Stroke{Path: rr.Path(gtx.Ops), Width: 1.0}.Op())
				}
				return layout.Dimensions{Size: sz}
			}),
			layout.Stacked(func(gtx layout.Context) layout.Dimensions {
				return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Inset{Top: unit.Dp(9.5), Bottom: unit.Dp(9.5), Left: unit.Dp(15), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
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
								sz := gtx.Dp(20)
								gtx.Constraints.Min = image.Pt(sz, sz)
								return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
									return drawNavIcon(gtx, k, iconCol, unit.Dp(15))
								})
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								l := material.Body2(th, text)
								l.Color = fg
								l.TextSize = unit.Sp(13.5)
								if active {
									l.Font.Weight = font.SemiBold
								}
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

// drawNavIcon draws smooth, anti-aliased SDF icons for sidebar, headers, cards, and quick actions.
func drawNavIcon(gtx layout.Context, kind string, col color.NRGBA, size unit.Dp) layout.Dimensions {
	return drawSmoothNavIcon(gtx, kind, col, size)
}

func emeraldCheckBox(gtx layout.Context, p Palette, b *widget.Bool) layout.Dimensions {
	return b.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		sz := gtx.Dp(18)
		bg := color.NRGBA{R: 0x0B, G: 0x11, B: 0x15, A: 0xFF}
		if !p.Dark {
			bg = p.Surface2
		}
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
