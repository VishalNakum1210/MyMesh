package gui

import (
	"image"
	"image/color"
	"math"
	"strings"
	"sync"

	"gioui.org/f32"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
)

type cacheKey struct {
	kind string
	w    int
	h    int
	flag bool
}

var (
	gfxMu    sync.Mutex
	gfxCache = make(map[cacheKey]paint.ImageOp)
)

func cachedImageOp(key cacheKey, build func(w, h int) *image.NRGBA) paint.ImageOp {
	gfxMu.Lock()
	if op, ok := gfxCache[key]; ok {
		gfxMu.Unlock()
		return op
	}
	gfxMu.Unlock()

	img := build(key.w, key.h)
	op := paint.NewImageOp(img)

	gfxMu.Lock()
	if len(gfxCache) > 64 {
		gfxCache = make(map[cacheKey]paint.ImageOp)
	}
	gfxCache[key] = op
	gfxMu.Unlock()
	return op
}

func lerpU8(a, b float64, t float64) uint8 {
	if t < 0 {
		t = 0
	} else if t > 1 {
		t = 1
	}
	v := a + (b-a)*t
	if v < 0 {
		v = 0
	} else if v > 255 {
		v = 255
	}
	return uint8(v + 0.5)
}

func mixNRGBA(c1, c2 color.NRGBA, t float64) color.NRGBA {
	return color.NRGBA{
		R: lerpU8(float64(c1.R), float64(c2.R), t),
		G: lerpU8(float64(c1.G), float64(c2.G), t),
		B: lerpU8(float64(c1.B), float64(c2.B), t),
		A: lerpU8(float64(c1.A), float64(c2.A), t),
	}
}

func blendPixel(img *image.NRGBA, x, y int, c color.NRGBA) {
	if c.A == 0 || x < 0 || y < 0 || x >= img.Rect.Dx() || y >= img.Rect.Dy() {
		return
	}
	idx := img.PixOffset(x, y)
	if c.A == 255 {
		img.Pix[idx] = c.R
		img.Pix[idx+1] = c.G
		img.Pix[idx+2] = c.B
		img.Pix[idx+3] = 255
		return
	}
	sa := float64(c.A) / 255.0
	da := float64(img.Pix[idx+3]) / 255.0
	outA := sa + da*(1-sa)
	if outA <= 0 {
		return
	}
	r := (float64(c.R)*sa + float64(img.Pix[idx])*da*(1-sa)) / outA
	g := (float64(c.G)*sa + float64(img.Pix[idx+1])*da*(1-sa)) / outA
	b := (float64(c.B)*sa + float64(img.Pix[idx+2])*da*(1-sa)) / outA
	img.Pix[idx] = uint8(min(255, max(0, r)))
	img.Pix[idx+1] = uint8(min(255, max(0, g)))
	img.Pix[idx+2] = uint8(min(255, max(0, b)))
	img.Pix[idx+3] = uint8(min(255, max(0, outA*255)))
}

func rrectSDF(px, py, x0, y0, x1, y1, r float64) float64 {
	maxR := min(x1-x0, y1-y0) * 0.5
	if r > maxR {
		r = max(0, maxR)
	}
	cx := (x0 + x1) * 0.5
	cy := (y0 + y1) * 0.5
	hw := (x1-x0)*0.5 - r
	hh := (y1-y0)*0.5 - r
	if hw < 0 {
		hw = 0
	}
	if hh < 0 {
		hh = 0
	}
	dx := math.Abs(px-cx) - hw
	dy := math.Abs(py-cy) - hh
	ax := max(dx, 0)
	ay := max(dy, 0)
	return math.Sqrt(ax*ax+ay*ay) + min(max(dx, dy), 0) - r
}

func drawSmoothRRect(img *image.NRGBA, x0, y0, x1, y1, r float64, c color.NRGBA) {
	minX := max(0, int(math.Floor(x0-1)))
	maxX := min(img.Rect.Dx()-1, int(math.Ceil(x1+1)))
	minY := max(0, int(math.Floor(y0-1)))
	maxY := min(img.Rect.Dy()-1, int(math.Ceil(y1+1)))
	for y := minY; y <= maxY; y++ {
		for x := minX; x <= maxX; x++ {
			d := rrectSDF(float64(x)+0.5, float64(y)+0.5, x0, y0, x1, y1, r)
			if d < 0.7 {
				cov := 1.0
				if d > -0.7 {
					cov = (0.7 - d) / 1.4
				}
				cc := c
				cc.A = uint8(float64(c.A) * cov)
				blendPixel(img, x, y, cc)
			}
		}
	}
}

func drawSmoothCircle(img *image.NRGBA, cx, cy, rad float64, c color.NRGBA) {
	minX := max(0, int(math.Floor(cx-rad-1)))
	maxX := min(img.Rect.Dx()-1, int(math.Ceil(cx+rad+1)))
	minY := max(0, int(math.Floor(cy-rad-1)))
	maxY := min(img.Rect.Dy()-1, int(math.Ceil(cy+rad+1)))
	for y := minY; y <= maxY; y++ {
		for x := minX; x <= maxX; x++ {
			dx := float64(x) + 0.5 - cx
			dy := float64(y) + 0.5 - cy
			d := math.Sqrt(dx*dx+dy*dy) - rad
			if d < 0.7 {
				cov := 1.0
				if d > -0.7 {
					cov = (0.7 - d) / 1.4
				}
				cc := c
				cc.A = uint8(float64(c.A) * cov)
				blendPixel(img, x, y, cc)
			}
		}
	}
}

func drawSmoothEllipse(img *image.NRGBA, cx, cy, rx, ry float64, c color.NRGBA) {
	minX := max(0, int(math.Floor(cx-rx-1)))
	maxX := min(img.Rect.Dx()-1, int(math.Ceil(cx+rx+1)))
	minY := max(0, int(math.Floor(cy-ry-1)))
	maxY := min(img.Rect.Dy()-1, int(math.Ceil(cy+ry+1)))
	for y := minY; y <= maxY; y++ {
		for x := minX; x <= maxX; x++ {
			nx := (float64(x) + 0.5 - cx) / rx
			ny := (float64(y) + 0.5 - cy) / ry
			dist := math.Sqrt(nx*nx + ny*ny)
			pxDist := (dist - 1.0) * min(rx, ry)
			if pxDist < 0.7 {
				cov := 1.0
				if pxDist > -0.7 {
					cov = (0.7 - pxDist) / 1.4
				}
				cc := c
				cc.A = uint8(float64(c.A) * cov)
				blendPixel(img, x, y, cc)
			}
		}
	}
}

// paintAuroraBackground paints the obsidian + flowing emerald aurora waves matching the reference image.
func paintAuroraBackground(gtx layout.Context, dark bool) {
	size := gtx.Constraints.Max
	if size.X <= 0 || size.Y <= 0 {
		return
	}
	// Render at 1/2 resolution for crisp, silky smooth gradients and instant upload.
	rw := max(160, size.X/2)
	rh := max(100, size.Y/2)
	imgOp := cachedImageOp(cacheKey{kind: "aurora_bg", w: rw, h: rh, flag: dark}, func(w, h int) *image.NRGBA {
		img := image.NewNRGBA(image.Rect(0, 0, w, h))
		fw, fh := float64(w), float64(h)
		for y := 0; y < h; y++ {
			v := float64(y) / fh
			for x := 0; x < w; x++ {
				u := float64(x) / fw
				if !dark {
					// Light variant when Light Mode switch is flipped on.
					baseR, baseG, baseB := 241.0, 246.0, 245.0
					glow := math.Exp(-((u-0.88)*(u-0.88)*4.5 + (v-0.18)*(v-0.18)*6.0)) * 0.45
					glow += math.Exp(-((u-0.08)*(u-0.08)*8.0 + (v-0.95)*(v-0.95)*7.0)) * 0.55
					idx := img.PixOffset(x, y)
					img.Pix[idx] = uint8(min(255, baseR-glow*26))
					img.Pix[idx+1] = uint8(min(255, baseG+glow*8))
					img.Pix[idx+2] = uint8(min(255, baseB-glow*8))
					img.Pix[idx+3] = 255
					continue
				}

				// Deep obsidian slate base (#060B0E -> #091116)
				r := 6.0 + 4.0*v + 3.0*u
				g := 11.0 + 6.0*v + 4.0*u
				b := 15.0 + 6.0*v + 4.0*u

				// Flowing diagonal emerald aurora ribbon across upper-right
				wave1Y := 0.25 - 0.14*math.Sin(u*3.6-0.7) + 0.06*(1-u)
				d1 := math.Abs(v - wave1Y)
				band1 := math.Exp(-d1*d1*48.0) * smoothstep(0.35, 0.96, u)

				// Secondary soft teal crest sweeping toward bottom-right
				wave2Y := 0.88 + 0.07*math.Sin(u*4.2+0.5)
				d2 := math.Abs(v - wave2Y)
				band2 := math.Exp(-d2*d2*65.0) * (0.45 + 0.55*smoothstep(0.45, 0.98, u))

				// Bottom-left sidebar emerald aurora glow
				dxL := (u - 0.06) / 0.14
				dyL := (v - 0.96) / 0.16
				glowBL := math.Exp(-(dxL*dxL + dyL*dyL)) * 0.95

				// Soft ambient emerald halo behind top-right section
				dxTR := (u - 0.87) / 0.26
				dyTR := (v - 0.22) / 0.22
				glowTR := math.Exp(-(dxTR*dxTR + dyTR*dyTR)) * 0.72

				aurora := band1*0.65 + band2*0.42 + glowBL*0.70 + glowTR*0.55
				r += aurora * 10.0
				g += aurora * 96.0
				b += aurora * 68.0

				// Bright ridge highlight on waves
				ridge := band1*0.45 + glowBL*0.35
				g += ridge * 42.0
				b += ridge * 26.0

				idx := img.PixOffset(x, y)
				img.Pix[idx] = uint8(min(255, r))
				img.Pix[idx+1] = uint8(min(255, g))
				img.Pix[idx+2] = uint8(min(255, b))
				img.Pix[idx+3] = 255
			}
		}
		return img
	})

	defer clip.Rect{Max: size}.Push(gtx.Ops).Pop()
	scaleX := float32(size.X) / float32(rw)
	scaleY := float32(size.Y) / float32(rh)
	defer op.Affine(f32.Affine2D{}.Scale(f32.Pt(0, 0), f32.Pt(scaleX, scaleY))).Push(gtx.Ops).Pop()
	imgOp.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
}

func smoothstep(edge0, edge1, x float64) float64 {
	t := (x - edge0) / (edge1 - edge0)
	if t < 0 {
		return 0
	}
	if t > 1 {
		return 1
	}
	return t * t * (3 - 2*t)
}

// paintGlassCard draws a clean translucent glass card with crisp stroked border.
func paintGlassCard(gtx layout.Context, pal Palette, radius unit.Dp, w layout.Widget) layout.Dimensions {
	return layout.Background{}.Layout(gtx,
		func(gtx layout.Context) layout.Dimensions {
			sz := gtx.Constraints.Min
			if sz.X <= 0 || sz.Y <= 0 {
				return layout.Dimensions{Size: sz}
			}
			r := min(gtx.Dp(radius), min(sz.X, sz.Y)/2)
			rr := clip.UniformRRect(image.Rectangle{Max: sz}, r)
			paint.FillShape(gtx.Ops, pal.Surface, rr.Op(gtx.Ops))
			paint.FillShape(gtx.Ops, pal.Border, clip.Stroke{Path: rr.Path(gtx.Ops), Width: 1.15}.Op())
			return layout.Dimensions{Size: sz}
		},
		w,
	)
}

// paintDeviceGlassCard draws a device card where all siblings share identical outer glow padding for perfect alignment.
func paintDeviceGlassCard(gtx layout.Context, pal Palette, radius unit.Dp, highlighted bool, w layout.Widget) layout.Dimensions {
	pad := gtx.Dp(6)
	return layout.Background{}.Layout(gtx,
		func(gtx layout.Context) layout.Dimensions {
			sz := gtx.Constraints.Min
			if sz.X <= 0 || sz.Y <= 0 {
				return layout.Dimensions{Size: sz}
			}
			r := min(gtx.Dp(radius), min(max(1, sz.X-pad*2), max(1, sz.Y-pad*2))/2)
			if highlighted {
				glowOp := cachedImageOp(cacheKey{kind: "glow_card", w: sz.X, h: sz.Y, flag: pal.Dark}, func(cw, ch int) *image.NRGBA {
					img := image.NewNRGBA(image.Rect(0, 0, cw, ch))
					x0, y0 := float64(pad), float64(pad)
					x1, y1 := float64(cw-pad), float64(ch-pad)
					rad := float64(r)
					for y := 0; y < ch; y++ {
						for x := 0; x < cw; x++ {
							d := rrectSDF(float64(x)+0.5, float64(y)+0.5, x0, y0, x1, y1, rad)
							if d > 0 {
								glow := math.Exp(-d*0.42) * 0.50
								if glow > 0.01 {
									blendPixel(img, x, y, color.NRGBA{R: 16, G: 210, B: 145, A: uint8(glow * 255)})
								}
							} else if d > -1.6 {
								blendPixel(img, x, y, color.NRGBA{R: 52, G: 211, B: 153, A: 245})
							} else {
								t := float64(y) / float64(ch)
								var topC, botC color.NRGBA
								if pal.Dark {
									topC = color.NRGBA{R: 13, G: 38, B: 30, A: 224}
									botC = color.NRGBA{R: 9, G: 20, B: 22, A: 232}
								} else {
									topC = color.NRGBA{R: 235, G: 251, B: 245, A: 245}
									botC = color.NRGBA{R: 255, G: 255, B: 255, A: 245}
								}
								blendPixel(img, x, y, mixNRGBA(topC, botC, t))
							}
						}
					}
					return img
				})
				defer clip.Rect{Max: sz}.Push(gtx.Ops).Pop()
				glowOp.Add(gtx.Ops)
				paint.PaintOp{}.Add(gtx.Ops)
				return layout.Dimensions{Size: sz}
			}

			cardRect := image.Rectangle{
				Min: image.Pt(pad, pad),
				Max: image.Pt(max(pad+1, sz.X-pad), max(pad+1, sz.Y-pad)),
			}
			rr := clip.UniformRRect(cardRect, r)
			paint.FillShape(gtx.Ops, pal.Surface, rr.Op(gtx.Ops))
			paint.FillShape(gtx.Ops, pal.Border, clip.Stroke{Path: rr.Path(gtx.Ops), Width: 1.15}.Op())
			return layout.Dimensions{Size: sz}
		},
		func(gtx layout.Context) layout.Dimensions {
			return layout.UniformInset(unit.Dp(6)).Layout(gtx, w)
		},
	)
}

// paintBannerGlass draws the green emerald frosted Security Status Banner.
func paintBannerGlass(gtx layout.Context, pal Palette, warn bool, radius unit.Dp, w layout.Widget) layout.Dimensions {
	return layout.Background{}.Layout(gtx,
		func(gtx layout.Context) layout.Dimensions {
			sz := gtx.Constraints.Min
			if sz.X <= 0 || sz.Y <= 0 {
				return layout.Dimensions{Size: sz}
			}
			r := gtx.Dp(radius)
			flagKey := warn
			if !pal.Dark {
				flagKey = warn
			}
			_ = flagKey
			bgOp := cachedImageOp(cacheKey{kind: fmtBannerKey(pal.Dark, warn), w: sz.X, h: sz.Y, flag: warn}, func(cw, ch int) *image.NRGBA {
				img := image.NewNRGBA(image.Rect(0, 0, cw, ch))
				rad := float64(r)
				var leftC, rightC, borderC color.NRGBA
				if warn {
					if pal.Dark {
						leftC = color.NRGBA{R: 54, G: 38, B: 14, A: 215}
						rightC = color.NRGBA{R: 30, G: 24, B: 14, A: 205}
						borderC = color.NRGBA{R: 180, G: 118, B: 22, A: 220}
					} else {
						leftC = pal.WarnBg
						rightC = pal.WarnBg
						borderC = pal.WarnFg
					}
				} else if pal.Dark {
					leftC = color.NRGBA{R: 14, G: 66, B: 48, A: 210}
					rightC = color.NRGBA{R: 10, G: 36, B: 30, A: 205}
					borderC = color.NRGBA{R: 34, G: 105, B: 79, A: 220}
				} else {
					leftC = color.NRGBA{R: 230, G: 249, B: 240, A: 245}
					rightC = color.NRGBA{R: 238, G: 251, B: 245, A: 245}
					borderC = color.NRGBA{R: 167, G: 231, B: 201, A: 255}
				}
				for y := 0; y < ch; y++ {
					for x := 0; x < cw; x++ {
						d := rrectSDF(float64(x)+0.5, float64(y)+0.5, 0, 0, float64(cw), float64(ch), rad)
						if d <= 0 {
							if d > -1.3 {
								blendPixel(img, x, y, borderC)
							} else {
								t := float64(x) / float64(cw)
								blendPixel(img, x, y, mixNRGBA(leftC, rightC, t))
							}
						}
					}
				}
				return img
			})
			defer clip.Rect{Max: sz}.Push(gtx.Ops).Pop()
			bgOp.Add(gtx.Ops)
			paint.PaintOp{}.Add(gtx.Ops)
			return layout.Dimensions{Size: sz}
		},
		w,
	)
}

func fmtBannerKey(dark, warn bool) string {
	if dark && warn {
		return "banner_dw"
	}
	if dark {
		return "banner_d"
	}
	if warn {
		return "banner_lw"
	}
	return "banner_l"
}

// paintTileGlass draws the colored Quick Action card background with soft top-down gradient & crisp border.
func paintTileGlass(gtx layout.Context, keyName string, topC, botC, borderC color.NRGBA, hovered bool, w layout.Widget) layout.Dimensions {
	return layout.Background{}.Layout(gtx,
		func(gtx layout.Context) layout.Dimensions {
			sz := gtx.Constraints.Min
			if sz.X <= 0 || sz.Y <= 0 {
				return layout.Dimensions{Size: sz}
			}
			r := min(float64(gtx.Dp(12)), float64(min(sz.X, sz.Y))*0.5)
			tileOp := cachedImageOp(cacheKey{kind: "tile_" + keyName, w: sz.X, h: sz.Y, flag: hovered}, func(cw, ch int) *image.NRGBA {
				img := image.NewNRGBA(image.Rect(0, 0, cw, ch))
				tC, bC, brC := topC, botC, borderC
				if hovered {
					tC = mixNRGBA(tC, color.NRGBA{R: 255, G: 255, B: 255, A: 255}, 0.08)
					brC = mixNRGBA(brC, color.NRGBA{R: 255, G: 255, B: 255, A: 255}, 0.25)
				}
				for y := 0; y < ch; y++ {
					t := float64(y) / float64(ch)
					for x := 0; x < cw; x++ {
						d := rrectSDF(float64(x)+0.5, float64(y)+0.5, 0, 0, float64(cw), float64(ch), r)
						if d <= 0 {
							if d > -1.3 {
								blendPixel(img, x, y, brC)
							} else {
								blendPixel(img, x, y, mixNRGBA(tC, bC, t))
							}
						}
					}
				}
				return img
			})
			defer clip.Rect{Max: sz}.Push(gtx.Ops).Pop()
			tileOp.Add(gtx.Ops)
			paint.PaintOp{}.Add(gtx.Ops)
			return layout.Dimensions{Size: sz}
		},
		w,
	)
}

// drawDeviceHardware renders crisp Windows 11 laptop, Linux Tux laptop, or Android smartphone hardware artwork.
func drawDeviceHardware(gtx layout.Context, platform string) layout.Dimensions {
	w := gtx.Dp(96)
	h := gtx.Dp(62)
	plat := strings.ToLower(platform)
	kind := "hw_win"
	if strings.Contains(plat, "linux") || strings.Contains(plat, "ubuntu") {
		kind = "hw_linux"
	} else if strings.Contains(plat, "android") {
		kind = "hw_android"
	}

	hwOp := cachedImageOp(cacheKey{kind: kind, w: w, h: h}, func(cw, ch int) *image.NRGBA {
		img := image.NewNRGBA(image.Rect(0, 0, cw, ch))
		fw, fh := float64(cw), float64(ch)

		if kind == "hw_android" {
			// Portrait sleek Android smartphone centered in box
			px0, py0, px1, py1 := fw*0.26, fh*0.04, fw*0.74, fh*0.96
			// Outer metal frame
			drawSmoothRRect(img, px0, py0, px1, py1, fw*0.07, color.NRGBA{R: 75, G: 92, B: 108, A: 255})
			// Inner dark OLED screen
			drawSmoothRRect(img, px0+2, py0+2, px1-2, py1-2, fw*0.055, color.NRGBA{R: 12, G: 18, B: 24, A: 255})
			// Speaker slot
			drawSmoothRRect(img, fw*0.44, py0+4, fw*0.56, py0+6.5, 1.2, color.NRGBA{R: 55, G: 68, B: 82, A: 255})

			// Glowing green Android robot
			droidCol := color.NRGBA{R: 140, G: 214, B: 38, A: 255}
			cx := fw * 0.50
			// Head dome
			headY := fh * 0.42
			headR := fw * 0.115
			minX := max(0, int(cx-headR-1))
			maxX := min(cw-1, int(cx+headR+1))
			minY := max(0, int(headY-headR-1))
			maxY := min(ch-1, int(headY+1))
			for y := minY; y <= maxY; y++ {
				for x := minX; x <= maxX; x++ {
					dx := float64(x) + 0.5 - cx
					dy := float64(y) + 0.5 - headY
					if dy <= 0 && dx*dx+dy*dy <= headR*headR {
						blendPixel(img, x, y, droidCol)
					}
				}
			}
			// Antennae
			for t := 0.0; t <= 1.0; t += 0.06 {
				drawSmoothCircle(img, cx-headR*0.45-t*fw*0.04, headY-headR*0.75-t*fh*0.09, 1.3, droidCol)
				drawSmoothCircle(img, cx+headR*0.45+t*fw*0.04, headY-headR*0.75-t*fh*0.09, 1.3, droidCol)
			}
			// Eyes
			drawSmoothCircle(img, cx-headR*0.42, headY-headR*0.36, 1.5, color.NRGBA{R: 12, G: 18, B: 24, A: 255})
			drawSmoothCircle(img, cx+headR*0.42, headY-headR*0.36, 1.5, color.NRGBA{R: 12, G: 18, B: 24, A: 255})
			// Torso
			drawSmoothRRect(img, cx-headR, headY+2.5, cx+headR, headY+fh*0.26, 3.0, droidCol)
			// Arms
			drawSmoothRRect(img, cx-headR-fw*0.05, headY+3, cx-headR-1.5, headY+fh*0.21, 2.2, droidCol)
			drawSmoothRRect(img, cx+headR+1.5, headY+3, cx+headR+fw*0.05, headY+fh*0.21, 2.2, droidCol)
			// Legs
			drawSmoothRRect(img, cx-headR*0.58, headY+fh*0.24, cx-headR*0.18, headY+fh*0.37, 2.2, droidCol)
			drawSmoothRRect(img, cx+headR*0.18, headY+fh*0.24, cx+headR*0.58, headY+fh*0.37, 2.2, droidCol)
			return img
		}

		// Sleek metallic dark laptop silhouette (shared by Windows 11 & Linux)
		lx0, ly0, lx1, ly1 := fw*0.10, fh*0.06, fw*0.90, fh*0.85
		drawSmoothRRect(img, lx0, ly0, lx1, ly1, 5.0, color.NRGBA{R: 92, G: 106, B: 120, A: 255})
		drawSmoothRRect(img, lx0+1.8, ly0+1.8, lx1-1.8, ly1-2.0, 3.8, color.NRGBA{R: 12, G: 16, B: 22, A: 255})

		sx0, sy0, sx1, sy1 := lx0+4, ly0+4, lx1-4, ly1-4
		if kind == "hw_win" {
			// Windows 11 glowing blue folded bloom wallpaper inside laptop screen
			sw, sh := sx1-sx0, sy1-sy0
			for y := int(sy0); y <= int(sy1); y++ {
				ny := (float64(y) - sy0) / sh
				for x := int(sx0); x <= int(sx1); x++ {
					nx := (float64(x) - sx0) / sw
					// Deep navy blue base
					r, g, b := 12.0, 26.0, 68.0
					// Layered bright blue bloom petals
					p1 := math.Exp(-((nx-0.52)*(nx-0.52)*6.0 + (ny-0.50)*(ny-0.50)*7.0))
					p2 := math.Exp(-((nx-0.42+0.12*math.Sin(ny*5))*(nx-0.42+0.12*math.Sin(ny*5))*14.0 + (ny-0.45)*(ny-0.45)*5.0))
					p3 := math.Exp(-((nx-0.60-0.10*math.Cos(ny*4))*(nx-0.60-0.10*math.Cos(ny*4))*14.0 + (ny-0.52)*(ny-0.52)*5.0))
					p4 := math.Exp(-((nx-0.50)*(nx-0.50)*18.0 + (ny-0.36)*(ny-0.36)*12.0))
					bloom := p1*0.55 + p2*0.65 + p3*0.70 + p4*0.60
					r += bloom * 38.0
					g += bloom * 135.0
					b += bloom * 215.0
					blendPixel(img, x, y, color.NRGBA{
						R: uint8(min(255, r)),
						G: uint8(min(255, g)),
						B: uint8(min(255, b)),
						A: 255,
					})
				}
			}
		} else {
			// Black terminal screen with crisp Tux Linux Penguin
			drawSmoothRRect(img, sx0, sy0, sx1, sy1, 2.5, color.NRGBA{R: 15, G: 19, B: 24, A: 255})
			cx := (sx0 + sx1) * 0.5
			cy := (sy0 + sy1) * 0.52
			// Tux black body & head
			drawSmoothEllipse(img, cx, cy+fh*0.07, fw*0.105, fh*0.19, color.NRGBA{R: 28, G: 32, B: 38, A: 255})
			drawSmoothCircle(img, cx, cy-fh*0.14, fw*0.07, color.NRGBA{R: 28, G: 32, B: 38, A: 255})
			// White belly
			drawSmoothEllipse(img, cx, cy+fh*0.08, fw*0.068, fh*0.145, color.NRGBA{R: 245, G: 248, B: 252, A: 255})
			// Eyes
			drawSmoothEllipse(img, cx-fw*0.024, cy-fh*0.155, fw*0.017, fh*0.028, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
			drawSmoothEllipse(img, cx+fw*0.024, cy-fh*0.155, fw*0.017, fh*0.028, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
			drawSmoothCircle(img, cx-fw*0.020, cy-fh*0.152, 1.3, color.NRGBA{R: 15, G: 19, B: 24, A: 255})
			drawSmoothCircle(img, cx+fw*0.020, cy-fh*0.152, 1.3, color.NRGBA{R: 15, G: 19, B: 24, A: 255})
			// Orange beak
			drawSmoothEllipse(img, cx, cy-fh*0.10, fw*0.032, fh*0.028, color.NRGBA{R: 245, G: 158, B: 11, A: 255})
			// Orange webbed feet
			drawSmoothEllipse(img, cx-fw*0.065, cy+fh*0.24, fw*0.048, fh*0.030, color.NRGBA{R: 245, G: 158, B: 11, A: 255})
			drawSmoothEllipse(img, cx+fw*0.065, cy+fh*0.24, fw*0.048, fh*0.030, color.NRGBA{R: 245, G: 158, B: 11, A: 255})
		}

		// Sleek silver/dark-gray laptop keyboard deck base
		drawSmoothRRect(img, fw*0.03, ly1-0.5, fw*0.97, fh*0.93, 3.0, color.NRGBA{R: 132, G: 146, B: 162, A: 255})
		drawSmoothRRect(img, fw*0.05, fh*0.89, fw*0.95, fh*0.94, 2.5, color.NRGBA{R: 62, G: 74, B: 88, A: 255})
		// Thumb notch in center of laptop deck
		drawSmoothRRect(img, fw*0.43, ly1-0.5, fw*0.57, fh*0.885, 1.5, color.NRGBA{R: 72, G: 84, B: 98, A: 255})
		return img
	})

	defer clip.Rect{Max: image.Pt(w, h)}.Push(gtx.Ops).Pop()
	hwOp.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
	return layout.Dimensions{Size: image.Pt(w, h)}
}

// drawSmallOSGlyph draws the 14dp colored OS badge shown beside the "<Platform> • <Role>" subtitle.
func drawSmallOSGlyph(gtx layout.Context, platform string) layout.Dimensions {
	s := float32(gtx.Dp(13))
	si := int(s)
	plat := strings.ToLower(platform)

	switch {
	case strings.Contains(plat, "windows"):
		col := color.NRGBA{R: 0x38, G: 0xBD, B: 0xF8, A: 0xFF}
		gap := max(1, int(s*0.12))
		half := max(2, (si-gap)/2)
		for row := 0; row < 2; row++ {
			for c := 0; c < 2; c++ {
				x0 := c * (half + gap)
				y0 := row * (half + gap)
				paint.FillShape(gtx.Ops, col, clip.Rect{Min: image.Pt(x0, y0), Max: image.Pt(x0+half, y0+half)}.Op())
			}
		}
	case strings.Contains(plat, "android"):
		col := color.NRGBA{R: 0x84, G: 0xCC, B: 0x16, A: 0xFF}
		rr := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.12), int(s*0.26)),
			Max: image.Pt(int(s*0.88), int(s*0.86)),
		}, int(s*0.25))
		paint.FillShape(gtx.Ops, col, rr.Op(gtx.Ops))
		var ant clip.Path
		ant.Begin(gtx.Ops)
		ant.MoveTo(f32.Pt(s*0.32, s*0.30))
		ant.LineTo(f32.Pt(s*0.20, s*0.10))
		ant.MoveTo(f32.Pt(s*0.68, s*0.30))
		ant.LineTo(f32.Pt(s*0.80, s*0.10))
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: ant.End(), Width: max(float32(1.2), s*0.10)}.Op())
	default:
		// Linux green penguin/terminal badge
		col := color.NRGBA{R: 0x84, G: 0xCC, B: 0x16, A: 0xFF}
		rr := clip.UniformRRect(image.Rectangle{
			Min: image.Pt(int(s*0.18), int(s*0.10)),
			Max: image.Pt(int(s*0.82), int(s*0.90)),
		}, int(s*0.28))
		paint.FillShape(gtx.Ops, col, rr.Op(gtx.Ops))
	}
	return layout.Dimensions{Size: image.Pt(si, si)}
}

// togglePill draws a crisp native toggle pill switch (used for Moon/Sun topbar and Light Mode sidebar row).
func togglePill(gtx layout.Context, on bool, activeCol, trackCol, borderCol color.NRGBA, iconKind string, iconCol color.NRGBA) layout.Dimensions {
	w := gtx.Dp(42)
	h := gtx.Dp(22)
	bg := trackCol
	if on {
		bg = activeCol
	}
	return fillBox(gtx, bg, borderCol, unit.Dp(99), func(gtx layout.Context) layout.Dimensions {
		gtx.Constraints.Min = image.Pt(w, h)
		knobSz := gtx.Dp(16)
		pad := gtx.Dp(3)
		kx := pad
		if on {
			kx = w - pad - knobSz
		}
		knobRect := image.Rectangle{
			Min: image.Pt(kx, pad),
			Max: image.Pt(kx+knobSz, pad+knobSz),
		}
		knobCol := color.NRGBA{R: 0xCB, G: 0xD5, B: 0xE1, A: 0xFF}
		if on {
			knobCol = color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
		}
		rr := clip.UniformRRect(knobRect, knobSz/2)
		paint.FillShape(gtx.Ops, knobCol, rr.Op(gtx.Ops))
		return layout.Dimensions{Size: image.Pt(w, h)}
	})
}

// clickableWrap wraps any child widget in a clickable hit area with subtle hover feedback.
var _ widget.Clickable
