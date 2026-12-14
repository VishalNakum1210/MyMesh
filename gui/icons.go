package gui

import (
	_ "embed"
	"fmt"
	"image"
	"image/color"
	"strings"
	"sync"

	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"
)

//go:embed assets/fonts/fa-solid-900.ttf
var faSolidTTF []byte

//go:embed assets/fonts/fa-regular-400.ttf
var faRegularTTF []byte

//go:embed assets/fonts/fa-brands-400.ttf
var faBrandsTTF []byte

type faPack uint8

const (
	faSolid faPack = iota
	faRegular
	faBrands
)

type faGlyphSpec struct {
	pack faPack
	code rune
}

var (
	faOnce        sync.Once
	faSolidFont   *sfnt.Font
	faRegularFont *sfnt.Font
	faBrandsFont  *sfnt.Font
)

func initFAFonts() {
	faOnce.Do(func() {
		faSolidFont, _ = sfnt.Parse(faSolidTTF)
		faRegularFont, _ = sfnt.Parse(faRegularTTF)
		faBrandsFont, _ = sfnt.Parse(faBrandsTTF)
	})
}

func fontForPack(p faPack) *sfnt.Font {
	initFAFonts()
	switch p {
	case faRegular:
		if faRegularFont != nil {
			return faRegularFont
		}
	case faBrands:
		if faBrandsFont != nil {
			return faBrandsFont
		}
	}
	return faSolidFont
}

// faIconMap maps every app icon kind to its Font Awesome 6 Classic glyph.
var faIconMap = map[string]faGlyphSpec{
	// Navigation & primary sections (Classic Solid)
	"home":                  {faSolid, '\uf015'},   // house
	"home_outline":          {faSolid, '\uf015'},   // house
	"files":                 {faSolid, '\uf07b'},   // folder
	"files_filled":          {faSolid, '\uf07b'},   // folder
	"files_outline_emerald": {faRegular, '\uf07b'}, // folder (regular)
	"actions":               {faSolid, '\uf0e7'},   // bolt
	"actions_filled":        {faSolid, '\uf0e7'},   // bolt
	"terminal":              {faSolid, '\uf120'},   // terminal
	"terminal_box":          {faSolid, '\uf120'},   // terminal
	"shield":                {faSolid, '\uf3ed'},   // shield-halved
	"audit":                 {faSolid, '\uf46d'},   // clipboard-list
	"audit_shield":          {faSolid, '\ue4f0'},   // file-shield
	"settings":              {faSolid, '\uf013'},   // gear
	"info":                  {faSolid, '\uf05a'},   // circle-info

	// Theme & UI controls
	"sun":           {faSolid, '\uf185'},   // sun
	"moon":          {faSolid, '\uf186'},   // moon
	"copy":          {faSolid, '\uf0c5'},   // copy
	"monitor":       {faSolid, '\uf390'},   // desktop
	"clock":         {faRegular, '\uf017'}, // clock (regular)
	"clock_filled":  {faSolid, '\uf017'},   // clock
	"upload":        {faSolid, '\uf093'},   // upload
	"download":      {faSolid, '\uf019'},   // download
	"play":          {faSolid, '\uf04b'},   // play
	"dots":          {faSolid, '\uf141'},   // ellipsis
	"arrow_right":   {faSolid, '\uf061'},   // arrow-right
	"arrow_left":    {faSolid, '\uf060'},   // arrow-left
	"refresh":       {faSolid, '\uf021'},   // arrows-rotate
	"chevron_right": {faSolid, '\uf054'},   // chevron-right
	"chevron_left":  {faSolid, '\uf053'},   // chevron-left
	"chevron_down":  {faSolid, '\uf078'},   // chevron-down
	"sort_chevrons": {faSolid, '\uf0dc'},   // sort
	"doc_outline":   {faRegular, '\uf15c'}, // file-lines (regular)
	"doc_file":      {faSolid, '\uf15c'},   // file-lines
	"check":         {faSolid, '\uf00c'},   // check
	"close":         {faSolid, '\uf00d'},   // xmark
	"grid_4":        {faSolid, '\uf009'},   // table-cells-large
	"disk_stack":    {faSolid, '\uf1c0'},   // database
	"broom":         {faSolid, '\uf51a'},   // broom
	"logout":        {faSolid, '\uf2f5'},   // right-from-bracket
	"fullscreen":    {faSolid, '\uf065'},   // expand
	"lock":          {faSolid, '\uf023'},   // lock
	"lock_open":     {faSolid, '\uf3c1'},   // lock-open
	"swap_arrows":   {faSolid, '\uf362'},   // right-left
	"alert_circle":  {faSolid, '\uf06a'},   // circle-exclamation
	"trash":         {faSolid, '\uf1f8'},   // trash
	"search":        {faSolid, '\uf002'},   // magnifying-glass
	"users":         {faSolid, '\uf0c0'},   // users
	"check_circle":  {faRegular, '\uf058'}, // circle-check (regular)
	"check_circle_filled": {faSolid, '\uf058'}, // circle-check
	"phone":         {faSolid, '\uf3cd'},   // mobile-screen-button
	"server":        {faSolid, '\uf233'},   // server
}

// renderFAGlyph rasterizes a Font Awesome Classic glyph cleanly centered in [0..px]^2.
func renderFAGlyph(spec faGlyphSpec, col color.NRGBA, px int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, px, px))
	if px <= 0 || col.A == 0 {
		return img
	}
	f := fontForPack(spec.pack)
	if f == nil {
		return img
	}

	var buf sfnt.Buffer
	idx, err := f.GlyphIndex(&buf, spec.code)
	if err != nil || idx == 0 {
		return img
	}
	segs, err := f.LoadGlyph(&buf, idx, fixed.I(1000), nil)
	if err != nil || len(segs) == 0 {
		return img
	}

	bounds := segs.Bounds()
	minX := float32(bounds.Min.X) / 64.0
	minY := float32(bounds.Min.Y) / 64.0
	maxX := float32(bounds.Max.X) / 64.0
	maxY := float32(bounds.Max.Y) / 64.0
	gw := maxX - minX
	gh := maxY - minY
	if gw <= 0 || gh <= 0 {
		return img
	}

	pad := float32(px) * 0.08
	if px <= 14 {
		pad = float32(px) * 0.06
	}
	avail := float32(px) - 2*pad
	if avail <= 1 {
		avail = float32(px)
		pad = 0
	}
	dim := gw
	if gh > dim {
		dim = gh
	}
	scale := avail / dim
	ox := (float32(px)-gw*scale)*0.5 - minX*scale
	oy := (float32(px)-gh*scale)*0.5 - minY*scale

	tx := func(v fixed.Int26_6) float32 {
		return float32(v)/64.0*scale + ox
	}
	ty := func(v fixed.Int26_6) float32 {
		return float32(v)/64.0*scale + oy
	}

	ras := vector.NewRasterizer(px, px)
	for _, seg := range segs {
		switch seg.Op {
		case sfnt.SegmentOpMoveTo:
			ras.MoveTo(tx(seg.Args[0].X), ty(seg.Args[0].Y))
		case sfnt.SegmentOpLineTo:
			ras.LineTo(tx(seg.Args[0].X), ty(seg.Args[0].Y))
		case sfnt.SegmentOpQuadTo:
			ras.QuadTo(
				tx(seg.Args[0].X), ty(seg.Args[0].Y),
				tx(seg.Args[1].X), ty(seg.Args[1].Y),
			)
		case sfnt.SegmentOpCubeTo:
			ras.CubeTo(
				tx(seg.Args[0].X), ty(seg.Args[0].Y),
				tx(seg.Args[1].X), ty(seg.Args[1].Y),
				tx(seg.Args[2].X), ty(seg.Args[2].Y),
			)
		}
	}

	alpha := image.NewAlpha(image.Rect(0, 0, px, px))
	ras.Draw(alpha, alpha.Bounds(), image.Opaque, image.Point{})

	for y := 0; y < px; y++ {
		for x := 0; x < px; x++ {
			a := alpha.AlphaAt(x, y).A
			if a == 0 {
				continue
			}
			off := img.PixOffset(x, y)
			img.Pix[off] = col.R
			img.Pix[off+1] = col.G
			img.Pix[off+2] = col.B
			img.Pix[off+3] = uint8((uint32(col.A)*uint32(a) + 127) / 255)
		}
	}
	return img
}

// drawSmoothNavIcon renders every app icon using Font Awesome Classic glyphs.
func drawSmoothNavIcon(gtx layout.Context, kind string, col color.NRGBA, size unit.Dp) layout.Dimensions {
	px := max(8, gtx.Dp(size))
	keyStr := fmt.Sprintf("fa_icon_%s_%02x%02x%02x%02x", kind, col.R, col.G, col.B, col.A)
	imgOp := cachedImageOp(cacheKey{kind: keyStr, w: px, h: px}, func(w, _ int) *image.NRGBA {
		return buildSmoothIconImage(kind, col, w)
	})
	defer clip.Rect{Max: image.Pt(px, px)}.Push(gtx.Ops).Pop()
	imgOp.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
	return layout.Dimensions{Size: image.Pt(px, px)}
}

func buildSmoothIconImage(kind string, col color.NRGBA, px int) *image.NRGBA {
	if spec, ok := faIconMap[kind]; ok {
		return renderFAGlyph(spec, col, px)
	}
	return image.NewNRGBA(image.Rect(0, 0, px, px))
}

// drawSmallOSGlyphSmooth renders Font Awesome Classic Brands OS badges (Windows, Android, Linux).
func drawSmallOSGlyphSmooth(gtx layout.Context, platform string) layout.Dimensions {
	px := max(10, gtx.Dp(13))
	plat := strings.ToLower(platform)
	kind := "linux"
	col := color.NRGBA{R: 0x84, G: 0xCC, B: 0x16, A: 0xFF}
	spec := faGlyphSpec{faBrands, '\uf17c'} // linux
	if strings.Contains(plat, "windows") {
		kind = "windows"
		col = color.NRGBA{R: 0x38, G: 0xBD, B: 0xF8, A: 0xFF}
		spec = faGlyphSpec{faBrands, '\uf17a'} // windows
	} else if strings.Contains(plat, "android") {
		kind = "android"
		col = color.NRGBA{R: 0x84, G: 0xCC, B: 0x16, A: 0xFF}
		spec = faGlyphSpec{faBrands, '\uf17b'} // android
	}
	imgOp := cachedImageOp(cacheKey{kind: "fa_os_glyph_" + kind, w: px, h: px}, func(w, _ int) *image.NRGBA {
		return renderFAGlyph(spec, col, w)
	})
	defer clip.Rect{Max: image.Pt(px, px)}.Push(gtx.Ops).Pop()
	imgOp.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
	return layout.Dimensions{Size: image.Pt(px, px)}
}
