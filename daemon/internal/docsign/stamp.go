package docsign

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"strings"
	"time"

	xdraw "golang.org/x/image/draw"
	"golang.org/x/image/font"
	"golang.org/x/image/font/basicfont"
	"golang.org/x/image/math/fixed"
)

// Limits for signature images (saved or sent with a signing).
const (
	MaxSignatureImageBytes = 512 << 10
	MaxSignatureImageSide  = 2000
)

// ErrBadImage is returned for a signature image that isn't a small PNG.
var ErrBadImage = errors.New("the signature must be a PNG image up to 512 KB and 2000×2000 pixels")

// CleanSignatureImage decodes a PNG (bounded before decoding) and encodes
// it again, so nothing but pixels is kept (no metadata, no trailing data).
func CleanSignatureImage(b []byte) ([]byte, error) {
	if len(b) == 0 || len(b) > MaxSignatureImageBytes {
		return nil, ErrBadImage
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil || format != "png" || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > MaxSignatureImageSide || cfg.Height > MaxSignatureImageSide {
		return nil, ErrBadImage
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		return nil, ErrBadImage
	}
	out := image.NewNRGBA(img.Bounds())
	xdraw.Draw(out, out.Bounds(), img, img.Bounds().Min, xdraw.Src)
	var buf bytes.Buffer
	if err := png.Encode(&buf, out); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Stamp is the visible signature: the person's signature image with a
// caption saying who signed, when, and on which server. It's drawn here,
// on the server, so the caption always matches the certificate.
type Stamp struct {
	Image  []byte // a cleaned PNG
	Name   string
	User   string
	Server string
	Time   time.Time
	// Aspect is the placed box's width / height (the stamp is drawn at
	// that shape so it isn't stretched).
	Aspect float64
}

var (
	ink     = color.NRGBA{0x1b, 0x2a, 0x4a, 0xff}
	accent  = color.NRGBA{0x22, 0xd3, 0xee, 0xff}
	caption = color.NRGBA{0x33, 0x41, 0x55, 0xff}
)

// asciiOnly keeps what the built-in bitmap font can draw.
func asciiOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 0x20 && r < 0x7f {
			return r
		}
		return '?'
	}, s)
}

// PNG draws the stamp.
func (s Stamp) PNG() ([]byte, error) {
	sig, err := png.Decode(bytes.NewReader(s.Image))
	if err != nil {
		return nil, ErrBadImage
	}
	aspect := s.Aspect
	if aspect < 0.5 || aspect > 8 {
		aspect = 2.5
	}
	const h = 240
	w := int(h * aspect)
	canvas := image.NewNRGBA(image.Rect(0, 0, w, h))
	// A thin accent bar on the left marks it as a signature stamp.
	xdraw.Draw(canvas, image.Rect(0, 8, 4, h-8), &image.Uniform{accent}, image.Point{}, xdraw.Src)

	face := basicfont.Face7x13
	lines := []string{
		fmt.Sprintf("Digitally signed by %s", s.Name),
		fmt.Sprintf("%s on %s", s.User, s.Server),
		s.Time.UTC().Format("2006-01-02 15:04 MST") + " - HardlineOS",
	}
	// Text is drawn at 2x into a small layer and scaled into place.
	const scale = 2
	lineH := 15 * scale
	textH := lineH*len(lines) + 6
	sigBox := image.Rect(12, 6, w-6, h-textH-4)
	if sigBox.Dx() > 0 && sigBox.Dy() > 0 {
		b := sig.Bounds()
		f := min(float64(sigBox.Dx())/float64(b.Dx()), float64(sigBox.Dy())/float64(b.Dy()))
		dw, dh := int(float64(b.Dx())*f), int(float64(b.Dy())*f)
		dst := image.Rect(sigBox.Min.X, sigBox.Min.Y+(sigBox.Dy()-dh)/2, sigBox.Min.X+dw, sigBox.Min.Y+(sigBox.Dy()-dh)/2+dh)
		xdraw.CatmullRom.Scale(canvas, dst, sig, b, xdraw.Over, nil)
	}
	tw := (w - 16) / scale
	layer := image.NewNRGBA(image.Rect(0, 0, tw, textH/scale+2))
	for i, l := range lines {
		col := caption
		if i == 0 {
			col = ink
		}
		d := font.Drawer{Dst: layer, Src: &image.Uniform{col}, Face: face, Dot: fixed.P(0, 11+i*15)}
		text := asciiOnly(l)
		for len(text) > 1 && d.MeasureString(text).Ceil() > tw {
			text = text[:len(text)-2] + "~"
		}
		d.DrawString(text)
	}
	dst := image.Rect(14, h-textH, 14+tw*scale, h-textH+layer.Bounds().Dy()*scale)
	xdraw.NearestNeighbor.Scale(canvas, dst, layer, layer.Bounds(), xdraw.Over, nil)

	var buf bytes.Buffer
	if err := png.Encode(&buf, canvas); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
