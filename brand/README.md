# HardlineOS brand assets

The logo is option A, the geometric monogram: an angular H inside a hexagon,
with one solid line running straight through it (the hard line), ending in a
cyan and a violet diamond. HardlineOS was called HardyOS before 0.5.0
(decision 570); internal names (`hardyos`, `hardyd`, paths, packages) keep
the old name.

| File | Use |
| --- | --- |
| `hardlineos-logo-horizontal.svg` | Full logo: mark, wordmark and tagline on its dark background |
| `hardlineos-logo-horizontal-light.svg` | The same on a light background (`#F4F7FC`) |
| `hardlineos-icon.svg` | App icon: the mark on its rounded dark tile |
| `hardlineos-mark.svg` | The mark without a background, for dark surfaces at 28 px and up |
| `hardlineos-mark-small.svg` | Simplified mark for small sizes (menu bar, sign-in pages): solid H and line, no inner hexagon, glow or diamonds |
| `hardlineos-favicon.svg` | Browser-tab icon: the tile plus the simplified mark |
| `hardlineos-wordmark.svg` | The wordmark alone, for dark surfaces (the installer's header) |
| `boot/splash-*.png` | ISO boot splashes (isolinux 640x480, GRUB 800x600), made from the `.svg` next to them |

**Type.** The wordmark is HARDLINE plus OS in Chakra Petch 700 with
0.06em letter-spacing (OS a further 0.1em to the right). HARDLINE is white on
dark and `#05070F` on light; OS is the cyan-to-violet gradient on dark and
`#6D3FF0` on light. The tagline `NAS · APPS · VMS · CLUSTER` is JetBrains
Mono 500, 0.3em letter-spacing, `#8FA3C7`. In the SVGs all text is outlined
to paths, so they need no fonts. Both typefaces are under the SIL Open Font
License; no font files are kept here.

**Colors.** Cyan `#00F0FF` to violet `#8B5CFF` on `#05070F`; the tile is a
160° gradient from `#111A38` to `#05070F` with a thin cyan border at 25 %.

**Copies.** The web desktop serves copies from
`web/apps/shell/public/brand/` (with `favicon-32.png`, `apple-touch-icon.png`
at 180 px and `icon-512.png`, rendered from the favicon and icon SVGs), the
sign-in and share link pages embed `hardlineos-mark-small.svg` as
`daemon/internal/{oidc,sharelinks}/page/mark.svg`, and the ISO uses the
splashes as `os/live/config/includes.binary/isolinux/splash.png` and
`.../boot/grub/splash.png`. Keep them in sync.

**Regenerating.** `tools/gen.py` writes every SVG here from the mark's
geometry and the two fonts (`@fontsource/chakra-petch` and
`@fontsource/jetbrains-mono` from npm, the `latin-700` and `latin-500`
`.woff` files), with fontTools:

```sh
python3 brand/tools/gen.py <dir with the two .woff files> brand
mv brand/splash-*.svg brand/boot/
rsvg-convert -w 640 -h 480 brand/boot/splash-640x480.svg -o brand/boot/splash-640x480.png
rsvg-convert -w 800 -h 600 brand/boot/splash-800x600.svg -o brand/boot/splash-800x600.png
```

The PNGs must stay 8-bit RGB (no alpha) at exactly those sizes, as isolinux
and GRUB read them: rsvg-convert writes RGBA, so convert them afterwards
(for example with Pillow's `Image.convert("RGB")`).
