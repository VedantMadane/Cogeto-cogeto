# Cogeto brand assets

- `cogeto-final-logo-horizontal.svg`: **primary logo** (wordmark, navy + teal); default for light backgrounds.
- `cogeto-final-logo-dark.svg`: logo variant for **dark backgrounds**.
- `cogeto-final-logo-mono.svg`: single-color (navy) variant for print/monochrome contexts.
- `cogeto-final-logo-horizontal-tagline.svg`: primary logo with tagline; marketing surfaces.
- `cogeto-final-logo-stacked.svg`: vertical lockup for square/narrow placements.
- `cogeto-final-icon.svg`: **icon-only mark** (square); avatars, small UI.
- `cogeto-final-favicon.svg`: favicon-optimized icon variant.
- `cogeto-final-icon-tile.svg`: icon on a tile background; app-icon contexts.
- `cogeto-icon-animation.html` / `cogeto-logo-animation.html`: animated demos (reference only).

## Login and mail branding

- `cogeto-logo-horizontal-navy.svg`: horizontal wordmark on a **transparent** ground,
  for light backgrounds. Same artwork as `cogeto-final-logo-horizontal.svg`.
- `cogeto-logo-horizontal-white.svg`: the same lockup in white, for dark backgrounds.
  Use this, not `cogeto-final-logo-dark.svg`, wherever the surface has its own
  background: the `-dark` file paints a navy rectangle of its own.

**PNG exports.** Four `.png` files sit beside their `.svg` sources under the same
name. They exist because Zitadel's identity surfaces need a raster: the login page
accepts SVG, but the invitation, verification and password-reset mail it sends
embeds the logo as a remote `<img>`, and mail clients do not render SVG. The
exports are the artwork, unaltered, at 3x the SVG's own size on a transparent
ground, produced with headless Chrome:

```
chrome --headless --default-background-color=00000000 \
  --window-size=1098,360 --screenshot=out.png wrapper.html   # 366x120 logos
chrome --headless --default-background-color=00000000 \
  --window-size=360,360  --screenshot=out.png wrapper.html   # 120x120 icons
```

where `wrapper.html` is an unstyled page holding the SVG at the target size.
Regenerate an export when its source SVG changes, never by hand.

**Source of truth:** the SVGs, with `cogeto-final-logo-horizontal.svg` as the canonical logo.

The Cogeto name and logo are trademarks and are not covered by the AGPL code license. See /TRADEMARK.md. Do not modify, restyle, or recreate these assets; reuse the files as they are.
