# Responsive design specification

Viewport behavior for Attested Navy dual navigation.

## Breakpoints (representative)

| Width | Expectation |
|---|---|
| 1440 / 1280 | Full vertical sidebar or full horizontal nav |
| 1024 | Compact sidebar or horizontal with overflow More |
| 768 | Collapsible sidebar / horizontal hamburger or details menu |
| 390 / 360 | Mobile drawer or compact top menu; no clipped labels; account menu fits viewport |

## Rules

- Content must never sit under a fixed nav layer without padding/offset.
- Horizontal mode must not overflow the viewport; secondary items move into More.
- Vertical mode collapses to an overlay drawer on small screens with an open/close control and Esc to close.
- Touch targets remain at least ~40px where the dock previously provided them.
- Command palette bounds use the new chrome heights (`--rail-w` / `--topbar-h`) instead of `--dock-h`.
- Wizard sticky footer and short-viewport rules re-measure against the new shell.
- `prefers-reduced-motion: reduce` disables layout transitions.
