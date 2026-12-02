# Carbon Mono accessibility report (Phase 9)

Date: 2026-12-02 (IST). Automated checks on the 77 no-DB renders at 1440×900 (`qa/a11y.js`, `qa/focus.js`), plus the workers' own a11y notes in `handoff/W-*.md`.

## Semantics and landmarks (77 pages)

| Check | Result |
|---|---|
| Exactly one `<main>`; skip link targets an existing `#main` | Pass on all |
| `<html lang>` | Pass on all |
| Every `<nav>` labelled when a page has more than one | Pass |
| Exactly one `<h1>` | Pass on all |
| Duplicate ids | None |
| Buttons and links with an accessible name | Pass (icon-only dock buttons use `aria-label`) |
| Images with `alt` | Pass |
| Form controls with a label | 1 failure → fixed: the Brand logo file input (P49) got `aria-label="Brand logo file"` |
| Dialogs (`#cmdk`, confirm) | `role=dialog`, `aria-modal=true`, labelled; confirm moves focus to Cancel, traps Tab, Esc closes and restores focus |
| Reduced motion | `prefers-reduced-motion` disables transitions and animations globally (plus the wizard's own rule) |

## Keyboard focus

60 Tab presses each on sign-in, home, wizard, engagement, finding, pricing, portal engagement and Certification Authority: every focused element shows a visible indicator (2 px lime outline, offset 2 per D49; −2 inside `.eng-tabs` per D53; inputs show the lime border plus a 3 px ring). The one apparent miss (finding `#expires_on`) was the ring's transition still running when measured; it is visible after 150 ms.

## Contrast (text vs. its nearest opaque background, WCAG 2.1 AA: 4.5:1, 3:1 large)

| Finding | Ratio | Action |
|---|---|---|
| Dock avatar initials `#0a0a0a` on the `#3f6212→#84cc16` gradient | ~1.1–3:1 | Gradient lightened to `#65a30d→#a3e635` (≥ 6:1). D56 |
| `.sep` "·" separators `#444` on `#0a0a0a` | 2.0:1 | Kept: decorative separator between text items that already meet contrast |
| Everything else | ≥ 4.5:1 | — |

Errata F9 (wizard step numbers) measured `#d4d4d4` on `#444` and `#0a0a0a` on lime, both ≥ 6:1.

## Still to check live

Screen-reader pass (NVDA/VoiceOver) and focus order with real data on the running stack.
