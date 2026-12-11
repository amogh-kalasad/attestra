# Layout switcher specification

Defines vertical and horizontal authenticated navigation for Attestra, plus the global mode switcher and persistence.

## Modes

### Vertical (default)

Left sidebar (white chrome) with Shield A mark + wordmark, primary nav links with icons and labels, grouped secondary links where needed, account controls near the bottom, and the layout/sound controls in the sidebar footer or sticky header strip. Main content sits to the right and resizes with the sidebar. On narrow viewports the sidebar collapses behind an accessible menu button.

### Horizontal (classic bottom dock)

Restores the exact classic floating bottom dock: command search at the top (`--cmd-h: 65px`), scrollable workspace, and centered `.dock-slot` / `.dock` at the bottom (`--dock-h: 81px`) with icon buttons, More menu, New engagement, layout/sound chrome, and account avatar. No horizontal top menu. The rail and mobile topbar are hidden.

## Shared navigation model

One Jinja source lists every destination with the same `can()` / `feature_allowed` / role conditions. Vertical rail and horizontal dock render from that list (shared macros). Active route uses `aria-current="page"`. Locked New engagement still links to `/pricing` with the lock affordance.

## Switcher control

- Placement: globally visible in the authenticated shell (sidebar footer in vertical mode; dock chrome cluster in horizontal mode).
- Communicates current mode (label or pressed state: Vertical / Bottom dock).
- Accessible name e.g. “Switch to bottom dock navigation” / “Switch to vertical sidebar navigation”.
- Keyboard operable; informative `title` / tooltip.
- Immediate visual update via `document.body.dataset.layout`.
- Plays click sound when sound is enabled.
- Persists `vertical` | `horizontal` under `attestra.layout.mode.<actor>` in localStorage.
- Invalid or missing values fall back to `vertical`.
- Storage failures are ignored; in-session mode still works.
- Actor scoping prevents preference leakage between accounts on a shared browser.

## Transitions

Sidebar width, main offset, and nav orientation use ~200ms transitions when motion is allowed. `@media (prefers-reduced-motion: reduce)` disables layout animation.

## Accessibility

Focus-visible rings on all nav controls. Skip link remains `#main`. Menus use existing `details[data-menu]` patterns. Reduced motion respected. No permission weakening.
