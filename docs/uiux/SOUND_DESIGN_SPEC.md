# Sound design specification

Centralized, subtle interaction sounds for the Attestra portal.

## Character

Short, clean, enterprise/security appropriate. Conservative volume. No jingles, cartoons, long playback, or hover chatter.

## Professional model (chosen)

Enterprise SaaS portals treat hover audio as noise (high event rate while the pointer travels). Attestra follows that model:

- **Hover**: none (API `playHover()` is a documented no-op).
- **Click**: short quiet bandpass noise tick (~40 ms) on intentional controls.
- **Confirm**: soft two-tone cue for layout switch and `[data-sound='confirm']` only.

## API (`attestra.js`)

```
SoundManager.init()
SoundManager.playHover()     // no-op (portal policy)
SoundManager.playClick()     // quiet tick
SoundManager.playConfirm()   // soft success cue
SoundManager.setEnabled(boolean)
SoundManager.getEnabled()
```

Implementation: Web Audio API with a shared `AudioContext` created/resumed after a user gesture. Click uses a short bandpass-filtered noise buffer; confirm uses quiet sine envelopes. Graceful no-op when AudioContext is unavailable.

## Mute control

Global mute/unmute in the same chrome cluster as the layout switcher. Clear icon, accessible label, tooltip, immediate effect, no sound when muted. Preference `attestra.sound.enabled.<actor>` in localStorage. Motion preference does not auto-mute sound. Explicit mute always wins.

## Event rules

- Do not play sound on hover or pointerover.
- Throttle clicks (~70 ms) and confirms (~120 ms) to avoid chatter.
- Attach only to interactive controls (`a`, `button`, rail/dock/chrome links, `.btn`, `[data-sound='click'|'confirm']`).
- Layout switcher uses `playConfirm()`.
- Initialize AudioContext only after pointer/keyboard interaction.
