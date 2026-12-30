# Design system

Colours, type and rules for everything that carries the Shinkai name: pages, docs, slides. The logo files are in [logo](logo/README.md).

**The idea.** The logo is a barrier that turns around something it guards. So gold means exactly one thing: *the guarded core, or the one action that leads there*. Everything else stays quiet.

- [Colours](#colours)
- [What goes with what](#what-goes-with-what)
- [Type](#type)
- [Space, corners, movement](#space-corners-movement)
- [Copy this](#copy-this)

## Colours

Light and dark follow the system of the reader. Each name has one value for each.

| Name | Light | Dark | For |
|---|---|---|---|
| ground | `#EDF0F5` | `#10141F` | the page: morning mist, night sky |
| surface | `#FFFFFF` | `#1A2030` | inputs, and panels that lie on the page |
| ink | `#1D1810` | `#FBF4E4` | text, the blades of the logo |
| quiet | `#5A5548` | `#B5B0A3` | hints, second lines |
| line | `#868B96` | `#6E7687` | borders of inputs |
| gold | `#A86A00` | `#FFB92E` | the core of the logo, marks, large numbers |
| glow | `#FFB92E` | `#FFB92E` | the main button, always with dark ink `#1D1810` on it |
| indigo | `#2F4B7C` | `#A9BFEC` | links and the focus ring |
| bad | `#A3211B` | `#FF9A8F` | errors, blocked |
| good | `#1C6B40` | `#7ED9A4` | allowed, done |

## What goes with what

Contrast, calculated with the WCAG 2 formula. Text needs 4.5, large text and shapes need 3.

| Text or shape | on ground, light / dark | on surface, light / dark | Use |
|---|---|---|---|
| ink | 15.4 / 16.8 | 17.6 / 14.8 | all text |
| quiet | 6.5 / 8.5 | 7.4 / 7.5 | small text too |
| indigo | 7.6 / 9.9 | 8.7 / 8.8 | small text too |
| bad | 6.6 / 9.0 | 7.5 / 7.9 | small text too |
| good | 5.7 / 10.8 | 6.5 / 9.5 | small text too |
| **gold** | **3.9** / 10.7 | **4.4** / 9.5 | **on light only shapes and text from 24 px** |
| line | 3.0 / 4.0 | 3.4 / 3.6 | borders only |
| dark ink on glow | 10.3 | 10.3 | the main button |

- **One gold button on a page.** Every other button has a border and no fill.
- White text on gold is not allowed: too weak.
- Colour never speaks alone. An error also has words, a state also has its name.
- Gold on light looks brown in small sizes. That is why the button and the browser tab use glow with dark ink in both themes.

## Type

Two typefaces of one Japanese family, [M PLUS](https://mplusfonts.github.io/), free under the SIL Open Font License. Its even strokes and open corners sit well next to the drawn letters of the logo. Host the files yourself: a login page loads nothing from others.

| Role | Typeface | Size / line | Weight |
|---|---|---|---|
| title | M PLUS 2 | 40 / 44 px, 32 / 36 on phones | 700 |
| heading | M PLUS 2 | 24 / 32 | 700 |
| text | M PLUS 2 | 17 / 28 | 400 |
| label, button | M PLUS 2 | 16 / 24 | 600 |
| hint | M PLUS 2 | 15 / 24 | 400 |
| codes, PINs, ids | M PLUS 1 Code | 17 / 28; for typing a code 28 / 40 | 500 |

- Left aligned, at most 65 characters in a line.
- Sentence case everywhere: "Send again", not "SEND AGAIN" or "Send Again".
- The code face is only for what a person compares or types character by character. Not for labels.
- If the font can't load: `system-ui, sans-serif` and `ui-monospace, monospace`.

## Space, corners, movement

- **Space** in steps of 4: 4, 8, 12, 16, 24, 32, 48, 72, 104. Within a group 8 to 12, between groups 32 or more.
- **Corners:** 4 px on inputs and buttons, 0 on panels. The logo is the only round thing, so it stands out.
- **No shadows.** Ground and surface are enough to show what lies on what.
- **Touch targets** at least 44 px high.
- **Movement** answers an action. The logo turns once for each accepted login step, 500 ms. Nothing moves by itself, and nothing moves for people who ask for less movement.

## Copy this

```css
:root {
  color-scheme: light dark;
  --ground:  light-dark(#EDF0F5, #10141F);
  --surface: light-dark(#FFFFFF, #1A2030);
  --ink:     light-dark(#1D1810, #FBF4E4);
  --quiet:   light-dark(#5A5548, #B5B0A3);
  --line:    light-dark(#868B96, #6E7687);
  --gold:    light-dark(#A86A00, #FFB92E);
  --indigo:  light-dark(#2F4B7C, #A9BFEC);
  --bad:     light-dark(#A3211B, #FF9A8F);
  --good:    light-dark(#1C6B40, #7ED9A4);
  --glow: #FFB92E;
  --on-glow: #1D1810;

  --text: "M PLUS 2", system-ui, sans-serif;
  --code: "M PLUS 1 Code", ui-monospace, monospace;
}
```

To force one theme, set `color-scheme: light` or `dark` on the root element.
