# Design

The board is the only surface a judge sees before the video, so it is built as a
designed artifact rather than a debug page.

## The system

Tokens follow [Astryx](https://astryx.atmeta.com), Meta's open design system, read
through its CLI (`npx @astryxdesign/cli docs …`) rather than guessed from
screenshots:

| foundation | what we use |
|---|---|
| spacing | their 15-step 4px scale, `--spacing-0-5` … `--spacing-12` |
| type | geometric scale, base 14, ratio 1.2 — `--font-size-xs` … `-5xl` |
| radii | `--radius-inner` 4, `--radius-element` 8, `--radius-full` |
| motion | `--duration-fast` 175ms, `--duration-medium` 410ms, `--ease-standard` |
| colour | their semantic roles: body / surface / card / popover, text-primary / secondary, accent, success / error / warning |

The palette is a **Krampus theme over those roles**, not a set of one-off values.
Every component reads a token; no rule references a raw hex except the theme block
itself. That is what makes the light/dark question a one-line change rather than a
rewrite.

## Rules we followed, and why

- **Dense data is rows, not cards.** The matrix is a table with dividers; cards
  are reserved for widgets (the two proofs, the partner panels). Wrapping the
  matrix in a card would have made twelve rows of evidence look like twelve
  features.
- **One label style.** Every section heading is the same small-caps label with a
  gold numeral. Hierarchy comes from spacing and weight, not from six sizes.
- **The claim is the hero.** The seam figure — same path, `200` then `403` — sits
  above the fold, because it is the argument. The mascot and the headline frame
  it; they are not the point.
- **No decorative badge.** Pills are only used for state (`offline fixture`).

## Accessibility

- Landmarks: `header`, `main`, `footer`; a skip link to the controls.
- The paste box has a real `<label>` (visually hidden), not a placeholder doing
  the job of one.
- The verdict and the status note are live regions, so a screen reader hears the
  result of pressing *Judge it*.
- Empty, loading and error states exist: an empty verdict prompt, `judging…`
  while the request is in flight, and the failure surfaced in the note.
- Focus is visible on every interactive element (`:focus-visible`, gold ring).
- Status is never colour-alone: the code (`403`) and the layer word are text.
- `prefers-reduced-motion` disables the blink and the button pulse.

## Responsive

Two breakpoints: 860px collapses the partner/proof grids, 760px stacks the hero
and halves the stats. The matrix keeps twelve columns readable by scrolling
inside its own container (`.matrix-wrap`), never the page body.

## Known gaps

- No automated `axe` run; contrast and structure were checked by hand.
- The drill log uses `details`/`summary`, which is keyboard-accessible but not a
  table for screen readers.
- Light mode is not shipped. The tokens make it possible; nobody has needed it.
