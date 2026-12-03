# Signet Design Direction

This file is the direction that the anti-slop filter is applied on top of. It
states what Signet looks and sounds like. It is not a template to copy.

## Design read

Brief: a local signing tool for one person at a terminal. The user arrives with
a file, signs it or verifies it, and leaves with a verdict.

Audience: the person signing or verifying their own documents, often opening the
tool after a long gap. They need the state of the file, not a tour.

Mood: quiet, precise, paper and ink. It is closer to a stamp and a ledger than to
a dashboard. It should not look like a cyber terminal, a startup landing page, or
a developer toy.

## Dials

| Dial | Value | Reason |
|---|---|---|
| ENERGY | 1 (calm) | The task is a focused security action. A loud interface competes with the verdict. |
| RHYTHM | 1 (uniform) | Every screen is header, task, result. Predictability helps a user who opens the tool rarely. |
| MOTION | 1 (minimal) | No persistent animation. A spinner appears only while RSA key generation or a long file digest runs. |

These are honest values. The output is meant to be calm, not empty.

## Palette

Terminal-native ANSI colors only. No truecolor hex values, no gradients, no
background fills. Named colors follow the user's terminal theme, so contrast is
set by the user's own palette.

| Color | Role | Reason |
|---|---|---|
| Default foreground | Body text, labels, table cells | Inherits the user's theme and keeps the tool readable in any terminal. |
| Cyan | One accent: app name and menu numbers | Marks the interactive layer without painting the whole screen. |
| Green | Valid signature | Semantic status only. Never used as decoration. |
| Red | Invalid signature, tampered file, missing file | Semantic status only. The one moment the screen should raise its voice. |
| Yellow | Caution, untrusted state, format errors | Semantic status only. |

Core palette: default foreground plus cyan accent. Green, red, and yellow are
status colors with a job, not a decorative palette. No other colors.

## Typography

The terminal's own monospace face is the typeface. Hierarchy comes from weight,
case, and space, not from larger glyphs or wide tracking.

- Sentence case for every label and status. No ALL CAPS headings.
- Bold for the one focal point on a screen: the app name, or the verification verdict.
- Dim for secondary metadata such as timestamps and fingerprints.
- No ASCII art banner, no boxed logo, no letter-spaced titles.

Reason: the user already has a typeface and a theme. Fighting it adds noise and
breaks contrast. A plain voice inside the user's terminal is the identity.

## Layout

One focal point per screen. The screen is a short vertical sequence, not a set
of cards.

- Header: `SIGNET` in bold, one plain line of purpose, one dim hint for input.
- Menu: a numbered list, one line per action, no icons.
- Keys: a borderless key and value block for one key, a simple table for a list
  of keys.
- Verdict: one panel, used only for the verification result, because the verdict
  is the decision the user came for.
- Errors: one panel with the cause and the next action.
- No panel around every message. A panel is the TUI equivalent of a card, and a
  card on every screen is the default look this design rejects.

Whitespace separates the header, the task, and the result. It is structure, not
leftover space.

## Motif

The ledger. Field labels sit in a fixed 12 column gutter, values align beside
them, and a check ends with one stamped verdict. The same gesture appears in the
key summary, the key table, and the verification panel. It is the one repeated
pattern that makes the screens belong together.

## Copy voice

- Plain, specific, and short. State what happened and what to do next.
- Name the object: the file, the key id, the signer, the fingerprint.
- Errors carry a cause and a next action. "Key not found: Alice. List keys with
  `signet keys`, or generate one with `signet keygen`."
- No marketing words, no invented numbers, no testimonials, no em dashes, no
  decorative emoji.
- Status names are sentence case: "Signature valid", not "VALID".

## States

Every screen that shows data has three states.

- Empty: say what is missing and the action that fills it. "No keys yet. Generate
  a keypair first."
- Loading: a spinner with a plain label while RSA key generation or a large file
  digest runs. It stops as soon as the work is done.
- Error: the cause and the next action in a single panel.

## Keyboard

The tool is keyboard only. The menu accepts a number and Enter, prompts accept
text, and Ctrl+C exits. There is no mouse interaction to miss. Focus is the
cursor in the prompt, which is the terminal's own focus indicator.

## What this design rejects

- A fake terminal window or ASCII logo as decoration. The real terminal is the
  product.
- Sparkle icons, status dots, gradients, glow, and badge pills. They do not exist
  in this medium and they would carry no information.
- A panel around every result, a table with heavy borders, or a card grid.
- ALL CAPS labels and wide-tracked headings.
- Stats, testimonials, or security claims that are not proven by the code.
- Decorative comment banners and comments that restate the function name.

## Decision log

- Default foreground, not a custom scheme: respect the user's terminal contrast.
- Cyan accent only: one accent marks the interactive layer and nothing else.
- Green, red, yellow reserved for status: color must mean something.
- Borderless key block, one verdict panel: one focal point, not a card per message.
- Sentence case throughout: easier to read and less shouty than the AI default.
- No animation except a functional spinner: motion must report work, not decorate.
