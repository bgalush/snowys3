---
name: "SnowyS3"
description: "Warm archival paper meets crisp architectural precision for a self-hostable S3 server."
---

## Overview

**SnowyS3** pairs the quiet craft of an archival field ledger with the precision of a modern systems console. Designed for homelab operators, self-hosters, and small-deployment engineers, the interface balances warm archival paper in light mode and muted warm graphite-stone in dark mode with crisp architectural dividers and wax-seal crimson accents.

The personality is **calm, transparent, and dependable**: every byte, bucket policy, and access key is legible at a glance, with zero visual noise or decorative clutter.

## Colors

The light palette uses softened warm archival paper (`#EFE9DA` canvas, `#F8F4EA` cards, `#E8E1D0` recessed wells) so it sits comfortably beneath the night *From the Hollow* illustration without stark white glare. Deep charcoal-umber (`#201B14` and `#574F47`) anchors ink and secondary text, with warm stone (`#C2B9A8`) for subtle `1px` rules. A saturated wax-seal crimson (`#6D1619` / `#8C2D2D`) drives primary actions, paired with cedar green (`#426748`) for healthy states and active indicators.

The dark palette uses warm graphite-stone (`#1A1816` canvas, `#211F1C` cards, `#141210` code wells, `#3D3832` borders) rather than reddish umber or cold blue-slate, paired with desaturated rose-crimson (`#D48884`) accents.

- **Primary (Wax-Seal Crimson):** Reserved for primary CTAs, active links/navigation indicators, and destructive-action confirmations.
- **Secondary (Cedar):** Used for positive health states, active keys, copy confirmations, and storage capacity indicators.
- **Surfaces:** Softened warm paper (`#EFE9DA` base, `#F8F4EA` cards, `#E8E1D0` recessed wells) in light mode; warm graphite-stone (`#1A1816` base, `#211F1C` cards, `#141210` recessed wells) in dark mode.

```yaml
colors:
  light:
    primary: "#6D1619"
    on-primary: "#FFFFFF"
    primary-container: "#8C2D2D"
    on-primary-container: "#FFFFFF"
    secondary: "#426748"
    on-secondary: "#FFFFFF"
    secondary-container: "#C1EAC3"
    on-secondary-container: "#14371D"
    tertiary: "#004037"
    on-tertiary: "#FFFFFF"
    tertiary-container: "#00594E"
    on-tertiary-container: "#FFFFFF"
    error: "#BA1A1A"
    on-error: "#FFFFFF"
    error-container: "#FFDAD6"
    on-error-container: "#410002"
    background: "#EFE9DA"
    on-background: "#201B14"
    surface: "#EFE9DA"
    surface-dim: "#D8CEB8"
    surface-bright: "#F8F4EA"
    surface-container-lowest: "#F8F4EA"
    surface-container-low: "#E8E1D0"
    surface-container: "#E1D9C6"
    surface-container-high: "#D8CEB8"
    surface-container-highest: "#CEC3AA"
    on-surface: "#201B14"
    surface-variant: "#E1D9C6"
    on-surface-variant: "#574F47"
    outline: "#7F756D"
    outline-variant: "#C2B9A8"
    inverse-surface: "#362F28"
    inverse-on-surface: "#EFE9DA"
    inverse-primary: "#D48884"
  dark:
    primary: "#D48884"
    on-primary: "#1F1212"
    primary-container: "#8C3639"
    on-primary-container: "#FFEDEB"
    secondary: "#8FB896"
    on-secondary: "#142619"
    secondary-container: "#243C29"
    on-secondary-container: "#CBE8CE"
    tertiary: "#8DD4C5"
    on-tertiary: "#003730"
    tertiary-container: "#00594E"
    on-tertiary-container: "#B7FFEF"
    error: "#FFB4AB"
    on-error: "#690005"
    error-container: "#93000A"
    on-error-container: "#FFDAD6"
    background: "#1A1816"
    on-background: "#EAE5DC"
    surface: "#1A1816"
    surface-dim: "#141210"
    surface-bright: "#3A3530"
    surface-container-lowest: "#141210"
    surface-container-low: "#211F1C"
    surface-container: "#282521"
    surface-container-high: "#312D28"
    surface-container-highest: "#3A3530"
    on-surface: "#EAE5DC"
    surface-variant: "#282521"
    on-surface-variant: "#ACA499"
    outline: "#70685F"
    outline-variant: "#3D3832"
    inverse-surface: "#EAE5DC"
    inverse-on-surface: "#211F1C"
    inverse-primary: "#8C3639"
```

## Typography

A three-family editorial-technical pairing: **Brygada 1918** (a warm transitional serif) for display titles, page headings, editorial lead-ins, and section headings; **Instrument Sans** for UI copy, tables, labels, and all buttons (buttons never use serif); and **Red Hat Mono** for S3 bucket names, object keys, SHA-256 digests, access key IDs, YAML/CLI snippets, and version badges. All numeric metrics, file sizes, and timestamps use `tabular-nums`.

Hero display headlines use regular weight (`400`, with italic emphasis) over the night *From the Hollow* illustration, while page/section headings and editorial brand lead-ins use bold (`700`) or semibold (`600`). Inline emphasis on marketing copy may use a soft angled rose-crimson highlighter mark (`.hl-mark`) with `box-decoration-break: clone` so it wraps cleanly across lines.

```yaml
typography:
  display-lg:
    fontFamily: "Brygada 1918"
    fontSize: 56px
    fontWeight: 400
    lineHeight: 60px
    letterSpacing: -0.75px
  display-lg-mobile:
    fontFamily: "Brygada 1918"
    fontSize: 32px
    fontWeight: 400
    lineHeight: 36px
    letterSpacing: -0.5px
  headline-lg:
    fontFamily: "Brygada 1918"
    fontSize: 32px
    fontWeight: 700
    lineHeight: 38px
    letterSpacing: -0.25px
  headline-md:
    fontFamily: "Brygada 1918"
    fontSize: 24px
    fontWeight: 600
    lineHeight: 30px
    letterSpacing: -0.2px
  headline-sm:
    fontFamily: "Brygada 1918"
    fontSize: 18px
    fontWeight: 600
    lineHeight: 24px
    letterSpacing: 0px
  title-md:
    fontFamily: "Instrument Sans"
    fontSize: 16px
    fontWeight: 600
    lineHeight: 22px
    letterSpacing: 0px
  body-lg:
    fontFamily: "Instrument Sans"
    fontSize: 16px
    fontWeight: 400
    lineHeight: 26px
    letterSpacing: 0px
  body-md:
    fontFamily: "Instrument Sans"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 22px
    letterSpacing: 0px
  body-sm:
    fontFamily: "Instrument Sans"
    fontSize: 12px
    fontWeight: 400
    lineHeight: 16px
    letterSpacing: 0.1px
  label-lg:
    fontFamily: "Instrument Sans"
    fontSize: 14px
    fontWeight: 600
    lineHeight: 20px
    letterSpacing: 0.1px
  label-md:
    fontFamily: "Instrument Sans"
    fontSize: 12px
    fontWeight: 600
    lineHeight: 16px
    letterSpacing: 0.2px
  label-sm:
    fontFamily: "Instrument Sans"
    fontSize: 11px
    fontWeight: 600
    lineHeight: 14px
    letterSpacing: 0.3px
  mono-md:
    fontFamily: "Red Hat Mono"
    fontSize: 13px
    fontWeight: 500
    lineHeight: 20px
    letterSpacing: 0px
  mono-sm:
    fontFamily: "Red Hat Mono"
    fontSize: 12px
    fontWeight: 400
    lineHeight: 18px
    letterSpacing: 0px
```

## Layout & Spacing

Responsive desktop-first (`1280px` max-width container) layout built on a **4px / 8px** base scale.

- **Public Landing Page (`site/`):**
  - Headerless, tall full-bleed night *From the Hollow* hero (`hollow-wide.svg` locked to its dark dusk/lamplit-cabin palette) with small, semi-transparent GitHub and single-click Light/Dark/System theme cycle controls tucked into the top-right corner.
  - Main content card overlaps the bottom edge of the hero (`-4.5rem` on desktop, fluid on mobile), pairing an editorial intro and Docker Compose quickstart above a divider-separated 3-column bucket types strip (`filetree`, `cas`, `memory`).
  - Minimal footer carrying author attribution.
- **Documentation (`site/content/docs/`):**
  - Uses the same Hollow Ledger palette and typography over Hextra's sidebar/TOC/search shell, with a flat `1px`-bordered navbar featuring the **Brygada 1918** `SnowyS3` wordmark, version pill, Docs link, search, GitHub, and theme toggle.
- **Admin Console & Bucket Browser:**
  - **Expandable Left Navigation Rail:** Starts as a `64px` compact icon rail (`surface-container-low`) and grows cleanly in place to `240px` over the content on expand, revealing labels and expanding the bottom-left health dot into the full server status pill without shifting the divider.
  - **Full-Height Slide-Over Right Drawer & Dimmed Backdrop:** Action forms and inspectors (`384px`, `surface-container-lowest`) slide in over the full right side (`top: 0` to `bottom: 0`, covering the sticky header) above a full-viewport backdrop scrim. Explicit per-row action buttons (`Edit`, `Inspect`) open the drawer rather than whole-row clicks.

```yaml
spacing:
  gutter-xs: 4px
  gutter-sm: 8px
  gutter-md: 16px
  gutter-lg: 24px
  gutter-xl: 32px
  section: 48px
  page-margin: 32px
```

## Elevation & Depth

Zero drop shadows. Hierarchy is established purely through **tonal surface stepping** and selective **sharp `1px` rules** (`outline-variant`):
- Base canvas: `surface` (`#EFE9DA` light / `#1A1816` dark)
- Primary cards on the landing page: borderless tonal stepping (`#F8F4EA` light / `#211F1C` dark) with `1px` `outline-variant` rules used only for internal section dividers, recessed code/input wells, and secondary buttons.
- Dense console tables, navbars, and inspector panels: tonal surface stepping paired with crisp `1px` `outline-variant` borders.

## Shapes

Crisp, architectural corners (`2px` to `4px`) reinforce the precision of a systems ledger. Avoid pill shapes except for compact status/version badges.

```yaml
rounded:
  none: 0px
  sm: 2px
  DEFAULT: 4px
  md: 4px
  lg: 6px
  full: 9999px
```

## Motion & Micro-interaction

Motion is immediate and mechanical, never bouncy or decorative. Interactive state changes (button hover, row selection, tab switch) complete within `100ms` using `ease-out`. Inspector drawers and modal sheets enter in `180ms` with a crisp deceleration curve. Respect `prefers-reduced-motion` everywhere.

- **Zero shape or size shift on click:** UI controls such as buttons must never resize, reflow, or change shape when clicked, toggled, or swapping state icons/labels (for example, copy icon → checkmark). Overlap both states in the same CSS Grid cell (`grid` + `grid-column: 1; grid-row: 1` with `visibility: hidden`) so the control always holds its exact dimensions.

```yaml
motion:
  state-change:
    duration: 100ms
    delay: 0ms
    timingFunction: ease-out
  surface-enter:
    duration: 180ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
  surface-exit:
    duration: 120ms
    delay: 0ms
    timingFunction: cubic-bezier(0.3, 0, 1, 1)
```

## Voice & Content Strategy

- **Tone of voice:** Direct, technical, and unhurried. Speak like a well-documented CLI tool—clear about what happens, never cute or hyperbolic.
- **Capitalization:** Prefer sentence case for UI headings, navigation items, table headers, and button labels (`Create bucket`, `Generate access key`, `Get started`, `Read the docs`).
- **Terminology:** Use standard S3 terms consistently (`bucket`, `object`, `prefix`, `access key`, `secret key`, `presigned URL`), noting plain POSIX `folder`/`file` semantics only when describing `filetree` buckets.
- **Action labels:** Verb + noun (`Upload object`, `Revoke key`, `Read the docs`).
- **Numbers & units:** Binary IEC units (`GiB`, `TiB`, `MiB`) for storage capacity; ISO-8601 or crisp relative timestamps (`2h ago`, `2026-12-05 19:42 UTC`) with `tabular-nums`.
