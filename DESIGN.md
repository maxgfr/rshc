---
name: "rshc"
description: "Transfer Airlock: a two-chamber industrial design system; petrol and pressure glass for data mode, reserved legacy orange for the historical compiler."
colors:
  enamel: "#E9EEF0"
  enamel-shade: "#D6E1E5"
  petrol: "#173B4D"
  ink: "#0B202C"
  legacy: "#D97732"
  legacy-tint: "#F3DFD0"
  glass: "#8EB7C2"
  seam: "#173B4D38"
typography:
  display:
    fontFamily: "Barlow Condensed, Arial Narrow, sans-serif"
    fontSize: "clamp(2.75rem, 13cqi, 5rem)"
    fontWeight: 700
    lineHeight: 0.95
    letterSpacing: "-0.01em"
  headline:
    fontFamily: "Barlow Condensed, Arial Narrow, sans-serif"
    fontSize: "clamp(2.125rem, 1.7rem + 1.6vw, 3rem)"
    fontWeight: 700
    lineHeight: 1
    letterSpacing: "0em"
  title:
    fontFamily: "Barlow Condensed, Arial Narrow, sans-serif"
    fontSize: "1.625rem"
    fontWeight: 700
    lineHeight: 1.1
    letterSpacing: "0em"
  body:
    fontFamily: "Barlow, Helvetica Neue, Arial, sans-serif"
    fontSize: "1.0625rem"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "0em"
  label:
    fontFamily: "Barlow Condensed, Arial Narrow, sans-serif"
    fontSize: "1.5rem"
    fontWeight: 700
    lineHeight: 1.1
    letterSpacing: "0.02em"
  code:
    fontFamily: "Menlo, Consolas, DejaVu Sans Mono, monospace"
    fontSize: "0.8125rem"
    fontWeight: 400
    lineHeight: 1.55
    letterSpacing: "0em"
rounded:
  sm: "8px"
  md: "14px"
  lg: "28px"
  xl: "32px"
spacing:
  gutter: "20px"
  wall: "76px"
  section: "72px"
  prose: "16px"
components:
  button-primary:
    backgroundColor: "{colors.petrol}"
    textColor: "{colors.enamel}"
    rounded: "{rounded.md}"
    padding: "4px 22px"
    height: "60px"
  button-primary-hover:
    backgroundColor: "{colors.glass}"
    textColor: "{colors.petrol}"
  button-small:
    backgroundColor: "{colors.petrol}"
    textColor: "{colors.enamel}"
    rounded: "12px"
    padding: "2px 16px"
    height: "44px"
  command-block:
    backgroundColor: "{colors.enamel-shade}"
    rounded: "10px"
    padding: "10px 48px 10px 14px"
  command-block-legacy:
    backgroundColor: "{colors.legacy-tint}"
  nav-link:
    height: "44px"
  panel:
    backgroundColor: "{colors.enamel}"
    textColor: "{colors.petrol}"
    rounded: "{rounded.lg}"
    padding: "20px"
  pressure-window:
    backgroundColor: "{colors.petrol}"
    textColor: "{colors.enamel}"
    rounded: "{rounded.xl}"
    padding: "16px 20px 20px"
  bulkhead:
    backgroundColor: "{colors.petrol}"
    height: "{spacing.wall}"
  state-chip:
    backgroundColor: "{colors.glass}"
    textColor: "{colors.petrol}"
    rounded: "{rounded.md}"
    width: "148px"
  skip-link:
    backgroundColor: "{colors.petrol}"
    textColor: "{colors.enamel}"
    rounded: "12px"
    padding: "12px 20px"
---

# Design System: rshc

## Overview
**Creative North Star: "The Transfer Airlock"**

The rshc site is built as a two-chamber transfer airlock. A bolted petrol bulkhead splits every page into a data chamber and a legacy chamber with no connecting door, so the product's central truth (modern data protection and the historical shell compiler are separate modes with separate limits) is visible before a word is read. This refuses the generic terminal-hero and the feature-card page.

The world is industrial enamel and pressure glass. Enamel walls, petrol structure and pressure-glass windows belong to data mode; legacy orange is reserved for the historical compiler. Bolted bulkheads, hatched seams, stenciled wayfinding, condensed industrial type and mono commands carry the material story, and demonstrations are pressure windows whose frost shows the state of the file.

The visitor lands in the data chamber, reads the headline and install panel, watches a three-bay pressure-window demonstration move from readable to sealed to restored, and reaches the orange legacy plate only across the bulkhead that separates them. Motion is a single authored moment (a bay frosts over or vents clear), and every state remains legible without it.

**Key Characteristics:**
- Two chambers, one bolted bulkhead, no connecting door
- Petrol and pressure glass for data; reserved orange for legacy
- Stenciled condensed display type with mono commands
- Flat tonal layering; no drop shadows
- One authored motion moment, gated by prefers-reduced-motion
- Synthetic demonstrations always labeled

## Colors
An enamel-and-petrol industrial palette with one reserved spot orange; color alone tells you which chamber you are in.

### Primary
- **Petrol** (#173B4D): body text, 4px structural borders, the bulkhead, primary buttons and the pressure-window frame; the structural color of data mode.
- **Pressure Glass** (#8EB7C2): pressure-window panes, data-mode accent surfaces (the security split's data side, the to-data wayout, state chips) and the primary button hover.

### Neutral
- **Enamel** (#E9EEF0): page background and text on petrol; the wall color of the data chamber.
- **Enamel Shade** (#D6E1E5): command-block background and scrollbar track.
- **Ink** (#0B202C): small text on legacy orange, where petrol alone falls below 4.5:1 contrast.
- **Seam** (#173B4D38): petrol at 22% alpha for 2px hairline row separators.

### Legacy (reserved)
- **Legacy Orange** (#D97732): the historical-compiler chamber, its page head, table header cells and the to-legacy wayout; never appears on data surfaces.
- **Legacy Tint** (#F3DFD0): command-block background inside the legacy chamber.

### Named Rules
**The Reserved Orange Rule.** Legacy orange (#D97732) and legacy tint (#F3DFD0) appear only on historical-compiler surfaces; data-mode surfaces carry petrol, glass and enamel, so color alone always says which mode you are in.

## Typography
**Display / Body / Label-Mono Fonts:** Barlow Condensed (700, with 600 also loaded) for display and labels, falling back to Arial Narrow; Barlow (400/600) for body, falling back to Helvetica Neue and Arial; a system mono stack (Menlo, Consolas, DejaVu Sans Mono) for commands. The Barlow faces are locally hosted WOFF2 with font-display: swap; commands use the system mono stack. The condensed face is the stencil, the mono is the command line, and the two never swap roles.

### Hierarchy
- **Display** (Barlow Condensed 700, clamp(2.75rem, 13cqi, 5rem) on the home hero and clamp(2.875rem, 1.7rem + 5vw, 5.25rem) on page heads, line-height 0.95, tracking -0.01em): the stenciled headline, set with text-wrap: balance.
- **Headline** (h2, Barlow Condensed 700, clamp(2.125rem, 1.7rem + 1.6vw, 3rem), line-height 1): section titles.
- **Title** (h3, Barlow Condensed 700, 1.625rem, line-height 1.1): sub-heads, limit terms and suite values.
- **Label** (Barlow Condensed 700, 1.25rem to 1.875rem, tracking 0.01em to 0.04em): step names, pane-label state words, definition terms, buttons and bulkhead wayfinding.
- **Body** (Barlow 400, 1.0625rem/1.5, measure capped at 68ch): reading text; strong runs at 600.
- **Code** (mono stack, 0.8125rem/1.55, 0.86em inline): commands and inline code.

### Named Rules
**The Two Voices Rule.** Headings and labels speak in condensed stencil (Barlow Condensed 700), commands speak in mono, and reading text speaks in Barlow; the three roles never swap.

## Layout
The gutter is fluid: 20px, rising to 32px at 640px and to max(56px, (100vw - 1328px) / 2) at 1360px. From 1100px the home page becomes the airlock grid: data chamber (1fr) | bulkhead (var(--wall), 60px, returning to 76px at 1360px) | legacy chamber (380px, becoming calc(384px + gutter) at 1360px, which yields the contract's 924px / 76px / 440px split at a 1440px viewport). Subpages use a shell grid of main | 48px bulkhead | 88px neighbour wayout (--neighbour) so the other chamber stays visible past the wall. Sections start with 72px top padding and the last section adds 88px bottom padding (96px and 112px respectively from 1100px); prose stacks at 16px with a 68ch measure; hero and floor grids gap at 28px and 24px. The hero and pressure window answer container queries on the chamber (540px and 740px inline-size), not only the viewport. Media breakpoints: 640px, 760px, 1100px, 1360px.

### Named Rules
**The No Connecting Door Rule.** Data and legacy content always sit in separate chambers divided by a bolted bulkhead (or its edge-on form, the 18px petrol wall between comparison columns); no component bridges the two modes.

## Elevation & Depth
Flat with tonal layering: no box-shadow appears anywhere in the shipped CSS. Depth comes from 4px petrol borders, tonal chambers (enamel page, enamel-shade command blocks, glass panes, petrol window frames), the hatched and bolted bulkhead texture, and the frost layer's backdrop-filter blur(6px) on sealed panes.

**Shadow Vocabulary:** none; the system is explicitly unshadowed, and layering is tonal and structural.

### Named Rules
**The Flat Airlock Rule.** Never add drop shadows; elevation is built from borders, tonal panels and glass, so every surface reads as bolted plate rather than a floating card.

## Shapes
Corner radii climb with component size: 8px (copy button), 10px (command blocks), 12px (small buttons, skip link), 14px (primary buttons, panes, state chips, table frames), 28px (panels and plates), and 32px (the pressure window, 40px in the wide container, with 26px outer corners on the end panes). Circles (50% radius) mark pipeline fittings, point-list bullets and the port bolts. The standard structural line is a 4px petrol border; 2px seam hairlines separate rows. Recurring textures are inline SVG data URIs defined once as custom properties: the bolt row (--bolt), the diagonal hatch (--hatch) and the frost (--frost).

## Components

### Buttons (.button, .button-small)
The install action: a petrol plate with enamel text in Barlow Condensed 700 at 1.875rem, 14px radius, 60px min-height, 4px 22px padding and a 26px stroke icon, with a 20px gap between label and icon. Hover swaps to glass with petrol text over 0.2s var(--ease); focus-visible keeps the global 4px petrol outline at 4px offset; no separate pressed style is defined. The small variant (44px min-height, 12px radius, 1.375rem, 2px 16px padding) serves the header.

### Command blocks (.cmd) and copy button (.copy)
Enamel-shade slabs (legacy tint inside the legacy chamber) at 10px radius with 10px 48px 10px 14px padding, setting mono commands at 0.8125rem; stacked blocks gap at 8px. The 36px copy button sits at top 3px right 4px with an 8px radius; hover fills petrol with an enamel icon, focus-visible uses a 3px outline at -1px offset, and the copied state swaps the clipboard icon for a check for 2s (scripted; without JavaScript the command stays visible and selectable).

### Navigation (.site-header nav, .wayout)
Header links are 44px-minimum rows whose 3px transparent underline takes currentColor on hover and on aria-current. The wayout is a full-height vertical-rl slab (glass with petrol text for the path to data, legacy orange with ink text for the path to legacy) whose focus-visible outline turns ink at -8px offset.

### Panels and plates (.panel, .plate)
Bordered rooms: 4px petrol border, 28px radius, 20px padding. The plate adds an enamel background on the orange chamber and caps its obfuscation warning (.limit) with a 4px legacy-orange top border.

### Pressure window (.window, .bays, .pane, .frost)
The signature component: a petrol frame at 32px radius holding glass panes (196px tall, 232px in the wide container) whose frost layer shows state, clear for readable and frosted for sealed. Panes are radio labels: hover tints the enamel label strip to glass, checked draws a 4px enamel outline at -1px offset, focus-visible draws it at 4px offset, and selecting a bay animates the frost (pressurize and vent, 1.2s var(--ease)) only under prefers-reduced-motion: no-preference. Each pane carries an enamel label strip with the file name and a condensed 700 state word at 1.375rem.

### Bulkhead (.bulk)
A petrol wall with the diagonal hatch texture and bolt rows along its edges (top and bottom horizontally, left and right when vertical), carrying a centered condensed wayfinding line at clamp(1.5rem, 1.2rem + 1.4vw, 2.125rem); 76px thick, 60px between 1100px and 1359px.

### State chips (.state)
148px-wide glass chips with a 4px petrol border, 14px radius, a 72px line icon and an enamel label strip in condensed 700 at 1.25rem; .state-sealed adds the frost texture. Static label components; no interactive states.

### Tables (.table-wrap, .compare)
A 4px petrol frame at 14px radius with 12px padding around a collapsed table (1rem/1.4, cells at 13px 18px). Head cells run condensed 700 at 1.5rem; data columns are petrol on enamel, legacy columns legacy orange on ink; rows separate with 2px seam hairlines, and the legacy column group carries an 18px petrol left wall, the bulkhead seen edge-on. Below 760px the wide comparison frames scroll horizontally with a swipe hint; the two-column native-options table instead wraps its cells to fit without horizontal scrolling.

### Install pipeline (.pipeline)
A numbered sequence: 42px enamel circles with 4px petrol borders and condensed 700 numerals, connected by a 4px petrol pipe. One pipe, three fittings.

### Skip link (.skip)
A petrol slab with enamel text at 12px radius and 12px 20px padding, hidden at top -80px and revealed at top 12px on focus.

## Do's and Don'ts

### Do:
- **Do** build every page as two chambers separated by a bolted bulkhead, keeping data and legacy content in their own chambers.
- **Do** use petrol #173B4D for structure, text and 4px borders on data surfaces, with enamel #E9EEF0 as the page background.
- **Do** reserve legacy orange #D97732, legacy tint #F3DFD0 and ink #0B202C text for historical-compiler surfaces only.
- **Do** set commands in the mono stack at 0.8125rem and keep every command readable and selectable without JavaScript.
- **Do** keep the global focus-visible style: a 4px solid petrol outline at 4px offset.
- **Do** use the single easing token cubic-bezier(.16, 1, .3, 1) and gate animation behind prefers-reduced-motion: no-preference.
- **Do** label every demonstration as synthetic.

### Don't:
- **Don't** place legacy orange or legacy tint on data-mode surfaces, or pressure glass on legacy surfaces.
- **Don't** add drop shadows; depth comes from borders, tonal panels and glass.
- **Don't** set body copy in Barlow Condensed or commands in a proportional face.
- **Don't** bridge the two modes with a shared component, pipeline or color.
- **Don't** redesign a chamber as a generic terminal hero or a feature-card grid; both are confirmed rejections.
