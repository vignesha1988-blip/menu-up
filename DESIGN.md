---
version: alpha
name: Absolute Bar & Lounge
description: Digital food and spirits menu with integrated VIP table reservation system, featuring a luxury hospitality aesthetic defined by deep royal maroon, lustrous gold, and warm amber tones.
colors:
  primary: "#7a0c14"
  primary-dark: "#190306"
  primary-darkest: "#0e0204"
  primary-rich: "#91111b"
  primary-text: "#420408"
  accent-gold: "#d4af37"
  accent-gold-light: "#f3df95"
  accent-gold-hover: "#e5c358"
  accent-yellow: "#f5a623"
  accent-yellow-bright: "#ffbe3b"
  text-primary: "#fbf7f0"
  text-muted: "#d9c8af"
  brand-whatsapp: "#25D366"
typography:
  display:
    fontFamily: Cinzel
    fontWeight: 700
  body:
    fontFamily: Plus Jakarta Sans
    fontWeight: 400
rounded:
  sm: 4px
  md: 12px
  lg: 16px
  xl: 20px
  full: 9999px
spacing:
  xs: 4px
  sm: 8px
  md: 12px
  lg: 16px
  xl: 24px
  xxl: 32px
---

## Overview

Absolute Bar & Lounge is an upscale hospitality experience in Coimbatore. Its digital interface serves patrons dining in or browsing online, providing instant access to the food collection, 21+ legal spirits menu, and OTP-confirmed VIP table bookings.

The design language conveys warmth, intimacy, and high-end nightlife through a dark radial maroon canvas illuminated by gleaming gold borders, warm yellow CTA highlights, and crisp cream typography.

## Colors

- **Primary Canvas (`#0e0204` to `#190306`)**: A rich, deep wine/maroon radial gradient provides contrast and eliminates eye strain in low-light dining venues.
- **Brand Maroon (`#7a0c14`, `#91111b`)**: Used for cards, badges, and accents, conveying prestige and passion.
- **Lustrous Gold (`#d4af37`, `#f3df95`)**: Outlines cards, button borders, and headings, delivering a gilded, luxurious feel.
- **Amber Yellow (`#f5a623`, `#ffbe3b`)**: Serves as the high-visibility action color for interactive buttons, primary CTAs, and active states.
- **Cream & Ivory (`#fbf7f0`, `#d9c8af`)**: Ensures high readability across dark surfaces without the clinical harshness of pure white text.
- **WhatsApp Green (`#25D366`)**: Direct social and concierge bridge for instant guest assistance.

## Typography

- **Display & Headings (`Cinzel`)**: A classical, monumental serif typeface used for titles, restaurant identity, section banners, and modal headers.
- **Body & Controls (`Plus Jakarta Sans`)**: A contemporary, legible geometric sans-serif engineered for clean legibility on mobile screens, prices, descriptions, and forms.

## Layout

- **Mobile-First Fixed Viewport**: Engineered for seamless thumb navigation on iOS and Android devices, with sticky header controls and a floating quick-action bar.
- **Centered Safe Areas**: All modal cards and key action panels are constrained to a 520px maximum width for balanced presentation across mobile, tablet, and desktop viewports.
- **Grid Density**: Food menu pages and item listings utilize responsive CSS grids that dynamically scale from single-column on mobile to multi-column on desktop.

## Elevation & Depth

- **Tonal Vignettes**: Radial gradients naturally draw the patron's gaze toward the center of the viewport.
- **Gilded Borders & Glow**: Subtle `rgba(212, 175, 55, 0.35)` borders combined with low-opacity golden box-shadows replace harsh drop shadows, creating an illuminated glass aesthetic.
- **Modal Backdrops**: Fixed overlays utilize `backdrop-filter: blur(14px)` with 92% opacity dark maroon tint to maintain atmospheric context while focusing attention on active tasks.

## Shapes

- **Smooth Rounded Corners**: Standardized 12px to 20px corner radii on cards, dialogue boxes, and input fields provide an inviting, modern touch.
- **Pill Geometry (`full / 9999px`)**: Interactive buttons, selection chips, and floating action buttons (FABs) use continuous pill curves for effortless tap targets on touch devices.

## Components

- **Sticky Navigation Header**: Translucent frosted maroon bar containing the white restaurant emblem badge, social portal buttons, and the gold "Book Now" action.
- **Menu Switcher**: Segmented toggle allowing instant tabbed switching between Food Menu and the 21+ Age-Gated Liquor Menu.
- **Reservation Modal**: Multi-step booking window with guest count chips, calendar date constraints, 30-min AM/PM time slot selector, and SMS OTP verification.
- **Floating Action Bar (FAB)**: Persistent bottom-anchored pill buttons for instant one-tap Book Table, Call, and WhatsApp access.

## Do's and Don'ts

### Do's
- Do maintain high contrast with gold (`#f3df95`) or cream (`#fbf7f0`) text against dark maroon backgrounds.
- Do use native date pickers and keyboard-friendly controls (`Escape` to close, `Tab` focus traps).
- Do keep modal dialogs centered with a maximum width of 520px for optimal reading comfort.
- Do accompany every icon-only button with a descriptive `aria-label`.

### Don'ts
- Don't use pure white (`#ffffff`) for raw body text backgrounds, as it clashes with the low-light lounge aesthetic.
- Don't allow past dates or invalid phone numbers to pass frontend or backend validation.
- Don't use sharp 0px corners on interactive buttons or cards.
