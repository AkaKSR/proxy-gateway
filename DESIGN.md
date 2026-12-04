# Password Gateway Design System

## 0. Research Log

- Embedded references: shortlisted Apple, HashiCorp, and Cal; used the neutral, transaction-oriented parts of the Apple reference with the taste skill because this screen has one security action and the brief requires a plain, readable interface.
- Layout research: StyleGallery `super-center` pattern, `https://raw.githubusercontent.com/changeroa/StyleGallery/main/patterns/centering/super-center.md`; the login form is the single region centered on both axes, with no internal scroll container.
- Lazyweb, Imagen drafts, and a visual direction round were skipped: the owner specified the functional screen, the palette constraints, and explicitly said not to run a direction round. No external screen or decorative image is part of the brief.

## 1. Atmosphere & Identity

A quiet access gate. The interface puts the password field and its next action first, with neutral surfaces and one blue action color. It uses no brand mark, illustration, decoration, gradients, or emoji.

## 2. Color

| Role | Token | Light | Dark | Usage |
|---|---|---|---|---|
| Page surface | `--surface-page` | `#f5f5f7` | `#1d1d1f` | Full page background |
| Field surface | `--surface-field` | `#ffffff` | `#272729` | Password input |
| Primary text | `--text-primary` | `#1d1d1f` | `#f5f5f7` | Heading and labels |
| Secondary text | `--text-secondary` | `#6e6e73` | `#c1c1c7` | Brief helper text |
| Field border | `--border-field` | `#86868b` | `#a1a1aa` | Input outline |
| Primary action | `--action-primary` | `#0066cc` | `#0066cc` | Submit button |
| Action hover | `--action-hover` | `#0057ad` | `#0057ad` | Button hover |
| Action pressed | `--action-pressed` | `#004c99` | `#004c99` | Button active state |
| Action text | `--action-text` | `#ffffff` | `#ffffff` | Submit button label |
| Focus ring | `--focus-ring` | `#0066cc` | `#2997ff` | Keyboard focus |
| Error text/border | `--error` | `#b42318` | `#ff897d` | Inline password error |

Only these colors are used. Focus and validation edges are the only colored outlines.

## 3. Typography

- Font stack: system UI, `-apple-system`, `BlinkMacSystemFont`, `Segoe UI`, sans-serif.
- Page heading: 24px, weight 600, line-height 1.3.
- Body and field label: 17px, weight 400 or 500, line-height 1.5.
- Button label: 17px, weight 600, line-height 1.3.
- Error: 15px, weight 400, line-height 1.5.
- No role is smaller than 14px; no display type or decorative font is used.

## 4. Spacing & Layout

- Base unit: 4px. Tokens: `--space-1: 4px`, `--space-2: 8px`, `--space-3: 12px`, `--space-4: 16px`, `--space-6: 24px`, `--space-8: 32px`.
- Content measure: `--form-width: 26rem`; page padding is `--space-4`.
- Controls are at least 48px high and separated by at least 12px.
- Unbroken text wraps inside the form region; the page never grows horizontally.
- `Layout: Login page - center one form region on both axes -> StyleGallery super-center (https://raw.githubusercontent.com/changeroa/StyleGallery/main/patterns/centering/super-center.md); scroll owner: document; anti-patterns: nested scrolling, fixed viewport height, decorative side panel.`
- The page uses a fluid single column. The document is the only scroll owner; the form has no internal scroller or fixed header/footer.

## 5. Components and State

### Password form

- Structure: one `main` landmark containing a heading and a `POST /login` form; the form contains a visible password label, password input, adjacent error text when needed, and one submit button.
- Primary action: continue after password entry.
- Priorities: (1) what access is needed, (2) the labeled password field, (3) the error beside that field.
- Left out on purpose: brand mark, illustration, navigation, extra actions, decorative card, status badge, and unrelated service details.
- States: idle form; wrong password with error; rate-limited submission with cause and next step; authenticated upstream page; invalid or expired cookie; logout confirmation; upstream unavailable.
- Accessibility: native form and button, visible label, `autocomplete=current-password`, paste/password manager support, Enter submission, `aria-describedby` for the error, polite live error announcement, visible `:focus-visible` ring.
- Motion: none.

| State and decision | User sees | Next action | Must not show or run |
|---|---|---|---|
| Unauthenticated `GET /` or `GET /login` | Korean password form | Enter password | Any upstream request |
| Wrong `POST /login` | Error directly beside the password field | Correct and resubmit | Upstream content or a cleared field |
| Rate-limited login | Specific retry guidance beside the form | Retry after the stated interval | Upstream request |
| Valid login | Redirect to `/`, then the authenticated upstream page | Use the upstream app | Gateway session cookie forwarded upstream |
| Missing, invalid, or expired cookie on `/` | Password form | Sign in again | Upstream request |
| Missing, invalid, or expired cookie on another path or method | Plain 404 | Open `/` to sign in | Upstream request |
| `GET /__gateway/logout` | Logout confirmation form | Submit logout | Upstream request |
| `POST /__gateway/logout` | Session cookie cleared, then redirect to `/` | Sign in again | Old session remains valid |
| Upstream unavailable after authentication | Plain gateway error | Restore upstream service | Login error or false app content |

## 6. Motion & Interaction

- No animation or transition is used.
- Hover and pressed states change the primary button's solid fill only.
- Keyboard focus uses the focus-ring token and never depends on color alone.
- The page follows `prefers-color-scheme`; there is no in-app theme control.

## 7. Depth & Surface

- Strategy: flat surfaces with border-led input containment; no cards or shadows.
- Input radius: 8px. Button radius: 8px.
- The form is not enclosed in a panel; spacing establishes grouping.

## 8. Accessibility Constraints & Accepted Debt

- Contrast: body text and controls must meet WCAG AA; normal text 4.5:1, large text 3:1, control edges 3:1 in both color schemes.
- Keyboard: every action works in reading order with a visible focus ring.
- Targets: password input and submit action are at least 44px high; implemented at 48px.
- Reflow: no horizontal page scroll at 320px; the requested captures include 390px and 1440px.
- Passwords are never pre-filled; paste and password managers remain available.
- Accepted debt: none.
