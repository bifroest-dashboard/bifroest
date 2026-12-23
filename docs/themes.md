# Themes

A Bifröst theme is a small, fixed set of colour values. It is **data, not CSS**. The server validates each value and renders it into one style sheet, `/theme.css`. Every user picks a theme for themselves. Admins can publish themes for everyone and set the instance default.

- [Built-in themes](#built-in-themes)
- [Choosing a theme](#choosing-a-theme)
- [Instance default](#instance-default)
- [Creating and editing themes](#creating-and-editing-themes)
- [Theme fields](#theme-fields)
- [Import and export](#import-and-export)
- [Publishing themes (admins)](#publishing-themes-admins)
- [Limits](#limits)
- [API](#api)
- [Why there is no free-form CSS](#why-there-is-no-free-form-css)

## Built-in themes

| ID | Name | Description |
|---|---|---|
| `aurora` | Aurora | classic, violet/cyan (fallback theme) |
| `polar` | Polar | cool, blue/turquoise |
| `glut` | Glut | warm, amber/rose |
| `daemmerung` | Dämmerung | lighter, slate |

Built-in themes are read-only. To build on one, select it and click **Duplicate**.

## Choosing a theme

1. Click the **Appearance** button (palette icon) in the top bar.
2. Choose a theme in the list. The page switches to it immediately, and the choice is saved on the server.

The choice is stored per user in `users/<uid>/ui.json` as `"theme": "<id>"`, so it follows you to every device. The server picks the theme when it serves `/theme.css`, so the first paint already has your colours.

`"theme": ""` (or no `ui.json` at all) means the user follows the **instance default**. If the chosen theme disappears, for example when you delete it or an admin withdraws it, Bifröst falls back to the instance default.

The **Appearance** dialog also has these settings. They belong to `ui.json` but are not part of a theme:

| Setting | Effect |
|---|---|
| Circuit traces in the background | Shows or hides the circuit-trace layer. The theme sets its colours and opacity. |
| Show server status | Shows or hides the status column. |
| Show clock and date | Shows or hides the clock, greeting and date above the search (off = more room for links). |
| Search bar | Large (default), Compact (small bar right above the services), In the header (slim field in the header row that grows when used) or Hidden (appears as soon as you type or press `/`). |
| Language | Automatic (browser), English or Deutsch. |

## Instance default

Bifröst resolves the default theme in this order:

1. The **admin default**, set in the UI and stored in `instance.json` as `default_theme`, if that theme still exists.
2. `ui.default_theme` from the YAML configuration.
3. `aurora`.

```yaml
ui:
  default_theme: "aurora"   # aurora | polar | glut | daemmerung
```

- Env override: `BIFROEST_UI_DEFAULT_THEME`.
- The YAML value must be a **built-in** theme ID. Any other value makes the configuration invalid at startup.
- The YAML value does **not** lock the default. Admins can override it in the UI with a built-in or published theme. In that case the YAML value applies only when no admin default is set, or when the admin default has been withdrawn.

See [configuration.md](configuration.md) for all other settings.

## Creating and editing themes

In the **Appearance** dialog:

| Button | Shown for | What it does |
|---|---|---|
| **Duplicate** | any selected theme | Opens the editor with a copy named "Copy of …". |
| **Edit** | your own themes | Opens the editor for the selected theme. |
| **Delete** | your own themes | Deletes the theme after a confirmation. |
| **Export** | any selected theme | Downloads the theme as JSON. |
| **Import …** | everyone | Creates a new theme of your own from a JSON file. |

How the editor works:

- **Live preview:** every change applies to the page behind the dialog right away. The editor sets CSS custom properties with JavaScript (`style.setProperty`) and saves nothing until you click **Save**.
- **Cancel** discards the changes and restores the selected theme.
- **Save** stores the theme on the server and selects it.
- **Opacity:** *Muted text*, *Faint text* and *Panel glass* have an opacity field next to the colour picker. It takes a value from 0 to 100 %.
- **Contrast warning:** if the contrast between *Text* and *Background* is below 4.5:1, the editor shows a hint. This is advice only and does not block saving.

Your own themes are stored in `users/<uid>/themes.json` with server-chosen IDs of the form `u-<12 hex digits>`. Other users cannot see them.

## Theme fields

| Field | Editor label | Format | CSS variables |
|---|---|---|---|
| `name` | Name | 1–40 characters, no control characters, no leading or trailing spaces | none (never written to CSS) |
| `bg` | Background | opaque colour | `--bg`, `--bgc` (as `r g b`) |
| `text` | Text | opaque colour | `--ink` |
| `muted` | Muted text | colour, **alpha allowed** | `--mute` |
| `faint` | Faint text | colour, **alpha allowed** | `--faint` |
| `accent` | Accent | opaque colour (focus rings, switches) | `--accent`, `--accent-rgb` (as `r g b`) |
| `panel` | Panel glass | colour, **alpha allowed** (alpha sets the glass opacity) | `--panel`, `--panel-2` (same colour at half its alpha) |
| `aurora` | Aurora | exactly **5** opaque colours | `--a1` … `--a5` (as `r g b`) |
| `circuit` | Circuit traces | exactly **4** opaque colours (gradient stops) | `--circ` (`linear-gradient(100deg, …)` with stops at 0 %, 38 %, 64 % and 100 %) |
| `circuit_opacity` | Circuit opacity | number from `0` to `1`, rounded to 2 decimals | `--circ-o` |
| `motion` | Animated aurora | `"on"` or `"off"` | `--motion` (`running` / `paused`) |

**Colour format:**

- Accepted: `#rgb`, `#rrggbb` or `#rrggbbaa` (hex digits only).
- `#rrggbbaa` (alpha) is accepted only for `muted`, `faint` and `panel`.
- Values are normalized to lowercase `#rrggbb[aa]`. For example, `#F4F5FB` becomes `#f4f5fb` and `#012` becomes `#001122`.
- Not accepted: names (`red`), `rgb()`, `var()` and anything else.

All fields are required. Requests with unknown fields are rejected.

## Import and export

**Export** downloads `bifroest-theme-<name>.json`, which looks like this:

```json
{
  "format": "bifroest-theme-v1",
  "name": "Polar",
  "bg": "#03060b",
  "text": "#f4f5fb",
  "muted": "#eceeff8f",
  "faint": "#eceeff57",
  "accent": "#3b82f6",
  "panel": "#ffffff11",
  "aurora": ["#2563eb", "#06b6d4", "#2dd4bf", "#3b82f6", "#a5f3fc"],
  "circuit": ["#3b82f6", "#22d3ee", "#5eead4", "#a5f3fc"],
  "circuit_opacity": 0.1,
  "motion": "on"
}
```

**Import …** sends the file unchanged to `POST /api/themes`. The server creates a new theme of your own with a new ID. To be accepted, the file must meet these rules:

- At most **4096 bytes**, containing exactly one JSON object.
- Contains only the keys shown above. `format` is optional, but if present it must be `bifroest-theme-v1`.
- Has no other keys. Fields such as `id`, `updated`, `kind` or `vars` cause a rejection, so you cannot import entries copied from `/api/themes` or `themes.json` as they are.
- Every value passes the rules in [Theme fields](#theme-fields).

## Publishing themes (admins)

Admins (members of the admin group, see [oidc.md](oidc.md)) see extra buttons in the **Appearance** dialog:

| Button | Shown for | Effect |
|---|---|---|
| **Publish for everyone** / **Publish again** | the admin's own themes | Copies the theme to `instance.json` with ID `i-<same 12 hex digits>`. Publishing again replaces the copy. |
| **Withdraw from everyone** | published themes and own themes that have been published | Removes the published copy after a confirmation. |
| **Default for everyone** | built-in and published themes (except the current default) | Makes this theme the instance default. |

- A published theme is a **copy**. Later changes to the admin's own theme reach users only after **Publish again**. Deleting the own theme does not remove the published copy.
- Every logged-in user sees published themes, labelled "for everyone", and can select or duplicate them. Only admins can change or withdraw them.
- When a theme is withdrawn, users who had selected it fall back to the instance default. If the withdrawn theme was the admin default, the admin default is cleared, so `ui.default_theme` applies again.
- An admin's own (unpublished) theme cannot be the default. Publish it first.
- To clear the admin default without withdrawing a theme, send `PUT /api/admin/default-theme` with `{"theme": ""}`. The UI has no button for this.
- Publish, withdraw and default changes are recorded in the admin audit log (`publish-theme`, `unpublish-theme`, `default-theme`).

## Limits

| Limit | Value |
|---|---|
| Own themes per user | 20 (**Duplicate** and **Import …** are disabled once reached; the API returns `409`) |
| Published themes per instance | 50 (the API returns `409`) |
| Theme name | 1–40 characters |
| Theme request or import file | 4096 bytes |
| Aurora colours | exactly 5 |
| Circuit colours | exactly 4 |
| `circuit_opacity` | 0 to 1 |

## API

Every endpoint requires a session. Mutating requests need the CSRF header and a same-origin request, as described in [architecture-security.md](architecture-security.md).

| Method and path | Who | Purpose |
|---|---|---|
| `GET /theme.css` | user | The effective theme as one `:root{…}` block (`Cache-Control: private, no-cache`, with ETag). Returns `401` without a session. |
| `GET /api/themes` | user | `{"themes": [...], "selected": "<id>", "default": "<id>", "limit": 20}`. Each entry has the theme fields plus `id`, `kind` (`builtin` \| `instance` \| `own`), `published` (own themes only) and `vars`. |
| `POST /api/themes` | user | Creates an own theme (body as in [Import and export](#import-and-export)) and returns `201`. |
| `PUT /api/themes/{id}` | user | Replaces one of your own themes (`u-…`). |
| `DELETE /api/themes/{id}` | user | Deletes one of your own themes. |
| `PUT /api/ui` | user | Selects a theme with `{"theme": "<id>", ...}`. The ID must be a built-in, published or own theme. |
| `PUT /api/admin/themes/{id}/publish` | admin | Publishes an own theme (`u-…`). |
| `DELETE /api/admin/themes/{id}/publish` | admin | Withdraws a published theme. Accepts either `u-…` or `i-…`. |
| `PUT /api/admin/default-theme` | admin | Sets the instance default with `{"theme": "<id>"}`, or clears it with `""`. Accepts built-in or published IDs only. |

Example `/theme.css` (shortened):

```css
:root{--bg:#04050a;--bgc:4 5 10;--ink:#f4f5fb;--mute:#eceeff8f;--faint:#eceeff57;--accent:#7c5cff;--accent-rgb:124 92 255;--panel:#ffffff11;--panel-2:#ffffff08;--a1:91 60 255;…;--circ-o:0.10;--motion:running;}
```

## Why there is no free-form CSS

Bifröst sends a strict Content Security Policy with `style-src 'self'`. This blocks inline `<style>` blocks and `style="…"` attributes, so injected CSS cannot run. Free-form CSS from users would break that guarantee: CSS can load external URLs, track users, or hide and spoof parts of the page for everyone who selects a shared theme.

Themes therefore follow these rules:

- A theme can set only the fields listed above, and each value must match a strict pattern before it is stored.
- `/theme.css` is a same-origin style sheet that the server generates from the normalized values only. The theme name never appears in it.
- The renderer checks every value again before output and falls back to Aurora if anything unexpected turns up, such as a hand-edited `themes.json`.
- Invalid entries in a user's `themes.json` are skipped. An invalid theme in `instance.json` stops the instance from loading.
- The live preview uses the CSSOM (`style.setProperty`), which the policy allows. It does not use inline style attributes.

Layout, fonts and animations are therefore not themeable. Only the colours, the circuit opacity and the aurora motion change. See [architecture-security.md](architecture-security.md) for the full header set.
