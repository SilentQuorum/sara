# Dashboard

React, with no build step. Nothing here needs `node_modules`. Edit a file and reload the page.

```
index.html          libraries (pinned by hash), stylesheets and the first theme
loader.js           compiles and links the modules in the browser
styles/             one sheet per concern; tokens.css holds every colour and font
src/main.jsx        entry point
src/app.jsx         page frame, and the map from page id to component
src/nav.js          sidebar groups and page ids
src/lib/            no markup: server calls, live session, event wording, formatting, hooks
src/components/     pieces used by more than one page
src/pages/          one file per page; a large page has a folder of the same name
```

## Rules

- Import with a relative path that includes the extension: `import { api } from "../lib/api.js";`.
  Exports are named, never default.
- Call the server only through `api` and `jsonPost` in `lib/api.js`. They report refusals to the operator.
- Repeated loading goes through `usePolling`, and reacting to agent events through `useEventRefresh`.
- Use colours from `tokens.css`, so both themes keep working.
- Text from a target or the model is untrusted. Render it as plain text, or with `Markdown`, which sanitises it.

## Common changes

- Logo and name: `src/components/brand.jsx`, the icon and title in `index.html`, and colours in `styles/tokens.css`.
- New page: add a file in `src/pages/`, its entry in `src/nav.js`, `PAGES` in `src/app.jsx`, and an icon
  of the same name in `src/components/icon.jsx`.
- New agent event: its label and wording in `src/lib/events.js`.

`python3 -m unittest tests.test_ui` checks that imports resolve, nothing is orphaned, and every server call is
still made from somewhere. The server sends only `.js`, `.jsx` and `.css` files from this folder.
