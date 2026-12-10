# Kawach — Smart phishing detection

Kawach is a local-first, explainable phishing-link checker. It analyzes URL structure in the browser, assigns a low/medium/high risk result, explains the signals it found, and hard-blocks dangerous patterns before a link can be opened from the result.

- `pnpm dev`: development server; honors `PORT` (default 3000).
- `pnpm build` / `pnpm start`: build and serve `dist/index.js` and `dist/public/`.
- `pnpm db:migrate`: apply checked-in migrations. `pnpm db:push`: generate and apply new schema changes.
- `pnpm check` / `pnpm test`: types and application tests.
- `pnpm dev:static`: run the browser-only build locally.

The checker uses browser URL parsing, hostname normalization, deterministic scoring, and explicit hard-block rules for non-web schemes, HTTP, embedded credentials, deceptive brand domains, Unicode/punycode, direct IP hosts, risky ports, hidden redirects, encoded hidden characters, oversized addresses, and credential-theft lures. It does not fetch page content or query a live reputation service.

Recent scans are kept as an optional five-item trail in browser local storage. No scanned URL is uploaded by the checker, and the history can be cleared from the page.

Start with the Webdev skill's default-template guide. Platform login, storage, payments and service contracts live in its shared references; read the relevant capability before extending its helper.

`server/_core/publicConfig.ts` exposes only named public runtime values. Private keys stay server-side. The platform serves managed `/manus-storage/` assets; the application does not register a second proxy.

Platform configuration is readable and editable through `webdev.config`. Default settings are initial values, not enforced constraints. The agent may modify the files, commands and configuration or follow the flexible guide for another stack.
