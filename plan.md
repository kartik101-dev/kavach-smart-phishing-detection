# Kawach link-blocking hardening plan

## Implementation

Kawach remains a browser-only URL inspection tool. The checker will normalize and parse input defensively, reject unsupported or malformed schemes, and apply explicit hard-block rules before assigning a risk level. Hard blocks cover non-HTTPS schemes, credential-bearing URLs, deceptive brand placement, Unicode/punycode or mixed-script look-alikes, suspiciously encoded/redirecting destinations, direct IP hosts, invalid IP ranges, and credential-theft or bypass lures. A high-risk result will expose a clear blocked state and will not offer any action that could open the URL.

The implementation stays in `client/src/pages/Home.tsx`, where the current analyzer and result UI already live. The styling changes stay in `client/src/index.css`; `TODO.md` records the outcome and `manus-routes.json` remains unchanged because the route set is unchanged. No server or external reputation API is introduced, preserving local-first privacy.

## Design

- **Design movement:** Editorial security console: calm paper surfaces, sharp ink panels, and an acid-lime “protected” signal.
- **Core principles:** Make the block state impossible to miss; explain every trigger in plain language; never create a false sense of certainty; keep the scan local and fast.
- **Color philosophy:** Ink is authority, acid-lime signals protection, coral signals danger, and amber is reserved for caution.
- **Layout paradigm:** A split inspection bay: input and evidence on the left, a high-contrast verdict panel on the right, with educational sections below.
- **Signature elements:** Shield mark, compact risk ring, and monospace signal labels.
- **Interaction philosophy:** A scan is a pause, not a permission prompt. The user can copy or inspect the text, but a blocked result never includes an “open” path.
- **Animation:** Keep motion short and functional: spinner while analyzing and subtle hover lift only; no animation that softens or delays a block warning.
- **Typography system:** Space Grotesk for decisive verdicts, DM Sans for readable guidance, and DM Mono for URL and security metadata.
- **Brand essence:** A local-first phishing pause button for people who want a clear answer before a costly click. Direct, calm, protective.
- **Brand voice:** “Stop the click before it costs you.” “If the domain is hiding, the answer is no.”
- **Wordmark & logo:** The existing lime shield tile and wordmark remain the recognizable mark.
- **Signature brand color:** Acid lime `#d8f23f`, used only for protection and the primary action.
