# Kawach delivery outcomes

## 1. Explainable phishing-link scan — complete
- The site is named Kawach.
- It accepts a URL, validates it, and provides an immediate check action.
- It calculates a transparent risk score with low, medium, and high risk states.
- It detects suspicious patterns including misleading domains, unusual subdomains, URL obfuscation, risky protocols, and embedded credentials.
- It explains each detected warning signal in human-readable language.

## 2. Strong fake-link blocking — complete
- The checker must reject malformed or unsupported URLs instead of trying to open them.
- The checker must hard-block non-HTTPS schemes, credential-bearing URLs, deceptive brand domains, Unicode/punycode or mixed-script look-alikes, suspicious redirects/encoding, direct or invalid IP hosts, and credential-theft/bypass lures.
- Shortened links must receive at least a medium-risk caution result because their final destination is hidden until after the click.
- High-risk results must show an unmistakable blocked state with explicit do-not-open guidance.
- A blocked result must not provide an action that opens the scanned URL; copying the text for reporting remains available.
- The UI must explain the exact signals that caused the block and keep the scan local-first.

## 3. Safer follow-up guidance — complete
- Each scan result gives clear next-step guidance, including when not to open or share the link.
- The interface communicates that scans happen locally, URLs are not uploaded, and the optional five-item trail stays only in the browser.
- High-risk links are blocked inside Kawach with a visible “Kawach block active” state and explicit do-not-open guidance.
- Password-cracker, credential-theft, keygen, and OTP-bypass lures are escalated to high risk.

## 4. Honest analysis scope — complete
- The result explains that Kawach checks URL structure before a page loads.
- The result explains that it does not fetch page content, query live reputation, or guarantee that a low-risk link is safe.
- Local history storage failures do not interrupt the current scan result.

## 5. Private recent history — complete
- Recent scan history is stored locally in the browser for quick review.
- A user can revisit a prior result or clear local history.

## 6. Responsive safety education — complete
- The interface is responsive and accessible on desktop and mobile.
- The site includes educational tips for recognizing phishing links.

## 7. Delivery readiness — complete
- The site exposes a valid /manus-routes.json route manifest.
- TypeScript diagnostics and the static preview server are configured.
- Static production build completes successfully.
