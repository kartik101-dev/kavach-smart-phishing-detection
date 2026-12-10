import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Check,
  ChevronRight,
  CircleAlert,
  CircleCheck,
  ClipboardCheck,
  Copy,
  ExternalLink,
  EyeOff,
  Fingerprint,
  History,
  Info,
  Link2,
  LockKeyhole,
  ScanLine,
  ShieldCheck,
  ShieldX,
  Sparkles,
  Trash2,
} from "lucide-react";

type RiskLevel = "low" | "medium" | "high";
type SignalTone = "danger" | "warning" | "neutral";

type Signal = {
  title: string;
  detail: string;
  tone: SignalTone;
};

type ScanResult = {
  score: number;
  level: RiskLevel;
  blocked: boolean;
  blockReasons: string[];
  host: string;
  displayUrl: string;
  normalizedUrl: string;
  signals: Signal[];
  guidance: string;
  checkedAt: string;
};

type HistoryItem = {
  id: string;
  url: string;
  score: number;
  level: RiskLevel;
  checkedAt: string;
};

const HISTORY_KEY = "kawach-scan-history";

const riskCopy: Record<RiskLevel, { label: string; eyebrow: string; description: string }> = {
  low: {
    label: "Low risk",
    eyebrow: "No obvious red flags",
    description: "This link looks structurally consistent with a normal web address. Still, only open it if you expected it.",
  },
  medium: {
    label: "Use caution",
    eyebrow: "A few things need a closer look",
    description: "This link has signals that deserve a pause. Verify the sender and destination before continuing.",
  },
  high: {
    label: "Blocked — high risk",
    eyebrow: "Do not open this link",
    description: "Several phishing patterns are present. Do not enter passwords, payment details, or one-time codes here.",
  },
};

const examples = [
  { label: "Safe-looking", value: "https://github.com/kawach" },
  { label: "Suspicious", value: "http://paypal.com.security-check.top/login" },
];

function signal(title: string, detail: string, tone: SignalTone = "warning"): Signal {
  return { title, detail, tone };
}

function inspectUrl(rawInput: string): ScanResult | null {
  const raw = rawInput.trim();
  if (!raw) return null;

  const explicitScheme = raw.match(/^([a-z][a-z\d+.-]*):/i)?.[1]?.toLowerCase();
  const hasProtocol = Boolean(explicitScheme);
  const candidate = hasProtocol ? raw : `https://${raw}`;

  if (explicitScheme && !["http", "https"].includes(explicitScheme)) {
    const blockedSignal = signal("Non-web action link", "This link uses a scheme that can launch an app, file, or script instead of a normal web page. Kawach will not allow it.", "danger");
    return {
      score: 99,
      level: "high",
      blocked: true,
      blockReasons: [blockedSignal.title],
      host: explicitScheme,
      displayUrl: raw,
      normalizedUrl: raw,
      signals: [blockedSignal],
      guidance: "Kawach blocked this link before it could be opened. Do not run it; report the message or get the information through the organization’s official app or website.",
      checkedAt: new Date().toISOString(),
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const protocol = parsed.protocol.toLowerCase();
  if (!hostname || (!hostname.includes(".") && !hostname.includes(":") && !hostname.startsWith("["))) return null;

  let score = 0;
  const signals: Signal[] = [];
  const blockReasons: string[] = [];
  const add = (points: number, item: Signal) => {
    score += points;
    signals.push(item);
  };
  const addHardBlock = (points: number, item: Signal) => {
    score += points;
    signals.push(item);
    blockReasons.push(item.title);
  };

  if (!hasProtocol) {
    add(5, signal("Missing protocol", "The address leaves the protocol implicit. That is common in casual sharing, but it makes the destination harder to verify.", "neutral"));
  }

  if (protocol === "http:") {
    addHardBlock(42, signal("Unencrypted connection", "HTTP does not encrypt the connection. Kawach blocks it because a look-alike page can intercept anything you type.", "danger"));
  } else if (protocol !== "https:") {
    addHardBlock(60, signal("Risky protocol", `${protocol.replace(":", "").toUpperCase()} links can launch actions outside a normal secure web page. Kawach will not allow this link.`, "danger"));
  }

  if (parsed.username || parsed.password || /https?:\/\/[^/]+@/i.test(raw)) {
    addHardBlock(34, signal("Embedded credentials", "The address contains a username or password before the domain. Attackers use this to disguise the real destination, so Kawach blocks it.", "danger"));
  }

  const labels = hostname.split(".").filter(Boolean);
  const multiPartSuffixes = ["co.uk", "org.uk", "ac.uk", "com.au", "net.au", "com.br", "com.cn", "co.in", "co.jp", "co.nz"];
  const matchedSuffix = multiPartSuffixes.find((suffix) => hostname.endsWith(`.${suffix}`));
  const rootDomain = matchedSuffix && labels.length >= 3
    ? labels.slice(-(matchedSuffix.split(".").length + 1)).join(".")
    : labels.length >= 2 ? labels.slice(-2).join(".") : hostname;

  const ipv4Pattern = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  const ipv4Parts = ipv4Pattern.test(hostname) ? hostname.split(".").map(Number) : [];
  const malformedIpv4 = ipv4Parts.length === 4 && ipv4Parts.some((part) => part > 255);
  const directIp = ipv4Parts.length === 4 || hostname.startsWith("[") || hostname.includes(":");
  if (malformedIpv4) {
    addHardBlock(50, signal("Malformed IP destination", "The host contains an invalid numeric address. Do not try to correct or open it; fake links often hide behind malformed destinations.", "danger"));
  } else if (directIp) {
    addHardBlock(35, signal("Direct IP destination", "The link points straight to an IP address instead of a recognizable domain. Kawach blocks it because the real owner is difficult to verify.", "danger"));
  }

  const riskyPorts = ["21", "22", "23", "25", "110", "143", "445", "3389", "5900"];
  if (parsed.port && riskyPorts.includes(parsed.port)) {
    addHardBlock(28, signal("Risky service port", `The address uses port ${parsed.port}, which is associated with remote access or unencrypted services rather than a normal secure website. Kawach blocks it.`, "danger"));
  }

  const hasUnicode = /[^\x00-\x7F]/.test(raw);
  if (hasUnicode || hostname.includes("xn--")) {
    addHardBlock(35, signal("Look-alike domain encoding", "Unicode or punycode can make a domain look like a trusted name while using look-alike characters. Kawach blocks unfamiliar encoded domains.", "danger"));
  }

  if (/[^a-z\d.-]/i.test(hostname.replace(/^\[|\]$/g, ""))) {
    addHardBlock(24, signal("Unexpected host characters", "The domain contains characters outside a normal web hostname. That can be a sign of a disguised or malformed destination.", "danger"));
  }

  const trustedBrandRoots: Record<string, string[]> = {
    paypal: ["paypal.com"],
    microsoft: ["microsoft.com", "live.com", "office.com"],
    apple: ["apple.com"],
    google: ["google.com"],
    amazon: ["amazon.com"],
    instagram: ["instagram.com"],
    linkedin: ["linkedin.com"],
    netflix: ["netflix.com"],
  };
  const hostnameWithDigitLookalikes = hostname.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t");
  const misleadingBrand = Object.keys(trustedBrandRoots).find((brand) => (hostname.includes(brand) || hostnameWithDigitLookalikes.includes(brand)) && !trustedBrandRoots[brand].includes(rootDomain));
  if (misleadingBrand) {
    const lookalike = !hostname.includes(misleadingBrand);
    addHardBlock(40, signal(lookalike ? "Look-alike brand spelling" : "Misleading brand name", `The domain uses “${misleadingBrand}” in an untrusted registrable domain (“${rootDomain}”). A familiar name in the wrong place is a classic impersonation trick, so Kawach blocks it.`, "danger"));
  }

  const sensitiveWords = ["login", "signin", "verify", "secure", "account", "update", "billing", "password", "confirm", "support"];
  const sensitiveHits = sensitiveWords.filter((word) => hostname.split(".").some((part) => part.includes(word)));
  if (sensitiveHits.length > 0 && misleadingBrand) {
    addHardBlock(24, signal("Impersonation subdomain", `The address combines a familiar brand with a sensitive word (${sensitiveHits.slice(0, 2).join(" and ")}) in the hostname. That is a common credential-stealing pattern, so Kawach blocks it.`, "danger"));
  } else if (sensitiveHits.length > 0 && labels.length >= 4) {
    add(15, signal("Unusual subdomain stack", `The address uses several nested subdomains around a sensitive word (${sensitiveHits.slice(0, 2).join(" and ")}). Check the final domain from right to left.`));
  } else if (labels.length >= 5) {
    add(10, signal("Unusually deep subdomains", "Multiple nested subdomains can hide the meaningful domain name. The registrable domain is the last two parts before the path."));
  }

  const linkText = `${hostname}${parsed.pathname}${parsed.search}`;
  const credentialTheftLure = /password.{0,24}(cracker|crack|hack|generator|unlock|bypass)|(?:cracker|keygen|credential[\s-]?dump|credential[\s-]?steal|otp[\s-]?bypass|wallet[\s-]?seed|private[\s-]?key|session[\s-]?cookie|free[\s-]?nitro)/i.test(linkText);
  if (credentialTheftLure) {
    addHardBlock(65, signal("Credential-theft lure", "This address advertises password cracking, credential theft, a bypass tool, or a wallet secret. These links commonly deliver malware or steal the credentials they promise to recover.", "danger"));
  }

  const encodedPieces = (raw.match(/%[0-9a-f]{2}/gi) ?? []).length;
  const redirectHints = /(?:^|[?&])(?:redirect|return|continue|next|url|dest|destination|target)=/i.test(parsed.search);
  const hiddenExternalTarget = redirectHints && (encodedPieces > 0 || /https?:|%2f|%3a|\/\//i.test(parsed.search));
  let decodedUrl = "";
  try {
    decodedUrl = decodeURIComponent(`${parsed.pathname}${parsed.search}${parsed.hash}`);
  } catch {
    addHardBlock(24, signal("Invalid URL encoding", "The address contains broken percent-encoding. Kawach blocks malformed URLs rather than guessing which destination was intended.", "danger"));
  }
  const hasDangerousDecodedCharacters = [...decodedUrl].some((character) => {
    const code = character.charCodeAt(0);
    return code <= 0x1f || code === 0x7f || (code >= 0x200b && code <= 0x200f) || (code >= 0x202a && code <= 0x202e) || (code >= 0x2060 && code <= 0x206f) || code === 0xfeff;
  });
  if (hasDangerousDecodedCharacters) {
    addHardBlock(30, signal("Encoded hidden characters", "The decoded URL contains invisible or directional characters that can disguise what you see. Kawach blocks it instead of trusting the rendered text.", "danger"));
  }
  if (hiddenExternalTarget) {
    addHardBlock(28, signal("Hidden redirect target", "This link hides another destination behind a redirect parameter or encoded URL. Kawach blocks it because the final page is not clear before the click.", "danger"));
  } else if (encodedPieces >= 2 || redirectHints || /\/\/[^/]+\//.test(parsed.pathname)) {
    add(16, signal("Obfuscated destination", "Encoded characters or a redirect parameter make the final destination harder to see. Phishing pages often use this to hide where a click ends up."));
  }

  const shorteners = ["bit.ly", "t.co", "tinyurl.com", "is.gd", "ow.ly", "buff.ly", "cutt.ly"];
  if (shorteners.includes(rootDomain)) {
    add(26, signal("Shortened link", "A shortener hides the destination until after you click. Confirm the full URL through a trusted channel first."));
  }

  const riskyTlds = [".top", ".xyz", ".click", ".support", ".zip", ".mov", ".link"];
  if (riskyTlds.some((tld) => hostname.endsWith(tld))) {
    add(9, signal("Unfamiliar top-level domain", "This ending is not automatically malicious, but it is frequently used for throwaway or look-alike sites. Verify the sender carefully."));
  }

  if (/[^\x00-\x7F]/.test(raw) || /[\u0000-\u001F\u007F]/.test(raw)) {
    addHardBlock(26, signal("Hidden characters", "The address contains characters that can be invisible or confusing when copied. Kawach blocks it instead of guessing what you meant to open.", "danger"));
  }

  if (raw.length > 2048) {
    addHardBlock(25, signal("Oversized address", "This URL is longer than a normal browser address limit and may be carrying an obfuscated payload. Kawach blocks it.", "danger"));
  } else if (raw.length > 120) {
    add(8, signal("Long, complex address", "Long query strings and paths can hide redirects or tracking payloads. Avoid links you were not expecting."));
  }

  const level: RiskLevel = blockReasons.length > 0 || score >= 55 ? "high" : score >= 25 ? "medium" : "low";
  const blocked = level === "high";
  const finalBlockReasons = blocked && blockReasons.length === 0 ? ["Combined risk pattern"] : blockReasons;
  const guidance = blocked
    ? "Kawach blocked this link. Do not open or share it. Report the message, then visit any real service by typing its official address yourself."
    : level === "medium"
      ? "Pause before opening. Contact the sender through a separate channel and navigate to the service from a saved bookmark or official search result."
      : "If you were expecting this link, open it in a browser with the latest security updates. Never reuse a password just because the page looks familiar.";

  return {
    score: Math.min(score, 99),
    level,
    blocked,
    blockReasons: finalBlockReasons,
    host: rootDomain,
    displayUrl: raw,
    normalizedUrl: parsed.toString(),
    signals,
    guidance,
    checkedAt: new Date().toISOString(),
  };
}

function formatRelativeTime(iso: string) {
  const diff = Math.max(0, Date.now() - new Date(iso).getTime());
  const minutes = Math.floor(diff / 60000);
  if (minutes < 1) return "Just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function riskClass(level: RiskLevel) {
  return `risk-${level}`;
}

function AppMark() {
  return (
    <div className="brand-mark" aria-hidden="true">
      <ShieldCheck size={19} strokeWidth={2.5} />
    </div>
  );
}

function RiskBadge({ level }: { level: RiskLevel }) {
  const Icon = level === "low" ? CircleCheck : level === "medium" ? CircleAlert : AlertTriangle;
  return (
    <span className={`risk-badge ${riskClass(level)}`}>
      <Icon size={14} /> {riskCopy[level].label}
    </span>
  );
}

export default function Home() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState("");
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [isChecking, setIsChecking] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    try {
      const stored = localStorage.getItem(HISTORY_KEY);
      if (stored) setHistory(JSON.parse(stored));
    } catch {
      setHistory([]);
    }
  }, []);

  const activeCopy = result ? riskCopy[result.level] : null;
  const scanCountLabel = useMemo(() => `${history.length} ${history.length === 1 ? "scan" : "scans"}`, [history.length]);

  const persistHistory = (next: HistoryItem[]) => {
    setHistory(next);
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
    } catch {
      // Private browsing modes can deny storage. The current result still works in memory.
    }
  };

  const checkLink = (value = url) => {
    const nextValue = value.trim();
    if (!nextValue) {
      setResult(null);
      setError("Paste a link to begin the check.");
      return;
    }
    setIsChecking(true);
    setError("");
    setResult(null);
    window.setTimeout(() => {
      const scan = inspectUrl(nextValue);
      if (!scan) {
        setResult(null);
        setError("That does not look like a complete web address. Try including a domain, like example.com.");
        setIsChecking(false);
        return;
      }
      setUrl(nextValue);
      setResult(scan);
      const entry: HistoryItem = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2)}`,
        url: scan.displayUrl,
        score: scan.score,
        level: scan.level,
        checkedAt: scan.checkedAt,
      };
      persistHistory([entry, ...history.filter((item) => item.url !== scan.displayUrl)].slice(0, 5));
      setIsChecking(false);
    }, 220);
  };

  const clearHistory = () => {
    persistHistory([]);
  };

  const copyUrl = async () => {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(result.displayUrl);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="site-shell">
      <header className="topbar">
        <a className="brand" href="#top" aria-label="Kavach - Smart Phishing Detection home">
          <AppMark />
          <span>Kavach - Smart Phishing Detection</span>
        </a>
        <nav className="topnav" aria-label="Primary navigation">
          <a href="#checker">Scan a link</a>
          <a href="#signals">How it works</a>
          <a href="#safety">Safety tips</a>
        </nav>
        <a className="privacy-chip" href="#privacy"><LockKeyhole size={14} /> Local-first checks</a>
      </header>

      <main id="top">
        <section className="hero container">
          <div className="hero-copy">
            <div className="kicker"><span className="kicker-dot" /> Phishing protection, made clear</div>
            <h1>Know before<br /><em>you click.</em></h1>
            <p className="hero-lede">Kawach reads the small details in a link and turns hidden warning signs into a clear, calm answer.</p>
            <div className="hero-proof"><span><ShieldCheck size={16} /> Explainable signals</span><span><EyeOff size={16} /> Nothing leaves your browser</span></div>
          </div>
          <div className="hero-art" aria-label="Illustration of a protected link">
            <div className="art-orbit orbit-one" />
            <div className="art-orbit orbit-two" />
            <div className="art-card art-card-top"><Fingerprint size={15} /><span>URL structure mapped</span><Check size={16} /></div>
            <div className="hero-shield"><ShieldCheck size={74} strokeWidth={1.4} /><span>stay<br />curious</span></div>
            <div className="art-card art-card-bottom"><Activity size={15} /><span>Signals mapped</span><span className="signal-pulse" /></div>
          </div>
        </section>

        <section id="checker" className="checker-section container">
          <div className="section-label"><span>01</span> Run a check</div>
          <div className="checker-layout">
            <div className="checker-card">
              <div className="card-heading">
                <div>
                  <p className="eyebrow">Paste the link you are unsure about</p>
                  <h2>Is this link safe?</h2>
                </div>
                <div className="card-icon"><ScanLine size={19} /></div>
              </div>
              <div className="input-wrap">
                <Link2 size={19} aria-hidden="true" />
                <label className="sr-only" htmlFor="url-input">Link to check</label>
                <input
                  id="url-input"
                  value={url}
                  onChange={(event) => { setUrl(event.target.value); setError(""); }}
                  onKeyDown={(event) => { if (event.key === "Enter") checkLink(); }}
                  placeholder="https://example.com/your-link"
                  autoComplete="off"
                  spellCheck={false}
                />
                {url && <button className="input-clear" aria-label="Clear link" onClick={() => { setUrl(""); setResult(null); setError(""); }}>×</button>}
              </div>
              {error && <p className="input-error" role="alert"><CircleAlert size={15} /> {error}</p>}
              <button className="primary-button" onClick={() => checkLink()} disabled={isChecking}>
                {isChecking ? <><span className="button-spinner" /> Checking link</> : <>Check this link <ArrowUpRight size={17} /></>}
              </button>
              <div className="example-row"><span>Try an example</span>{examples.map((example) => <button key={example.label} onClick={() => { setUrl(example.value); checkLink(example.value); }}>{example.label} <ChevronRight size={13} /></button>)}</div>
              <div className="privacy-note" id="privacy"><LockKeyhole size={15} /><span><strong>Your link stays here.</strong> Checks happen in your browser. Kawach does not upload your URL, and the optional recent trail stays only in this browser.</span></div>
            </div>

            <div className={`result-card ${result ? "has-result" : "empty-result"}`}>
              {!result ? (
                <div className="empty-state">
                  <div className="empty-state-mark"><ClipboardCheck size={28} /></div>
                  <p className="eyebrow">Your result will appear here</p>
                  <h3>One pause can prevent<br />a costly mistake.</h3>
                  <p>We look at the address itself—not the page content—to surface patterns often used in phishing.</p>
                  <div className="empty-mini-list"><span><Check size={13} /> Domain signals</span><span><Check size={13} /> Redirect clues</span><span><ShieldX size={13} /> Hard blocks</span></div>
                </div>
              ) : (
                  <div className={`result-content ${riskClass(result.level)} ${result.blocked ? "is-blocked" : ""}`} aria-live="polite">
                    <div className="result-topline"><span className="eyebrow">{result.level === "high" ? "Kawach block active" : "Scan complete"} · {formatRelativeTime(result.checkedAt)}</span><button className="icon-button" aria-label="Copy scanned link" onClick={copyUrl}>{copied ? <Check size={17} /> : <Copy size={17} />}</button></div>
                    {result.blocked && <div className="blocked-banner" role="alert"><div className="blocked-banner-icon"><ShieldX size={19} /></div><div><strong>BLOCKED — do not open</strong><p>{result.blockReasons.length > 0 ? `${result.blockReasons.length} blocking ${result.blockReasons.length === 1 ? "signal" : "signals"} found. ` : "Blocking signals found. "}There is no open-link action on this result.</p></div></div>}
                    <div className="score-row">
                    <div className="score-ring" style={{ "--score": `${result.score * 3.6}deg` } as React.CSSProperties}><div><strong>{result.score}</strong><span>/ 100</span></div></div>
                    <div className="score-copy"><RiskBadge level={result.level} /><h3>{activeCopy?.eyebrow}</h3><p>{activeCopy?.description}</p></div>
                  </div>
                  <div className="scanned-url"><span title={result.displayUrl}>{result.displayUrl}</span><button onClick={() => copyUrl()} aria-label="Copy link">{copied ? "Copied" : "Copy link"} <Copy size={13} /></button></div>
                  <div className="signal-summary"><div className="summary-title"><span>Signals found</span><strong>{result.signals.length}</strong></div>{result.signals.length === 0 ? <div className="clean-signal"><CircleCheck size={17} /> No suspicious patterns found in the address.</div> : <div className="signals-list">{result.signals.map((item, index) => <div className="signal-item" key={`${item.title}-${index}`}><span className={`signal-icon ${item.tone}`}><AlertTriangle size={14} /></span><span><strong>{item.title}</strong><small>{item.detail}</small></span></div>)}</div>}</div>
                  <div className="guidance-box"><div className="guidance-icon"><Info size={16} /></div><div><strong>Safer next step</strong><p>{result.guidance}</p></div></div>
                </div>
              )}
            </div>
          </div>
        </section>

        <section id="signals" className="signals-section container">
          <div className="section-label"><span>02</span> Read the signals</div>
          <div className="signals-header"><div><h2>Phishing is designed<br /><em>to feel familiar.</em></h2></div><p>Trust the details, not the visual polish. A convincing logo can be copied in seconds; a domain is harder to fake.</p></div>
          <div className="signal-cards">
            <article><div className="feature-number">01</div><div className="feature-icon"><Fingerprint size={21} /></div><h3>Check the real domain</h3><p>Read a URL from right to left. In <b>login.example.com.bad.site</b>, the real domain is bad.site.</p><a href="#checker">Try a link <ArrowUpRight size={14} /></a></article>
            <article><div className="feature-number">02</div><div className="feature-icon"><AlertTriangle size={21} /></div><h3>Pause on urgency</h3><p>“Verify now”, “account locked”, and surprise invoices are pressure tactics—not proof of a real request.</p><a href="#safety">See safety tips <ArrowUpRight size={14} /></a></article>
            <article><div className="feature-number">03</div><div className="feature-icon"><EyeOff size={21} /></div><h3>Hidden is a warning</h3><p>Short links, long query strings, and encoded characters can hide the place your click will land.</p><a href="#checker">Scan another <ArrowUpRight size={14} /></a></article>
          </div>
        </section>

        <section id="safety" className="safety-section container">
          <div className="safety-panel">
            <div className="safety-copy"><div className="section-label light"><span>03</span> Before you open</div><h2>Make the safe choice<br /><em>the easy choice.</em></h2><p>A suspicious link is not an emergency. Give yourself a different route to the information.</p><a className="secondary-button" href="#checker">Check another link <ArrowUpRight size={16} /></a></div>
            <div className="safety-list"><div><span>01</span><p><strong>Do not reply to pressure.</strong><br />Banks and services do not need your password through a link in a surprise message.</p></div><div><span>02</span><p><strong>Use your own route.</strong><br />Type the official address, use a saved bookmark, or contact the organization directly.</p></div><div><span>03</span><p><strong>Report and remove.</strong><br />Mark suspicious messages as spam, then delete them without forwarding.</p></div></div>
          </div>
        </section>

        <section id="scope" className="scope-section container">
          <div className="section-label"><span>04</span> Know the scope</div>
          <div className="scope-grid">
            <article className="scope-card scope-card-checks">
              <p className="eyebrow">What Kawach checks</p>
              <h2>URL structure, before the page loads.</h2>
              <p>Every result is based on visible address signals such as the real domain, protocol, host characters, redirects, ports, and credential lures.</p>
            </article>
            <article className="scope-card scope-card-limits">
              <p className="eyebrow">What it does not claim</p>
              <h2>A low-risk result is not a guarantee.</h2>
              <p>Kawach does not fetch page content, check live reputation, or replace browser warnings. Use a trusted route whenever a message creates pressure.</p>
            </article>
          </div>
        </section>

        <section className="history-section container">
          <div className="section-label"><span>05</span> Recent checks</div>
          <div className="history-header"><div><h2>Your scan trail</h2><p>{history.length ? "Stored only on this device for a quick second look." : "Your recent checks will stay on this device."}</p></div>{history.length > 0 && <button className="clear-button" onClick={clearHistory}><Trash2 size={14} /> Clear history</button>}</div>
          {history.length === 0 ? <div className="history-empty"><History size={18} /><span>No links scanned yet.</span><button onClick={() => document.getElementById("url-input")?.focus()}>Start with a link <ArrowUpRight size={14} /></button></div> : <div className="history-list">{history.map((item) => <button className="history-item" key={item.id} onClick={() => { setUrl(item.url); checkLink(item.url); }}><span className={`history-status ${riskClass(item.level)}`} /> <span className="history-url">{item.url}</span><RiskBadge level={item.level} /><time>{formatRelativeTime(item.checkedAt)}</time><ChevronRight size={16} /></button>)}</div>}
        </section>
      </main>

      <footer className="footer container"><a className="brand footer-brand" href="#top"><AppMark /><span>Kawach</span></a><p>Clarity before the click.</p><div><span>Client-side by design</span><span>·</span><span>Built for safer browsing</span></div></footer>
    </div>
  );
}
