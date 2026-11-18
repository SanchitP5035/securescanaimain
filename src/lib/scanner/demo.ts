import type { RawAlert } from "./types";

type Tpl = Omit<RawAlert, "url"> & { paths: string[] };

const TEMPLATES: Tpl[] = [
  {
    pluginId: "40018", name: "SQL Injection", scannerRisk: "High", confidence: "Medium",
    method: "GET", param: "id", evidence: "You have an error in your SQL syntax", attack: "1' OR '1'='1",
    description: "SQL injection may be possible. The parameter value appears to be concatenated into a database query, so crafted input can change the query logic.",
    solution: "Use parameterised queries / prepared statements for all database access. Validate input server-side and apply least-privilege database accounts.",
    reference: "https://owasp.org/www-community/attacks/SQL_Injection", cweId: "89", wascId: "19",
    paths: ["/products?id=1", "/products?id=2", "/products?id=7"],
  },
  {
    pluginId: "40018", name: "SQL Injection", scannerRisk: "High", confidence: "High",
    method: "POST", param: "username", evidence: "SQLSTATE[42000]: Syntax error or access violation", attack: "admin'--",
    description: "SQL injection may be possible. The login form parameter changes the response when SQL metacharacters are submitted.",
    solution: "Use parameterised queries / prepared statements for all database access. Validate input server-side and apply least-privilege database accounts.",
    reference: "https://owasp.org/www-community/attacks/SQL_Injection", cweId: "89", wascId: "19",
    paths: ["/login"],
  },
  {
    pluginId: "40012", name: "Cross Site Scripting (Reflected)", scannerRisk: "High", confidence: "Medium",
    method: "GET", param: "q", evidence: "<script>alert(1)</script>", attack: "<script>alert(1)</script>",
    description: "Cross-site scripting (reflected): user input is returned in the page without encoding, so an attacker can run JavaScript in a victim's browser through a crafted link.",
    solution: "Contextually encode all user-controlled output, validate input, and deploy a strict Content-Security-Policy.",
    reference: "https://owasp.org/www-community/attacks/xss/", cweId: "79", wascId: "8",
    paths: ["/search?q=test", "/search?q=hello", "/search?q=abc"],
  },
  {
    pluginId: "40014", name: "Cross Site Scripting (Persistent)", scannerRisk: "High", confidence: "Medium",
    method: "POST", param: "comment", evidence: "<img src=x onerror=alert(1)>", attack: "<img src=x onerror=alert(1)>",
    description: "Cross-site scripting (persistent): submitted comment content is stored and rendered unencoded to other users.",
    solution: "Sanitise and encode stored content on output; use an allow-list HTML sanitiser for rich text.",
    reference: "https://owasp.org/www-community/attacks/xss/", cweId: "79", wascId: "8",
    paths: ["/blog/post/12/comments"],
  },
  {
    pluginId: "10202", name: "Absence of Anti-CSRF Tokens", scannerRisk: "Medium", confidence: "Medium",
    method: "POST", param: "", evidence: '<form action="/account/update" method="POST">', attack: "",
    description: "No anti-CSRF tokens were found in a state-changing HTML form, so a malicious site could trigger actions on behalf of a logged-in user.",
    solution: "Add unpredictable per-session CSRF tokens to state-changing requests and set SameSite cookies.",
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html", cweId: "352", wascId: "9",
    paths: ["/account/update", "/account/password"],
  },
  {
    pluginId: "10038", name: "Content Security Policy (CSP) Header Not Set", scannerRisk: "Medium", confidence: "High",
    method: "GET", param: "", evidence: "", attack: "",
    description: "The Content-Security-Policy header is missing, leaving the site more exposed to XSS and data injection.",
    solution: "Configure the server to send a restrictive Content-Security-Policy header.",
    reference: "https://developer.mozilla.org/docs/Web/HTTP/CSP", cweId: "693", wascId: "15",
    paths: ["/", "/login", "/products", "/search", "/about", "/contact"],
  },
  {
    pluginId: "10020", name: "Missing Anti-clickjacking Header", scannerRisk: "Medium", confidence: "Medium",
    method: "GET", param: "x-frame-options", evidence: "", attack: "",
    description: "The response has neither X-Frame-Options nor a CSP frame-ancestors directive, so pages can be framed by other sites (clickjacking).",
    solution: "Send X-Frame-Options: DENY (or SAMEORIGIN) or CSP frame-ancestors on all pages.",
    reference: "https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Frame-Options", cweId: "1021", wascId: "15",
    paths: ["/", "/login", "/account"],
  },
  {
    pluginId: "10035", name: "Strict-Transport-Security Header Not Set", scannerRisk: "Low", confidence: "High",
    method: "GET", param: "", evidence: "", attack: "",
    description: "HSTS is not enforced, so browsers may connect over plain HTTP and be exposed to downgrade and man-in-the-middle attacks.",
    solution: "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS responses.",
    reference: "https://owasp.org/www-community/Security_Headers", cweId: "319", wascId: "15",
    paths: ["/", "/login", "/products"],
  },
  {
    pluginId: "10021", name: "X-Content-Type-Options Header Missing", scannerRisk: "Low", confidence: "Medium",
    method: "GET", param: "x-content-type-options", evidence: "", attack: "",
    description: "X-Content-Type-Options: nosniff is absent, allowing MIME-sniffing in older browsers.",
    solution: "Set X-Content-Type-Options: nosniff on all responses.",
    reference: "https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options", cweId: "693", wascId: "15",
    paths: ["/", "/static/app.js", "/static/styles.css"],
  },
  {
    pluginId: "10010", name: "Cookie No HttpOnly Flag", scannerRisk: "Low", confidence: "Medium",
    method: "GET", param: "session_id", evidence: "Set-Cookie: session_id", attack: "",
    description: "A session cookie is set without HttpOnly, so client-side scripts (including injected ones) can read it.",
    solution: "Set the HttpOnly flag on all session and authentication cookies.",
    reference: "https://owasp.org/www-community/HttpOnly", cweId: "1004", wascId: "13",
    paths: ["/login", "/account"],
  },
  {
    pluginId: "10011", name: "Cookie Without Secure Flag", scannerRisk: "Low", confidence: "Medium",
    method: "GET", param: "session_id", evidence: "Set-Cookie: session_id", attack: "",
    description: "A cookie is issued without the Secure flag and may be sent over unencrypted connections.",
    solution: "Set the Secure attribute on all cookies served over HTTPS.",
    reference: "https://owasp.org/www-project-web-security-testing-guide/", cweId: "614", wascId: "13",
    paths: ["/login", "/account"],
  },
  {
    pluginId: "10037", name: "Server Leaks Information via \"X-Powered-By\" HTTP Response Header Field(s)", scannerRisk: "Low", confidence: "Medium",
    method: "GET", param: "", evidence: "X-Powered-By: PHP/7.4.3", attack: "",
    description: "The server reveals its technology and version through the X-Powered-By header, helping attackers target known vulnerabilities.",
    solution: "Remove or suppress X-Powered-By and similar headers in the web server / framework configuration.",
    reference: "https://owasp.org/www-project-web-security-testing-guide/", cweId: "200", wascId: "13",
    paths: ["/", "/products", "/login"],
  },
  {
    pluginId: "10098", name: "Cross-Domain Misconfiguration", scannerRisk: "Medium", confidence: "Medium",
    method: "GET", param: "", evidence: "Access-Control-Allow-Origin: *", attack: "",
    description: "The CORS policy allows any origin to read responses, which may expose data from authenticated endpoints.",
    solution: "Restrict Access-Control-Allow-Origin to trusted origins and never combine wildcards with credentials.",
    reference: "https://developer.mozilla.org/docs/Web/HTTP/CORS", cweId: "264", wascId: "14",
    paths: ["/api/v1/users", "/api/v1/products"],
  },
  {
    pluginId: "10003", name: "Vulnerable JS Library", scannerRisk: "Medium", confidence: "Medium",
    method: "GET", param: "", evidence: "jquery-1.11.3.min.js", attack: "",
    description: "The page loads jQuery 1.11.3, which has publicly known vulnerabilities (CVE-2015-9251, CVE-2019-11358).",
    solution: "Upgrade to a maintained release of the library and review dependency updates regularly.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2019-11358", cweId: "829", wascId: "",
    paths: ["/static/jquery-1.11.3.min.js"],
  },
  {
    pluginId: "10096", name: "Timestamp Disclosure - Unix", scannerRisk: "Informational", confidence: "Low",
    method: "GET", param: "", evidence: "1700000000", attack: "",
    description: "A Unix timestamp was found in the response. It is usually harmless but may reveal server time or internal data.",
    solution: "Confirm the timestamp is not sensitive; remove it if it discloses internal information.",
    reference: "https://cwe.mitre.org/data/definitions/200.html", cweId: "200", wascId: "13",
    paths: ["/static/app.js"],
  },
];

function base(target: string): string {
  try {
    const u = new URL(target);
    return `${u.protocol}//${u.host}`;
  } catch {
    return target.replace(/\/+$/, "");
  }
}

/**
 * Demo scan data. These are SAMPLE findings for demonstration only — nothing is requested
 * from the target. Overlapping paths/params intentionally create duplicates so the
 * de-duplication step has real work to do.
 */
export function generateDemoAlerts(target: string): RawAlert[] {
  const origin = base(target);
  const out: RawAlert[] = [];
  for (const { paths, ...t } of TEMPLATES) {
    for (const p of paths) out.push({ ...t, url: origin + p });
    // Re-discovered by a second crawl pass -> exact duplicate alert of the first URL.
    if (paths.length > 1) out.push({ ...t, url: origin + paths[0] });
  }
  return out;
}
