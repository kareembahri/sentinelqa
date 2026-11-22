"""Recognise the technologies a site is built with, from response headers and page source.

Only what the server already sends is read; nothing extra is requested. Each match
is a plain name, with a version when the site gives one away ("nginx 1.25.3").
"""

import re

from worker.scanner.fetcher import FetchResponse

# (name, header, pattern with an optional version group)
HEADER_SIGNATURES: tuple[tuple[str, str, str], ...] = (
    ("nginx", "server", r"nginx(?:/([\d.]+))?"),
    ("Apache", "server", r"apache(?:/([\d.]+))?"),
    ("Microsoft IIS", "server", r"microsoft-iis(?:/([\d.]+))?"),
    ("LiteSpeed", "server", r"litespeed"),
    ("Caddy", "server", r"caddy"),
    ("Cloudflare", "server", r"cloudflare"),
    ("Express", "x-powered-by", r"express"),
    ("PHP", "x-powered-by", r"php(?:/([\d.]+))?"),
    ("ASP.NET", "x-powered-by", r"asp\.net"),
    ("ASP.NET", "x-aspnet-version", r"([\d.]+)"),
    ("Next.js", "x-powered-by", r"next\.js(?: ([\d.]+))?"),
    ("Vercel", "server", r"vercel"),
    ("Netlify", "server", r"netlify"),
    ("Varnish", "via", r"varnish"),
    ("Amazon CloudFront", "via", r"cloudfront"),
)

COOKIE_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("PHP", r"^PHPSESSID="),
    ("Java (servlet)", r"^JSESSIONID="),
    ("ASP.NET", r"^ASP\.NET_SessionId="),
    ("Laravel", r"^laravel_session="),
    ("Django", r"^csrftoken="),
    ("Express", r"^connect\.sid="),
    ("Ruby on Rails", r"^_[\w-]+_session="),
    ("WordPress", r"^wordpress_"),
)

# (name, pattern in the HTML with an optional version group)
BODY_SIGNATURES: tuple[tuple[str, str], ...] = (
    # A name can appear twice: the pattern that also reads the version comes first.
    ("WordPress", r'<meta[^>]+generator[^>]+WordPress ([\d.]+)'),
    ("WordPress", r"/wp-content/|/wp-includes/"),
    ("Drupal", r'<meta[^>]+generator[^>]+Drupal ([\d.]+)'),
    ("Drupal", r"/sites/default/files/"),
    ("Joomla", r'<meta[^>]+generator[^>]+Joomla'),
    ("Shopify", r"cdn\.shopify\.com|Shopify\.theme"),
    ("Wix", r"static\.wixstatic\.com"),
    ("Squarespace", r"static1\.squarespace\.com"),
    ("Next.js", r"/_next/static/|__NEXT_DATA__"),
    ("Nuxt", r"/_nuxt/|__NUXT__"),
    ("Angular", r'ng-version="([\d.]+)"'),
    ("Angular", r"<app-root"),
    ("AngularJS", r"ng-app=|angular(?:\.min)?\.js"),
    ("React", r"data-reactroot|react(?:-dom)?(?:\.production)?(?:\.min)?\.js"),
    ("Vue.js", r"data-v-[0-9a-f]{8}|vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js"),
    ("Svelte", r"svelte-[a-z0-9]{6}"),
    ("jQuery", r"jquery[.-]?([\d.]+)?(?:\.min)?\.js"),
    ("Bootstrap", r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)"),
    ("Tailwind CSS", r'class="[^"]*\b(?:flex|grid) [^"]*\b(?:px|py|mt|mb)-\d'),
    ("Font Awesome", r"font-?awesome"),
    ("Google Analytics", r"google-analytics\.com|gtag\(|/gtag/js"),
    ("Google Tag Manager", r"googletagmanager\.com"),
    ("Cloudflare", r"cdnjs\.cloudflare\.com|/cdn-cgi/"),
    ("reCAPTCHA", r"google\.com/recaptcha"),
    ("Stripe", r"js\.stripe\.com"),
)


def _add(found: dict[str, str | None], name: str, version: str | None) -> None:
    if name not in found or (version and not found[name]):
        found[name] = version


def detect(response: FetchResponse, html: str = "") -> list[str]:
    found: dict[str, str | None] = {}
    for name, header, pattern in HEADER_SIGNATURES:
        value = response.headers.get(header, "")
        match = re.search(pattern, value, re.IGNORECASE) if value else None
        if match:
            _add(found, name, match.group(1) if match.groups() and match.group(1) else None)
    for raw in response.set_cookies:
        for name, pattern in COOKIE_SIGNATURES:
            if re.search(pattern, raw.strip(), re.IGNORECASE):
                _add(found, name, None)
    text = html[:300_000]
    for name, pattern in BODY_SIGNATURES:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            version = next((group for group in match.groups() if group), None) if match.groups() else None
            _add(found, name, version)
    if "AngularJS" in found and "Angular" in found and found["Angular"] is None:
        del found["Angular"]  # <app-root> alone is not enough when AngularJS is clearly there
    return sorted(f"{name} {version}" if version else name for name, version in found.items())
