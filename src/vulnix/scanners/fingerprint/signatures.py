"""Signature tables for live technology fingerprinting. Data only.

Every entry maps an observable token to a canonical technology name and a category
('server' | 'backend' | 'frontend' | 'language').
"""

from __future__ import annotations

import re

# Product tokens of Server / X-Powered-By ("name/version"), lowercase name -> (canonical, category).
PRODUCTS: dict[str, tuple[str, str]] = {
    "nginx": ("NGINX", "server"),
    "openresty": ("OpenResty", "server"),
    "apache": ("Apache HTTP Server", "server"),
    "openssl": ("OpenSSL", "server"),
    "microsoft-iis": ("IIS", "server"),
    "microsoft-httpapi": ("Microsoft HTTP API", "server"),
    "litespeed": ("LiteSpeed", "server"),
    "caddy": ("Caddy", "server"),
    "lighttpd": ("lighttpd", "server"),
    "gunicorn": ("Gunicorn", "server"),
    "uvicorn": ("Uvicorn", "server"),
    "hypercorn": ("Hypercorn", "server"),
    "waitress": ("Waitress", "server"),
    "jetty": ("Jetty", "server"),
    "apache-coyote": ("Apache Tomcat", "server"),
    "tomcat": ("Apache Tomcat", "server"),
    "kestrel": ("Kestrel", "server"),
    "cloudflare": ("Cloudflare", "server"),
    "envoy": ("Envoy", "server"),
    "varnish": ("Varnish", "server"),
    "cowboy": ("Cowboy", "server"),
    "tornadoserver": ("Tornado", "backend"),
    "werkzeug": ("Werkzeug", "backend"),
    "aiohttp": ("aiohttp", "backend"),
    "express": ("Express", "backend"),
    "asp.net": ("ASP.NET", "backend"),
    "next.js": ("Next.js", "frontend"),
    "nuxt": ("Nuxt", "frontend"),
    "phusion": ("Phusion Passenger", "server"),
    "mod_wsgi": ("mod_wsgi", "server"),
    "mod_perl": ("mod_perl", "server"),
    "php": ("PHP", "language"),
    "python": ("Python", "language"),
    "cpython": ("Python", "language"),
    "perl": ("Perl", "language"),
    "ruby": ("Ruby", "language"),
    "node.js": ("Node.js", "language"),
    "deno": ("Deno", "backend"),
    "servlet": ("Java Servlet", "backend"),
    "jsp": ("JSP", "backend"),
    "wp engine": ("WordPress", "backend"),
}

# Whole-value patterns for products that do not use the name/version token form.
HEADER_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"(?i)\bjetty\((\d[\w.\-]*)\)"), "Jetty", "server"),
    (re.compile(r"(?i)\bphusion passenger(?:\(r\))?(?: (\d[\w.\-]*))?"), "Phusion Passenger", "server"),
    (re.compile(r"(?i)\bvarnish/(\d[\w.\-]*)"), "Varnish", "server"),
    (re.compile(r"(?i)\bvarnish\b()"), "Varnish", "server"),
    (re.compile(r"(?i)\bcloudfront\b()"), "Amazon CloudFront", "server"),
]

# Technologies that imply another one (reported with lower confidence and no version).
IMPLIES: dict[str, list[tuple[str, str]]] = {
    "Express": [("Node.js", "language")],
    "Next.js": [("React", "frontend")],
    "Nuxt": [("Vue", "frontend")],
    "Laravel": [("PHP", "language")],
    "WordPress": [("PHP", "language")],
    "Drupal": [("PHP", "language")],
    "Django": [("Python", "language")],
    "Ruby on Rails": [("Ruby", "language")],
    "SvelteKit": [("Svelte", "frontend")],
}

# Exact (lowercase) cookie name -> (canonical, category, confidence).
COOKIES: dict[str, tuple[str, str, str]] = {
    "phpsessid": ("PHP", "language", "HIGH"),
    "jsessionid": ("Java Servlet", "backend", "HIGH"),
    "laravel_session": ("Laravel", "backend", "HIGH"),
    "connect.sid": ("Express", "backend", "MEDIUM"),
    "asp.net_sessionid": ("ASP.NET", "backend", "HIGH"),
    "aspsessionid": ("ASP.NET", "backend", "MEDIUM"),
    "ci_session": ("CodeIgniter", "backend", "MEDIUM"),
    "cakephp": ("CakePHP", "backend", "MEDIUM"),
}
COOKIE_PATTERNS: list[tuple[re.Pattern[str], str, str, str]] = [
    (re.compile(r"(?i)^\.aspnetcore\."), "ASP.NET Core", "backend", "HIGH"),
    (re.compile(r"(?i)^aspsessionid[a-z]+$"), "ASP.NET", "backend", "MEDIUM"),
    (re.compile(r"^_[a-z0-9]+(?:_[a-z0-9]+)*_session$"), "Ruby on Rails", "backend", "LOW"),
    (re.compile(r"(?i)^(?:wordpress_|wp-settings-)"), "WordPress", "backend", "HIGH"),
]

# <meta name="generator"> / X-Generator product name (lowercase) -> (canonical, category).
GENERATORS: dict[str, tuple[str, str]] = {
    "wordpress": ("WordPress", "backend"),
    "drupal": ("Drupal", "backend"),
    "joomla!": ("Joomla", "backend"),
    "typo3 cms": ("TYPO3", "backend"),
    "ghost": ("Ghost", "backend"),
    "hugo": ("Hugo", "frontend"),
    "jekyll": ("Jekyll", "frontend"),
    "gatsby": ("Gatsby", "frontend"),
    "astro": ("Astro", "frontend"),
    "docusaurus": ("Docusaurus", "frontend"),
    "next.js": ("Next.js", "frontend"),
    "nuxt": ("Nuxt", "frontend"),
    "vitepress": ("VitePress", "frontend"),
    "mediawiki": ("MediaWiki", "backend"),
    "woocommerce": ("WooCommerce", "backend"),
}

# Default error / debug page bodies: (pattern with optional version group, canonical, category, confidence).
ERROR_PAGES: list[tuple[re.Pattern[str], str, str, str]] = [
    (re.compile(r"<hr><center>nginx(?:/(\d[\d.]*))?</center>"), "NGINX", "server", "HIGH"),
    (re.compile(r"<hr><center>openresty(?:/(\d[\d.]*))?</center>"), "OpenResty", "server", "HIGH"),
    (re.compile(r"<address>Apache(?:/(\d[\d.]*))?[^<]{0,80}Server at "), "Apache HTTP Server", "server", "HIGH"),
    (re.compile(r"<h3>Apache Tomcat(?:/(\d[\w.\-]*))?</h3>"), "Apache Tomcat", "server", "HIGH"),
    (re.compile(r"<title>IIS (?:Windows Server|\d[\d.]* Detailed Error)()"), "IIS", "server", "HIGH"),
    (re.compile(r"Microsoft ASP\.NET Version:\s*(\d[\d.]*)"), "ASP.NET", "backend", "HIGH"),
    (re.compile(r"<title>Server Error in '[^']*' Application\.</title>()"), "ASP.NET", "backend", "HIGH"),
    (re.compile(r"<h1>Whitelabel Error Page</h1>()"), "Spring Boot", "backend", "HIGH"),
    (re.compile(r"You're seeing this error because you have <code>DEBUG = True</code>()"), "Django", "backend", "HIGH"),
    (re.compile(r"<title>Action Controller: Exception caught</title>()"), "Ruby on Rails", "backend", "HIGH"),
    (re.compile(r"<pre>Cannot (?:GET|POST|PUT|DELETE|OPTIONS) /[^<]{0,200}</pre>()"), "Express", "backend", "MEDIUM"),
    (re.compile(r"<title>[^<]{0,120}// Werkzeug Debugger</title>()"), "Werkzeug", "backend", "HIGH"),
    (re.compile(r"<h1>Not Found</h1>\s*<p>The requested resource was not found on this server\.</p>()"), "Django",
     "backend", "LOW"),
]
