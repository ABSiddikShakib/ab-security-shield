# AB Security Shield

Lightweight WordPress security plugin for small business and WooCommerce sites, by [AB Siddik Shakib](https://absiddikshakib.com/).

> **Status: 2.1.0.** Tested on a local WordPress 7.2 install (including WooCommerce 11.3.2 and Elementor 4.4.3) and with the official Plugin Check tool. As with any security plugin, test on staging first and keep a current backup.

## Features

- **Web application firewall (WAF)** — inspects requests early (plugins_loaded) for SQL injection, XSS, code/command execution, file-inclusion/traversal and known scanner user agents. Starts in **monitor mode** (count + log only, blocks nothing); block mode is opt-in after reviewing monitor results. Administrators, allowlisted IPs, logged-in admin-ajax/admin-post (Elementor saves), authenticated REST are never inspected; WooCommerce contexts get field-level relief only (address/order-note fields checked with RCE/LFI rules only, all other fields fully inspected); password/nonce/token fields are never scanned or logged. Honest limit: an in-plugin WAF runs after WordPress loads — it is not a server-level firewall.
- **Login protection** — failed-login lockouts keyed by IP + username, IP allowlist, generic credential errors, emergency bypass constant.
- **Login IP & country blocking** — login attempts from blocklisted IPv4/IPv6 addresses/CIDR ranges or (opt-in) blocked countries are rejected with a generic message; browsing/WooCommerce unaffected, allowlisted IPs exempt, unknown country fails open, country from Cloudflare header or ipapi.co lookup cached 24h.
- **Hardening** — hide WordPress version, block author/REST user enumeration, strong administrator passwords, security headers, optional XML-RPC / file-editor / application-password disabling, report-only CSP.
- **File integrity** — core files checked against official WordPress.org checksums; modified, missing, unexpected and could-not-verify reported separately. Report only, never auto-repair.
- **Malware scan** — report-only, weekly by default: plugin files compared with official WordPress.org checksums (slug+version only sent; themes/premium/custom plugins are could-not-verify, never "clean" — WordPress.org publishes no theme checksums), plus local signature scanning of PHP files in plugins/themes/mu-plugins/uploads for webshell markers and decode-and-execute chains (PHP in uploads is always critical). Nothing is deleted or quarantined automatically; a clean scan is not a guarantee.
- **Vulnerability check** — plugins, themes and core checked against the WPScan database using the site owner's own API token (off by default; free plan is non-commercial and quota-limited, so checks rotate). Not-checked is never reported as safe.
- **Activity log** — security events with secret redaction; settings changes logged by key name only.
- **Email alerts** — lockouts, integrity issues, malware findings, vulnerabilities and new-IP admin logins, throttled with a daily cap and suppression summaries.
- **Weekly security report** — plain-text 7-day summary emailed via WP-Cron (chosen day, 09:00 site time, on by default) to the alert recipient, built only from stored state: login activity, integrity/vulnerability/database status, admin 2FA counts, action items only for real issues, no score. Log-off counts reported unavailable, expired vulnerability details as re-check needed.
- **Two-factor authentication** — TOTP authenticator codes with a locally generated QR code (secret never leaves the site), encrypted secrets, replay protection and hashed single-use recovery codes.
- **Database check & cleanup** — read-only health checks (prefix, autoloaded options, expired transients, revisions, spam, orphaned meta, size) and conservative manual cleanup, batched with hard limits and backup warnings. Never automatic; never changes the prefix, deletes users/options or truncates tables.
- **Honest dashboard** — real configured state per module, no invented security score.

## Requirements

- WordPress 6.5+
- PHP 8.1+
- Single-site installs (multisite not supported)

## Installation

Upload the plugin zip via Plugins → Add New → Upload Plugin, or copy this folder to `wp-content/plugins/ab-security-shield` and activate.

## Development

```bash
composer install
composer test   # standalone stub test suites
composer lint   # PHPCS WordPress Coding Standards
```

## Known limitations

- IP detection uses `REMOTE_ADDR` only; behind some proxies/CDNs lockouts can be blunt. The CF-IPCountry header is only trustworthy behind Cloudflare. See the FAQ in `readme.txt`.
- The WAF is in-plugin (inspects after WordPress/PHP load, form parameters not raw JSON/XML bodies) — not a server-level firewall. The malware scan reports only and does not remove malware; signature matching cannot catch every infection.
- File integrity uses WordPress.org MD5 checksums: detects changes, not cryptographic proof.

## License

GPLv2 or later.
