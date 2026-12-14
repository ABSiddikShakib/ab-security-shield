# AB Security Shield

Lightweight WordPress security plugin for small business and WooCommerce sites, by [AB Siddik Shakib](https://absiddikshakib.com/).

> **Status: 2.3.0.** Tested on a local WordPress 7.2 install (including WooCommerce 11.3.2 and Elementor 4.4.3) and with the official Plugin Check tool. As with any security plugin, test on staging first and keep a current backup.

## Features

- **Web application firewall (WAF)** — inspects requests early (plugins_loaded): URI, form parameters and raw JSON/XML bodies (REST, Store API, XML-RPC), for SQL injection, XSS, code/command execution, file-inclusion/traversal and known scanner user agents. Starts in **monitor mode** (count + log only, blocks nothing); learning mode records would-block contexts for manual exclusions (never auto-excludes), custom validated rules, atomic database-backed rate limiting/coverage counters, configurable body cap, multipart/SVG/parameter-pollution handling and upload blocking are included; an optional signed rule feed (off by default, no built-in URL - owner-supplied HTTPS URL + HMAC secret, whole-feed validation, rollback) can add rules; block mode is opt-in after reviewing monitor results. Administrators (opt-in to inspect), allowlisted IPs and password/nonce fields are never inspected; logged-in users including subscribers are inspected, with scoped relief for Elementor editor saves (real admin-ajax + edit capability), editor content fields, and WooCommerce checkout address/order-note fields in a genuine WooCommerce context (RCE/LFI rules only, all other fields fully inspected). Scanning is bounded (first/last fields, head+tail values, 64 KB body cap). Honest limit: an in-plugin WAF runs after WordPress loads — it is not a server-level firewall.
- **Login protection** — failed-login lockouts keyed by IP + username plus a per-IP limit across all usernames (default 20 failures/hour, catches username rotation; success does not reset it), IP allowlist, generic credential errors, emergency bypass constant.
- **Login IP & country blocking** — login attempts from blocklisted IPv4/IPv6 addresses/CIDR ranges or (opt-in) blocked countries are rejected with a generic message; browsing/WooCommerce unaffected, allowlisted IPs exempt, unknown country fails open, country from the Cloudflare header (honoured only from real Cloudflare addresses) or ipapi.co lookup cached 24h. Optional trusted-proxy mode (off by default; Cloudflare or custom CIDRs) for real visitor IP detection.
- **Hardening** — hide WordPress version, block author/REST user enumeration, strong administrator passwords, security headers including a conservative Permissions-Policy preset by default (payment/geolocation/fullscreen/autoplay deliberately untouched so WooCommerce/Elementor keep working; custom validated value or off), opt-in Cross-Origin-Opener-Policy (off by default — same-origin breaks payment/OAuth popups), XML-RPC modes (default/pingback-only/all), sensitive-file blocking, HSTS (off by default, preload warnings), optional file-editor / application-password disabling, and CSP off/report-only/enforce with an editable validated policy (enforce front-end only by default, wp-admin/login stay report-only, `ABSS_DISABLE_CSP` recovery bypass).
- **File integrity** — core files checked against official WordPress.org checksums; modified, missing, unexpected and could-not-verify reported separately. Plus an admin-created plugin/theme integrity baseline (SHA-256 snapshot, 20,000-file cap): later scans report changed/new/missing/permission-changed files since the snapshot; baselines are HMAC-signed and up to 50 custom paths can be monitored. A baseline is change detection only, NOT proof of cleanliness — a snapshot of an infected site baselines the infection. Report only, never auto-repair.
- **Malware scan** — report-only, weekly by default: plugin files compared with official WordPress.org checksums (slug+version only sent; themes/premium/custom plugins are could-not-verify, never "clean" — WordPress.org publishes no theme checksums), plus local signature scanning of PHP-like files (including .inc/.phar carriers) in plugins/themes/mu-plugins/uploads and the wp-content root (drop-ins such as db.php/object-cache.php), wp-config.php (patterns only; snippets from wp-config.php are never stored), .htaccess files (handler tricks, auto_prepend) and JavaScript files (eval-of-decoded-data, crypto-miner markers, card-skimmer heuristics; 2,000-file cap, excess counted) for webshell markers and obfuscated decode-and-execute chains — including file-level decode+execute co-occurrence, concatenated function names ('ev'.'al'), chr() sequences, variable functions with request input and two-step assignment-then-execute tracking. Files over 1 MB or containing NUL bytes are partially scanned (first + last 256 KB) and reported as partial, never silently skipped; a scan lock prevents concurrent scans. Executable files in uploads are always critical. Nothing is deleted or quarantined automatically; manual allowlist (exact path+hash) and quarantine (hash-verified restore, confirmed delete, reconcile; nginx needs a server deny rule for wp-content/abss-quarantine/) are per-finding decisions. Progress/cancel and bounded database-content scanning included. A clean scan is not a guarantee.
- **Vulnerability check** — plugins, themes and core checked against the WPScan database using the site owner's own API token (off by default; free plan is non-commercial and quota-limited, so checks rotate). Not-checked is never reported as safe.
- **Sessions** — list sessions, force-logout user/all/own-other-devices, trusted devices (alert suppression only, never bypass password/2FA); password/role changes revoke other sessions.
- **Activity log** — hash-chained security events with secret redaction and a verify-chain button; settings changes logged by key name only. Suspicious-activity correlation (on by default): failed logins + lockout + WAF hits from one IP, admin login after lockouts, plugin install/activate + new/promoted admin, settings change + new admin — one deduplicated log entry + throttled alert per incident, never blocks.
- **Email alerts** — lockouts, integrity issues, malware findings, vulnerabilities, new-IP admin logins and correlated suspicious activity, throttled with a daily cap and suppression summaries.
- **Weekly security report** — plain-text 7-day summary emailed via WP-Cron (chosen day, 09:00 site time, on by default) to the alert recipient, built only from stored state: login activity, integrity/vulnerability/database status, admin 2FA counts, action items only for real issues, no score. Log-off counts reported unavailable, expired vulnerability details as re-check needed.
- **Two-factor authentication** — TOTP authenticator codes with a locally generated QR code (secret never leaves the site), encrypted secrets, atomic replay-table protection and hashed single-use recovery codes; plus optional passkeys (WebAuthn, off by default, HTTPS/localhost) as a second factor AFTER the password - no passwordless login, ES256/RS256, none + packed self-attestation only (packed x5c/TPM rejected), single-use challenges, sign-count clone detection. Administrator 2FA enforcement covers admin screens, REST and AJAX. Login CAPTCHA challenges are database-backed (distributed).
- **Database check & cleanup** — read-only health checks (prefix, autoloaded options, expired transients incl. site transients, revisions, spam, orphaned meta, duplicate user emails count-only, administrators, serialized-object options named without values, unknown cron hooks, tables without a primary key where schema is available, size) and conservative manual cleanup, batched with hard limits and backup warnings. Never automatic; never changes the prefix, deletes users/options or truncates tables. Settings export/import (recovery) on the same screen: HMAC-signed JSON export (same-site only; tampered/unsigned rejected) with scan-state summary and no secrets; strict-validated, preview/confirm, settings-only import that keeps the saved API key and ignores scan state.
- **Signed threat-intel feeds + watchdog** — optional signed signature / known-bad-hash / malicious-IP (login-only) feeds and anonymised aggregate threat reporting, all off by default with no built-in endpoint (owner-supplied HTTPS URL + HMAC secret, whole-feed validation, rollback, secrets never exported); bounded malware scan history with new/resolved comparison; suspicious WP-Cron reporting (report-only); optional 5-minute integrity watchdog (off by default, WP-Cron dependent, alert-only).
- **Honest dashboard** — real configured state per module, no invented security score.

## Requirements

- WordPress 6.5+
- PHP 8.1+
- Multisite: per-site settings/state, no network-admin UI; configure each site separately

## Upgrade / rollback (2.3.0)

Back up files and database first. Updating preserves settings, fills new defaults (passkeys, feeds/reporting, watchdog off) and creates four new per-site tables via dbDelta (`abss_rate_limits`, `abss_totp_replay`, `abss_webauthn_credentials`, `abss_webauthn_challenges` with your prefix); legacy TOTP last-step values migrate in bounded batches and no existing table is dropped. Rollback: restore the 2.2.1 plugin files - new tables/options are ignored by 2.2.1 (passkeys/feeds/watchdog stop); keep the new tables if you may re-upgrade, or passkeys/replay state are lost.

## Installation

Upload the plugin zip via Plugins → Add New → Upload Plugin, or copy this folder to `wp-content/plugins/ab-security-shield` and activate.

## Development

```bash
composer install
composer test   # standalone stub test suites
composer lint   # PHPCS WordPress Coding Standards
```

## Known limitations

- IP detection uses `REMOTE_ADDR` only unless the owner enables trusted-proxy mode (Cloudflare ranges checked, or custom proxy CIDRs with right-to-left X-Forwarded-For walk); a mode that does not match the real setup can allow IP spoofing. See the FAQ in `readme.txt`.
- The WAF is in-plugin (inspects after WordPress/PHP load; bounded scanning, so payloads buried mid-value/mid-body can evade) — not a server-level firewall. The malware scan never removes malware automatically (manual quarantine only; nginx deny rule needed for quarantine dir); CAPTCHA adds user friction, progressive delay holds PHP workers, Cloudflare ranges can go stale if refresh fails, learning never auto-excludes; passkeys are second-factor-after-password only (ES256/RS256, none/packed-self, HTTPS required); signed feeds/watchdog are off by default with no built-in endpoint and depend on your endpoint/cron; signature matching cannot catch every infection.
- File integrity uses WordPress.org MD5 checksums: detects changes, not cryptographic proof.

## License

GPLv2 or later.
