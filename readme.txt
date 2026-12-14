=== AB Security Shield ===
Contributors: absiddikshakib
Tags: security, firewall, waf, login protection, hardening
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 2.2.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Lightweight security: WAF (monitor/block), login protection, hardening, file integrity, malware scan, vulnerability alerts, activity log.

== Description ==

AB Security Shield is a lightweight security plugin for small business and WooCommerce sites:

* Web application firewall (WAF): inspects requests — URI, form parameters and raw JSON/XML bodies (REST, WooCommerce Store API, XML-RPC) — for SQL injection, XSS, code/command execution, file-inclusion/path-traversal and known scanner user agents. It starts in monitor mode — matches are counted and logged, nothing is blocked — and block mode is opt-in after you review monitor results. Administrators (unless you opt in to inspecting them), allowlisted IPs and password/nonce fields are not inspected; logged-in users including subscribers are inspected, with scoped relief only for Elementor editor saves by users who can edit posts, editor post-content fields, and WooCommerce checkout address/order-note fields in a genuine WooCommerce context — every other field keeps all categories, so a checkout field name or wc-ajax action never exempts a whole request body. Scanning is bounded (first/last fields, head+tail of long values, first 64 KB of a body), so a payload buried in the middle of a very large value can evade it.
* Login protection with per-username and per-IP (all usernames, catching username-rotation guessing) lockouts and an IP allowlist. Optional trusted-proxy mode (off by default) for sites behind Cloudflare or a known reverse proxy, so lockouts and logs use the real visitor IP; forwarded headers are otherwise ignored because they can be spoofed.
* Login IP & country blocking: reject login attempts from blocklisted IPs/CIDR ranges or blocked countries (browsing and WooCommerce checkout are never blocked).
* Safe, reversible hardening toggles, including security headers: a conservative Permissions-Policy preset by default (camera/microphone/USB/motion sensors/Topics off; payment, geolocation, fullscreen and autoplay deliberately left alone so WooCommerce express checkout, store locators, video and Elementor keep working; custom validated value or off available), opt-in Cross-Origin-Opener-Policy (off by default because same-origin isolation breaks payment/OAuth popups), and a Content Security Policy with off / report-only / enforce modes and an editable, validated policy. Enforce is never a default, applies to the front end only unless wp-admin/login enforcement is separately opted into (they stay report-only so a bad policy cannot lock you out of settings), and `ABSS_DISABLE_CSP` in wp-config.php is the recovery bypass.
* WordPress core file integrity checks against official checksums, plus an admin-created plugin/theme integrity baseline: a SHA-256 hash snapshot (20,000-file cap, stored non-autoloaded) that later integrity scans compare against, reporting changed/new/missing files per component. A baseline is change detection since the snapshot only, NOT proof of cleanliness — a snapshot of an already-infected site baselines the infection, and updates legitimately change files.
* Malware scan (report only, weekly by default): plugin files compared with the official checksums WordPress.org publishes (modified/missing/unexpected reported; themes and premium/custom plugins are could-not-verify, never shown as clean, because WordPress.org publishes no theme checksums), plus local signature scanning of PHP-like files (including .inc/.phar carriers) in plugins, themes, mu-plugins, uploads and the wp-content root (including drop-ins such as db.php and object-cache.php), wp-config.php (patterns only — snippets from wp-config.php are never stored or shown), .htaccess files (PHP handler tricks and auto_prepend_file) and JavaScript files (eval of decoded data, crypto-miner markers and card-skimmer heuristics, capped at 2,000 files with any excess counted) for known webshell markers and obfuscated decode-and-execute patterns, including file-level decode+execute co-occurrence, concatenated function names, chr() sequences, variable functions with request input and two-step assignment-then-execute tracking. Files over 1 MB or containing NUL bytes are partially scanned (first and last 256 KB) and reported as partial, never silently skipped, and a scan lock prevents concurrent scans. Executable files in uploads are always flagged critical. Nothing is deleted or quarantined automatically, and a clean scan is not a guarantee.
* Known-vulnerability alerts for plugins and themes (optional, uses your own API key).
* Activity log and throttled email alerts for serious events, including suspicious-activity correlation (on by default, needs the log on): failed logins + lockout + WAF hits from one IP, an admin login shortly after lockouts, a plugin install/activation together with a new/promoted administrator, and a settings change together with a new administrator each raise one deduplicated log entry and throttled alert. Correlation never blocks anything.
* Weekly email security report: a plain-text summary of the last 7 days (login activity, file integrity, vulnerabilities, database warnings, administrator two-factor enrolment) built only from data already stored on your site. On by default, sent to the alert recipient.
* Optional authenticator-app two-factor authentication (TOTP) with recovery codes.
* Database check & manual cleanup: read-only health checks (table prefix, autoloaded options, expired transients including site transients, revisions, spam, orphaned meta, duplicate user emails counted without listing addresses, administrator count/usernames, options containing serialized objects named without values, unknown cron hooks, tables without a primary key where the server reports schema, database size) plus conservative one-click-at-a-time cleanup of well-defined junk. Never automatic. Settings export/import for recovery lives on the same screen: export is JSON with every setting plus a scan-state summary and no secrets (no API key, two-factor secrets or recovery codes); import is settings-only (scan state in the file is ignored so a clean scan cannot be faked), strictly validated (unknown keys, wrong types, invalid values or an API key reject the whole import), and applied only after a preview/confirm step.

Version 2.2.0 is a broad improvement release: WAF JSON/XML body inspection, distributed brute-force limits, trusted-proxy IP detection, stronger malware scanning, plugin/theme baseline change detection, configurable security headers/CSP, suspicious-activity correlation, and database checks with settings export/import (see changelog). Version 2.1.0 added the malware scan described above. Version 2.0.2 closed remaining WAF POST-body exemption bypasses and fixes lockout counting order and Cloudflare country blocking (see changelog). Version 2.0.0 added the web application firewall (monitor mode by default). Version 1.0.0 was the first stable release. It has been tested on a local WordPress 7.2 install (activation, login lockout, IP/country blocking, hardening headers/enumeration blocks, activity log, file-integrity scan including modified-file detection, two-factor login, database cleanup, and every admin screen), locally with WooCommerce 11.3.2 and Elementor 4.4.3 active, and checked with the official Plugin Check tool. Honest limitations: the WAF is an in-plugin firewall — it inspects requests after WordPress and PHP have loaded, so it is not a server-level firewall and cannot stop attacks that never reach WordPress; it does not remove malware (the malware scan reports findings only); login IP detection uses the direct connection IP unless you configure the trusted-proxy mode for your Cloudflare/proxy setup, so behind some proxies/CDNs lockouts can be blunt (see the FAQ); the optional vulnerability check needs your own WPScan token and its free plan is quota-limited and non-commercial. As with any security plugin, test on staging first and keep a current backup.

Single-site installs only. Multisite is not supported.

== Installation ==

1. Upload the `ab-security-shield` folder to `/wp-content/plugins/`, or install the zip from Plugins > Add New > Upload Plugin.
2. Activate the plugin.
3. Open Security Shield in wp-admin, review the dashboard, and send a test alert email. Test on staging before using on a live site.

== Screenshots ==

1. Dashboard: honest module checklist with real configured state — no invented security score.
2. Settings: login protection, IP/country blocking, hardening, scans, email alerts with the weekly security report, two-factor and activity log sections with risky-toggle warnings.
3. Activity log: security events with user, IP and description; secrets are never logged.
4. File integrity: core files checked against official WordPress.org checksums, report only.
5. Two-factor enrolment on the profile screen with a locally generated QR code and manual setup key.
6. Database: read-only health checks with conservative, manual cleanup of expired transients, revisions, spam/trashed comments and orphaned meta — cleanup never runs automatically.
7. Vulnerabilities: core, plugins and themes checked against the WPScan database with your own API token, report only — it never updates or deactivates anything.

== Frequently Asked Questions ==

= I am locked out. How do I get back in? =

Lockouts apply to one IP address plus one username, and a separate per-IP limit (default 20 failures in an hour across all usernames) can lock a whole IP address; both expire automatically. If you can sign in from another IP or another admin account, unlock the row under Security Shield > Lockouts. Otherwise define `ABSS_DISABLE_LOGIN_PROTECTION` as `true` in `wp-config.php` to bypass login protection, sign in, then remove the constant. Renaming the plugin folder via FTP or your hosting file manager also deactivates the plugin.

= How does login IP & country blocking work, and how do I get back in if I block myself? =

Under Security Shield > Settings > Login IP & country blocking you can list IP addresses or CIDR ranges (IPv4 and IPv6) whose login attempts are always rejected, and optionally block logins from selected countries. Only login attempts are blocked: visitors and WooCommerce customers can still browse, register and check out. Allowlisted IPs are always exempt, so add your own IP to the allowlist before enabling country blocking. Blocked attempts do not count toward lockouts and are logged at most once per IP per hour. If you lock yourself out, sign in from an allowlisted IP or another network and fix the rules, define `ABSS_DISABLE_LOGIN_PROTECTION` as `true` in `wp-config.php` (the same emergency bypass also disables IP/country blocking), remove the rules from the `abss_settings` option in the database, or rename the plugin folder via FTP/hosting file manager.

= Where does the country come from? Is the Cloudflare header trustworthy? =

If your site is behind Cloudflare, the country is read from its CF-IPCountry header and nothing is sent anywhere. The header is honoured only when the connection really comes from a Cloudflare address (checked against Cloudflare's published ranges), so a spoofed header sent directly to your origin is ignored and cannot be used to evade country blocking. Without the header, the plugin asks ipapi.co for the login IP's country over HTTPS — only after the submitted password has verified, so unauthenticated attempts never trigger a lookup — and caches the answer for 24 hours (lookup failures are cached for 15 minutes). IP-to-country data is approximate (VPNs, mobile networks, recent reassignments), and if the country cannot be detected the login is allowed rather than blocked.

= What does hardening change, and can I undo it? =

Safe options (on by default): hides the WordPress version, blocks numeric author enumeration and REST user listing for logged-out visitors, requires strong administrator passwords (12+ characters with lowercase, uppercase, number and symbol; existing passwords are not forced to change), and sends security headers including the conservative Permissions-Policy preset (it does not disable payment, geolocation, fullscreen or autoplay, so WooCommerce/Elementor keep working; switch it to a custom validated value or off if a site feature needs camera/microphone). Risky options (off by default): disabling XML-RPC (breaks Jetpack and mobile apps), disabling the file editor, disabling application passwords, Cross-Origin-Opener-Policy (same-origin can break PayPal/Stripe and social-login popups — start with same-origin-allow-popups and test checkout/login popups), and Content Security Policy. CSP has off / report-only / enforce modes with an editable policy: always run report-only first (blocks nothing, no report endpoint; violations show in the browser console), check shop/checkout/Elementor pages, fix the policy, then enforce. Enforce applies to the front end only by default — wp-admin and login stay report-only so a bad policy cannot lock you out of settings; enforcing there too is a separate opt-in. If an enforcing policy breaks the site, define `ABSS_DISABLE_CSP` as `true` in wp-config.php to stop the header, fix the policy, then remove the constant. Every toggle reverses on the next request after you switch it off. If `DISALLOW_FILE_EDIT` is already defined as `false` in wp-config.php, that constant wins over the file-editor toggle.

= My site is behind Cloudflare or another proxy/CDN. Will lockouts work correctly? =

By default, login protection, IP/country blocking, the WAF allowlist, the activity log and alerts use the direct connection IP (REMOTE_ADDR) and ignore forwarded headers, which attackers can spoof. If your site is behind Cloudflare, enable Settings > Login IP & country blocking > Trusted proxy > Cloudflare: the CF-Connecting-IP header is then trusted only when the connection really comes from a Cloudflare address. Behind another reverse proxy, choose Custom proxy and list your proxy addresses; X-Forwarded-For is then walked from the right, skipping those hops, and ignored unless the direct connection is one of them. Only enable a mode that matches your real setup: if visitors can reach the server directly while a proxy mode is on, they may be able to spoof their IP to evade lockouts. If your host/CDN already passes the real visitor IP as REMOTE_ADDR, leave this off.

= What do I need for the vulnerability check? =

Your own WPScan API token from wpscan.com, entered under Security Shield > Settings > Scans. The check is off by default and makes no requests without a token. The free WPScan plan allows 25 requests per day for non-commercial use (one per plugin, theme and WordPress core), so this plugin caps each run at 20 lookups, rotates through components least-recently-checked first, and caches responses for 24 hours. Components not yet checked are shown as not checked — never as safe. Stored vulnerability details expire 24 hours after they are fetched: after that the details are deleted and the component shows as not verified until the next check, never as safe. Business or client sites need a paid WPScan plan; check WPScan's terms.

= How does the malware scan work, and what should I do with a finding? =

It runs weekly by default (change or disable under Security Shield > Settings > Scans, or run it now from Security Shield > Malware Scan) and does two report-only checks. First, each installed plugin's files are compared with the official checksums WordPress.org publishes for that exact version: modified, missing and unexpected executable files are listed. Only the plugin slug and installed version are sent to WordPress.org, and responses are cached for 12 hours. WordPress.org does not publish theme checksums, and premium/custom plugins are not hosted there, so those components are shown as could-not-verify — never as clean. Second, files under wp-content (plugins, themes, mu-plugins, uploads and the wp-content root including drop-ins), wp-config.php (patterns only; snippets from wp-config.php are withheld entirely so salts and passwords can never appear in a finding), .htaccess files and JavaScript files are scanned locally for known webshell markers, obfuscated decode-and-execute / input-to-execution patterns (including two-step and concatenated-name tricks), malicious-JS heuristics and .htaccess handler tricks, with severity tiers and redacted snippets; any executable file in uploads is flagged critical, because uploads should never contain code. Files over 1 MB or containing NUL bytes are partially scanned (first and last 256 KB) and reported as partial rather than skipped. Scans are batched in the background, critical/high findings trigger a throttled email alert, and results appear on the dashboard and in the weekly report. Honest limits: signature matching cannot catch every infection (obfuscated or database-only malware can evade it), a clean result is not a guarantee, and this plugin never deletes or quarantines files. If you get a finding you cannot explain (a manual edit or incomplete update can also modify files), restore the affected plugin/theme from its official source or a known-clean backup, change administrator passwords, rotate the salts in wp-config.php, check the activity log, and consider professional cleanup.

= How reliable is the file integrity check? =

It compares core files against the official MD5 checksums WordPress.org publishes for your exact version and locale. That reliably detects changed, missing and unexpected PHP files. MD5 is not cryptographic proof against a targeted attacker who can also replace the reference, and hosts sometimes patch core files legitimately — treat findings as "investigate this", not automatic proof of a hack. The same page lets you create a plugin/theme integrity baseline: a SHA-256 snapshot of current plugin/theme files that scheduled integrity scans then compare against, reporting changed, new and missing files per component. A baseline only detects change since you took it — it is not proof of cleanliness, because a snapshot of an already-infected site records the infected files as normal, and normal updates change files too. Create or replace it only when you believe the site is clean. The plugin reports only; it never repairs or deletes files.

= How does two-factor authentication work, and what if I lose my phone? =

Enable it under Security Shield > Settings > Two-factor authentication, then each user enrols from their profile screen by scanning the QR code (generated locally; the secret is never sent to an external service) or adding the setup key to an authenticator app and confirming a code. At enrolment the user receives recovery codes (shown once, stored hashed, each works once) — save them somewhere safe. Sign-in then needs password plus the 6-digit code, entered on the WordPress login form or the WooCommerce My Account login form; failed codes count toward login lockouts. If a user loses both authenticator and recovery codes, another administrator can reset their two-factor from the user edit screen. Genuine application passwords are not challenged, since they are separate revocable credentials — use one for XML-RPC/apps; XML-RPC with the main account password is rejected for enrolled users.

= Is database cleanup safe? What does it delete, and what will it never delete? =

Cleanup is manual only — nothing runs on a schedule. Back up your database first; deletions cannot be undone. Each button deletes at most 1,000 rows per click (100 for revisions, auto-drafts and comments, which are deleted through WordPress core so hooks and caches stay correct), reports how many remain, and is recorded in the activity log. It can delete: expired transients (timeout and value together), post revisions, auto-drafts older than 7 days, spam comments, trashed comments, orphaned post/comment/user meta rows (whose parent no longer exists), and oEmbed cache meta. It will never: change your table prefix (the check warns about the default wp_ prefix, but renaming a live prefix is risky and only a minor obstacle to attackers), delete users, delete options other than expired transients (bloated autoloaded options are reported by name and size so you can fix the plugin that owns them), delete trashed posts or orphaned term relationships (report only), truncate tables, or run table optimize/repair, which can lock tables on shared hosting. The newer checks are report-only too: duplicate user emails (count only, addresses never listed), administrators (count and usernames, already visible under Users), options containing serialized PHP objects (option names capped, values never shown, transients excluded — many plugins store objects legitimately, review names you do not recognise), unknown cron hooks (no core/plugin callback; usually leftovers from removed plugins, but check each name — nothing is unscheduled automatically), and known tables without a primary key (shown as could-not-determine on servers such as SQLite that do not report schema). The same screen exports/imports settings for recovery: the JSON export contains no secrets, and import validates strictly, shows a preview of exactly what will change, keeps your saved API key, and ignores scan state in the file.

= How does the weekly security report work? =

Once a week at 09:00 site time on the day you choose (Monday by default), AB Security Shield emails a plain-text summary of the last 7 days to the alert email address (the site admin email if that field is blank): failed logins, lockouts and blocked attempts, the last file-integrity result, vulnerability-check status, database-check warnings, how many administrators have two-factor authentication, and activity highlights. Action items are listed only when a real issue exists in the stored data; otherwise it says no action is needed. There is no security score. The report is built only from data already stored on your site: it triggers no scans and contacts no external service. Counts that cannot be known (for example when the activity log is switched off) are reported as unavailable, never as zero, and expired vulnerability details are reported as needing a re-check, never as safe. It is on by default; turn it off or change the day under Security Shield > Settings > Email alerts, or send one immediately with the dashboard button. Note: WordPress cron runs when the site receives visits, so on a low-traffic site the report can arrive later than 09:00.

= How does the WAF work: monitor mode vs block mode? =

The WAF inspects each request early — URI, GET/POST parameters, raw JSON/XML bodies (REST, Store API, XML-RPC) and (for scanner rules) the user agent — against conservative, well-known attack patterns in five categories you can toggle individually: SQL injection, cross-site scripting (XSS), code/command execution, file inclusion/path traversal, and known scanner user agents. In monitor mode (the default) matches are counted and recorded in the activity log with the rule ID and request path only (never parameter values), and every request is allowed. In block mode matches are rejected with a generic 403 that reveals no rule details. Run monitor mode first and review the WAF entries in the activity log; only switch to block when you are confident legitimate visitors are not matching. Pattern matching can have false positives, and no pattern list catches every possible payload.

= Is the WAF a server-level firewall? =

No, and any plugin claiming otherwise should be treated with suspicion. This WAF runs inside WordPress, after WordPress and PHP have loaded, so it cannot stop attacks that never reach WordPress (network-level floods, requests blocked or exploited at the web server, vulnerabilities in other server software). It inspects form parameters and bounded raw JSON/XML bodies, but scanning is capped for performance, so a payload buried in the middle of a very large value or body can evade it. For server-level protection use your host's or CDN's firewall (for example Cloudflare) in addition.

= Will the WAF break WooCommerce or Elementor? =

It is designed not to. Never inspected: administrators (unless you enable inspecting them), allowlisted IPs, and password/nonce fields. Logged-in users including subscribers are inspected on admin-ajax and REST; Elementor editor saves are exempt only on the real admin-ajax endpoint for users who can edit posts, and editor post content/title/excerpt fields get field-level relief so Gutenberg code blocks containing script-like text save normally. WooCommerce requests are inspected too, with field-level relief: in a genuine WooCommerce context (known wc-ajax action on the real endpoint, Store API route, actual cart/checkout page) address and order-note fields are checked with code-execution/file-inclusion rules only so apostrophes in names and addresses do not trip SQL-injection signatures, while every other field keeps all categories. A checkout field name alone, or a wc-ajax parameter appended to another endpoint, never exempts a request. The core search parameter is exempt from SQL-injection/file-inclusion rules only on front-end GET searches, so searching for SQL phrases is not blocked. Password, nonce and token fields are never scanned or logged, so strong passwords containing symbols are unaffected. Still, run monitor mode first on a live store and check the log before enabling block mode.

= Someone legitimate is being blocked by the WAF. How do I fix it? =

Add their IP address to the IP allowlist (allowlisted IPs are always exempt), switch the WAF back to monitor mode, turn off the rule category that matched (the activity log shows the rule ID), or — if you cannot sign in — define `ABSS_DISABLE_WAF` as `true` in `wp-config.php` to disable inspection entirely, sign in, fix the settings, then remove the constant. Note this constant is separate from `ABSS_DISABLE_LOGIN_PROTECTION`, which covers login protection and IP/country blocking.

= Does this replace Wordfence or a server firewall? =

No. It adds an in-plugin WAF with monitor/block modes alongside login protection, hardening, integrity checks and alerts, but it is not a server-level firewall, has no malware removal, and does not use a cloud threat-intelligence feed. Its malware scan reports findings only and removes nothing.

== Privacy ==

Login protection stores failed-login IP addresses and usernames; rows are pruned after 7 days. The activity log records security events (logins, lockouts, user/plugin/theme changes, updates, settings changes) with IP addresses and usernames, kept for a configurable retention period (default 30 days, deleted daily, with a hard row cap). Failed-login entries are sampled at most once per IP per 5 minutes so a flood cannot evict genuine evidence; counts of failed logins therefore undercount floods. Passwords, tokens, cookies and API keys are never logged, and settings changes are logged by key name only, never by value. The vulnerability check, when enabled by the site owner, sends plugin/theme slugs and the WordPress version to WPScan using the site owner's own API token; installed plugin/theme versions are compared on this site and are not sent. Country blocking, when enabled and no Cloudflare country header is present, sends the login visitor's IP address to ipapi.co; the detected country is cached on this site for 24 hours. Blocked login attempts are recorded in the activity log at most once per IP per hour. The WAF inspects request URIs, parameters, raw JSON/XML bodies and user agents on this site only and sends nothing anywhere; matches are recorded with the rule ID, request path and IP address (throttled to once per IP and rule per hour), never with parameter values, and daily monitored/blocked counters are kept for 30 days.

== External services ==

Malware scans contact the WordPress.org plugin checksums service (https://downloads.wordpress.org/plugin-checksums/{plugin-slug}/{version}.json) when a scan runs manually or on schedule and plugin checksum verification is enabled. Only each installed plugin's slug (folder name) and version are sent. No site URL, user data or file contents are transmitted; signature scanning is entirely local. Responses (including not-found for premium/custom plugins) are cached for 12 hours. WordPress.org privacy policy: https://wordpress.org/about/privacy/

File integrity scans contact the WordPress.org core checksums API (https://api.wordpress.org/core/checksums/1.0/) when a scan runs manually or on schedule. Only the installed WordPress version and site locale are sent. No site URL, user data or file contents are transmitted. Responses are cached for 12 hours. WordPress.org privacy policy: https://wordpress.org/about/privacy/

The vulnerability check contacts the WPScan API (https://wpscan.com/api/v3/) when enabled with your own API token, manually or daily. Only component slugs (plugin/theme) and the WordPress version are sent, with your token in the Authorization header over HTTPS; installed versions are compared on this site. Responses are cached for 24 hours, and stored vulnerability details are deleted 24 hours after fetching. The free WPScan plan allows 25 requests per day for non-commercial use; business use needs a paid plan. WPScan terms of service: https://wpscan.com/terms/ Privacy policy (Automattic, which operates WPScan): https://automattic.com/privacy/

Country blocking contacts the ipapi.co API (https://ipapi.co/) only when country blocking is enabled, the submitted password has verified, and no Cloudflare CF-IPCountry header is present. Only the visitor's IP address is sent, in the request URL over HTTPS, to https://ipapi.co/{ip}/country/ ; the plain-text two-letter country code returned is cached on this site for 24 hours. Private/reserved IP addresses are never sent. If the lookup fails, the login is allowed. ipapi.co privacy policy: https://ipapi.co/privacy/ Terms of service: https://ipapi.co/terms/

== Upgrade Notice ==

= 2.2.0 =
Improvement release: WAF JSON/XML + authenticated REST inspection, distributed brute-force limit, trusted-proxy/Cloudflare IP modes, deeper malware scan, integrity baselines, header/CSP modes, activity correlation, database checks, settings export/import. Safe defaults; review new settings.

= 2.1.1 =
Security/trust fixes — update promptly. Modified plugin files now count as high findings everywhere; WAF sensitive-field skip is exact names only; checksum network errors no longer cached as not-found. No settings changes.

= 2.1.0 =
Adds a report-only malware scan (weekly by default): plugin files checked against WordPress.org checksums, PHP files signature-scanned locally. Nothing is deleted automatically. Schedule/scope: Settings > Scans.

= 2.0.2 =
Security fixes: closes WAF POST-body exemption bypasses (checkout field names / wc-ajax actions / cart-checkout paths no longer exempt whole bodies), fixes lockout counting order on MySQL, and applies Cloudflare country blocking before password verification. Update recommended. No settings changes.

= 2.0.1 =
Hardening fixes: closes a WAF wc-ajax bypass, atomic lockout counting, flood-resistant logging, HPOS-safe database cleanup, full transient removal on uninstall. No settings changes; safe to upgrade in place.

= 2.0.0 =
Adds a web application firewall, ON in monitor mode by default: matches are counted and logged, nothing is blocked until you switch to block mode under Settings > Web application firewall (WAF). Review monitor results first. Emergency bypass: ABSS_DISABLE_WAF in wp-config.php.

= 1.1.2 =
Security fix — update promptly if you use two-factor authentication. Closes a two-factor bypass, makes failed codes count toward lockouts, and adds the code field to the WooCommerce login form.

= 1.1.1 =
Bug-fix release: corrects the "Require for administrators" warning text on the settings page (it showed "Careful: 1") and settings section nav spacing. No settings or behaviour changes.

= 1.1.0 =
Adds a weekly email security report, ON by default (Mondays 09:00 site time, to the alert recipient). It summarises data already stored on your site and contacts no external service. Turn it off or change the day under Security Shield > Settings > Email alerts.

= 1.0.0 =
First stable release. Stored WPScan vulnerability details now expire and are deleted 24 hours after fetching (component then shows as not verified until re-checked, never as safe). No settings changes; safe to upgrade in place. Keep a current backup, as with any security plugin update.

= 0.13.0 =
Adds Security Shield > Database: read-only database health checks and conservative manual cleanup (expired transients, revisions, old auto-drafts, spam/trashed comments, orphaned meta, oEmbed cache), batched with hard limits. Back up before cleaning. Nothing runs automatically.

= 0.12.0 =
Adds login IP & country blocking (IP/CIDR blocklist always available; country blocking off by default). Only login attempts are blocked. Add your own IP to the allowlist before enabling country blocking.

= 0.11.1 =
Security fix: numeric author enumeration (?author=1) is now blocked before WordPress's canonical redirect, so it no longer leaks the username under pretty permalinks. Update recommended.

= 0.11.0 =
Two-factor enrolment now shows a scannable QR code generated locally on your site (the secret is never sent to an external QR service).

= 0.10.0 =
Adds optional TOTP two-factor authentication (off by default). Test enrolment and recovery codes on staging before requiring it for administrators.

= 0.9.0 =
QA build. Tested on local WordPress 7.2 and with Plugin Check.

== Changelog ==

= 2.2.0 =
* WAF: raw JSON and XML request bodies are now inspected with safe limits (64 KB scanned, bounded depth; XML is never parsed, so there is no XXE surface — text/CDATA/attributes are extracted and DOCTYPE/ENTITY probes are scanned raw). REST, Store API and XML-RPC payloads are covered, with field-level sensitive exemptions inside bodies.
* WAF: the blanket authenticated-REST/admin-ajax exemption is removed; subscriber/editor attack payloads are inspected, with field-level relief only for Gutenberg content/title/excerpt fields of edit-capable users. New optional setting to inspect administrators too (off by default; ABSS_DISABLE_WAF still wins).
* WAF rules/normalization improved: unicode escapes, HTML entities, SQL comment variants (union/*x*/select), <svg/onload, unquoted superglobal keys, .env/.git paths, char()/concat() injection; false-positive corpus added (checkout company names with semicolons, search phrases). Context relief tightened (exact wc-ajax actions, anchored Store API routes, real cart/checkout pages, Elementor actions scoped to admin-ajax + capability). Padding limits raised (first+last 100 fields, head+tail values); a payload buried mid-body can still evade — documented residual.
* Login protection: distributed brute-force limit — failures from one IP across all usernames are counted atomically (default 20 per hour, 0 disables, allowlist exempt), so rotating usernames no longer avoids lockout. Successful logins do not reset the per-IP counter.
* Two-factor: TOTP replay prevention is now a single atomic database claim; recovery codes no longer fall back to a weak generator — if secure randomness is unavailable, enrolment/regeneration fails honestly instead.
* Trusted proxy IP detection (off by default): Cloudflare mode trusts CF-Connecting-IP/CF-IPCountry only when the direct peer is in Cloudflare's published ranges (bundled, dated 2026-12-14); custom mode trusts X-Forwarded-For only from admin-listed proxy CIDRs. Spoofed headers from untrusted peers are ignored. Applies consistently to lockouts, IP/country blocking, WAF allowlist and activity log.
* Malware scanner: obfuscated-PHP detection (decode+execute co-occurrence, concatenated function names, chr() sequences, variable functions with request input, two-step decode-then-execute tracking), drop-in and wp-config pattern scanning (wp-config snippets never stored), .htaccess handler-trick detection, malicious-JavaScript detection (eval(atob), miners, checkout-skimmer heuristics), partial scanning of large/NUL files instead of silent skips, scan lock, per-severity finding caps and stronger snippet redaction. Still report-only; clean is not a guarantee.
* File integrity: plugin/theme baseline snapshots — create a hash baseline, later scans report changed/new/missing files versus it. A baseline is change detection since the snapshot, not proof of cleanliness.
* Hardening: configurable Permissions-Policy (conservative preset by default, payment/geolocation excluded so checkout and store locators keep working) and Cross-Origin-Opener-Policy (off by default; same-origin can break payment popups). CSP modes off/report-only/enforce with an editable, validated policy; enforce applies to the front end only by default (wp-admin/login stay report-only so you cannot lock yourself out), ABSS_DISABLE_CSP recovery bypass. CSP is never enforcing by default.
* Activity log: suspicious-activity correlation (failed logins + lockout + WAF hits from one IP; admin login after lockouts; plugin install plus admin creation; settings change plus new admin) emits a deduplicated suspicious_activity event and throttled email alert. Toggleable, on by default.
* Database: new read-only checks (duplicate user emails, administrator list, serialized-object options counted without showing values, unknown cron hooks, tables without primary keys) and safe recovery via settings export/import JSON (API key and secrets never exported or importable; strict validation, preview before applying; scan state cannot be imported to fake a clean scan).

= 2.1.1 =
* Malware scan counts: checksum-modified and checksum-unexpected plugin files are high-severity findings but were counted only in their own counters, so the scan page could show a green "No critical or high findings" banner, the dashboard "0 high" and the weekly report no action item while modified plugin files existed. All consumers now use effective counts that fold checksum findings into the high total (including state stored by 2.1.0).
* WAF: the sensitive-field skip matched substrings, exempting the comment "author" field and any field name containing auth/pass/token (attacker-chosen names included) from inspection. It is now an exact field-name allowlist (core/WooCommerce password and nonce fields, two-factor code, CAPTCHA responses); real password fields are still never scanned or logged.
* Malware scan checksums: network errors, timeouts and non-404 HTTP errors from the WordPress.org checksums service were cached for 12 hours as "not on WordPress.org", silently downgrading verification during an outage. Only a genuine 404 is cached as not-found now; fetch errors show as could-not-verify ("could not reach WordPress.org") and retry on the next scan.

= 2.1.0 =
* New malware scan (major feature), report-only, scheduled weekly by default (off/daily/weekly under Settings > Scans; run now from the new Security Shield > Malware Scan page). Plugin checksum verification against the official WordPress.org plugin-checksums service (verified endpoint: downloads.wordpress.org/plugin-checksums/{slug}/{version}.json, MD5+SHA256 per file; only slug and installed version sent, responses and not-found results cached 12 hours): modified, missing and unexpected executable files reported per plugin. WordPress.org publishes no theme checksums, so themes and premium/custom plugins are reported as could-not-verify — never as clean — and still get signature scanning.
* Signature/heuristic scanning of PHP files in plugins, themes, mu-plugins and uploads: known webshell markers, decode-and-execute chains, request input passed to execution/inclusion, preg_replace /e, remote/php:// includes, long encoded blobs with decoding, hidden iframe/script injection, and code/shell execution functions at medium severity. Any PHP file in uploads is critical. Findings carry severity, rule ID, file, line and a redacted snippet; files over 1 MB are skipped and counted. Scans are batched with a time budget and cron continuation; stored findings are capped with exact counts.
* Critical/high findings (or modified/unexpected plugin files) are recorded in the activity log and emailed through the existing throttled alert system; dashboard card and weekly-report section added. Honest limits documented: signatures cannot catch every infection, a clean scan is not a guarantee, and nothing is deleted, quarantined or repaired automatically — restore from an official source or backup.

= 2.0.2 =
* WAF: WooCommerce POST-body exemptions are now field-level. Previously a checkout field name (add-to-cart, woocommerce_cart_nonce, woocommerce_checkout_place_order), a known wc-ajax action on any URL, a /cart/ or /checkout/ path segment, or any path containing /wp-json/wc/ skipped inspection of the whole POST body, so a payload in another field was never checked. Now, in a WooCommerce context, only address (billing_/shipping_) and order-note fields are relaxed to code-execution/file-inclusion rules; every other field is checked with all categories everywhere. REST detection is anchored to the real route (home path + /wp-json/..., or ?rest_route=), so /anything/wp-json/wc/ earns no relief.
* WAF: the search-parameter SQL-injection exemption now applies only to front-end GET searches, not POST fields named s or wp-admin searches.
* Login protection: the atomic lockout UPDATE now assigns locked_until before attempts. MySQL evaluates assignments left to right with updated values, so the previous order could lock an account one attempt early on MySQL (SQLite was unaffected).
* Country blocking: the local Cloudflare CF-IPCountry header is applied on every login attempt again, including wrong-password attempts; only the external ipapi.co lookup remains gated on a verified password, so quota/latency protection is unchanged.
* Readme: names the locally tested WooCommerce 11.3.2 / Elementor 4.4.3 versions; CSP remains report-only by design (documented in the hardening FAQ) — it is not an enforcing policy.

= 2.0.1 =
* WAF: the WooCommerce wc-ajax exemption previously exempted any request containing a wc-ajax parameter from all inspection, so appending &wc-ajax=x to an attack URL bypassed the WAF. Now only known WooCommerce wc-ajax actions skip POST-body inspection; URI, query string and user agent are always inspected and unknown actions get no exemption. Store API requests likewise skip body inspection only. The core search parameter (s) is now exempt from SQL-injection rules only, so searching for SQL phrases is not blocked in block mode (all other categories still apply).
* Login protection: failed-attempt counting is now a single atomic database UPDATE, so parallel guessing cannot exceed the configured maximum before lockout (previously read-modify-write). Attempts during an active lockout remain uncounted and cannot extend it.
* Country blocking: external country lookups now run only after the submitted password has verified, lookup failures are negative-cached for 15 minutes, and the lookup timeout is 3 seconds — unauthenticated attempts can no longer burn the ipapi.co quota or add lookup latency to the login form.
* Activity log: failed-login entries are sampled at most once per IP per 5 minutes, prune-on-write is gated to once per 10 minutes, and row-cap eviction removes oldest failed-login entries before any other evidence. Weekly-report failed-login counts are labelled as sampled.
* Database cleanup: WooCommerce order meta keys (order/billing/shipping/payment and related) are never counted or deleted as orphaned post meta (under HPOS they belong to orders, not posts); old auto-draft cleanup is limited to posts, pages and products; database size counts only this site's core, WooCommerce and Security Shield tables, excluding other installs sharing the database.
* Fixed a translation-loading notice triggered by the WAF running before init (its block message and log descriptions are now plain English). Uninstall now deletes all plugin transients by prefix, including hashed per-IP/per-component rows; deactivation keeps data as before. The stored plugin version is refreshed on load after zip upgrades. WPScan terms/privacy URLs added to External services.

= 2.0.0 =
* New web application firewall (major feature): request inspection at plugins_loaded priority 1 against conservative documented rules in five toggleable categories — SQL injection (union select, tautologies, time-based, schema probing, stacked queries, quote-comment), XSS (script tags, javascript: URIs, event handlers, svg/math handlers, data:text/html), code/command execution (eval/base64_decode and similar, shell metacharacters, command substitution, PHP tags), file inclusion/path traversal (../ sequences, wp-config and sensitive files, stream wrappers) and known scanner user agents. Input is bounded (max 100 parameters, 4 KB per value) and normalised (repeated URL-decoding, entity decoding) before matching.
* Monitor mode by default: matches are counted in daily counters (30 days kept, shown on the dashboard and in the weekly report) and logged throttled (once per IP + rule per hour, rule ID + path only, never values). Block mode is opt-in and returns a generic 403 with no rule details.
* False-positive safeguards: administrators, allowlisted IPs, logged-in admin-ajax/admin-post (Elementor saves), authenticated REST, WooCommerce wc-ajax/Store API endpoints and checkout/cart POST bodies are never inspected; password/nonce/token fields are never scanned or logged. Emergency bypass ABSS_DISABLE_WAF in wp-config.php, separate from the login-protection bypass.
* Honest limits documented in settings and FAQ: an in-plugin WAF inspects after WordPress loads and is not a server-level firewall; raw JSON/XML bodies are not inspected. WAF stats option removed on uninstall. Dashboard card, settings section and weekly-report WAF line added. Note: dashboard/settings screenshots predate the WAF.

= 1.1.2 =
* Security fix (two-factor): the application-password exemption previously triggered on the mere presence of a Basic-auth header, so a stolen main password plus a bogus header could skip the code check. Exemption now requires core's application_password_did_authenticate signal for the same user; XML-RPC with the main password is rejected for enrolled users (use an application password).
* Security fix: failed/missing two-factor codes now count toward login lockouts (previously unlimited code guessing for a password holder).
* Fixed: two-factor code field now also appears on the WooCommerce My Account/checkout login form, so enrolled users can sign in there.

= 1.1.1 =
* Fixed settings page: the "Require for administrators" two-factor warning rendered as "Careful: 1" (a boolean was stored where warning text was expected, which also made the confirmation dialog show "1"); it now shows the real warning, and warning rendering ignores non-text values. Fixed settings section navigation links running together with no spacing in browsers/engines without flex-gap support (margin spacing added).

= 1.1.0 =
* New weekly email security report (a new feature, so 1.1.0 rather than 1.1.1): plain-text summary of the last 7 days sent via WP-Cron at 09:00 site time on a chosen day (Monday default) to the existing alert recipient, using the core weekly recurrence. On by default like email alerts; disable or change the day under Settings > Email alerts, or send one now from the dashboard (capability + nonce). Content comes only from stored state — activity-log counts (one bounded prepared GROUP BY query; unavailable rather than zero when the log is off), current lockouts, last file-integrity result, vulnerability status respecting the 24-hour details expiry (expired = re-check needed, never safe), last database-check summary, and administrator two-factor counts (no usernames). Action items appear only for real stored issues; no score or grade. No scans are triggered and no external service is contacted. Send success/failure is recorded in the activity log; last-sent time is shown on the dashboard card and settings. Note WP-Cron depends on site visits, so low-traffic sites may receive it late.

= 1.0.0 =
* First stable release, bringing together all modules: login protection with IP+username lockouts and allowlist; login IP & country blocking; safe reversible hardening; activity log with secret redaction; core file-integrity checks against official WordPress.org checksums; optional WPScan vulnerability check with your own token; throttled email alerts; TOTP two-factor authentication with locally generated QR code and recovery codes; database health check with conservative manual cleanup; honest dashboard with no invented security score.
* Stored WPScan vulnerability details now expire 24 hours after fetching (matching the response-cache lifetime): details are deleted from stored state and the verdict becomes "not verified — re-check needed", never "safe". Legacy stored state without a details timestamp is treated as expired.
* Documented limitations remain (not a WAF, no malware removal, direct-connection-IP detection behind proxies/CDNs, single-site only).

= 0.13.0 =
* Phase 11 database check & cleanup: new Security Shield > Database page with read-only checks (default wp_ prefix warning without overstating it, autoloaded options total with 800 KB warning threshold and largest option names/sizes, expired transients, revisions, auto-drafts older than 7 days, trashed posts, spam/trashed comments, orphaned post/comment/user meta, orphaned term relationships report-only, oEmbed cache, database/table sizes when information_schema is available and an honest "could not determine" otherwise). Manual cleanup only, one category per click, capability + nonce + confirmation, prominent backup warning, batched (max 1,000 rows per click; 100 via core APIs for revisions/auto-drafts/comments), deleted/remaining counts reported, every cleanup logged to the activity log. Never offered: prefix changes, user deletion, option deletion beyond expired transients, truncating, optimize/repair, or scheduled cleanup. Dashboard card added.

= 0.12.0 =
* Phase 10 login IP & country blocking: login attempts from blocklisted IPv4/IPv6 addresses and CIDR ranges are rejected with a generic message (authenticate priority 25, after core credential checks and before lockout handling; blocked attempts never count toward lockouts). Optional country blocking (off by default) using the Cloudflare CF-IPCountry header when present, otherwise an ipapi.co lookup of the login IP cached for 24 hours; unknown country or lookup failure always allows the login. Allowlisted IPs are exempt, browsing/WooCommerce are unaffected, blocked attempts are logged throttled (once per IP per hour), and the ABSS_DISABLE_LOGIN_PROTECTION emergency bypass disables this blocking too. Settings section with self-block warnings and a dashboard card added.

= 0.11.1 =
* 2026-12-12: Fixed author-enumeration leak under pretty permalinks. The numeric ?author=N block now runs on template_redirect at priority 1, before core's redirect_canonical (priority 10), which previously 301-redirected logged-out ?author=1 requests for existing users to /author/<username>/ and leaked the username. Pretty author archives (/author/name/) remain public by design; logged-in users are unaffected.

= 0.11.0 =
* Local QR code for two-factor enrolment: built-in byte-mode QR encoder (versions 1-10, EC level L), verified by decoding with zbar; no external service, secret never leaves the site. Manual setup key still shown as fallback.

= 0.10.0 =
* Phase 9 TOTP two-factor authentication (off by default): per-user enrolment from the profile screen with setup key/otpauth URI, secrets encrypted at rest (AES-256-GCM, key from site salts), single-use codes with replay protection, hashed single-use recovery codes shown once, optional requirement for administrators, admin reset for lost authenticators, failed codes count toward login lockouts, application passwords not challenged.

= 0.9.0 =
* Phase 8 final QA: tested on a real local WordPress 7.2 install (activation, tables, lockout with correct-password rejection, generic errors, security headers, author/REST enumeration blocks, activity log, file-integrity clean scan of 3,538 files plus modified/unexpected detection and restore, every admin screen). Plugin Check findings fixed: Tested up to header, removed discouraged load_plugin_textdomain call, prepared identifier in uninstall table drop. Readme completed with proxy/CDN, WPScan quota and MD5-limit FAQs.

= 0.8.0 =
* Phase 7 throttled email alerts: lockouts, file integrity issues, known vulnerabilities and administrator logins from new IP addresses (first IP per admin is a silent baseline), per-type cooldown from settings plus a hard daily cap, suppressed events counted and summarised in the next alert, mail failures logged without retry loops, recipient fallback to the site admin email, and a Send test alert button on the dashboard. Alerts work even when activity-log storage is off.

= 0.7.0 =
* Phase 6 vulnerability check: core/plugins/themes checked against the WPScan database with the site owner's own API token (off by default, token never shown or logged), rotating least-recently-checked coverage within a 20-lookup run budget, 24-hour response cache, vulnerable/unknown/deferred kept separate so not-checked is never reported as safe, findings in the activity log, and a Vulnerabilities admin screen. Report only: no automatic updates or deactivation.

= 0.6.0 =
* Phase 5 core file integrity: compares core files against official WordPress.org checksums for the exact version/locale (12-hour cache, neutral user agent, version+locale only), reports modified/missing/unexpected PHP files with could-not-verify kept separate, batched scans that continue via cron, scheduled scans synced with settings, findings in the activity log, and a File Integrity admin screen. Report only: no automatic repair or deletion.

= 0.5.0 =
* Phase 4 activity log: security event recording (admin/failed logins, lockouts and unlocks, user creation/deletion/role changes, plugin/theme install/activate/deactivate/delete/update, core updates, settings changes by key name only and resets) with secret redaction, retention pruning via daily cron plus on-write cap, and a filterable paginated Activity Log admin screen. Logging failures can never break the recorded action.

= 0.4.0 =
* Phase 3 hardening: hide WordPress version (generator, feeds, core asset version query only), block numeric author enumeration and REST user listing for logged-out visitors, strong administrator passwords, security headers with duplicate detection, report-only CSP option, and off-by-default toggles to disable XML-RPC, the file editor and application passwords. Dashboard hardening card now shows Active.

= 0.3.0 =
* Phase 2 login protection: failed-login counting and lockouts keyed by IP + username (never username alone), generic credential errors, IP allowlist, REMOTE_ADDR-only IP detection, ABSS_DISABLE_LOGIN_PROTECTION emergency bypass, lockouts admin screen with nonce-protected unlock, stale-row pruning and a row cap. Dashboard login card now shows Active.

= 0.2.0 =
* Phase 1 admin UI: Security Shield menu, honest dashboard checklist (configured state plus the phase each module arrives in, no security score), Settings API settings page with sections, risky-toggle warnings, masked API key handling, and reset-to-defaults. Assets load only on plugin pages. Protection modules not active yet.

= 0.1.0 =
* Phase 0 scaffold: plugin bootstrap, autoloader, settings with safe defaults and sanitisation, activation/deactivation handlers, clean uninstall. No protection modules active yet.
