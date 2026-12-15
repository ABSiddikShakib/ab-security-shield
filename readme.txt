=== AB Security Shield ===
Contributors: absiddikshakib
Tags: security, firewall, waf, login protection, hardening
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 2.4.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Lightweight security: guided setup wizard, WAF, CAPTCHA, login protection, passkeys/TOTP, hardening, malware scan, central management, backup/restore.

== Description ==

AB Security Shield is a lightweight security plugin for small business and WooCommerce sites. Risky features start off or in monitor mode; nothing is deleted or updated automatically unless you opt in. A nine-step setup wizard (every step skippable) and an honest dashboard — real state, no invented security score — guide first setup.

* **Firewall (WAF):** inspects URIs, parameters and raw JSON/XML bodies (REST, Store API, XML-RPC) for SQL injection, XSS, code execution, file inclusion/traversal and scanners. Monitor mode first; block, learning mode, exclusions, custom rules, rate limits and upload blocking are opt-in.
* **Login and bots:** per-user and per-IP lockouts, allowlist, progressive delay, IP/country blocking, risk-based CAPTCHA (built-in, Turnstile, hCaptcha or reCAPTCHA). Bot protection starts in monitor mode so checkout never hard-blocks a customer on day one.
* **Two-factor:** TOTP with recovery codes and replay protection, and/or passkeys (WebAuthn) after the password. Reversible hardening, security headers, session management and force-logout included.
* **Scans (report only):** malware scan (WordPress.org checksums + signatures), core integrity, vulnerability alerts with your WPScan token, database health. Quarantine/cleanup are manual; vulnerable-plugin auto-update is off by default.
* **Backup/restore:** manual/scheduled database, files or full backups, optional AES-256-GCM passphrase encryption, hash-verified restore with a safety backup.
* **Central management and license:** manage paired client sites from one hub (standalone by default; counts/version/tier only leave a site). Every security feature is free at every tier; a license (Free/Pro/Agency) only raises hub site limits (3/25/unlimited), paired sites keep working, expiry has 14-day grace, keys verify offline (Ed25519) and are never stored, shown, logged or exported in full. Get a license / contact: contact@absiddikshakib.com.
* **Visibility:** hash-chained activity log, throttled email alerts, correlation and a weekly report. Signed feeds/watchdog are off by default with no built-in endpoint. Eight menus with in-page tabs; everything works without JavaScript.

Honest limits: an in-plugin firewall, not a server firewall; bounded scanning cannot catch every payload; malware is never removed automatically. Test on staging, keep a backup. Multisite settings are per-site. See the FAQ for detail and lockout recovery.

== Installation ==

1. Upload the `ab-security-shield` folder to `/wp-content/plugins/`, or install the zip from Plugins > Add New > Upload Plugin.
2. Activate the plugin.
3. Follow the setup wizard that opens after activation (or skip it — re-run any time from Security Shield > Dashboard > Run setup wizard), review the dashboard module checklist, and send a test alert email from Settings.
4. Leave the WAF and bot protection in monitor mode first; review activity-log entries and bot counters before switching either to block mode.
5. Test on staging before using on a live site, and keep a current backup. On multisite, configure each site separately.

== Screenshots ==

1. Dashboard: honest module posture and action-needed panel with real configured state, WAF/bot counters and suggested next steps — no invented security score.
2. Firewall & Bots: WAF mode (monitor first), coverage, learning entries and exclusions, plus bot protection layers and CAPTCHA provider status.
3. Scans & Integrity: report-only malware scan results from WordPress.org plugin checksums and local signatures; quarantine is a manual, per-finding decision.
4. Access & Auth: login lockouts, IP & country blocking with trusted-proxy diagnostics, sessions and two-factor/passkey status.
5. Activity Log: hash-chained security events with filters and secret redaction; passwords, tokens and API keys are never logged.
6. Database & Recovery: database health checks and manual cleanup, plus backup/restore with optional passphrase encryption; scheduled backups are off by default.
7. Central: standalone by default; choose Hub or Agent and pair client sites with a one-time code. Only counts leave a client site.
8. Settings: tabbed screens (WAF & Rate Limiting, Login & IP/Country, Bot & CAPTCHA, Hardening & Headers, Scans & Auto-Update, Two-Factor & Sessions, Alerts / Feeds / Logs, License); saving one tab preserves the others, secrets stay masked.

== Frequently Asked Questions ==

= I am locked out. How do I get back in? =

Lockouts apply to one IP address plus one username, and a separate per-IP limit (default 20 failures in an hour across all usernames) can lock a whole IP address; both expire automatically. If you can sign in from another IP or another admin account, unlock the row under Security Shield > Access & Auth > Login lockouts. Otherwise define `ABSS_DISABLE_LOGIN_PROTECTION` as `true` in `wp-config.php` to bypass login protection, sign in, then remove the constant. Renaming the plugin folder via FTP or your hosting file manager also deactivates the plugin.

= How does login IP & country blocking work, and how do I get back in if I block myself? =

Under Security Shield > Settings > Login & IP/Country you can list IP addresses or CIDR ranges (IPv4 and IPv6) whose login attempts are always rejected, and optionally block logins from selected countries. Only login attempts are blocked: visitors and WooCommerce customers can still browse, register and check out. Allowlisted IPs are always exempt, so add your own IP to the allowlist before enabling country blocking. Blocked attempts do not count toward lockouts and are logged at most once per IP per hour. If you lock yourself out, sign in from an allowlisted IP or another network and fix the rules, define `ABSS_DISABLE_LOGIN_PROTECTION` as `true` in `wp-config.php` (the same emergency bypass also disables IP/country blocking), remove the rules from the `abss_settings` option in the database, or rename the plugin folder via FTP/hosting file manager.

= Where does the country come from? Is the Cloudflare header trustworthy? =

If your site is behind Cloudflare, the country is read from its CF-IPCountry header and nothing is sent anywhere. The header is honoured only when the connection really comes from a Cloudflare address (checked against Cloudflare's published ranges), so a spoofed header sent directly to your origin is ignored and cannot be used to evade country blocking. Without the header, the plugin asks ipapi.co for the login IP's country over HTTPS — only after the submitted password has verified, so unauthenticated attempts never trigger a lookup — and caches the answer for 24 hours (lookup failures are cached for 15 minutes). IP-to-country data is approximate (VPNs, mobile networks, recent reassignments), and if the country cannot be detected the login is allowed rather than blocked.

= What does hardening change, and can I undo it? =

Safe options (on by default): hides the WordPress version, blocks numeric author enumeration and REST user listing for logged-out visitors, requires strong administrator passwords (12+ characters with lowercase, uppercase, number and symbol; existing passwords are not forced to change), and sends security headers including the conservative Permissions-Policy preset (it does not disable payment, geolocation, fullscreen or autoplay, so WooCommerce/Elementor keep working; switch it to a custom validated value or off if a site feature needs camera/microphone). Risky options (off by default): disabling XML-RPC (breaks Jetpack and mobile apps), disabling the file editor, disabling application passwords, Cross-Origin-Opener-Policy (same-origin can break PayPal/Stripe and social-login popups — start with same-origin-allow-popups and test checkout/login popups), and Content Security Policy. CSP has off / report-only / enforce modes with an editable policy: always run report-only first (blocks nothing, no report endpoint; violations show in the browser console), check shop/checkout/Elementor pages, fix the policy, then enforce. Enforce applies to the front end only by default — wp-admin and login stay report-only so a bad policy cannot lock you out of settings; enforcing there too is a separate opt-in. If an enforcing policy breaks the site, define `ABSS_DISABLE_CSP` as `true` in wp-config.php to stop the header, fix the policy, then remove the constant. Every toggle reverses on the next request after you switch it off. If `DISALLOW_FILE_EDIT` is already defined as `false` in wp-config.php, that constant wins over the file-editor toggle.

= My site is behind Cloudflare or another proxy/CDN. Will lockouts work correctly? =

By default, login protection, IP/country blocking, the WAF allowlist, the activity log and alerts use the direct connection IP (REMOTE_ADDR) and ignore forwarded headers, which attackers can spoof. If your site is behind Cloudflare, enable Settings > Login & IP/Country > Trusted proxy > Cloudflare: the CF-Connecting-IP header is then trusted only when the connection really comes from a Cloudflare address. Behind another reverse proxy, choose Custom proxy and list your proxy addresses; X-Forwarded-For is then walked from the right, skipping those hops, and ignored unless the direct connection is one of them. Only enable a mode that matches your real setup: if visitors can reach the server directly while a proxy mode is on, they may be able to spoof their IP to evade lockouts. If your host/CDN already passes the real visitor IP as REMOTE_ADDR, leave this off.

= What do I need for the vulnerability check? =

Your own WPScan API token from wpscan.com, entered under Security Shield > Settings > Scans & Auto-Update. The check is off by default and makes no requests without a token. The free WPScan plan allows 25 requests per day for non-commercial use (one per plugin, theme and WordPress core), so this plugin caps each run at 20 lookups, rotates through components least-recently-checked first, and caches responses for 24 hours. Components not yet checked are shown as not checked — never as safe. Stored vulnerability details expire 24 hours after they are fetched: after that the details are deleted and the component shows as not verified until the next check, never as safe. Business or client sites need a paid WPScan plan; check WPScan's terms.

= How does the malware scan work, and what should I do with a finding? =

It runs weekly by default (change or disable under Security Shield > Settings > Scans & Auto-Update, or run it now from Security Shield > Scans & Integrity > Malware scan) and does two report-only checks. First, each installed plugin's files are compared with the official checksums WordPress.org publishes for that exact version: modified, missing and unexpected executable files are listed. Only the plugin slug and installed version are sent to WordPress.org, and responses are cached for 12 hours. WordPress.org does not publish theme checksums, and premium/custom plugins are not hosted there, so those components are shown as could-not-verify — never as clean. Second, files under wp-content (plugins, themes, mu-plugins, uploads and the wp-content root including drop-ins), wp-config.php (patterns only; snippets from wp-config.php are withheld entirely so salts and passwords can never appear in a finding), .htaccess files and JavaScript files are scanned locally for known webshell markers, obfuscated decode-and-execute / input-to-execution patterns (including two-step and concatenated-name tricks), malicious-JS heuristics and .htaccess handler tricks, with severity tiers and redacted snippets; any executable file in uploads is flagged critical, because uploads should never contain code. Files over 1 MB or containing NUL bytes are partially scanned (first and last 256 KB) and reported as partial rather than skipped. Scans are batched in the background, critical/high findings trigger a throttled email alert, and results appear on the dashboard and in the weekly report. Honest limits: signature matching cannot catch every infection (obfuscated or database-only malware can evade it), a clean result is not a guarantee, and this plugin never deletes or quarantines files automatically (manual quarantine/allowlist per finding is available on the Scans & Integrity > Quarantine tab). If you get a finding you cannot explain (a manual edit or incomplete update can also modify files), restore the affected plugin/theme from its official source or a known-clean backup, change administrator passwords, rotate the salts in wp-config.php, check the activity log, and consider professional cleanup.

= How reliable is the file integrity check? =

It compares core files against the official MD5 checksums WordPress.org publishes for your exact version and locale. That reliably detects changed, missing and unexpected PHP files. MD5 is not cryptographic proof against a targeted attacker who can also replace the reference, and hosts sometimes patch core files legitimately — treat findings as "investigate this", not automatic proof of a hack. The same page lets you create a plugin/theme integrity baseline: a SHA-256 snapshot of current plugin/theme files that scheduled integrity scans then compare against, reporting changed, new and missing files per component. A baseline only detects change since you took it — it is not proof of cleanliness, because a snapshot of an already-infected site records the infected files as normal, and normal updates change files too. Create or replace it only when you believe the site is clean. The plugin reports only; it never repairs or deletes files.

= How does two-factor authentication work, and what if I lose my phone? =

Enable it under Security Shield > Settings > Two-Factor & Sessions, then each user enrols from their profile screen by scanning the QR code (generated locally; the secret is never sent to an external service) or adding the setup key to an authenticator app and confirming a code. At enrolment the user receives recovery codes (shown once, stored hashed, each works once) — save them somewhere safe. Sign-in then needs password plus the 6-digit code, entered on the WordPress login form or the WooCommerce My Account login form; failed codes count toward login lockouts. If a user loses both authenticator and recovery codes, another administrator can reset their two-factor from the user edit screen. Genuine application passwords are not challenged, since they are separate revocable credentials — use one for XML-RPC/apps; XML-RPC with the main account password is rejected for enrolled users. Passkeys (off by default; enable under Settings > Two-Factor & Sessions) are an alternative second factor after the password, never a password replacement: register from your profile with your current password on an HTTPS site (or localhost), then use the passkey button on the login form after entering your password. ES256/RS256 authenticators with none or packed self-attestation are supported; packed x5c and TPM attestation are rejected. Losing a passkey is not a lockout if you still have TOTP or a recovery code; another administrator can reset a user's second factors. Turning passkeys off stops challenges but keeps registered passkeys stored.

= Is database cleanup safe? What does it delete, and what will it never delete? =

Cleanup is manual only — nothing runs on a schedule. Back up your database first; deletions cannot be undone. Each button deletes at most 1,000 rows per click (100 for revisions, auto-drafts and comments, which are deleted through WordPress core so hooks and caches stay correct), reports how many remain, and is recorded in the activity log. It can delete: expired transients (timeout and value together), post revisions, auto-drafts older than 7 days, spam comments, trashed comments, orphaned post/comment/user meta rows (whose parent no longer exists), and oEmbed cache meta. It will never: change your table prefix (the check warns about the default wp_ prefix, but renaming a live prefix is risky and only a minor obstacle to attackers), delete users, delete options other than expired transients (bloated autoloaded options are reported by name and size so you can fix the plugin that owns them), delete trashed posts or orphaned term relationships (report only), truncate tables, or run table optimize/repair, which can lock tables on shared hosting. The newer checks are report-only too: duplicate user emails (count only, addresses never listed), administrators (count and usernames, already visible under Users), options containing serialized PHP objects (option names capped, values never shown, transients excluded — many plugins store objects legitimately, review names you do not recognise), unknown cron hooks (no core/plugin callback; usually leftovers from removed plugins, but check each name — nothing is unscheduled automatically), and known tables without a primary key (shown as could-not-determine on servers such as SQLite that do not report schema). The same screen exports/imports settings for recovery: the JSON export contains no secrets, and import validates strictly, shows a preview of exactly what will change, keeps your saved API key, and ignores scan state in the file.

= How does the weekly security report work? =

Once a week at 09:00 site time on the day you choose (Monday by default), AB Security Shield emails a plain-text summary of the last 7 days to the alert email address (the site admin email if that field is blank): failed logins, lockouts and blocked attempts, the last file-integrity result, vulnerability-check status, database-check warnings, how many administrators have two-factor authentication, and activity highlights. Action items are listed only when a real issue exists in the stored data; otherwise it says no action is needed. There is no security score. The report is built only from data already stored on your site: it triggers no scans and contacts no external service. Counts that cannot be known (for example when the activity log is switched off) are reported as unavailable, never as zero, and expired vulnerability details are reported as needing a re-check, never as safe. It is on by default; turn it off or change the day under Security Shield > Settings > Alerts / Feeds / Logs, or send one immediately with the dashboard button. Note: WordPress cron runs when the site receives visits, so on a low-traffic site the report can arrive later than 09:00.

= How does the WAF work: monitor mode vs block mode? =

The WAF inspects each request early — URI, GET/POST parameters, raw JSON/XML bodies (REST, Store API, XML-RPC) and (for scanner rules) the user agent — against conservative, well-known attack patterns in five categories you can toggle individually: SQL injection, cross-site scripting (XSS), code/command execution, file inclusion/path traversal, and known scanner user agents. In monitor mode (the default) matches are counted and recorded in the activity log with the rule ID and request path only (never parameter values), and every request is allowed. In block mode matches are rejected with a generic 403 that reveals no rule details. Run monitor mode first and review the WAF entries in the activity log; only switch to block when you are confident legitimate visitors are not matching. Pattern matching can have false positives, and no pattern list catches every possible payload.

= Is the WAF a server-level firewall? =

No, and any plugin claiming otherwise should be treated with suspicion. This WAF runs inside WordPress, after WordPress and PHP have loaded, so it cannot stop attacks that never reach WordPress (network-level floods, requests blocked or exploited at the web server, vulnerabilities in other server software). It inspects form parameters and bounded raw JSON/XML bodies, but scanning is capped for performance, so a payload buried in the middle of a very large value or body can evade it. For server-level protection use your host's or CDN's firewall (for example Cloudflare) in addition.

= Will the WAF break WooCommerce or Elementor? =

It is designed not to. Never inspected: administrators (unless you enable inspecting them), allowlisted IPs, and password/nonce fields. Logged-in users including subscribers are inspected on admin-ajax and REST; Elementor editor saves are exempt only on the real admin-ajax endpoint for users who can edit posts, and editor post content/title/excerpt fields get field-level relief so Gutenberg code blocks containing script-like text save normally. WooCommerce requests are inspected too, with field-level relief: in a genuine WooCommerce context (known wc-ajax action on the real endpoint, Store API route, actual cart/checkout page) address and order-note fields are checked with code-execution/file-inclusion rules only so apostrophes in names and addresses do not trip SQL-injection signatures, while every other field keeps all categories. A checkout field name alone, or a wc-ajax parameter appended to another endpoint, never exempts a request. The core search parameter is exempt from SQL-injection/file-inclusion rules only on front-end GET searches, so searching for SQL phrases is not blocked. Password, nonce and token fields are never scanned or logged, so strong passwords containing symbols are unaffected. Still, run monitor mode first on a live store and check the log before enabling block mode.

= Someone legitimate is being blocked by the WAF. How do I fix it? =

Add their IP address to the IP allowlist (allowlisted IPs are always exempt), switch the WAF back to monitor mode, turn off the rule category that matched (the activity log shows the rule ID), or — if you cannot sign in — define `ABSS_DISABLE_WAF` as `true` in `wp-config.php` to disable inspection entirely, sign in, fix the settings, then remove the constant. Note this constant is separate from `ABSS_DISABLE_LOGIN_PROTECTION`, which covers login protection and IP/country blocking.

= Does this replace Wordfence or a server firewall? =

No. It adds an in-plugin WAF with monitor/block modes alongside login protection, hardening, integrity checks and alerts, but it is not a server-level firewall, has no automatic malware removal, and has no built-in cloud threat-intelligence feed (optional signed feeds use only an endpoint you supply and configure). Its malware scan reports findings; quarantine is a manual per-finding action.

= What are the signed rule/threat feeds, and what do they send? =

They are off by default and there is no built-in feed URL or endpoint in the plugin. If you enable one, you supply an HTTPS URL and the HMAC secret shared with that endpoint; the plugin fetches signed JSON (redirects are not followed, private/local addresses are refused including after DNS resolution), verifies the HMAC-SHA256 signature, version and every item, and only then applies it - a failure keeps the previous data and is logged, and you can roll back one version. Fetching a feed sends only an HTTPS GET to your URL (your server will see the site IP and a plugin user-agent). Anonymised threat reporting is separate, also off by default and to your own endpoint only: it sends aggregate counts/categories, never IPs, usernames, URLs, file paths, findings or payloads. Feed secrets are masked in Settings and never exported/imported.

= What does the integrity watchdog do, and what are its limits? =

Off by default. When enabled, a WP-Cron job every 5 minutes stats a bounded set of critical files and alerts on changes since the last check. It is only as timely as WP-Cron: on low-traffic sites without a system cron it can run late, and a change made and reverted between checks can be missed. It reports changes; it does not block or repair anything.

= How does bot protection / CAPTCHA work, and what if a real visitor is blocked? =

Covered forms (login, registration, lost password, comments, classic WooCommerce checkout/my-account; each toggleable) carry a hidden honeypot field with a site-unique name, a signed timestamp and a proof-of-JavaScript field. A filled honeypot from an anonymous visitor is blocked in block mode. Too-fast/stale/missing timing, missing JavaScript and scanner/headless/empty user agents are risk signals that add up; at the risk threshold (default 3), after repeated login failures, or always if you opt in, a CAPTCHA must be solved. The default CAPTCHA is a built-in arithmetic question with no external service. You can instead use Cloudflare Turnstile, hCaptcha or Google reCAPTCHA v2/v3 with your own site/secret keys (Settings > Bot & CAPTCHA, with a test-keys button): the visitor browser then loads that provider's script and this server sends the response token and visitor IP to the provider to verify. If the provider cannot verify (outage, network, bad secret), submissions are allowed and logged by default (fail open) so a third-party outage cannot lock every customer out; fail-closed is available. If an external provider is selected but its keys are incomplete, the built-in question is used. Blocked visitors see a generic message asking them to reload and complete the security check; the reloaded form then shows the CAPTCHA. Administrators and allowlisted IPs are exempt, monitor mode (the fresh-install default; the dashboard prompts you to review counters and switch to block) logs without blocking, and ABSS_DISABLE_BOT_PROTECTION in wp-config.php is the emergency bypass. Not covered: WooCommerce block checkout / Store API, Elementor Pro form widgets and REST registration, because there is no form field to render and verify in those flows.

= How does central management work, and how do I pair a client site? =

Install the plugin on both sites. On your dashboard site open Security Shield > Central, set the role to Hub and save. On the client site set the role to Agent, save, and click Generate pairing code (shown once, expires in 15 minutes, single use). Back on the hub, enter the client site URL (public HTTPS; plain-permalink sites work too) and the code under Add a client site. The hub exchanges the code for a per-site shared secret, verifies with a signed status call, and lists the site with its health and counts. From there you can refresh, push settings (hub settings or a saved profile — secrets and central settings are never pushed), trigger scans, and receive transition alerts by email. To disconnect, remove the site on the hub AND revoke the hub on the client site (either alone leaves the other side holding a secret). Rotating a secret = generate a new code on the agent and re-add the site on the hub. For local staging only, the hub option "Allow private/local client sites" permits private addresses and plain HTTP; never enable it on a production hub. If a hub is compromised, revoke it on every agent site immediately.

= How does auto-update of vulnerable plugins work, and what are its limits? =

It is off by default. Enable the vulnerability check with your WPScan token, then switch on "Auto-update vulnerable plugins" under Security Shield > Settings > Scans & Auto-Update. A daily run (scheduled for your maintenance hour if you set one) and an evaluation after each vulnerability check look for components reported vulnerable with a fixing update offered by WordPress.org. Safety gates: package must be HTTPS from downloads.wordpress.org, the offered version must fix every known vulnerability (no-fix items are notify-only), minor/patch jumps only unless you allow major, your exclude list is honoured, themes only if you include them, the configured delay must have passed, at most 3 updates per run, one attempt per component+version per day, direct filesystem only (no FTP credentials), file-modification locks (DISALLOW_FILE_MODS / file_mod_allowed filter), maintenance mode and another updater's lock are respected, and AB Security Shield never updates itself this way. Before/after emails go to the alert recipient when notifications are on; every update, failure and skip is in the activity log and on the Vulnerabilities page, which also lists pending items with reasons, a check-now button and a confirmed per-component Update now. Limits: WordPress.org updates only (premium/custom packages are notify-only), no automatic rollback (keep backups), WP-Cron depends on site visits, and the vulnerability data is only as fresh as your last check (details expire after 24 hours, and expired data never triggers an update).

= How does backup / restore work, and what are its limits? =

Open Security Shield > Database & Recovery > Backup / restore to create a manual backup (full, database-only or files-only; optionally passphrase-encrypted), download/delete stored backups, import a backup archive for verification, or restore one. Settings > Scans & Auto-Update controls the backup schedule (off/daily/weekly), default type, retention (newest kept, default 5), per-file size cap, all-tables opt-in, the pre-auto-update safety backup and scheduled-result emails. Archives live in wp-content/abss-backups/ with deny-all protection; on nginx add a server deny rule for that path (shown on the Backup / restore tab). Restore requires typing RESTORE, verifies every hash and every SQL statement before changing anything, creates a pre-restore safety backup first (aborting if that fails), and enables maintenance mode while it runs. Database restore needs the same table prefix as the backup and only ever touches this site's prefixed tables (backups containing other tables, e.g. from the all-tables option, are refused — restore those with host tools); import refuses zip-bomb archives before extraction; file restore never deletes newer files and never touches wp-config.php/core (not included in backups). Limits: PHP time/memory/disk on large sites, no off-site storage built in (download copies yourself), scheduled backups are unencrypted, encrypted backups are unrecoverable without the passphrase, and a failed database restore can be partial (MySQL DDL commits immediately) — restore the safety backup to go back. Keep host-level backups too.

= How do I upgrade to 2.4.0, and how do I roll back? =

Back up files and database first, then update the plugin zip as usual. 2.4.0 is an admin redesign only: eight menus with in-page tabs and Settings split into eight tabs. No settings, handlers or defaults change and no migration runs; saving one settings tab preserves every other tab (including secrets and WAF exclusions), and old page bookmarks/settings-section links redirect to the new page/tab. To roll back, restore the 2.3.9 plugin folder/zip from your backup; settings are read unchanged by the older version.

= How does licensing work? What is locked without a key? =

Nothing security-related is locked. The WAF, login/bot protection, two-factor/passkeys, scans, quarantine, backup/restore, alerts and every other feature work fully on the Free tier. A Pro or Agency key only raises how many client sites a central-management hub may add (Free 3, Pro 25, Agency unlimited). Sites already paired above your limit keep working — the limit only affects adding new ones. Keys are verified offline on your site against the owner's public key (Settings > License); no server is contacted unless you enable the optional online check and enter your own license-server URL, and even then only the license ID, a hash of the key, the site URL and plugin version are sent, and the response must be signed by the license owner. An expired key has a 14-day grace period, then the hub returns to Free limits; paired sites and security features are never switched off. The full key is never stored, displayed, logged or exported (only a hash, the last four characters and an encrypted copy for re-verification). This plugin is GPLv2-or-later: the license is a support/scale agreement for the hub limit, not a restriction on the code. Get a license / contact: contact@absiddikshakib.com.

== Privacy ==

Login protection stores failed-login IP addresses and usernames; rows are pruned after 7 days. The activity log records security events (logins, lockouts, user/plugin/theme changes, updates, settings changes) with IP addresses and usernames, kept for a configurable retention period (default 30 days, deleted daily, with a hard row cap). Failed-login entries are sampled at most once per IP per 5 minutes so a flood cannot evict genuine evidence; counts of failed logins therefore undercount floods. Passwords, tokens, cookies and API keys are never logged, and settings changes are logged by key name only, never by value. The vulnerability check, when enabled by the site owner, sends plugin/theme slugs and the WordPress version to WPScan using the site owner's own API token; installed plugin/theme versions are compared on this site and are not sent. Country blocking, when enabled and no Cloudflare country header is present, sends the login visitor's IP address to ipapi.co; the detected country is cached on this site for 24 hours. Blocked login attempts are recorded in the activity log at most once per IP per hour. The WAF inspects request URIs, parameters, raw JSON/XML bodies and user agents on this site only and sends nothing anywhere; matches are recorded with the rule ID, request path and IP address (throttled to once per IP and rule per hour), never with parameter values, and daily monitored/blocked counters are kept for 30 days. Learning mode stores would-block rule/path/parameter contexts only. Trusted-device and known-login data are stored as hashes/combinations per user for alert suppression; session listing shows login time, IP and browser from WordPress session records to administrators only. Activity-log rows are hash-chained for tamper evidence. Passkey credentials store the credential ID, public key, sign count, transports and label per user (never a private key - that stays on the authenticator); login challenges are single-use and expire. Rate-limit/coverage buckets store hashed IP+endpoint+window keys, not raw IPs. Signed feeds are fetched only from an endpoint you configure; anonymised reporting, if you enable it to your own endpoint, sends aggregate counts/categories only. Backups store a full copy of the selected database tables and wp-content files on this server (protected storage, counts/age only in weekly report and central-management status; contents never leave the site unless an administrator downloads an archive). Bot protection stores daily blocked/monitored/CAPTCHA-failure/provider-error counters for 7 days and logs blocked submissions with the form name, signal keys and IP address — never CAPTCHA tokens, answers, secrets or user agents. Licensing stores a hash of the activated key, its last four characters and an encrypted copy for offline re-verification; the full key is never stored in plain text, logged or exported, and central-management status shares only the tier name. The optional online license check (off by default, your own server URL) sends the license ID, key hash, site URL and plugin version. With the built-in CAPTCHA nothing leaves the site; with an external provider, see External services.

== External services ==

Malware scans contact the WordPress.org plugin checksums service (https://downloads.wordpress.org/plugin-checksums/{plugin-slug}/{version}.json) when a scan runs manually or on schedule and plugin checksum verification is enabled. Only each installed plugin's slug (folder name) and version are sent. No site URL, user data or file contents are transmitted; signature scanning is entirely local. Responses (including not-found for premium/custom plugins) are cached for 12 hours. WordPress.org privacy policy: https://wordpress.org/about/privacy/

File integrity scans contact the WordPress.org core checksums API (https://api.wordpress.org/core/checksums/1.0/) when a scan runs manually or on schedule. Only the installed WordPress version and site locale are sent. No site URL, user data or file contents are transmitted. Responses are cached for 12 hours. WordPress.org privacy policy: https://wordpress.org/about/privacy/

The vulnerability check contacts the WPScan API (https://wpscan.com/api/v3/) when enabled with your own API token, manually or daily. Only component slugs (plugin/theme) and the WordPress version are sent, with your token in the Authorization header over HTTPS; installed versions are compared on this site. Responses are cached for 24 hours, and stored vulnerability details are deleted 24 hours after fetching. The free WPScan plan allows 25 requests per day for non-commercial use; business use needs a paid plan. WPScan terms of service: https://wpscan.com/terms/ Privacy policy (Automattic, which operates WPScan): https://automattic.com/privacy/

Cloudflare trusted-proxy mode (only when selected) fetches https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6 once a week (and on manual refresh) to validate Cloudflare edge addresses. No site or visitor data is sent; every returned range is validated before use, and on failure the previous/bundled ranges stay in force. In off/custom mode nothing is fetched.

Country blocking contacts the ipapi.co API (https://ipapi.co/) only when country blocking is enabled, the submitted password has verified, and no Cloudflare CF-IPCountry header is present. Only the visitor's IP address is sent, in the request URL over HTTPS, to https://ipapi.co/{ip}/country/ ; the plain-text two-letter country code returned is cached on this site for 24 hours. Private/reserved IP addresses are never sent. If the lookup fails, the login is allowed. ipapi.co privacy policy: https://ipapi.co/privacy/ Terms of service: https://ipapi.co/terms/

Signed rule/threat feeds and anonymised threat reporting contact only an HTTPS endpoint the site owner configures (there is no built-in endpoint), only when that feed/report is enabled with a URL and secret, manually or on its optional daily cron. Feed fetches are plain HTTPS GETs of signed JSON; reporting sends aggregate counts/categories only, signed with the owner-configured secret. Nothing is sent while these are off or unconfigured, which is the default.

Auto-update of vulnerable components (only when the owner enables it) downloads update packages from downloads.wordpress.org through the WordPress upgrader, and refreshes the WordPress.org plugin/theme update checks (installed slugs/versions, as WordPress core itself does). No other service is contacted.

Central management contacts only client sites the hub administrator paired (their URLs are entered by the administrator; remote sites must be public HTTPS unless the staging-only private-sites toggle is on). Requests are HMAC-signed; status/alert responses contain counts and version numbers only. Agent sites make no outbound central-management requests. Nothing is sent while the role is standalone, which is the default.

Bot protection CAPTCHA providers (only when the owner selects Turnstile, hCaptcha or reCAPTCHA and saves keys; the built-in question contacts nothing): the visitor browser loads the provider script (Cloudflare challenges.cloudflare.com, hCaptcha js.hcaptcha.com, or Google www.google.com/recaptcha) on covered forms when a CAPTCHA is shown, and this server sends the response token, the owner-configured secret key and the visitor IP address to the provider's siteverify endpoint (https://challenges.cloudflare.com/turnstile/v0/siteverify, https://api.hcaptcha.com/siteverify or https://www.google.com/recaptcha/api/siteverify) to verify it. The test-keys button sends a dummy token the same way. Provider privacy/terms: Cloudflare https://www.cloudflare.com/privacypolicy/ , hCaptcha https://www.hcaptcha.com/privacy , Google https://policies.google.com/privacy .

Optional online license check (off by default; only if the owner enables it and enters a license-server URL under Settings > License): when the owner presses "Check online now" or activates a key, this site sends the license ID, a SHA-256 hash of the key, the site URL and the plugin version to that owner-configured HTTPS URL. There is no built-in license server, offline verification always applies, and unsigned or unreachable responses are ignored. License sales/support contact: contact@absiddikshakib.com.

== Upgrade Notice ==

= 2.4.4 =
Back/Undo everywhere: wizard steps and settings saves can be undone to the exact previous values; pending 2FA setup can be cancelled; admins who enabled the 2FA requirement before enrolling can turn it back off from their profile (password + confirmation). Settings preserved.

= 2.4.3 =
QA fixes: no more malware false positives on SQLite installs; narrow WAF exclusions work for GET; WP-CLI/loopback no longer rate-limited; faster vulnerability checks; consistent finding counts. Settings preserved.

= 2.4.2 =
Security/UX fixes: profile 2FA forms no longer nest inside the core profile form; settings tab saves can no longer be truncated into disabling protections; cross-user 2FA resets need password step-up + confirmation; backup restore refuses sibling-install tables. Update recommended.

= 2.4.1 =
New offline-signed license tiers (Free/Pro/Agency). Every security feature stays free; a key only raises the central hub site limit (Free 3, Pro 25, Agency unlimited), existing paired sites are grandfathered, and expiry has a 14-day grace period. Settings and functionality preserved.

= 2.4.0 =
Admin redesign: eight menus with tabs and Settings split into eight tabs (saving one preserves the others; secrets masked). Presentation only — settings, handlers and defaults unchanged; old bookmarks redirect.

= 2.3.9 =
Guided setup wizard with site-type presets, skip-any-step flow and a dashboard suggested-next-steps checklist. Existing installs get a dismissible banner once; settings preserved.

= 2.3.8 =
Security hardening — update promptly. Backup import guards, race-safe central pairing/revoke, wider SSRF blocking, multisite uninstall cleanup; bot protection defaults to monitor on fresh installs (saved mode kept). Settings preserved.

= 2.3.7 =
Security fixes — update promptly. Closes a forged ?rest_route= WAF bypass, adds password step-up to TOTP enrolment/recovery regeneration, fixes the weekly report never sending, and dedupes central scan triggers. Settings preserved.

= 2.3.6 =
Bug fixes: passkey sign-in no longer auto-submits past a Turnstile/hCaptcha/reCAPTCHA challenge; passkey-only login shows a recovery-code field (authenticator codes no longer accepted while TOTP is off); auto-update failures report the specific WordPress error code. Settings preserved.

= 2.3.5 =
Bug fixes: auto-update maintenance-hour changes now reschedule the daily cron; auto-updates preserve network activation on multisite; REST/XML-RPC comments are no longer bot-scored. Settings preserved.

= 2.3.4 =
Adds backup/restore: manual/scheduled (off by default)/passphrase-encrypted backups with hash-verified, safety-backed restore, plus a pre-auto-update backup by default. Settings preserved; see Security Shield > Backup and Settings > Backup.

= 2.3.3 =
Adds opt-in auto-update of vulnerable plugins (off by default; WordPress.org fixing packages only, no automatic rollback — keep backups). Settings preserved; see Settings > Scans and Security Shield > Vulnerabilities.

= 2.3.2 =
Adds central management: hub dashboard for paired client sites (standalone by default, no behaviour change until you choose a role). Settings preserved; see Security Shield > Central.

= 2.3.1 =
Adds bot protection / CAPTCHA for login, registration, lost-password, comment and classic WooCommerce checkout forms (risk-based; built-in question by default, optional Turnstile/hCaptcha/reCAPTCHA). Settings preserved; review Settings > Bot protection / CAPTCHA.

= 2.3.0 =
Atomic rate limits, signed rule/threat feeds (off, no built-in endpoint), watchdog, TOTP replay table, passkeys as 2FA after password. Back up first; new tables are created automatically, settings preserved.

== Changelog ==

= 2.4.4 =
* Fixed: no way back after selecting two-factor/passkeys. Every setup-wizard step now snapshots the exact pre-step settings: after applying you get Undo (restores those values) and Back/Change on the next step, on the step itself and in the finish summary; skipped steps can be revisited. Snapshots are signed, expire after 7 days and never contain secret keys.
* Added: settings saves (and reset-to-defaults) record a signed, one-hour undo snapshot; the settings screen offers "Undo last change" restoring the exact previous values (secrets excluded and never resurrected).
* Fixed: pending authenticator setup can be cancelled (setup key deleted); an administrator redirected to enrol can turn the administrator requirement back off from the profile screen with current password + confirmation instead of being trapped outside Settings. Disable/remove actions ask for confirmation.

= 2.4.3 =
* Fixed: malware scan no longer flags SQLite-integration files (database directory, upgrade/index.php) or Akismet/SQLite-driver code on clean installs; finding counts include checksum-modified files in every view, so hub health clears on a clean scan.
* Fixed: narrow WAF exclusions (path + parameter + rule) now apply to GET requests as they do to POST, with exact matching — neighbouring parameters/rules still block. WP-CLI is exempt from rate limits and loopback HTTP is exempt from the general limit (login/XML-RPC/REST limits still apply), so local recovery cannot 429.
* Fixed: setup wizard page title/deprecation; vulnerability checks use a shorter timeout and overall budget, deferring the rest honestly instead of running for minutes; plugin activation/deactivation are activity-logged.

= 2.4.2 =
* Fixed: two-factor/passkey controls on the profile screen no longer nest inside the core profile form (buttons could submit the wrong form); the section renders after Update Profile.
* Fixed: settings saves are merged server-side per tab, so a truncated submission (max_input_vars) can no longer silently switch protections off or wipe lists — it is refused with a warning. XML-RPC mode can return to Default again. Wizard keeps saved CAPTCHA keys when an invalid key is entered.
* Security: resetting another user's 2FA/passkeys now requires your password step-up plus explicit confirmation and is audit-logged; an admin who must enrol cannot strip other users' factors. Backup restore only accepts this site's own tables (sibling/subsites refused) with an engine allowlist.
* Performance: WAF coverage counters aggregate and flush periodically instead of a database write on every frontend request (counts labelled approximate).
* Docs/CI: readme back within directory limits; GitHub Actions CI (PHP 8.1-8.4, tests, PHPCS) added to the repository (not in the installable zip).

Recent releases only; full history: https://github.com/ABSiddikShakib/ab-security-shield

= 2.4.1 =
* License keys (Settings > License): offline Ed25519-signed Free/Pro/Agency keys, dashboard card, expiry/grace notices. All security features free at every tier; only the central-hub site limit changes (3/25/unlimited), paired sites keep working. Optional online check off by default. Full key never stored/shown/logged/exported. Contact: contact@absiddikshakib.com.

= 2.4.0 =
* Redesigned admin: eight menus with in-page tabs, honest dashboard, Settings in tabs with sticky save bar, masked secrets. Works without JavaScript; old bookmarks redirect.

= 2.3.9 =
* Guided nine-step setup wizard (skippable, resumable) and dashboard suggested-next-steps checklist.

= 2.3.8 =
* Backup-import zip-bomb/prefix guards, atomic central pairing/revoke, wider SSRF ranges, multisite uninstall cleanup, bot protection monitor-by-default on fresh installs.

= 2.3.7 =
* Fixed forged `?rest_route=` WAF bypass; TOTP enrolment password step-up; weekly report scheduling; central scan dedupe.

= 2.3.6 =
* Passkey auto-submit stands down for external CAPTCHAs; recovery-code field in passkey-only mode; specific auto-update error codes.

= 2.3.5 =
* Maintenance-hour cron reschedule; network activation preserved on auto-update; REST/XML-RPC comments not bot-scored.

= 2.3.4 =
* Backup/restore with protected storage, manifest hashes, optional encryption, verified restore and pre-auto-update backup.

= 2.3.3 =
* Optional vulnerable-plugin auto-update (off by default, WordPress.org fixing packages only, no automatic rollback).

= 2.3.2 =
* Central management hub/agent (standalone by default, pairing codes, HMAC-signed counts-only status).

= 2.3.1 =
* Bot protection/CAPTCHA: honeypot, signed timing, proof-of-JS, heuristics, built-in/Turnstile/hCaptcha/reCAPTCHA.

= 2.3.0 =
* Atomic rate limits, signed feeds (off), integrity watchdog, TOTP replay protection, passkeys.
