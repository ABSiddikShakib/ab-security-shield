=== AB Security Shield ===
Contributors: absiddikshakib
Tags: security, login protection, hardening, file integrity, activity log
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 0.11.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Lightweight WordPress security: login protection, safe hardening, file integrity checks, vulnerability alerts and an activity log.

== Description ==

AB Security Shield is a lightweight security plugin for small business and WooCommerce sites:

* Login protection with lockouts and an IP allowlist.
* Safe, reversible hardening toggles.
* WordPress core file integrity checks against official checksums.
* Known-vulnerability alerts for plugins and themes (optional, uses your own API key).
* Activity log and throttled email alerts for serious events.
* Optional authenticator-app two-factor authentication (TOTP) with recovery codes.

**Current status: 0.11.1 is a pre-release build.** All MVP modules are active. It has been tested on a local WordPress 7.2 install (activation, login lockout, hardening headers/enumeration blocks, activity log, file-integrity scan including modified-file detection, and every admin screen) and checked with the official Plugin Check tool. It has also been tested locally with WooCommerce and Elementor active. It has not yet been tested on shared hosting or behind a CDN — test on staging before relying on it for a live site.

Single-site installs only. Multisite is not supported in v1.

== Installation ==

1. Upload the `ab-security-shield` folder to `/wp-content/plugins/`, or install the zip from Plugins > Add New > Upload Plugin.
2. Activate the plugin.
3. Open Security Shield in wp-admin, review the dashboard, and send a test alert email. Test on staging before using on a live site.

== Screenshots ==

1. Dashboard: honest module checklist with real configured state — no invented security score.
2. Settings: login protection, hardening, scans, alerts, two-factor and activity log sections with risky-toggle warnings.
3. Activity log: security events with user, IP and description; secrets are never logged.
4. File integrity: core files checked against official WordPress.org checksums, report only.
5. Two-factor enrolment on the profile screen with a locally generated QR code and manual setup key.

== Frequently Asked Questions ==

= I am locked out. How do I get back in? =

Lockouts apply to one IP address plus one username and expire automatically. If you can sign in from another IP or another admin account, unlock the pair under Security Shield > Lockouts. Otherwise define `ABSS_DISABLE_LOGIN_PROTECTION` as `true` in `wp-config.php` to bypass login protection, sign in, then remove the constant. Renaming the plugin folder via FTP or your hosting file manager also deactivates the plugin.

= What does hardening change, and can I undo it? =

Safe options (on by default): hides the WordPress version, blocks numeric author enumeration and REST user listing for logged-out visitors, requires strong administrator passwords (12+ characters with lowercase, uppercase, number and symbol; existing passwords are not forced to change), and sends security headers. Risky options (off by default): disabling XML-RPC (breaks Jetpack and mobile apps), disabling the file editor, disabling application passwords, and a report-only Content Security Policy header (blocks nothing, no report endpoint in v1; violations show in the browser console only). Every toggle reverses on the next request after you switch it off. If `DISALLOW_FILE_EDIT` is already defined as `false` in wp-config.php, that constant wins over the file-editor toggle.

= My site is behind Cloudflare or another proxy/CDN. Will lockouts work correctly? =

Login protection and the activity log use the direct connection IP (REMOTE_ADDR) and deliberately ignore forwarded headers, which attackers can spoof. Behind a proxy that does not pass the real visitor IP through as REMOTE_ADDR, many visitors may share one proxy IP, so a lockout can affect more people than intended and logs show the proxy address. Trusted-proxy support is not in v1. If your host/CDN is configured so PHP sees the real visitor IP, everything works as described.

= What do I need for the vulnerability check? =

Your own WPScan API token from wpscan.com, entered under Security Shield > Settings > Scans. The check is off by default and makes no requests without a token. The free WPScan plan allows 25 requests per day for non-commercial use (one per plugin, theme and WordPress core), so this plugin caps each run at 20 lookups, rotates through components least-recently-checked first, and caches responses for 24 hours. Components not yet checked are shown as not checked — never as safe. Business or client sites need a paid WPScan plan; check WPScan's terms.

= How reliable is the file integrity check? =

It compares core files against the official MD5 checksums WordPress.org publishes for your exact version and locale. That reliably detects changed, missing and unexpected PHP files. MD5 is not cryptographic proof against a targeted attacker who can also replace the reference, and hosts sometimes patch core files legitimately — treat findings as "investigate this", not automatic proof of a hack. The plugin reports only; it never repairs or deletes files.

= How does two-factor authentication work, and what if I lose my phone? =

Enable it under Security Shield > Settings > Two-factor authentication, then each user enrols from their profile screen by scanning the QR code (generated locally; the secret is never sent to an external service) or adding the setup key to an authenticator app and confirming a code. At enrolment the user receives recovery codes (shown once, stored hashed, each works once) — save them somewhere safe. Sign-in then needs password plus the 6-digit code, entered on the login form. If a user loses both authenticator and recovery codes, another administrator can reset their two-factor from the user edit screen. Application passwords are not challenged, since they are separate revocable credentials.

= Does this replace Wordfence or a firewall? =

No. Version 1 focuses on login protection, hardening, integrity checks and alerts. It is not a full web application firewall and does not remove malware.

== Privacy ==

Login protection stores failed-login IP addresses and usernames; rows are pruned after 7 days. The activity log records security events (logins, lockouts, user/plugin/theme changes, updates, settings changes) with IP addresses and usernames, kept for a configurable retention period (default 30 days, deleted daily, with a hard row cap). Passwords, tokens, cookies and API keys are never logged, and settings changes are logged by key name only, never by value. The vulnerability check, when enabled by the site owner, sends plugin/theme slugs and the WordPress version to WPScan using the site owner's own API token; installed plugin/theme versions are compared on this site and are not sent.

== External services ==

File integrity scans contact the WordPress.org core checksums API (https://api.wordpress.org/core/checksums/1.0/) when a scan runs manually or on schedule. Only the installed WordPress version and site locale are sent. No site URL, user data or file contents are transmitted. Responses are cached for 12 hours. WordPress.org privacy policy: https://wordpress.org/about/privacy/

The vulnerability check contacts the WPScan API (https://wpscan.com/api/v3/) when enabled with your own API token, manually or daily. Only component slugs (plugin/theme) and the WordPress version are sent, with your token in the Authorization header over HTTPS; installed versions are compared on this site. Responses are cached for 24 hours. The free WPScan plan allows 25 requests per day for non-commercial use; business use needs a paid plan. See wpscan.com for their privacy policy and API terms.

== Upgrade Notice ==

= 0.11.1 =
Security fix: numeric author enumeration (?author=1) is now blocked before WordPress's canonical redirect, so it no longer leaks the username under pretty permalinks. Update recommended.

= 0.11.0 =
Two-factor enrolment now shows a scannable QR code generated locally on your site (the secret is never sent to an external QR service).

= 0.10.0 =
Adds optional TOTP two-factor authentication (off by default). Test enrolment and recovery codes on staging before requiring it for administrators.

= 0.9.0 =
Pre-release QA build. Tested on local WordPress 7.2 and with Plugin Check. Test on staging before live use, especially with WooCommerce/Elementor or behind a CDN.

== Changelog ==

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
