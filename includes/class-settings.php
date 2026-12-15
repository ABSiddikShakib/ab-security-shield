<?php
/**
 * Plugin settings: defaults, retrieval and sanitisation.
 *
 * All settings live in one option (autoload disabled). Every value
 * written through this class is sanitised and range-checked here, so
 * no caller can store an invalid setting.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Settings storage and validation.
 */
class Settings {

	/**
	 * Option name for all plugin settings.
	 */
	const OPTION_NAME = 'abss_settings';

	/**
	 * Option name storing the installed plugin version.
	 */
	const VERSION_OPTION = 'abss_version';

	/**
	 * Per-request cache of the merged/sanitised settings.
	 *
	 * @var array<string,mixed>|null
	 */
	private static $cache = null;

	/**
	 * Exact stored option value the cache was built from.
	 * Compared with === on every read (see all()).
	 *
	 * @var mixed
	 */
	private static $cache_stored = null;

	/**
	 * Whether the per-request cache is populated. Separate
	 * from $cache_stored, which may legitimately be null-ish
	 * stored data.
	 *
	 * @var bool
	 */
	private static $cache_valid = false;

	/**
	 * Safe default settings.
	 *
	 * Risky hardening that can break real sites (XML-RPC, file editor,
	 * application passwords, CSP) defaults to OFF. The vulnerability
	 * check defaults to OFF because it needs the site owner's own API key.
	 *
	 * @return array<string,mixed>
	 */
	public static function defaults() {
		return array(
			// Login protection (Phase 2).
			'login_protection_enabled'            => true,
			'login_max_attempts'                  => 5,
			'login_lockout_minutes'               => 15,
			'login_allowlist'                     => array(),
			// Per-IP failure limit across ALL usernames
			// (distributed / username-rotation brute force):
			// this many failures from one IP within a fixed
			// one-hour window locks the IP for the lockout
			// duration. 0 disables the per-IP limit.
			'login_ip_max_failures'               => 20,
			// Progressive delay + arithmetic CAPTCHA after
			// repeated failures, suspicious-login alerts.
			'login_progressive_delay'             => true,
			'login_captcha_after'                 => 3,
			'login_suspicious_alerts'             => true,

			// Bot protection / CAPTCHA (2.3.1). Layered and
			// risk-based: honeypot + signed timing + proof-of-JS
			// + user-agent heuristics score a submission; a
			// CAPTCHA is required at the risk threshold, after
			// repeated login failures, or always when opted in.
			// The built-in arithmetic question is the default
			// provider (no external service). External providers
			// are contacted only when selected AND configured;
			// the secret key is masked in the UI and never
			// exported/imported. Provider outages fail open by
			// default (allow + log) so a third-party outage
			// cannot lock every customer out. Monitor mode is
			// the fresh-install default (2.3.8, like the WAF):
			// submissions are logged/counted but never blocked
			// until the owner reviews false positives and
			// switches to block. Existing installs keep their
			// saved mode (see ensure_defaults()).
			'bot_protection_enabled'              => true,
			'bot_mode'                            => 'monitor',
			'bot_honeypot_enabled'                => true,
			'bot_timing_enabled'                  => true,
			'bot_timing_min_seconds'              => 2,
			'bot_js_challenge_enabled'            => true,
			'bot_ua_heuristics_enabled'           => true,
			'bot_block_scanner_ua'                => false,
			'bot_risk_threshold'                  => 3,
			'bot_captcha_provider'                => 'builtin',
			'bot_captcha_site_key'                => '',
			'bot_captcha_secret_key'              => '',
			'bot_recaptcha_v3_threshold'          => 50,
			'bot_captcha_fail_open'               => true,
			'bot_captcha_always'                  => false,
			'bot_protect_login'                   => true,
			'bot_protect_registration'            => true,
			'bot_protect_lost_password'           => true,
			'bot_protect_comments'                => true,
			'bot_protect_checkout'                => true,
			'bot_protect_woo_account'             => true,

			// Trusted proxy / real visitor IP. Off by default:
			// only REMOTE_ADDR is trusted and forwarded headers
			// are ignored. 'cloudflare' trusts CF-Connecting-IP
			// only when REMOTE_ADDR is in Cloudflare's published
			// ranges; 'custom' trusts X-Forwarded-For only via
			// the admin-listed proxy CIDRs below. Enabling a
			// mode that does not match the real setup lets
			// visitors spoof their IP (see settings warning).
			'trusted_proxy_mode'                  => 'off',
			'trusted_proxy_cidrs'                 => array(),

			// Hardening (Phase 3).
			'hardening_hide_wp_version'           => true,
			'hardening_block_author_enumeration'  => true,
			'hardening_restrict_rest_users'       => true,
			'hardening_strong_admin_passwords'    => true,
			'hardening_security_headers'          => true,
			'hardening_frame_options'             => 'sameorigin',
			// Permissions-Policy: the conservative preset only
			// disables device APIs a shop/blog does not use
			// (camera, microphone, USB, motion sensors,
			// Topics). It deliberately does NOT disable
			// payment (express checkout), geolocation (store
			// locators), fullscreen or autoplay (video /
			// Elementor), so it cannot break WooCommerce or
			// Elementor. 'custom' uses the value below after
			// strict validation; 'off' sends no header.
			'hardening_permissions_policy'        => 'conservative',
			'hardening_permissions_policy_custom' => '',
			// Cross-Origin-Opener-Policy defaults OFF:
			// same-origin isolation breaks payment and OAuth
			// popups (PayPal, Stripe, social login) that need
			// window.opener communication. Owners who have
			// tested their popups can opt in, starting with
			// same-origin-allow-popups.
			'hardening_coop'                      => 'off',
			'hardening_disable_xmlrpc'            => false,
			'hardening_disable_file_editor'       => false,
			'hardening_disable_app_passwords'     => false,
			// CSP mode: off (default) / report-only (blocks
			// nothing) / enforce (front end only unless the
			// admin toggle below is also on). Enforce is
			// never a default. The policy is admin-editable
			// and validated (no CRLF/header injection,
			// length-capped); blank/invalid resets to the
			// starter policy. The legacy boolean below is
			// kept in sync for older stored settings.
			'hardening_csp_mode'                  => 'off',
			'hardening_csp_policy'                => Hardening::STARTER_CSP_POLICY,
			'hardening_csp_enforce_admin'         => false,
			'hardening_csp_report_only'           => false,
			// XML-RPC mode; legacy boolean kept in sync.
			'xmlrpc_mode'                         => 'default',
			'hardening_block_sensitive_files'     => true,
			// HSTS off by default (hard to undo).
			'hsts_enabled'                        => false,
			'hsts_max_age'                        => 31536000,
			'hsts_include_subdomains'             => false,
			'hsts_preload'                        => false,

			// File integrity (Phase 5).
			'file_integrity_enabled'              => true,
			'file_integrity_schedule'             => 'daily',
			'integrity_custom_paths'              => array(),

			// Vulnerability check (Phase 6). API key is supplied by the
			// site owner, stored in the WordPress database, never in code.
			'vulnerability_check_enabled'         => false,
			'vulnerability_api_key'               => '',

			// Vulnerable-component auto-update (2.3.3).
			// OFF by default: enabling it lets the plugin
			// install WordPress.org updates for components
			// the vulnerability check reports as vulnerable.
			// Only packages from downloads.wordpress.org
			// that fix every known vulnerability, minor/
			// patch jumps (unless allowed below), at most
			// three per run, never AB Security Shield
			// itself, and only with direct filesystem
			// access. WordPress has no automatic rollback
			// for these updates — keep backups. The enable
			// toggle is non-transferable: a central hub
			// cannot switch it on for a client site.
			'vuln_auto_update_enabled'            => false,
			// Hours a vulnerability must be known to this
			// site before auto-updating (0 = as soon as a
			// fixing update is offered). A delay trades
			// exposure time for protection against a bad
			// first release.
			'vuln_auto_update_delay_hours'        => 0,
			'vuln_auto_update_exclude'            => array(),
			'vuln_auto_update_allow_major'        => false,
			'vuln_auto_update_include_themes'     => false,
			'vuln_auto_update_notify'             => true,
			// Maintenance hour in site time (0-23), or -1
			// for any time. The daily run is scheduled for
			// this hour when set.
			'vuln_auto_update_maintenance_hour'   => -1,

			// Backup / restore (2.3.4). Scheduled backups
			// are off by default; manual backups are always
			// available under Security Shield > Backup.
			// Archives (database + wp-content) live in
			// protected wp-content/abss-backups/ storage.
			// Schedule, retention and the pre-update safety
			// toggle are non-transferable: a central hub
			// cannot change them on a client site.
			'backup_schedule'                     => 'off',
			'backup_default_type'                 => 'full',
			'backup_retention'                    => 5,
			'backup_max_file_mb'                  => 100,
			'backup_include_all_tables'           => false,
			// Before a vulnerable-plugin auto-update, take
			// a database + component-files backup first.
			// On by default; if that backup fails the
			// update is skipped (and reported) rather than
			// running without a way back.
			'backup_before_auto_update'           => true,
			'backup_notify'                       => true,

			// Activity log (Phase 4).
			'activity_log_enabled'                => true,
			'activity_log_retention_days'         => 30,
			// Suspicious-activity correlation rules over
			// recent log events. On by default: it only
			// adds a log entry plus a throttled alert, it
			// never blocks anything.
			'activity_correlation_enabled'        => true,
			'activity_log_max_rows'               => 10000,
			// Daily scheduled hash-chain verification with
			// a tamper alert on break (transition only, so
			// a known break does not alert every day).
			'activity_log_chain_verify_enabled'   => true,

			// Email alerts (Phase 7).
			'alerts_enabled'                      => true,
			'alerts_email'                        => '',
			'alerts_throttle_minutes'             => 60,

			// Weekly report (Phase 13). On by default like
			// alerts; sent to the alerts recipient above.
			'weekly_report_enabled'               => true,
			'weekly_report_day'                   => 'mon',

			// Login IP & country blocking (Phase 10). Country
			// blocking is off by default: it can lock out real
			// admins travelling or behind a VPN, and (without a
			// Cloudflare country header) sends the login IP to
			// ipapi.co. The blocklist is empty by default.
			'ip_blocklist'                        => array(),
			'country_block_enabled'               => false,
			'blocked_countries'                   => array(),

			// Two-factor authentication (Phase 9). Off by default:
			// enabling adds a code field to the login form.
			'two_factor_enabled'                  => false,
			'two_factor_require_admins'           => false,
			// Passkeys (WebAuthn) as a second factor after the
			// password. Off by default; needs HTTPS (or
			// localhost). Turning it off stops passkey
			// challenges but does not delete credentials.
			'passkeys_enabled'                    => false,

			// Web application firewall (Phase 16). On by default
			// in MONITOR mode: matches are counted and logged,
			// nothing is blocked until the owner switches to
			// block mode after reviewing monitor results.
			'waf_enabled'                         => true,
			'waf_mode'                            => 'monitor',
			'waf_rule_sqli'                       => true,
			'waf_rule_xss'                        => true,
			'waf_rule_rce'                        => true,
			'waf_rule_lfi'                        => true,
			'waf_rule_scanner'                    => true,
			// Administrators are exempt from WAF inspection by
			// default (editor/admin workflows legitimately post
			// code-like content). Turning this on inspects
			// administrators too; expect false positives.
			'waf_inspect_admins'                  => false,
			// Sensitive admin endpoints (options, plugin/
			// theme editors, updates, user management,
			// import/export, sensitive admin-ajax actions
			// and REST settings/users/plugins routes):
			// 'exempt' keeps the historical administrator
			// exemption there too; 'monitor' inspects
			// administrators on those endpoints but never
			// blocks them for it; 'inspect' applies the
			// normal WAF mode. waf_inspect_admins still
			// inspects administrators everywhere.
			'waf_admin_sensitive_policy'          => 'exempt',
			'waf_max_body_kb'                     => 64,
			// Oversized-body action: 'block_sensitive'
			// (default, historical behaviour) blocks an
			// oversized body in block mode only on
			// sensitive endpoints (login, XML-RPC, REST
			// auth, sensitive admin); 'monitor' never
			// blocks for size alone; 'block_all' blocks
			// any oversized body in block mode, including
			// large legitimate editor/import payloads.
			'waf_oversized_action'                => 'block_sensitive',
			// Duplicate-parameter (parameter pollution)
			// detection. Array parameters are exempt;
			// see Waf::param_pollution_hit().
			'waf_param_pollution_enabled'         => true,
			// Dangerous SVG uploads: 'block' rejects them
			// in block mode (logs in monitor mode);
			// 'sanitize' rewrites the uploaded file with
			// script/event/external-reference constructs
			// removed and rejects it if it cannot be
			// verified clean afterwards.
			'waf_svg_action'                      => 'block',
			// Daily inspected/partial/skipped/oversized
			// coverage counters (one atomic database
			// increment per inspected request).
			'waf_coverage_stats_enabled'          => true,
			'waf_custom_rules'                    => array(),
			'waf_exclusions'                      => array(),
			'waf_rate_limit_enabled'              => true,
			'waf_rate_limit_per_minute'           => 0,
			// Signed rule-update feed. Off by default and
			// there is NO built-in feed URL: the owner
			// supplies an HTTPS feed and the HMAC secret
			// shared with that feed. The secret is masked
			// in the UI and never exported/imported.
			'waf_rule_feed_enabled'               => false,
			'waf_rule_feed_url'                   => '',
			'waf_rule_feed_secret'                => '',
			'waf_rule_feed_cron_enabled'          => false,

			// Malware scan (Phase 19). Report-only; weekly by
			// default. Plugin checksums contact WordPress.org
			// with slug+version only; signatures are local.
			'malware_scan_schedule'               => 'weekly',
			'malware_checksums_enabled'           => true,
			'malware_signatures_enabled'          => true,
			'malware_max_file_mb'                 => 1,
			'malware_db_scan_enabled'             => true,
			'malware_cron_check_enabled'          => true,
			// Near-real-time integrity watchdog: off by
			// default (a 5-minute cron that stats critical
			// files; see IntegrityWatchdog).
			'integrity_watchdog_enabled'          => false,
			// Signed threat-intel feeds + privacy reporting.
			// All off by default with NO built-in endpoint:
			// the owner supplies an HTTPS URL and the HMAC
			// secret shared with that endpoint. Secrets are
			// masked in the UI and never exported/imported.
			'threat_signature_feed_enabled'       => false,
			'threat_signature_feed_url'           => '',
			'threat_signature_feed_secret'        => '',
			'threat_signature_feed_cron_enabled'  => false,
			'threat_hash_feed_enabled'            => false,
			'threat_hash_feed_url'                => '',
			'threat_hash_feed_secret'             => '',
			'threat_hash_feed_cron_enabled'       => false,
			'threat_ip_feed_enabled'              => false,
			'threat_ip_feed_url'                  => '',
			'threat_ip_feed_secret'               => '',
			'threat_ip_feed_cron_enabled'         => false,
			'threat_report_enabled'               => false,
			'threat_report_url'                   => '',
			'threat_report_secret'                => '',

			// Central management (2.3.2). Standalone is the
			// historical behaviour and the default: no agent
			// endpoints answer and no hub cron runs. 'agent'
			// exposes HMAC-signed status/settings/scan
			// endpoints to ONE paired hub; 'hub' keeps a
			// registry of paired client sites and can read
			// their status, push export-safe settings and
			// trigger scans. These keys are never exported,
			// imported or pushed (see SettingsTransfer::
			// NON_TRANSFERABLE_KEYS) so a hub can never change
			// a client site's role or weaken its SSRF policy.
			'central_role'                        => 'standalone',
			// Hub only: allow pairing/refreshing sites on
			// private/loopback addresses over plain HTTP
			// (local staging). Off by default: remote sites
			// must be public HTTPS, which is also the SSRF
			// boundary for hub outbound requests.
			'central_allow_private_sites'         => false,
			// Hub only: email the alerts recipient when a
			// site turns critical/offline or reports new
			// critical findings (transition-only, deduped).
			'central_alerts_enabled'              => true,

			// License (2.4.1). Keys verify offline against
			// the owner's embedded public key; no server is
			// contacted unless the owner enables the
			// optional online check and supplies their own
			// license-server URL. The activated key itself
			// is never a setting (see License::OPTION_NAME).
			// These keys are non-transferable so a hub push
			// or import can never point a client site at a
			// different license server.
			'license_online_enabled'              => false,
			'license_online_url'                  => '',
		);
	}

	/**
	 * All settings, stored values merged over defaults and sanitised.
	 *
	 * @return array<string,mixed>
	 */
	public static function all() {
		$stored = get_option( self::OPTION_NAME, array() );

		// Per-request cache of the merged/sanitised settings:
		// Settings::get() is called many times per request and
		// re-sanitising every key (incl. regex validation of
		// custom rules) each time is wasted CPU. The previous
		// cache key md5()ed the JSON of the whole stored array
		// on every call, which cost about as much as the work
		// it saved. Instead the exact stored value is kept
		// and compared with === : an identity comparison of
		// the ~135-key array is far cheaper than encoding and
		// hashing it, and it preserves the old behaviour
		// exactly — any write to the option within the
		// request (Settings::update(), a direct update_option()
		// by another module, switch_to_blog() to a site with
		// different settings, deletion) makes the stored value
		// differ, so stale settings can never be served. A
		// write of an identical value needs no recompute
		// because the merged result would be identical too.
		if ( self::$cache_valid && $stored === self::$cache_stored ) {
			return self::$cache;
		}

		self::$cache_stored = $stored;
		if ( ! is_array( $stored ) ) {
			$stored = array();
		}

		self::$cache       = self::sanitize( array_merge( self::defaults(), self::migrate_legacy( $stored ) ) );
		self::$cache_valid = true;

		return self::$cache;
	}

	/**
	 * Drop the per-request settings cache. Called by every
	 * write path in this class; the identity check in all()
	 * also catches writes made outside this class, so this
	 * is belt-and-braces for writers that know they changed
	 * the option.
	 *
	 * @return void
	 */
	public static function clear_cache() {
		self::$cache        = null;
		self::$cache_stored = null;
		self::$cache_valid  = false;
	}

	/**
	 * Migrate pre-CSP-mode stored settings: a site that had
	 * the old report-only checkbox on (and has no mode key
	 * yet) keeps report-only instead of silently dropping
	 * to off when defaults are merged in.
	 *
	 * @param array<string,mixed> $stored Stored settings.
	 * @return array<string,mixed>
	 */
	private static function migrate_legacy( array $stored ) {
		if ( ! isset( $stored['hardening_csp_mode'] ) && ! empty( $stored['hardening_csp_report_only'] ) ) {
			$stored['hardening_csp_mode'] = 'report-only';
		}
		if ( ! isset( $stored['xmlrpc_mode'] ) && ! empty( $stored['hardening_disable_xmlrpc'] ) ) {
			$stored['xmlrpc_mode'] = 'disable_all';
		}

		return $stored;
	}

	/**
	 * Allowed values for every enumerated setting. Single
	 * source of truth for sanitisation and for strict
	 * settings-import validation.
	 *
	 * @return array<string,string[]>
	 */
	public static function enum_options() {
		return array(
			'trusted_proxy_mode'           => array( 'off', 'cloudflare', 'custom' ),
			'hardening_frame_options'      => array( 'sameorigin', 'deny', 'off' ),
			'hardening_permissions_policy' => array( 'off', 'conservative', 'custom' ),
			'hardening_coop'               => array( 'off', 'same-origin', 'same-origin-allow-popups', 'unsafe-none' ),
			'hardening_csp_mode'           => array( 'off', 'report-only', 'enforce' ),
			'weekly_report_day'            => array( 'mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun' ),
			'waf_mode'                     => array( 'monitor', 'learning', 'block' ),
			'waf_admin_sensitive_policy'   => array( 'exempt', 'monitor', 'inspect' ),
			'waf_oversized_action'         => array( 'monitor', 'block_sensitive', 'block_all' ),
			'waf_svg_action'               => array( 'block', 'sanitize' ),
			'xmlrpc_mode'                  => array( 'default', 'disable_pingback', 'disable_all' ),
			'malware_scan_schedule'        => array( 'off', 'daily', 'weekly' ),
			'file_integrity_schedule'      => array( 'twicedaily', 'daily', 'weekly' ),
			'central_role'                 => array( 'standalone', 'agent', 'hub' ),
			'bot_mode'                     => array( 'monitor', 'block' ),
			'bot_captcha_provider'         => array( 'builtin', 'turnstile', 'hcaptcha', 'recaptcha_v2', 'recaptcha_v3' ),
			'backup_schedule'              => array( 'off', 'daily', 'weekly' ),
			'backup_default_type'          => array( 'full', 'database', 'files' ),
		);
	}

	/**
	 * Get one setting.
	 *
	 * @param string $key     Setting key.
	 * @param mixed  $fallback Returned when the key is unknown.
	 * @return mixed
	 */
	public static function get( $key, $fallback = null ) {
		$settings = self::all();

		return array_key_exists( $key, $settings ) ? $settings[ $key ] : $fallback;
	}

	/**
	 * Update settings. Unknown keys are ignored, known keys sanitised.
	 *
	 * Callers must check capabilities and nonces before calling this.
	 *
	 * @param array<string,mixed> $values Values to merge into current settings.
	 * @return bool Whether the option was updated.
	 */
	public static function update( array $values ) {
		// Legacy CSP boolean writes map onto the mode when
		// no mode is given, so older code still works.
		if ( isset( $values['hardening_csp_report_only'] ) && ! isset( $values['hardening_csp_mode'] ) ) {
			$values['hardening_csp_mode'] = $values['hardening_csp_report_only'] ? 'report-only' : 'off';
		}
		if ( isset( $values['xmlrpc_mode'] ) && ! isset( $values['hardening_disable_xmlrpc'] ) ) {
			$values['hardening_disable_xmlrpc'] = 'disable_all' === $values['xmlrpc_mode'];
		} elseif ( isset( $values['hardening_disable_xmlrpc'] ) && ! isset( $values['xmlrpc_mode'] ) ) {
			$values['xmlrpc_mode'] = $values['hardening_disable_xmlrpc'] ? 'disable_all' : 'default';
		}

		$merged = array_merge( self::all(), $values );

		$updated = update_option( self::OPTION_NAME, self::sanitize( $merged ), false );
		self::clear_cache();

		return $updated;
	}

	/**
	 * Create the settings option if missing, and fill in any new
	 * default keys without overwriting existing choices. Used on
	 * activation and safe to run on every upgrade.
	 *
	 * @return void
	 */
	public static function ensure_defaults() {
		$stored = get_option( self::OPTION_NAME, null );

		if ( null === $stored || ! is_array( $stored ) ) {
			add_option( self::OPTION_NAME, self::defaults(), '', false );
			self::clear_cache();
			return;
		}

		$stored = self::migrate_legacy( $stored );

		// 2.3.8: bot protection defaults to monitor mode on
		// fresh installs. A site that already has stored
		// settings but no bot_mode key was running with the
		// old block default (or predates the feature and
		// would have received block on upgrade), so pin
		// block explicitly instead of silently flipping it
		// to monitor. A saved bot_mode is never touched.
		if ( ! isset( $stored['bot_mode'] ) ) {
			$stored['bot_mode'] = 'block';
		}

		$merged = self::sanitize( array_merge( self::defaults(), $stored ) );

		if ( $merged !== $stored ) {
			update_option( self::OPTION_NAME, $merged, false );
			self::clear_cache();
		}
	}

	/**
	 * Reset every setting to the safe defaults.
	 *
	 * Callers must check capabilities and nonces before calling this.
	 *
	 * @return bool Whether the option was updated.
	 */
	public static function reset_defaults() {
		$updated = update_option( self::OPTION_NAME, self::defaults(), false );
		self::clear_cache();

		return $updated;
	}

	/**
	 * Sanitise a settings array. Only known keys survive.
	 *
	 * @param array<string,mixed> $input Raw settings.
	 * @return array<string,mixed> Sanitised settings with every key present.
	 */
	public static function sanitize( array $input ) {
		$defaults = self::defaults();
		$output   = array();

		$booleans = array(
			'login_protection_enabled',
			'hardening_hide_wp_version',
			'hardening_block_author_enumeration',
			'hardening_restrict_rest_users',
			'hardening_strong_admin_passwords',
			'hardening_security_headers',
			'hardening_disable_xmlrpc',
			'hardening_disable_file_editor',
			'hardening_disable_app_passwords',
			'hardening_csp_enforce_admin',
			'hardening_csp_report_only',
			'file_integrity_enabled',
			'vulnerability_check_enabled',
			'activity_log_enabled',
			'activity_correlation_enabled',
			'alerts_enabled',
			'weekly_report_enabled',
			'two_factor_enabled',
			'two_factor_require_admins',
			'passkeys_enabled',
			'country_block_enabled',
			'waf_enabled',
			'waf_rule_sqli',
			'waf_rule_xss',
			'waf_rule_rce',
			'waf_rule_lfi',
			'waf_rule_scanner',
			'waf_inspect_admins',
			'malware_checksums_enabled',
			'malware_signatures_enabled',
			'login_progressive_delay',
			'login_suspicious_alerts',
			'hardening_block_sensitive_files',
			'hsts_enabled',
			'hsts_include_subdomains',
			'hsts_preload',
			'waf_rate_limit_enabled',
			'malware_db_scan_enabled',
			'activity_log_chain_verify_enabled',
			'waf_param_pollution_enabled',
			'waf_coverage_stats_enabled',
			'waf_rule_feed_enabled',
			'waf_rule_feed_cron_enabled',
			'malware_cron_check_enabled',
			'integrity_watchdog_enabled',
			'threat_signature_feed_enabled',
			'threat_signature_feed_cron_enabled',
			'threat_hash_feed_enabled',
			'threat_hash_feed_cron_enabled',
			'threat_ip_feed_enabled',
			'threat_ip_feed_cron_enabled',
			'threat_report_enabled',
			'bot_protection_enabled',
			'bot_honeypot_enabled',
			'bot_timing_enabled',
			'bot_js_challenge_enabled',
			'bot_ua_heuristics_enabled',
			'bot_block_scanner_ua',
			'bot_captcha_fail_open',
			'bot_captcha_always',
			'bot_protect_login',
			'bot_protect_registration',
			'bot_protect_lost_password',
			'bot_protect_comments',
			'bot_protect_checkout',
			'bot_protect_woo_account',
			'central_allow_private_sites',
			'central_alerts_enabled',
			'vuln_auto_update_enabled',
			'vuln_auto_update_allow_major',
			'vuln_auto_update_include_themes',
			'vuln_auto_update_notify',
			'backup_include_all_tables',
			'backup_before_auto_update',
			'backup_notify',
			'license_online_enabled',
		);

		foreach ( $booleans as $key ) {
			$output[ $key ] = isset( $input[ $key ] )
				? (bool) $input[ $key ]
				: $defaults[ $key ];
		}

		$output['login_max_attempts']                = self::clamp_int( $input, 'login_max_attempts', 3, 20, $defaults );
		$output['login_ip_max_failures']             = self::clamp_int( $input, 'login_ip_max_failures', 0, 200, $defaults );
		$output['login_lockout_minutes']             = self::clamp_int( $input, 'login_lockout_minutes', 1, 1440, $defaults );
		$output['activity_log_retention_days']       = self::clamp_int( $input, 'activity_log_retention_days', 7, 365, $defaults );
		$output['alerts_throttle_minutes']           = self::clamp_int( $input, 'alerts_throttle_minutes', 5, 1440, $defaults );
		$output['login_captcha_after']               = self::clamp_int( $input, 'login_captcha_after', 0, 20, $defaults );
		$output['hsts_max_age']                      = self::clamp_int( $input, 'hsts_max_age', 0, 63072000, $defaults );
		$output['activity_log_max_rows']             = self::clamp_int( $input, 'activity_log_max_rows', 100, 100000, $defaults );
		$output['waf_max_body_kb']                   = self::clamp_int( $input, 'waf_max_body_kb', 8, 1024, $defaults );
		$output['waf_rate_limit_per_minute']         = self::clamp_int( $input, 'waf_rate_limit_per_minute', 0, 10000, $defaults );
		$output['malware_max_file_mb']               = self::clamp_int( $input, 'malware_max_file_mb', 1, 10, $defaults );
		$output['vuln_auto_update_delay_hours']      = self::clamp_int( $input, 'vuln_auto_update_delay_hours', 0, 168, $defaults );
		$output['vuln_auto_update_maintenance_hour'] = self::clamp_int( $input, 'vuln_auto_update_maintenance_hour', -1, 23, $defaults );
		$output['backup_retention']                  = self::clamp_int( $input, 'backup_retention', 1, 50, $defaults );
		$output['backup_max_file_mb']                = self::clamp_int( $input, 'backup_max_file_mb', 1, 2048, $defaults );
		$output['vuln_auto_update_exclude']          = self::sanitize_slug_list(
			isset( $input['vuln_auto_update_exclude'] ) ? $input['vuln_auto_update_exclude'] : array()
		);
		$output['waf_custom_rules']                  = Waf::sanitize_custom_rules( isset( $input['waf_custom_rules'] ) ? $input['waf_custom_rules'] : array() );
		$output['waf_exclusions']                    = Waf::sanitize_exclusions( isset( $input['waf_exclusions'] ) ? $input['waf_exclusions'] : array() );
		$output['integrity_custom_paths']            = self::sanitize_custom_paths( isset( $input['integrity_custom_paths'] ) ? $input['integrity_custom_paths'] : array() );

		$output['bot_timing_min_seconds'] = self::clamp_int( $input, 'bot_timing_min_seconds', 0, 30, $defaults );
		$output['bot_risk_threshold']     = self::clamp_int( $input, 'bot_risk_threshold', 1, 10, $defaults );
		// reCAPTCHA v3 threshold stored as a percentage
		// (50 = score 0.50) so it sanitises as an integer.
		$output['bot_recaptcha_v3_threshold'] = self::clamp_int( $input, 'bot_recaptcha_v3_threshold', 0, 100, $defaults );

		$output['login_allowlist'] = self::sanitize_ip_list(
			isset( $input['login_allowlist'] ) ? $input['login_allowlist'] : array()
		);

		$output['ip_blocklist'] = self::sanitize_ip_cidr_list(
			isset( $input['ip_blocklist'] ) ? $input['ip_blocklist'] : array()
		);

		$output['trusted_proxy_cidrs'] = self::sanitize_ip_cidr_list(
			isset( $input['trusted_proxy_cidrs'] ) ? $input['trusted_proxy_cidrs'] : array()
		);

		$output['blocked_countries'] = self::sanitize_country_list(
			isset( $input['blocked_countries'] ) ? $input['blocked_countries'] : array()
		);

		foreach ( self::enum_options() as $enum_key => $allowed ) {
			$output[ $enum_key ] = self::sanitize_enum( $input, $enum_key, $allowed, $defaults );
		}

		// Legacy CSP checkbox: an input carrying only the old
		// boolean (older export, direct update) still maps to
		// report-only; when a mode is present the mode wins
		// and the boolean is kept in sync with it.
		if ( ! isset( $input['hardening_csp_mode'] ) && ! empty( $input['hardening_csp_report_only'] ) ) {
			$output['hardening_csp_mode'] = 'report-only';
		}
		$output['hardening_csp_report_only'] = 'report-only' === $output['hardening_csp_mode'];

		// XML-RPC legacy sync: hardening_disable_xmlrpc is a
		// derived key, kept only for older stored settings.
		// When a valid xmlrpc_mode is present it is
		// authoritative and the legacy boolean is re-derived
		// from it — a stale legacy "on" (for example carried
		// by an old form) must never force 'default' or
		// 'disable_pingback' back to 'disable_all', or the
		// mode could never be relaxed in the UI. Only an
		// input with no valid mode (pre-mode stored settings,
		// legacy-only writes) maps the legacy toggle onto
		// disable_all, so an upgrade never re-enables XML-RPC.
		$xmlrpc_mode_present = isset( $input['xmlrpc_mode'] ) && is_string( $input['xmlrpc_mode'] )
			&& in_array( sanitize_key( $input['xmlrpc_mode'] ), self::enum_options()['xmlrpc_mode'], true );
		if ( ! $xmlrpc_mode_present && ! empty( $output['hardening_disable_xmlrpc'] ) ) {
			$output['xmlrpc_mode'] = 'disable_all';
		}
		$output['hardening_disable_xmlrpc'] = 'disable_all' === $output['xmlrpc_mode'];

		// Header policy values are validated by Hardening:
		// whitespace (including any CRLF) is collapsed so
		// header injection is impossible, control/non-ASCII
		// characters and over-length values are rejected.
		// An invalid custom Permissions-Policy stores as
		// empty (no header); an invalid/blank CSP policy
		// resets to the starter policy.
		$output['hardening_permissions_policy_custom'] = isset( $input['hardening_permissions_policy_custom'] ) && is_string( $input['hardening_permissions_policy_custom'] )
			? Hardening::sanitize_permissions_policy( $input['hardening_permissions_policy_custom'] )
			: '';

		$csp_policy                     = isset( $input['hardening_csp_policy'] ) && is_string( $input['hardening_csp_policy'] )
			? Hardening::sanitize_csp_policy( $input['hardening_csp_policy'] )
			: '';
		$output['hardening_csp_policy'] = '' !== $csp_policy ? $csp_policy : Hardening::STARTER_CSP_POLICY;

		$email                  = isset( $input['alerts_email'] ) && is_string( $input['alerts_email'] )
			? sanitize_email( $input['alerts_email'] )
			: '';
		$output['alerts_email'] = is_email( $email ) ? $email : '';

		$output['vulnerability_api_key'] = isset( $input['vulnerability_api_key'] ) && is_string( $input['vulnerability_api_key'] )
			? sanitize_text_field( $input['vulnerability_api_key'] )
			: '';

		// CAPTCHA provider keys. The site key is public (it is
		// printed in the form); the secret key is masked in the
		// UI and excluded from export/import. Both are bounded
		// to the character set providers actually issue.
		foreach ( array( 'bot_captcha_site_key', 'bot_captcha_secret_key' ) as $captcha_key ) {
			$captcha_value          = isset( $input[ $captcha_key ] ) && is_string( $input[ $captcha_key ] )
				? trim( $input[ $captcha_key ] ) : '';
			$output[ $captcha_key ] = 1 === preg_match( '/^[A-Za-z0-9_\-]{8,256}$/', $captcha_value )
				? $captcha_value : '';
		}

		// Rule-feed URL: syntax-level validation only here
		// (HTTPS, public host shape, no credentials, port
		// 443 only). DNS/SSRF resolution checks run at
		// fetch time in WafRuleFeed, never on settings
		// save, so saving settings makes no network call.
		// An invalid URL stores as empty (feed inert)
		// rather than storing a dangerous endpoint.
		foreach ( array( 'waf_rule_feed', 'threat_signature_feed', 'threat_hash_feed', 'threat_ip_feed', 'threat_report' ) as $feed_prefix ) {
			$feed_url                           = isset( $input[ $feed_prefix . '_url' ] ) && is_string( $input[ $feed_prefix . '_url' ] )
				? trim( $input[ $feed_prefix . '_url' ] ) : '';
			$output[ $feed_prefix . '_url' ]    = '' !== $feed_url && null === WafRuleFeed::validate_url_syntax( $feed_url )
				? $feed_url : '';
			$feed_secret                        = isset( $input[ $feed_prefix . '_secret' ] ) && is_string( $input[ $feed_prefix . '_secret' ] )
				? trim( $input[ $feed_prefix . '_secret' ] ) : '';
			$output[ $feed_prefix . '_secret' ] = 1 === preg_match( '/^[A-Za-z0-9+\/=_.\-]{16,256}$/', $feed_secret )
				? $feed_secret : '';
		}

		// Optional license-server URL: same syntax rules as
		// signed feeds (public HTTPS, port 443, no
		// credentials); invalid stores as empty.
		$license_url                  = isset( $input['license_online_url'] ) && is_string( $input['license_online_url'] )
			? trim( $input['license_online_url'] ) : '';
		$output['license_online_url'] = '' !== $license_url && null === WafRuleFeed::validate_url_syntax( $license_url )
			? $license_url : '';

		// Return in defaults order so stored values compare cleanly.
		return array_merge( $defaults, $output );
	}

	/**
	 * Sanitise integrity custom paths: strings only, trimmed,
	 * no NUL/control characters, deduplicated, capped at 50.
	 * Existence / inside-ABSPATH validation happens in
	 * IntegrityBaseline::validate_custom_paths(), which
	 * reports rejected paths in the UI instead of silently
	 * dropping them here.
	 *
	 * @param mixed $value Raw value: array, or newline/comma string.
	 * @return string[]
	 */
	private static function sanitize_custom_paths( $value ) {
		if ( is_string( $value ) ) {
			$value = preg_split( '/[\r\n,]+/', $value );
		}
		if ( ! is_array( $value ) ) {
			return array();
		}
		$paths = array();
		foreach ( $value as $candidate ) {
			if ( count( $paths ) >= 50 ) {
				break;
			}
			if ( ! is_string( $candidate ) ) {
				continue;
			}
			$candidate = trim( str_replace( '\\', '/', $candidate ) );
			if ( '' === $candidate || strlen( $candidate ) > 255
				|| 1 === preg_match( '/[\x00-\x1F\x7F]/', $candidate ) ) {
				continue;
			}
			if ( ! in_array( $candidate, $paths, true ) ) {
				$paths[] = $candidate;
			}
		}
		return $paths;
	}

	/**
	 * Clamp an integer setting to an allowed range.
	 *
	 * @param array<string,mixed> $input    Raw settings.
	 * @param string              $key      Setting key.
	 * @param int                 $min      Minimum allowed value.
	 * @param int                 $max      Maximum allowed value.
	 * @param array<string,mixed> $defaults Default settings.
	 * @return int
	 */
	private static function clamp_int( array $input, $key, $min, $max, array $defaults ) {
		if ( ! isset( $input[ $key ] ) || ! is_numeric( $input[ $key ] ) ) {
			return $defaults[ $key ];
		}

		return max( $min, min( $max, (int) $input[ $key ] ) );
	}

	/**
	 * Validate an enumerated string setting against an allowlist.
	 *
	 * @param array<string,mixed> $input    Raw settings.
	 * @param string              $key      Setting key.
	 * @param string[]            $allowed  Allowed values.
	 * @param array<string,mixed> $defaults Default settings.
	 * @return string
	 */
	private static function sanitize_enum( array $input, $key, array $allowed, array $defaults ) {
		if ( ! isset( $input[ $key ] ) || ! is_string( $input[ $key ] ) ) {
			return $defaults[ $key ];
		}

		$value = sanitize_key( $input[ $key ] );

		return in_array( $value, $allowed, true ) ? $value : $defaults[ $key ];
	}

	/**
	 * Sanitise a list of IP addresses (IPv4 and IPv6). Invalid entries
	 * and duplicates are removed.
	 *
	 * @param mixed $value Raw value: array of IPs, or newline/comma separated string.
	 * @return string[] Valid, unique IP addresses.
	 */
	private static function sanitize_ip_list( $value ) {
		if ( is_string( $value ) ) {
			$value = preg_split( '/[\s,]+/', $value );
		}

		if ( ! is_array( $value ) ) {
			return array();
		}

		$ips = array();

		foreach ( $value as $candidate ) {
			if ( ! is_string( $candidate ) ) {
				continue;
			}

			$candidate = trim( $candidate );

			if ( '' !== $candidate && false !== filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
				// Canonical form, so 2001:0db8::1, 2001:DB8::1
				// and ::ffff:203.0.113.10 match the visitor IP.
				$ips[] = ClientIp::canonical_ip( $candidate );
			}
		}

		return array_values( array_unique( $ips ) );
	}

	/**
	 * Sanitise a list of IP addresses and CIDR ranges (IPv4 and
	 * IPv6). Invalid entries and duplicates are removed. A CIDR
	 * prefix must fit the address family: /0-/32 for IPv4,
	 * /0-/128 for IPv6.
	 *
	 * @param mixed $value Raw value: array, or newline/comma separated string.
	 * @return string[] Valid, unique IPs and CIDR ranges.
	 */
	private static function sanitize_ip_cidr_list( $value ) {
		if ( is_string( $value ) ) {
			$value = preg_split( '/[\s,]+/', $value );
		}

		if ( ! is_array( $value ) ) {
			return array();
		}

		$rules = array();

		foreach ( $value as $candidate ) {
			if ( ! is_string( $candidate ) ) {
				continue;
			}

			$candidate = trim( $candidate );

			if ( '' !== $candidate && self::is_valid_ip_or_cidr( $candidate ) ) {
				$rules[] = $candidate;
			}
		}

		return array_values( array_unique( $rules ) );
	}

	/**
	 * Whether a string is a valid IP address or CIDR range.
	 *
	 * @param string $candidate Candidate rule.
	 * @return bool
	 */
	private static function is_valid_ip_or_cidr( $candidate ) {
		if ( false === strpos( $candidate, '/' ) ) {
			return false !== filter_var( $candidate, FILTER_VALIDATE_IP );
		}

		$parts = explode( '/', $candidate );

		if ( 2 !== count( $parts ) || ! ctype_digit( $parts[1] ) ) {
			return false;
		}

		$is_v6 = false !== filter_var( $parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 );
		$is_v4 = false !== filter_var( $parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 );

		if ( ! $is_v4 && ! $is_v6 ) {
			return false;
		}

		$prefix = (int) $parts[1];

		return $prefix >= 0 && $prefix <= ( $is_v6 ? 128 : 32 );
	}

	/**
	 * Sanitise a list of plugin/theme slugs (auto-update
	 * exclude list). Lowercase slug characters only,
	 * deduplicated, capped at 100.
	 *
	 * @param mixed $value Raw value: array, or newline/comma string.
	 * @return string[] Valid, unique slugs.
	 */
	private static function sanitize_slug_list( $value ) {
		if ( is_string( $value ) ) {
			$value = preg_split( '/[\s,]+/', $value );
		}
		if ( ! is_array( $value ) ) {
			return array();
		}
		$slugs = array();
		foreach ( $value as $candidate ) {
			if ( count( $slugs ) >= 100 ) {
				break;
			}
			if ( ! is_string( $candidate ) ) {
				continue;
			}
			$candidate = strtolower( trim( $candidate ) );
			if ( 1 === preg_match( '/^[a-z0-9][a-z0-9_-]{0,99}$/', $candidate )
				&& ! in_array( $candidate, $slugs, true ) ) {
				$slugs[] = $candidate;
			}
		}
		return $slugs;
	}

	/**
	 * Sanitise a list of ISO 3166-1 alpha-2 country codes.
	 * Codes are uppercased, format-validated and deduplicated.
	 * Format only: a well-formed code for a non-existent country
	 * simply never matches a detected country.
	 *
	 * @param mixed $value Raw value: array, or comma/space separated string.
	 * @return string[] Valid, unique uppercase country codes.
	 */
	private static function sanitize_country_list( $value ) {
		if ( is_string( $value ) ) {
			$value = preg_split( '/[\s,]+/', $value );
		}

		if ( ! is_array( $value ) ) {
			return array();
		}

		$codes = array();

		foreach ( $value as $candidate ) {
			if ( ! is_string( $candidate ) ) {
				continue;
			}

			$candidate = strtoupper( trim( $candidate ) );

			if ( 1 === preg_match( '/^[A-Z]{2}$/', $candidate ) ) {
				$codes[] = $candidate;
			}
		}

		return array_values( array_unique( $codes ) );
	}
}
