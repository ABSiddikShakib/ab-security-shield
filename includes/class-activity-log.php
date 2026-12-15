<?php
/**
 * Activity log: security events with retention pruning.
 *
 * Records who did what, when, from which IP — never passwords,
 * tokens, cookies, API keys or request bodies. Descriptions are
 * additionally passed through secret redaction as a safety net.
 *
 * Logging must never break the action it records: every write is
 * wrapped so a log failure cannot fatal a login, update or
 * settings save.
 *
 * Hash chain (schema 3): every new row stores prev_hash (the
 * previous row's hash) and row_hash, an HMAC-SHA256 over
 * prev_hash plus the row's fields, keyed from the site salts.
 * Editing, deleting or reordering a chained row breaks
 * verify_chain(). Rows written before schema 3 have no hash:
 * they are an unverifiable prefix, reported honestly as such,
 * never silently treated as verified. Pruning the oldest rows
 * likewise turns the surviving head into a prefix whose link
 * to its (deleted) predecessor cannot be checked, although
 * its own HMAC still verifies. Concurrent inserts can fork
 * the chain (two rows linking to the same predecessor);
 * verify_chain() tolerates forks whose predecessor exists,
 * while a link to a missing predecessor still fails. The
 * chain detects tampering
 * by someone without the salts; an attacker who can read
 * wp-config salts and write the database can re-chain, so
 * this is evidence integrity, not proof against full compromise.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use Throwable;

defined( 'ABSPATH' ) || exit;

/**
 * Records and queries security activity.
 */
class ActivityLog {

	/**
	 * Schema version introducing the activity log table.
	 * Shares the abss_db_version option with login protection:
	 * 1 = login attempts, 2 = activity log,
	 * 3 = activity log hash-chain columns.
	 */
	const DB_VERSION = 3;

	/**
	 * Daily prune cron hook.
	 */
	const CRON_HOOK = 'abss_prune_activity_log';

	/**
	 * Daily hash-chain verification cron hook.
	 */
	const CHAIN_VERIFY_CRON_HOOK = 'abss_verify_activity_chain';

	/**
	 * Option storing the last chain-verification result.
	 */
	const CHAIN_STATE_OPTION = 'abss_activity_chain_state';

	/**
	 * Hard cap on stored rows. Oldest rows go first.
	 */
	const MAX_ROWS = 10000;

	/**
	 * Minimum gap between stored failed-login entries per IP.
	 * Failed logins are sampled at this rate so a flood cannot
	 * evict genuine evidence from the capped log; lockout and
	 * block events are logged separately and are not sampled.
	 * Weekly-report failed-login counts therefore count stored
	 * (sampled) entries, which the report wording reflects.
	 */
	const FAILED_LOGIN_LOG_THROTTLE_TTL = 5 * MINUTE_IN_SECONDS;

	/**
	 * Minimum gap between prune-on-write runs. Pruning also
	 * runs daily via cron; gating the on-write prune avoids a
	 * DELETE + COUNT(*) on every single log insert.
	 */
	const PRUNE_GATE_TTL = 10 * MINUTE_IN_SECONDS;

	/**
	 * Clock callback returning a Unix timestamp. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock Optional clock for tests.
	 */
	public function __construct( $clock = null ) {
		$this->clock = $clock;
	}

	/**
	 * Known event types with admin labels.
	 *
	 * @return array<string,string>
	 */
	public static function event_types() {
		return array(
			'admin_login'                   => __( 'Admin login', 'ab-security-shield' ),
			'failed_login'                  => __( 'Failed login', 'ab-security-shield' ),
			'lockout_created'               => __( 'Lockout created', 'ab-security-shield' ),
			'lockout_unlocked'              => __( 'Lockout unlocked', 'ab-security-shield' ),
			'ip_blocked'                    => __( 'Login blocked by IP/country rule', 'ab-security-shield' ),
			'user_created'                  => __( 'User created', 'ab-security-shield' ),
			'user_deleted'                  => __( 'User deleted', 'ab-security-shield' ),
			'user_role_changed'             => __( 'User role changed', 'ab-security-shield' ),
			'plugin_installed'              => __( 'Plugin installed', 'ab-security-shield' ),
			'plugin_activated'              => __( 'Plugin activated', 'ab-security-shield' ),
			'plugin_deactivated'            => __( 'Plugin deactivated', 'ab-security-shield' ),
			'plugin_deleted'                => __( 'Plugin deleted', 'ab-security-shield' ),
			'plugin_updated'                => __( 'Plugin updated', 'ab-security-shield' ),
			'theme_installed'               => __( 'Theme installed', 'ab-security-shield' ),
			'theme_activated'               => __( 'Theme activated', 'ab-security-shield' ),
			'theme_deleted'                 => __( 'Theme deleted', 'ab-security-shield' ),
			'theme_updated'                 => __( 'Theme updated', 'ab-security-shield' ),
			'core_updated'                  => __( 'WordPress updated', 'ab-security-shield' ),
			'settings_changed'              => __( 'Settings changed', 'ab-security-shield' ),
			'settings_reset'                => __( 'Settings reset', 'ab-security-shield' ),
			'file_integrity_completed'      => __( 'File integrity scan completed', 'ab-security-shield' ),
			'file_integrity_issues'         => __( 'File integrity issues found', 'ab-security-shield' ),
			'file_integrity_error'          => __( 'File integrity could not verify', 'ab-security-shield' ),
			'vulnerability_found'           => __( 'Known vulnerabilities found', 'ab-security-shield' ),
			'vulnerability_check_completed' => __( 'Vulnerability check completed', 'ab-security-shield' ),
			'vulnerability_check_error'     => __( 'Vulnerability check stopped early', 'ab-security-shield' ),
			'alert_failed'                  => __( 'Alert email failed', 'ab-security-shield' ),
			'two_factor_enabled'            => __( 'Two-factor enabled', 'ab-security-shield' ),
			'two_factor_disabled'           => __( 'Two-factor disabled', 'ab-security-shield' ),
			'two_factor_step_up_failed'     => __( 'Two-factor step-up authentication failed', 'ab-security-shield' ),
			'passkey_registered'            => __( 'Passkey added', 'ab-security-shield' ),
			'passkey_removed'               => __( 'Passkey removed', 'ab-security-shield' ),
			'passkey_clone_suspected'       => __( 'Possible cloned passkey detected', 'ab-security-shield' ),
			'database_cleanup'              => __( 'Database cleanup', 'ab-security-shield' ),
			'weekly_report_sent'            => __( 'Weekly report sent', 'ab-security-shield' ),
			'weekly_report_failed'          => __( 'Weekly report email failed', 'ab-security-shield' ),
			'waf_monitored'                 => __( 'WAF match monitored (allowed)', 'ab-security-shield' ),
			'waf_blocked'                   => __( 'WAF request blocked', 'ab-security-shield' ),
			'malware_scan_completed'        => __( 'Malware scan completed', 'ab-security-shield' ),
			'malware_found'                 => __( 'Malware scan findings', 'ab-security-shield' ),
			'malware_scan_error'            => __( 'Malware scan could not verify', 'ab-security-shield' ),
			'baseline_created'              => __( 'Integrity baseline created', 'ab-security-shield' ),
			'baseline_deleted'              => __( 'Integrity baseline deleted', 'ab-security-shield' ),
			'baseline_changes'              => __( 'Integrity baseline changes found', 'ab-security-shield' ),
			'suspicious_activity'           => __( 'Suspicious activity (correlated events)', 'ab-security-shield' ),
			'settings_imported'             => __( 'Settings imported', 'ab-security-shield' ),
			'suspicious_login'              => __( 'Suspicious administrator login', 'ab-security-shield' ),
			'credential_stuffing'           => __( 'Credential stuffing suspected', 'ab-security-shield' ),
			'sessions_revoked'              => __( 'Sessions revoked', 'ab-security-shield' ),
			'waf_oversized'                 => __( 'WAF oversized body', 'ab-security-shield' ),
			'waf_rate_limited'              => __( 'WAF rate limited', 'ab-security-shield' ),
			'waf_learning'                  => __( 'WAF learning-mode match', 'ab-security-shield' ),
			'waf_upload_blocked'            => __( 'WAF upload blocked', 'ab-security-shield' ),
			'malware_scan_cancelled'        => __( 'Malware scan cancelled', 'ab-security-shield' ),
			'malware_allowlist_changed'     => __( 'Malware allowlist changed', 'ab-security-shield' ),
			'quarantine_file'               => __( 'File quarantined', 'ab-security-shield' ),
			'quarantine_restored'           => __( 'Quarantined file restored', 'ab-security-shield' ),
			'quarantine_deleted'            => __( 'Quarantined file deleted', 'ab-security-shield' ),
			'quarantine_reconcile_issue'    => __( 'Quarantine inconsistency', 'ab-security-shield' ),
			'baseline_tampered'             => __( 'Integrity baseline signature failed', 'ab-security-shield' ),
			'baseline_unsigned'             => __( 'Integrity baseline unsigned (legacy)', 'ab-security-shield' ),
			'waf_param_pollution'           => __( 'WAF parameter pollution', 'ab-security-shield' ),
			'waf_svg_sanitized'             => __( 'WAF SVG upload sanitised', 'ab-security-shield' ),
			'waf_rule_feed_updated'         => __( 'WAF rule feed updated', 'ab-security-shield' ),
			'waf_rule_feed_failed'          => __( 'WAF rule feed update failed', 'ab-security-shield' ),
			'activity_log_chain_broken'     => __( 'Activity log hash chain broken', 'ab-security-shield' ),
			'activity_log_chain_verified'   => __( 'Activity log hash chain verified', 'ab-security-shield' ),
			'threat_feed_updated'           => __( 'Threat-intel feed updated', 'ab-security-shield' ),
			'threat_feed_failed'            => __( 'Threat-intel feed update failed', 'ab-security-shield' ),
			'threat_report_sent'            => __( 'Anonymised threat report sent', 'ab-security-shield' ),
			'threat_report_failed'          => __( 'Anonymised threat report failed', 'ab-security-shield' ),
			'integrity_watchdog_change'     => __( 'Integrity watchdog change detected', 'ab-security-shield' ),
			'suspicious_cron'               => __( 'Suspicious scheduled task (cron) found', 'ab-security-shield' ),
			'bot_blocked'                   => __( 'Bot protection blocked a submission', 'ab-security-shield' ),
			'bot_monitored'                 => __( 'Bot protection match monitored (allowed)', 'ab-security-shield' ),
			'bot_captcha_error'             => __( 'Bot protection CAPTCHA provider error', 'ab-security-shield' ),
			'central_paired'                => __( 'Central management hub paired', 'ab-security-shield' ),
			'central_revoked'               => __( 'Central management hub revoked', 'ab-security-shield' ),
			'central_auth_failed'           => __( 'Central management authentication failed', 'ab-security-shield' ),
			'central_settings_pushed'       => __( 'Settings pushed by central hub', 'ab-security-shield' ),
			'central_scan_triggered'        => __( 'Scan triggered by central hub', 'ab-security-shield' ),
			'central_site_added'            => __( 'Central hub site added', 'ab-security-shield' ),
			'central_site_removed'          => __( 'Central hub site removed', 'ab-security-shield' ),
			'central_site_alert'            => __( 'Central hub site alert', 'ab-security-shield' ),
			'central_hub_action'            => __( 'Central hub action', 'ab-security-shield' ),
			'plugin_auto_updated'           => __( 'Vulnerable plugin auto-updated', 'ab-security-shield' ),
			'plugin_auto_update_failed'     => __( 'Vulnerable plugin auto-update failed', 'ab-security-shield' ),
			'plugin_auto_update_skipped'    => __( 'Vulnerable plugin auto-update skipped', 'ab-security-shield' ),
			'theme_auto_updated'            => __( 'Vulnerable theme auto-updated', 'ab-security-shield' ),
			'theme_auto_update_failed'      => __( 'Vulnerable theme auto-update failed', 'ab-security-shield' ),
			'theme_auto_update_skipped'     => __( 'Vulnerable theme auto-update skipped', 'ab-security-shield' ),
			'backup_created'                => __( 'Backup created', 'ab-security-shield' ),
			'backup_failed'                 => __( 'Backup failed', 'ab-security-shield' ),
			'backup_restored'               => __( 'Backup restored', 'ab-security-shield' ),
			'backup_restore_failed'         => __( 'Backup restore failed/refused', 'ab-security-shield' ),
			'backup_deleted'                => __( 'Backup deleted', 'ab-security-shield' ),
			'backup_imported'               => __( 'Backup imported', 'ab-security-shield' ),
			'backup_downloaded'             => __( 'Backup downloaded', 'ab-security-shield' ),
			'setup_wizard_step'             => __( 'Setup wizard step applied', 'ab-security-shield' ),
			'setup_wizard_completed'        => __( 'Setup wizard completed', 'ab-security-shield' ),
			'setup_wizard_skipped'          => __( 'Setup wizard skipped', 'ab-security-shield' ),
			'setup_wizard_undone'           => __( 'Setup wizard step undone', 'ab-security-shield' ),
			'settings_undone'               => __( 'Settings change undone', 'ab-security-shield' ),
			'license_activated'             => __( 'License activated', 'ab-security-shield' ),
			'license_deactivated'           => __( 'License deactivated', 'ab-security-shield' ),
			'license_activation_failed'     => __( 'License activation failed', 'ab-security-shield' ),
			'license_online_checked'        => __( 'Online license check completed', 'ab-security-shield' ),
		);
	}

	/**
	 * Whether an event type is known, without translating labels.
	 *
	 * Safe to call before init (the WAF logs at plugins_loaded
	 * priority 1; translating there triggers WordPress's
	 * _load_textdomain_just_in_time notice).
	 *
	 * @param string $event_type Event type key.
	 * @return bool
	 */
	public static function is_known_event_type( $event_type ) {
		static $keys = null;

		if ( null === $keys ) {
			$keys = array(
				'admin_login',
				'failed_login',
				'lockout_created',
				'lockout_unlocked',
				'ip_blocked',
				'user_created',
				'user_deleted',
				'user_role_changed',
				'plugin_installed',
				'plugin_activated',
				'plugin_deactivated',
				'plugin_deleted',
				'plugin_updated',
				'theme_installed',
				'theme_activated',
				'theme_deleted',
				'theme_updated',
				'core_updated',
				'settings_changed',
				'settings_reset',
				'file_integrity_completed',
				'file_integrity_issues',
				'file_integrity_error',
				'vulnerability_found',
				'vulnerability_check_completed',
				'vulnerability_check_error',
				'alert_failed',
				'two_factor_enabled',
				'two_factor_disabled',
				'two_factor_step_up_failed',
				'passkey_registered',
				'passkey_removed',
				'passkey_clone_suspected',
				'database_cleanup',
				'weekly_report_sent',
				'weekly_report_failed',
				'waf_monitored',
				'waf_blocked',
				'malware_scan_completed',
				'malware_found',
				'malware_scan_error',
				'baseline_created',
				'baseline_deleted',
				'baseline_changes',
				'suspicious_activity',
				'settings_imported',
				'suspicious_login',
				'credential_stuffing',
				'sessions_revoked',
				'waf_oversized',
				'waf_rate_limited',
				'waf_learning',
				'waf_upload_blocked',
				'malware_scan_cancelled',
				'malware_allowlist_changed',
				'quarantine_file',
				'quarantine_restored',
				'quarantine_deleted',
				'quarantine_reconcile_issue',
				'baseline_tampered',
				'baseline_unsigned',
				'waf_param_pollution',
				'waf_svg_sanitized',
				'waf_rule_feed_updated',
				'waf_rule_feed_failed',
				'activity_log_chain_broken',
				'activity_log_chain_verified',
				'threat_feed_updated',
				'threat_feed_failed',
				'threat_report_sent',
				'threat_report_failed',
				'integrity_watchdog_change',
				'suspicious_cron',
				'bot_blocked',
				'bot_monitored',
				'bot_captcha_error',
				'central_paired',
				'central_revoked',
				'central_auth_failed',
				'central_settings_pushed',
				'central_scan_triggered',
				'central_site_added',
				'central_site_removed',
				'central_site_alert',
				'central_hub_action',
				'plugin_auto_updated',
				'plugin_auto_update_failed',
				'plugin_auto_update_skipped',
				'theme_auto_updated',
				'theme_auto_update_failed',
				'theme_auto_update_skipped',
				'backup_created',
				'backup_failed',
				'backup_restored',
				'backup_restore_failed',
				'backup_deleted',
				'backup_imported',
				'backup_downloaded',
				'setup_wizard_step',
				'setup_wizard_completed',
				'setup_wizard_skipped',
				'setup_wizard_undone',
				'settings_undone',
				'license_activated',
				'license_deactivated',
				'license_activation_failed',
				'license_online_checked',
			);
		}

		return in_array( $event_type, $keys, true );
	}

	/**
	 * Register event hooks and the daily prune schedule.
	 *
	 * @return void
	 */
	public function register() {
		self::ensure_table_if_needed();
		$this->sync_prune_schedule();

		add_action( 'wp_login', array( $this, 'log_admin_login' ), 10, 2 );
		add_action( 'wp_login_failed', array( $this, 'log_failed_login' ), 10, 2 );
		add_action( 'abss_lockout_created', array( $this, 'log_lockout_created' ), 10, 3 );
		add_action( 'abss_lockout_unlocked', array( $this, 'log_lockout_unlocked' ), 10, 2 );

		add_action( 'user_register', array( $this, 'log_user_created' ) );
		add_action( 'deleted_user', array( $this, 'log_user_deleted' ), 10, 3 );
		add_action( 'set_user_role', array( $this, 'log_role_changed' ), 10, 3 );

		add_action( 'activated_plugin', array( $this, 'log_plugin_activated' ) );
		add_action( 'deactivated_plugin', array( $this, 'log_plugin_deactivated' ) );
		add_action( 'deleted_plugin', array( $this, 'log_plugin_deleted' ), 10, 2 );
		add_action( 'switch_theme', array( $this, 'log_theme_activated' ), 10, 3 );
		add_action( 'deleted_theme', array( $this, 'log_theme_deleted' ), 10, 2 );
		add_action( 'upgrader_process_complete', array( $this, 'log_upgrader_complete' ), 10, 2 );
		add_action( '_core_updated_successfully', array( $this, 'log_core_updated' ) );

		add_action( 'update_option_' . Settings::OPTION_NAME, array( $this, 'log_settings_changed' ), 10, 2 );
		add_action( self::CRON_HOOK, array( $this, 'prune_expired' ) );
		add_action( self::CHAIN_VERIFY_CRON_HOOK, array( $this, 'verify_chain_scheduled' ) );
		$this->sync_chain_verify_schedule();
	}

	/**
	 * Whether activity logging is switched on.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return (bool) Settings::get( 'activity_log_enabled', true );
	}

	/**
	 * Record one event. Never throws.
	 *
	 * @param string              $event_type  Known event type key.
	 * @param string              $description Short human description, no secrets.
	 * @param array<string,mixed> $context     Optional user_id, user_login, ip_address overrides.
	 * @return bool Whether the event was stored.
	 */
	public function log( $event_type, $description, array $context = array() ) {
		if ( ! self::is_known_event_type( $event_type ) ) {
			return false;
		}

		if ( ! $this->is_enabled() ) {
			// Alerts listen for this action and must work even
			// when log storage is switched off.
			$this->fire_event( $event_type, $description, $context );
			return false;
		}

		try {
			global $wpdb;

			$user_id    = isset( $context['user_id'] ) ? (int) $context['user_id'] : (int) get_current_user_id();
			$user_login = isset( $context['user_login'] )
				? (string) $context['user_login']
				: $this->current_user_login();
			$ip         = isset( $context['ip_address'] )
				? (string) $context['ip_address']
				: LoginProtection::current_ip();

			if ( '' !== $ip && false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
				$ip = '';
			}

			$row = array(
				'event_type'  => $event_type,
				'user_id'     => $user_id,
				'user_login'  => substr( sanitize_text_field( $user_login ), 0, 191 ),
				'ip_address'  => $ip,
				'description' => substr( self::redact_secrets( sanitize_text_field( (string) $description ) ), 0, 255 ),
				'created_at'  => gmdate( 'Y-m-d H:i:s', $this->now() ),
			);

			// Hash chain: link to the previous row and HMAC
			// this row's fields. The row ID is excluded (it is
			// not known before insert); chain order is
			// insertion (ID) order, matching verify_chain(),
			// so clock jumps cannot break the chain.
			$row['prev_hash'] = $this->last_row_hash();
			$row['row_hash']  = self::row_hash( $row['prev_hash'], $row );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom plugin table; values bound by $wpdb->insert().
			$inserted = $wpdb->insert(
				self::table_name(),
				$row,
				array( '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s' )
			);

			if ( false === $inserted ) {
				return false;
			}

			$this->prune_on_write();
			$this->fire_event( $event_type, $description, $context );

			// Correlate recent events (suspicious-activity
			// rules). Bounded and deduped inside; never
			// blocks the recorded action.
			( new ActivityCorrelation( $this->clock ) )->check_after_event(
				$event_type,
				array(
					'user_id'    => $user_id,
					'user_login' => $user_login,
					'ip_address' => $ip,
				),
				(string) $description
			);

			return true;
		} catch ( Throwable $e ) {
			// Logging must never break the recorded action.
			return false;
		}
	}

	/**
	 * Notify listeners (email alerts) about a security event.
	 * Description is secret-redacted before it leaves this class.
	 *
	 * @param string              $event_type  Event type key.
	 * @param string              $description Event description.
	 * @param array<string,mixed> $context     Optional user/IP context.
	 * @return void
	 */
	private function fire_event( $event_type, $description, array $context ) {
		$ip = isset( $context['ip_address'] ) ? (string) $context['ip_address'] : LoginProtection::current_ip();

		if ( '' !== $ip && false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			$ip = '';
		}

		/**
		 * Fires for every recorded security event.
		 *
		 * @param string $event_type Event type key.
		 * @param array  $event      user_login, ip_address, description.
		 */
		do_action(
			'abss_security_event',
			$event_type,
			array(
				'user_login'  => isset( $context['user_login'] ) ? (string) $context['user_login'] : $this->current_user_login(),
				'ip_address'  => $ip,
				'description' => substr( self::redact_secrets( sanitize_text_field( (string) $description ) ), 0, 255 ),
			)
		);
	}

	/**
	 * Strip anything that looks like a secret from a description.
	 * Safety net only — callers must not pass secrets in the first place.
	 *
	 * @param string $description Raw description.
	 * @return string
	 */
	public static function redact_secrets( $description ) {
		$description = (string) $description;

		foreach ( array( 'vulnerability_api_key', 'waf_rule_feed_secret', 'threat_signature_feed_secret', 'threat_hash_feed_secret', 'threat_ip_feed_secret', 'threat_report_secret' ) as $secret_key ) {
			$secret = (string) Settings::get( $secret_key, '' );
			if ( '' !== $secret ) {
				$description = str_replace( $secret, '[redacted]', $description );
			}
		}

		$redacted = preg_replace(
			'/\b(password|passwd|token|api[_-]?key|secret|cookie)\s*[:=]\s*\S+/i',
			'$1=[redacted]',
			$description
		);

		return null !== $redacted ? $redacted : $description;
	}

	// ------------------------------------------------------------------
	// Event handlers.
	// ------------------------------------------------------------------

	/**
	 * Log successful administrator logins only.
	 *
	 * @param string $user_login Username.
	 * @param object $user       WP_User object.
	 * @return void
	 */
	public function log_admin_login( $user_login, $user ) {
		if ( is_object( $user ) && ! empty( $user->roles ) && in_array( 'administrator', (array) $user->roles, true ) ) {
			$this->log(
				'admin_login',
				sprintf(
					/* translators: %s: administrator username. */
					__( 'Administrator %s logged in.', 'ab-security-shield' ),
					$user_login
				),
				array(
					'user_id'    => isset( $user->ID ) ? (int) $user->ID : 0,
					'user_login' => (string) $user_login,
				)
			);
		}
	}

	/**
	 * Log failed logins. Blocked attempts during an active lockout
	 * are skipped — the lockout itself is already logged, and
	 * logging every blocked retry would let an attacker flood the
	 * log and push out important events.
	 *
	 * @param string $username Submitted username or email.
	 * @param mixed  $error    WP_Error from authentication.
	 * @return void
	 */
	public function log_failed_login( $username, $error = null ) {
		if ( is_object( $error ) && method_exists( $error, 'get_error_code' ) && in_array( $error->get_error_code(), array( 'abss_login_locked', IpBlocking::ERROR_CODE ), true ) ) {
			// Lockouts and IP/country blocks log their own
			// throttled events; per-retry entries would flood.
			return;
		}

		// Sample failed-login entries per IP: a flood of failures
		// must not fill the capped log and evict real evidence.
		$ip = LoginProtection::current_ip();

		if ( '' !== $ip ) {
			$throttle_key = 'abss_failed_login_log_' . hash( 'sha256', $ip );

			if ( false !== get_transient( $throttle_key ) ) {
				return;
			}

			set_transient( $throttle_key, 1, self::FAILED_LOGIN_LOG_THROTTLE_TTL );
		}

		$canonical = LoginProtection::canonical_username( (string) $username );

		$this->log(
			'failed_login',
			sprintf(
				/* translators: %s: attempted username. */
				__( 'Failed login attempt for username %s.', 'ab-security-shield' ),
				$canonical
			),
			array(
				'user_id'    => 0,
				'user_login' => $canonical,
			)
		);
	}

	/**
	 * Log a newly created lockout.
	 *
	 * @param string $ip           Locked IP address.
	 * @param string $username     Locked username.
	 * @param int    $attempts     Failure count that triggered it.
	 * @return void
	 */
	public function log_lockout_created( $ip, $username, $attempts ) {
		$this->log(
			'lockout_created',
			sprintf(
				/* translators: 1: username, 2: IP address, 3: failed attempts. */
				__( 'Login locked for username %1$s from IP %2$s after %3$d failed attempts.', 'ab-security-shield' ),
				$username,
				$ip,
				(int) $attempts
			),
			array(
				'user_id'    => 0,
				'user_login' => (string) $username,
				'ip_address' => (string) $ip,
			)
		);
	}

	/**
	 * Log an admin unlocking a lockout.
	 *
	 * @param string $ip       Unlocked IP address.
	 * @param string $username Unlocked username.
	 * @return void
	 */
	public function log_lockout_unlocked( $ip, $username ) {
		$this->log(
			'lockout_unlocked',
			sprintf(
				/* translators: 1: username, 2: IP address. */
				__( 'Admin unlocked login for username %1$s from IP %2$s.', 'ab-security-shield' ),
				$username,
				$ip
			)
		);
	}

	/**
	 * Log user creation.
	 *
	 * @param int $user_id New user ID.
	 * @return void
	 */
	public function log_user_created( $user_id ) {
		$user  = get_userdata( $user_id );
		$login = $user ? $user->user_login : (string) $user_id;
		$roles = $user && ! empty( $user->roles ) ? implode( ', ', (array) $user->roles ) : '';

		$this->log(
			'user_created',
			sprintf(
				/* translators: 1: username, 2: roles. */
				__( 'User %1$s created with role %2$s.', 'ab-security-shield' ),
				$login,
				'' !== $roles ? $roles : __( 'none', 'ab-security-shield' )
			),
			array(
				'user_id'    => (int) $user_id,
				'user_login' => (string) $login,
			)
		);
	}

	/**
	 * Log user deletion.
	 *
	 * @param int    $user_id    Deleted user ID.
	 * @param int    $reassigned Reassignment target (unused).
	 * @param object $user       Deleted WP_User object.
	 * @return void
	 */
	public function log_user_deleted( $user_id, $reassigned, $user ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundBeforeLastUsed -- Reassignment target is part of the deleted_user signature.
		$login = is_object( $user ) && isset( $user->user_login ) ? (string) $user->user_login : (string) $user_id;

		$this->log(
			'user_deleted',
			sprintf(
				/* translators: %s: deleted username. */
				__( 'User %s deleted.', 'ab-security-shield' ),
				$login
			),
			array(
				'user_id'    => (int) $user_id,
				'user_login' => $login,
			)
		);
	}

	/**
	 * Log role changes.
	 *
	 * @param int      $user_id   User ID.
	 * @param string   $role      New role.
	 * @param string[] $old_roles Previous roles.
	 * @return void
	 */
	public function log_role_changed( $user_id, $role, $old_roles ) {
		$user  = get_userdata( $user_id );
		$login = $user ? $user->user_login : (string) $user_id;

		$this->log(
			'user_role_changed',
			sprintf(
				/* translators: 1: username, 2: old roles, 3: new role. */
				__( 'Role for user %1$s changed from %2$s to %3$s.', 'ab-security-shield' ),
				$login,
				! empty( $old_roles ) ? implode( ', ', (array) $old_roles ) : __( 'none', 'ab-security-shield' ),
				$role
			),
			array(
				'user_id'    => (int) $user_id,
				'user_login' => (string) $login,
			)
		);
	}

	/**
	 * Log plugin activation.
	 *
	 * @param string $plugin Plugin basename.
	 * @return void
	 */
	public function log_plugin_activated( $plugin ) {
		$this->log_plugin_event( 'plugin_activated', $plugin );
	}

	/**
	 * Log plugin deactivation.
	 *
	 * @param string $plugin Plugin basename.
	 * @return void
	 */
	public function log_plugin_deactivated( $plugin ) {
		$this->log_plugin_event( 'plugin_deactivated', $plugin );
	}

	/**
	 * Log plugin deletion.
	 *
	 * @param string $plugin  Plugin basename.
	 * @param bool   $deleted Whether deletion succeeded.
	 * @return void
	 */
	public function log_plugin_deleted( $plugin, $deleted ) {
		if ( $deleted ) {
			$this->log_plugin_event( 'plugin_deleted', $plugin );
		}
	}

	/**
	 * Log theme switch.
	 *
	 * @param string $new_name  New theme name.
	 * @param object $new_theme New WP_Theme object (unused).
	 * @param object $old_theme Old WP_Theme object.
	 * @return void
	 */
	public function log_theme_activated( $new_name, $new_theme, $old_theme ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundBeforeLastUsed -- Theme objects are part of the switch_theme signature.
		$old_name = is_object( $old_theme ) && method_exists( $old_theme, 'get' ) ? (string) $old_theme->get( 'Name' ) : '';

		$this->log(
			'theme_activated',
			'' !== $old_name
				? sprintf(
					/* translators: 1: old theme name, 2: new theme name. */
					__( 'Theme switched from %1$s to %2$s.', 'ab-security-shield' ),
					$old_name,
					$new_name
				)
				: sprintf(
					/* translators: %s: new theme name. */
					__( 'Theme switched to %s.', 'ab-security-shield' ),
					$new_name
				)
		);
	}

	/**
	 * Log theme deletion.
	 *
	 * @param string $stylesheet Theme stylesheet slug.
	 * @param bool   $deleted    Whether deletion succeeded.
	 * @return void
	 */
	public function log_theme_deleted( $stylesheet, $deleted ) {
		if ( $deleted ) {
			$this->log(
				'theme_deleted',
				sprintf(
					/* translators: %s: theme stylesheet slug. */
					__( 'Theme %s deleted.', 'ab-security-shield' ),
					$stylesheet
				)
			);
		}
	}

	/**
	 * Log plugin/theme/core installs and updates from the upgrader.
	 *
	 * @param object              $upgrader   Upgrader instance (unused).
	 * @param array<string,mixed> $hook_extra Type/action/items details.
	 * @return void
	 */
	public function log_upgrader_complete( $upgrader, $hook_extra ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundBeforeLastUsed -- Upgrader instance is part of the hook signature.
		if ( ! is_array( $hook_extra ) || empty( $hook_extra['type'] ) || empty( $hook_extra['action'] ) ) {
			return;
		}

		$type   = (string) $hook_extra['type'];
		$action = (string) $hook_extra['action'];

		if ( 'core' === $type ) {
			$this->log_core_updated( isset( $hook_extra['version'] ) ? (string) $hook_extra['version'] : '' );
			return;
		}

		if ( 'plugin' === $type ) {
			$items = array();
			if ( ! empty( $hook_extra['plugins'] ) && is_array( $hook_extra['plugins'] ) ) {
				$items = $hook_extra['plugins'];
			} elseif ( ! empty( $hook_extra['plugin'] ) ) {
				$items = array( $hook_extra['plugin'] );
			}

			foreach ( $items as $plugin ) {
				$this->log_plugin_event( 'install' === $action ? 'plugin_installed' : 'plugin_updated', (string) $plugin );
			}
			return;
		}

		if ( 'theme' === $type ) {
			$items = array();
			if ( ! empty( $hook_extra['themes'] ) && is_array( $hook_extra['themes'] ) ) {
				$items = $hook_extra['themes'];
			} elseif ( ! empty( $hook_extra['theme'] ) ) {
				$items = array( $hook_extra['theme'] );
			}

			foreach ( $items as $theme ) {
				if ( 'install' === $action ) {
					$this->log(
						'theme_installed',
						sprintf(
							/* translators: %s: theme stylesheet slug. */
							__( 'Theme %s installed.', 'ab-security-shield' ),
							(string) $theme
						)
					);
				} else {
					$this->log(
						'theme_updated',
						sprintf(
							/* translators: %s: theme stylesheet slug. */
							__( 'Theme %s updated.', 'ab-security-shield' ),
							(string) $theme
						)
					);
				}
			}
		}
	}

	/**
	 * Log a WordPress core update.
	 *
	 * @param string $version New WordPress version, when known.
	 * @return void
	 */
	public function log_core_updated( $version = '' ) {
		$this->log(
			'core_updated',
			'' !== (string) $version
				? sprintf(
					/* translators: %s: WordPress version. */
					__( 'WordPress updated to version %s.', 'ab-security-shield' ),
					(string) $version
				)
				: __( 'WordPress core updated.', 'ab-security-shield' )
		);
	}

	/**
	 * Log this plugin's settings changes by key name only.
	 * Values are never logged — one of them is an API key.
	 *
	 * @param mixed $old_value Previous settings.
	 * @param mixed $new_value New settings.
	 * @return void
	 */
	public function log_settings_changed( $old_value, $new_value ) {
		if ( ! is_array( $old_value ) || ! is_array( $new_value ) ) {
			return;
		}

		if ( Settings::defaults() === $new_value && Settings::defaults() !== $old_value ) {
			$this->log(
				'settings_reset',
				__( 'Security Shield settings reset to safe defaults.', 'ab-security-shield' )
			);
			return;
		}

		$changed = array();

		foreach ( $new_value as $key => $value ) {
			if ( ! array_key_exists( $key, $old_value ) || $old_value[ $key ] !== $value ) {
				$changed[] = $key;
			}
		}

		if ( empty( $changed ) ) {
			return;
		}

		$this->log(
			'settings_changed',
			sprintf(
				/* translators: %s: comma-separated setting key names. */
				__( 'Security Shield settings changed: %s.', 'ab-security-shield' ),
				implode( ', ', $changed )
			)
		);
	}

	// ------------------------------------------------------------------
	// Queries and pruning.
	// ------------------------------------------------------------------

	/**
	 * Fetch a page of events, newest first.
	 *
	 * @param int    $page       Page number, 1-based.
	 * @param int    $per_page   Rows per page.
	 * @param string $event_type Optional event type filter.
	 * @return array<int,object>
	 */
	public function get_events( $page = 1, $per_page = 20, $event_type = '' ) {
		global $wpdb;

		$page     = max( 1, (int) $page );
		$per_page = max( 1, min( 100, (int) $per_page ) );
		$offset   = ( $page - 1 ) * $per_page;

		if ( '' !== $event_type && isset( self::event_types()[ $event_type ] ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					'SELECT id, event_type, user_id, user_login, ip_address, description, created_at, prev_hash, row_hash FROM %i WHERE event_type = %s ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d',
					self::table_name(),
					$event_type,
					$per_page,
					$offset
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					'SELECT id, event_type, user_id, user_login, ip_address, description, created_at, prev_hash, row_hash FROM %i ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d',
					self::table_name(),
					$per_page,
					$offset
				)
			);
		}

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Count events, optionally filtered by type.
	 *
	 * @param string $event_type Optional event type filter.
	 * @return int
	 */
	public function count_events( $event_type = '' ) {
		global $wpdb;

		if ( '' !== $event_type && isset( self::event_types()[ $event_type ] ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
			$count = $wpdb->get_var(
				$wpdb->prepare(
					'SELECT COUNT(*) FROM %i WHERE event_type = %s',
					self::table_name(),
					$event_type
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
			$count = $wpdb->get_var(
				$wpdb->prepare( 'SELECT COUNT(*) FROM %i', self::table_name() )
			);
		}

		return (int) $count;
	}

	/**
	 * Query events with presentation filters (read-only).
	 *
	 * @param array<string,mixed> $filters {
	 *     Optional filters.
	 *
	 *     @type string[]|null $event_types Known types to include;
	 *                                      null = all, empty = none.
	 *     @type string        $ip          Exact IP address.
	 *     @type string        $user        Username substring.
	 *     @type string        $date_from   Y-m-d lower bound (UTC).
	 *     @type string        $date_to     Y-m-d upper bound (UTC).
	 * }
	 * @param int                 $page     Page number.
	 * @param int                 $per_page Rows per page.
	 * @return array{rows:array<int,object>,total:int}
	 */
	public function query_events( array $filters, $page = 1, $per_page = 20 ) {
		global $wpdb;

		$page     = max( 1, (int) $page );
		$per_page = max( 1, min( 100, (int) $per_page ) );
		$offset   = ( $page - 1 ) * $per_page;

		$where = array();
		$args  = array( self::table_name() );

		if ( isset( $filters['event_types'] ) && is_array( $filters['event_types'] ) ) {
			$known = self::event_types();
			$types = array_values(
				array_filter(
					array_unique( array_map( 'strval', $filters['event_types'] ) ),
					static function ( $type ) use ( $known ) {
						return isset( $known[ $type ] );
					}
				)
			);
			if ( empty( $types ) ) {
				return array(
					'rows'  => array(),
					'total' => 0,
				);
			}
			$where[] = 'event_type IN (' . implode( ', ', array_fill( 0, count( $types ), '%s' ) ) . ')';
			$args    = array_merge( $args, $types );
		}
		if ( ! empty( $filters['ip'] ) ) {
			$where[] = 'ip_address = %s';
			$args[]  = (string) $filters['ip'];
		}
		if ( ! empty( $filters['user'] ) ) {
			$where[] = 'user_login LIKE %s';
			$args[]  = '%' . $wpdb->esc_like( (string) $filters['user'] ) . '%';
		}
		if ( ! empty( $filters['date_from'] )
			&& preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string) $filters['date_from'] ) ) {
			$where[] = 'created_at >= %s';
			$args[]  = (string) $filters['date_from'] . ' 00:00:00';
		}
		if ( ! empty( $filters['date_to'] )
			&& preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string) $filters['date_to'] ) ) {
			$where[] = 'created_at <= %s';
			$args[]  = (string) $filters['date_to'] . ' 23:59:59';
		}

		$where_sql = empty( $where ) ? '' : ' WHERE ' . implode( ' AND ', $where );

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Custom plugin table; $where_sql contains only fixed fragments and generated %s placeholders, every value goes through prepare().
		$total = (int) $wpdb->get_var(
			$wpdb->prepare( "SELECT COUNT(*) FROM %i{$where_sql}", $args )
		);
		$rows  = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT id, event_type, user_id, user_login, ip_address, description, created_at, prev_hash, row_hash FROM %i{$where_sql} ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d",
				array_merge( $args, array( $per_page, $offset ) )
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber

		return array(
			'rows'  => is_array( $rows ) ? $rows : array(),
			'total' => $total,
		);
	}

	/**
	 * Count events by type since a timestamp (UTC storage).
	 * Unknown types are ignored; every requested known type is
	 * present in the result, zero-filled. One bounded,
	 * prepared GROUP BY query over the indexed columns.
	 *
	 * @param string[] $event_types Event type keys to count.
	 * @param int      $since       Unix timestamp lower bound.
	 * @return array<string,int> Counts by event type.
	 */
	public function count_by_type_since( array $event_types, $since ) {
		global $wpdb;

		$known  = self::event_types();
		$types  = array();
		$counts = array();

		foreach ( $event_types as $type ) {
			if ( isset( $known[ $type ] ) && ! isset( $counts[ $type ] ) ) {
				$types[]         = $type;
				$counts[ $type ] = 0;
			}
		}

		if ( empty( $types ) ) {
			return $counts;
		}

		$placeholders = implode( ', ', array_fill( 0, count( $types ), '%s' ) );
		$args         = array_merge(
			array( self::table_name() ),
			$types,
			array( gmdate( 'Y-m-d H:i:s', (int) $since ) )
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement below.
		$rows = $wpdb->get_results(
			// phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- One %s placeholder per validated event type is generated above; sniff cannot count them.
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Only generated %s placeholders are interpolated; every value goes through prepare().
				"SELECT event_type, COUNT(*) AS total FROM %i WHERE event_type IN ({$placeholders}) AND created_at >= %s GROUP BY event_type",
				$args
			)
		);

		foreach ( (array) $rows as $row ) {
			if ( isset( $row->event_type, $counts[ $row->event_type ] ) ) {
				$counts[ $row->event_type ] = (int) $row->total;
			}
		}

		return $counts;
	}

	/**
	 * Delete entries older than the retention setting.
	 * Runs daily via cron and in bounded batches on write.
	 *
	 * @return void
	 */
	public function prune_expired() {
		try {
			global $wpdb;

			$retention = max( 7, min( 365, (int) Settings::get( 'activity_log_retention_days', 30 ) ) );
			$before    = gmdate( 'Y-m-d H:i:s', $this->now() - ( $retention * DAY_IN_SECONDS ) );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
			$wpdb->query(
				$wpdb->prepare(
					'DELETE FROM %i WHERE created_at < %s LIMIT 500',
					self::table_name(),
					$before
				)
			);
		} catch ( Throwable $e ) {
			return;
		}
	}

	/**
	 * Activity log table name.
	 *
	 * @return string
	 */
	public static function table_name() {
		global $wpdb;

		return $wpdb->prefix . 'abss_activity_log';
	}

	/**
	 * Create/upgrade the table when the schema version is behind.
	 *
	 * @return void
	 */
	public static function ensure_table_if_needed() {
		if ( (int) get_option( LoginProtection::DB_VERSION_OPTION, 0 ) >= self::DB_VERSION ) {
			return;
		}

		// Login attempts table is schema version 1; make sure it
		// exists too on a fresh install where order may vary.
		LoginProtection::ensure_table_if_needed();
		self::create_table();
		update_option( LoginProtection::DB_VERSION_OPTION, self::DB_VERSION, false );
	}

	/**
	 * Create the activity log table via dbDelta.
	 *
	 * @return void
	 */
	public static function create_table() {
		global $wpdb;

		if ( ! function_exists( 'dbDelta' ) && file_exists( ABSPATH . 'wp-admin/includes/upgrade.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		}

		$table   = self::table_name();
		$charset = $wpdb->get_charset_collate();

		$sql = "CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			event_type varchar(50) NOT NULL,
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			user_login varchar(191) NOT NULL DEFAULT '',
			ip_address varchar(45) NOT NULL DEFAULT '',
			description varchar(255) NOT NULL DEFAULT '',
			created_at datetime NOT NULL,
			prev_hash varchar(64) NOT NULL DEFAULT '',
			row_hash varchar(64) NOT NULL DEFAULT '',
			PRIMARY KEY  (id),
			KEY event_type (event_type),
			KEY created_at (created_at),
			KEY user_id (user_id)
		) {$charset};";

		dbDelta( $sql );
	}

	/**
	 * Keep the daily prune schedule in sync with the enabled setting.
	 *
	 * @return void
	 */
	private function sync_prune_schedule() {
		if ( $this->is_enabled() ) {
			if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
				wp_schedule_event( $this->now() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK );
			}
		} elseif ( wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
		}
	}

	/**
	 * Bounded, gated prune on write: expired rows plus the hard
	 * row cap (failed-login rows evicted first), so an attack
	 * flooding failed logins cannot grow the table without
	 * limit or evict genuine evidence.
	 *
	 * @return void
	 */
	private function prune_on_write() {
		// Gate: at most one prune run per PRUNE_GATE_TTL, so log
		// inserts do not each pay a DELETE + COUNT(*). The daily
		// cron prune still enforces retention.
		if ( false !== get_transient( 'abss_log_prune_gate' ) ) {
			return;
		}

		set_transient( 'abss_log_prune_gate', 1, self::PRUNE_GATE_TTL );

		$this->prune_expired();

		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$total = (int) $wpdb->get_var(
			$wpdb->prepare( 'SELECT COUNT(*) FROM %i', self::table_name() )
		);

		$max_rows = self::max_rows();

		if ( $total <= $max_rows ) {
			return;
		}

		$excess = min( 500, $total - $max_rows );

		// Cap eviction removes oldest failed-login entries first,
		// so a failure flood cannot push out admin logins,
		// settings changes and other genuine evidence. Only if
		// failed-login rows alone cannot cover the excess are
		// other oldest rows removed.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$deleted = $wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE event_type = %s ORDER BY created_at ASC, id ASC LIMIT %d',
				self::table_name(),
				'failed_login',
				$excess
			)
		);

		$remaining = $excess - ( false === $deleted ? 0 : (int) $deleted );

		if ( $remaining > 0 ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
			$wpdb->query(
				$wpdb->prepare(
					'DELETE FROM %i ORDER BY created_at ASC, id ASC LIMIT %d',
					self::table_name(),
					$remaining
				)
			);
		}
	}

	/**
	 * Shared plugin-event logger.
	 *
	 * @param string $event_type Event type key.
	 * @param string $plugin     Plugin basename.
	 * @return void
	 */
	private function log_plugin_event( $event_type, $plugin ) {
		$templates = array(
			'plugin_installed'   => 'installed',
			'plugin_activated'   => 'activated',
			'plugin_deactivated' => 'deactivated',
			'plugin_deleted'     => 'deleted',
			'plugin_updated'     => 'updated',
		);

		if ( isset( $templates[ $event_type ] ) ) {
			$this->log(
				$event_type,
				sprintf(
					/* translators: 1: plugin basename, 2: action word such as activated. */
					__( 'Plugin %1$s %2$s.', 'ab-security-shield' ),
					(string) $plugin,
					$templates[ $event_type ]
				)
			);
		}
	}

	/**
	 * Effective row cap: activity_log_max_rows setting when
	 * present (read with a fallback default until the settings
	 * screen exposes it), clamped to a sane range, else the
	 * built-in MAX_ROWS.
	 *
	 * @return int
	 */
	public static function max_rows() {
		$value = Settings::get( 'activity_log_max_rows', null );

		if ( null === $value ) {
			$stored = get_option( Settings::OPTION_NAME, array() );
			$value  = is_array( $stored ) && isset( $stored['activity_log_max_rows'] )
				? $stored['activity_log_max_rows']
				: self::MAX_ROWS;
		}

		return max( 100, min( 100000, (int) $value ) );
	}

	/**
	 * HMAC for one row over its predecessor hash and fields.
	 *
	 * @param string              $prev_hash Previous row hash ('' for the first chained row).
	 * @param array<string,mixed> $row       Row fields.
	 * @return string Hex HMAC-SHA256.
	 */
	public static function row_hash( $prev_hash, array $row ) {
		$key = hash( 'sha256', wp_salt( 'auth' ) . '|' . wp_salt( 'secure_auth' ) . '|abss-activity-log', true );

		return hash_hmac(
			'sha256',
			implode(
				'|',
				array(
					(string) $prev_hash,
					isset( $row['event_type'] ) ? (string) $row['event_type'] : '',
					isset( $row['user_id'] ) ? (string) (int) $row['user_id'] : '0',
					isset( $row['user_login'] ) ? (string) $row['user_login'] : '',
					isset( $row['ip_address'] ) ? (string) $row['ip_address'] : '',
					isset( $row['description'] ) ? (string) $row['description'] : '',
					isset( $row['created_at'] ) ? (string) $row['created_at'] : '',
				)
			),
			$key
		);
	}

	/**
	 * Hash of the newest stored row, or '' when the log is
	 * empty or the newest row predates the chain.
	 *
	 * @return string
	 */
	private function last_row_hash() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, row_hash FROM %i WHERE id IN (SELECT MAX(id) FROM %i)',
				self::table_name(),
				self::table_name()
			)
		);

		$latest = null;
		foreach ( (array) $rows as $row ) {
			if ( isset( $row->id ) && ( null === $latest || (int) $row->id > (int) $latest->id ) ) {
				$latest = $row;
			}
		}

		return null !== $latest && isset( $latest->row_hash ) && is_string( $latest->row_hash )
			? $latest->row_hash
			: '';
	}

	/**
	 * Verify the hash chain over the most recent $limit
	 * stored rows, oldest first within that window. When
	 * older rows exist beyond the window, the window head
	 * counts as unverifiable prefix (its predecessor link
	 * was not checked).
	 *
	 * Admin-tool entry point (capability/nonce checks belong
	 * to the calling screen).
	 *
	 * @param int $limit Maximum rows to check.
	 * @return array{ok:bool,checked:int,unverifiable_prefix:int,broken_at_id:int,forks:int,message:string}
	 *         ok is true only when every chained row verifies;
	 *         unverifiable_prefix counts pre-chain (or pruned-
	 *         head) rows that cannot be checked and are NOT
	 *         claimed as verified.
	 */
	public function verify_chain( $limit = 10000 ) {
		global $wpdb;

		$limit = max( 1, min( 100000, (int) $limit ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, event_type, user_id, user_login, ip_address, description, created_at, prev_hash, row_hash FROM %i ORDER BY id DESC LIMIT %d',
				self::table_name(),
				$limit
			)
		);

		$result = array(
			'ok'                  => true,
			'checked'             => 0,
			'unverifiable_prefix' => 0,
			'broken_at_id'        => 0,
			'forks'               => 0,
			'message'             => '',
		);

		$previous_hash = null;
		$seen_hashes   = array();
		$rows          = (array) $rows;

		// Chain order is insertion (ID) order.
		usort(
			$rows,
			static function ( $a, $b ) {
				$a_id = isset( $a->id ) ? (int) $a->id : 0;
				$b_id = isset( $b->id ) ? (int) $b->id : 0;
				return $a_id - $b_id;
			}
		);

		foreach ( $rows as $row ) {
			$row_hash  = isset( $row->row_hash ) ? (string) $row->row_hash : '';
			$prev_hash = isset( $row->prev_hash ) ? (string) $row->prev_hash : '';

			if ( '' === $row_hash ) {
				if ( null !== $previous_hash ) {
					// An unhashed row after chained rows is
					// an insertion or a stripped hash.
					$result['ok']           = false;
					$result['broken_at_id'] = isset( $row->id ) ? (int) $row->id : 0;
					$result['message']      = __( 'An unhashed row appears after chained rows; the log may have been tampered with.', 'ab-security-shield' );
					return $result;
				}
				++$result['unverifiable_prefix'];
				continue;
			}

			$fields = array(
				'event_type'  => isset( $row->event_type ) ? (string) $row->event_type : '',
				'user_id'     => isset( $row->user_id ) ? (int) $row->user_id : 0,
				'user_login'  => isset( $row->user_login ) ? (string) $row->user_login : '',
				'ip_address'  => isset( $row->ip_address ) ? (string) $row->ip_address : '',
				'description' => isset( $row->description ) ? (string) $row->description : '',
				'created_at'  => isset( $row->created_at ) ? (string) $row->created_at : '',
			);

			if ( ! hash_equals( self::row_hash( $prev_hash, $fields ), $row_hash ) ) {
				$result['ok']           = false;
				$result['broken_at_id'] = isset( $row->id ) ? (int) $row->id : 0;
				$result['message']      = __( 'A log row does not match its hash; it may have been edited.', 'ab-security-shield' );
				return $result;
			}

			if ( null !== $previous_hash && ! hash_equals( $previous_hash, $prev_hash ) ) {
				if ( isset( $seen_hashes[ $prev_hash ] ) ) {
					// Concurrent inserts forked the chain:
					// the predecessor exists, just not
					// immediately before this row.
					++$result['forks'];
				} else {
					$result['ok']           = false;
					$result['broken_at_id'] = isset( $row->id ) ? (int) $row->id : 0;
					$result['message']      = __( 'A log row does not link to its predecessor; rows may have been deleted or reordered.', 'ab-security-shield' );
					return $result;
				}
			}

			if ( null === $previous_hash && '' !== $prev_hash && 0 === $result['unverifiable_prefix'] ) {
				// Head links to a pruned predecessor: its own
				// HMAC verified above, the link cannot.
				$result['unverifiable_prefix'] = 1;
			}

			$previous_hash            = $row_hash;
			$seen_hashes[ $row_hash ] = true;
			++$result['checked'];
		}

		$result['message'] = $result['unverifiable_prefix'] > 0
			? __( 'Chained rows verified. Older rows predate the hash chain (or were pruned) and cannot be verified.', 'ab-security-shield' )
			: __( 'Activity log hash chain verified.', 'ab-security-shield' );

		return $result;
	}

	/**
	 * Last scheduled/manual chain-verification state.
	 *
	 * @return array{last_verified_at:int,ok:bool,checked:int,unverifiable_prefix:int,broken_at_id:int,forks:int}
	 */
	public function chain_state() {
		$stored = get_option( self::CHAIN_STATE_OPTION, array() );
		$stored = is_array( $stored ) ? $stored : array();

		return array(
			'last_verified_at'    => isset( $stored['last_verified_at'] ) ? (int) $stored['last_verified_at'] : 0,
			'ok'                  => ! isset( $stored['ok'] ) || (bool) $stored['ok'],
			'checked'             => isset( $stored['checked'] ) ? (int) $stored['checked'] : 0,
			'unverifiable_prefix' => isset( $stored['unverifiable_prefix'] ) ? (int) $stored['unverifiable_prefix'] : 0,
			'broken_at_id'        => isset( $stored['broken_at_id'] ) ? (int) $stored['broken_at_id'] : 0,
			'forks'               => isset( $stored['forks'] ) ? (int) $stored['forks'] : 0,
		);
	}

	/**
	 * Scheduled (daily cron) chain verification. Stores
	 * the result for the admin screen and, on a break,
	 * logs + alerts via the activity_log_chain_broken
	 * event — but only on transition (previous state OK,
	 * or a different broken row), so a known break does
	 * not re-alert every day. A break that later verifies
	 * clean again is logged once as verified. The alert
	 * row itself is appended to the chain like any event;
	 * it does not repair or hide the break, and the next
	 * verification still reports the original broken row.
	 *
	 * @return array{ok:bool,checked:int,unverifiable_prefix:int,broken_at_id:int,forks:int,message:string}
	 */
	public function verify_chain_scheduled() {
		$previous = $this->chain_state();
		$result   = $this->verify_chain();

		update_option(
			self::CHAIN_STATE_OPTION,
			array(
				'last_verified_at'    => $this->now(),
				'ok'                  => (bool) $result['ok'],
				'checked'             => (int) $result['checked'],
				'unverifiable_prefix' => (int) $result['unverifiable_prefix'],
				'broken_at_id'        => (int) $result['broken_at_id'],
				'forks'               => (int) $result['forks'],
			),
			false
		);

		if ( ! $result['ok']
			&& ( $previous['ok'] || $previous['broken_at_id'] !== (int) $result['broken_at_id'] ) ) {
			$this->log(
				'activity_log_chain_broken',
				sprintf(
					/* translators: %d: log row ID where verification failed. */
					__( 'Activity log hash chain verification FAILED at row #%d: a row was edited, deleted or reordered, or its hash was stripped. Treat this as possible tampering and investigate.', 'ab-security-shield' ),
					(int) $result['broken_at_id']
				)
			);
		} elseif ( $result['ok'] && ! $previous['ok'] && $previous['last_verified_at'] > 0 ) {
			$this->log(
				'activity_log_chain_verified',
				__( 'Activity log hash chain verifies clean again after a previously reported break.', 'ab-security-shield' )
			);
		}

		return $result;
	}

	/**
	 * Keep the daily chain-verification schedule in sync
	 * with its setting. Runs even when log storage is off
	 * (existing rows can still be tampered with, and the
	 * alert event fires without storage).
	 *
	 * @return void
	 */
	private function sync_chain_verify_schedule() {
		if ( ! function_exists( 'wp_next_scheduled' ) ) {
			return;
		}

		if ( (bool) Settings::get( 'activity_log_chain_verify_enabled', true ) ) {
			if ( ! wp_next_scheduled( self::CHAIN_VERIFY_CRON_HOOK ) ) {
				wp_schedule_event( $this->now() + DAY_IN_SECONDS, 'daily', self::CHAIN_VERIFY_CRON_HOOK );
			}
		} elseif ( wp_next_scheduled( self::CHAIN_VERIFY_CRON_HOOK ) ) {
			wp_clear_scheduled_hook( self::CHAIN_VERIFY_CRON_HOOK );
		}
	}

	/**
	 * Current user's login name, or empty when logged out.
	 *
	 * @return string
	 */
	private function current_user_login() {
		$user = wp_get_current_user();

		return is_object( $user ) && isset( $user->user_login ) ? (string) $user->user_login : '';
	}

	/**
	 * Current Unix timestamp (injectable clock for tests).
	 *
	 * @return int
	 */
	private function now() {
		return null !== $this->clock ? (int) call_user_func( $this->clock ) : time();
	}
}
