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
	 * 1 = login attempts, 2 = activity log.
	 */
	const DB_VERSION = 2;

	/**
	 * Daily prune cron hook.
	 */
	const CRON_HOOK = 'abss_prune_activity_log';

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

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom plugin table; values bound by $wpdb->insert().
			$inserted = $wpdb->insert(
				self::table_name(),
				array(
					'event_type'  => $event_type,
					'user_id'     => $user_id,
					'user_login'  => substr( sanitize_text_field( $user_login ), 0, 191 ),
					'ip_address'  => $ip,
					'description' => substr( self::redact_secrets( sanitize_text_field( (string) $description ) ), 0, 255 ),
					'created_at'  => gmdate( 'Y-m-d H:i:s', $this->now() ),
				),
				array( '%s', '%d', '%s', '%s', '%s', '%s' )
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

		$api_key = (string) Settings::get( 'vulnerability_api_key', '' );
		if ( '' !== $api_key ) {
			$description = str_replace( $api_key, '[redacted]', $description );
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
					'SELECT id, event_type, user_id, user_login, ip_address, description, created_at FROM %i WHERE event_type = %s ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d',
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
					'SELECT id, event_type, user_id, user_login, ip_address, description, created_at FROM %i ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d',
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

		if ( $total <= self::MAX_ROWS ) {
			return;
		}

		$excess = min( 500, $total - self::MAX_ROWS );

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
