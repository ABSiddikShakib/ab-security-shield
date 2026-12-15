<?php
/**
 * Guided setup wizard: state, presets, step application and
 * the dashboard "suggested next steps" checklist.
 *
 * The wizard never writes settings directly: every change
 * goes through Settings::update(), so the same sanitisation
 * and validation as the settings screen applies. Secrets
 * (CAPTCHA keys) are never stored in wizard state and never
 * written to the activity log. Every step can be skipped,
 * the whole wizard can be skipped, and it can be re-run at
 * any time from the dashboard.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Setup wizard state and logic.
 */
class SetupWizard {

	/**
	 * Option storing wizard progress (autoload disabled).
	 */
	const OPTION_NAME = 'abss_setup_wizard';

	/**
	 * Transient set on fresh activation to redirect once to
	 * the wizard on the next admin load.
	 */
	const REDIRECT_TRANSIENT = 'abss_setup_wizard_redirect';

	/**
	 * Wizard steps in order: key => title.
	 *
	 * @return array<string,string>
	 */
	public static function steps() {
		return array(
			'preset'  => __( 'Site type', 'ab-security-shield' ),
			'login'   => __( 'Login protection & two-factor', 'ab-security-shield' ),
			'waf'     => __( 'Web application firewall', 'ab-security-shield' ),
			'bot'     => __( 'Bot protection / CAPTCHA', 'ab-security-shield' ),
			'malware' => __( 'Malware scan', 'ab-security-shield' ),
			'backup'  => __( 'Backup', 'ab-security-shield' ),
			'email'   => __( 'Email alerts', 'ab-security-shield' ),
			'central' => __( 'Central management', 'ab-security-shield' ),
			'finish'  => __( 'Finish', 'ab-security-shield' ),
		);
	}

	/**
	 * Ordered step keys.
	 *
	 * @return string[]
	 */
	public static function step_keys() {
		return array_keys( self::steps() );
	}

	/**
	 * Default wizard state.
	 *
	 * @return array<string,mixed>
	 */
	public static function default_state() {
		$steps = array();
		foreach ( self::step_keys() as $key ) {
			$steps[ $key ] = array(
				'status'       => 'pending',
				'changes'      => array(),
				'snapshot'     => array(),
				'snapshot_at'  => 0,
				'snapshot_sig' => '',
			);
		}
		return array(
			'status'              => 'pending',
			'fresh_install'       => false,
			'banner_dismissed'    => false,
			'current_step'        => 'preset',
			'preset'              => '',
			'steps'               => $steps,
			'checklist_dismissed' => array(),
			'started_at'          => 0,
			'completed_at'        => 0,
		);
	}

	/**
	 * Current wizard state, sanitised against the defaults.
	 *
	 * @return array<string,mixed>
	 */
	public static function get_state() {
		$stored = get_option( self::OPTION_NAME, null );
		if ( ! is_array( $stored ) ) {
			return self::default_state();
		}
		$state = array_merge( self::default_state(), $stored );
		if ( ! in_array( $state['status'], array( 'pending', 'banner', 'in_progress', 'completed', 'skipped' ), true ) ) {
			$state['status'] = 'pending';
		}
		if ( ! in_array( $state['current_step'], self::step_keys(), true ) ) {
			$state['current_step'] = 'preset';
		}
		$steps = array();
		foreach ( self::step_keys() as $key ) {
			$step          = isset( $stored['steps'][ $key ] ) && is_array( $stored['steps'][ $key ] )
				? $stored['steps'][ $key ] : array();
			$steps[ $key ] = array(
				'status'       => isset( $step['status'] ) && in_array( $step['status'], array( 'pending', 'applied', 'skipped', 'undone' ), true )
					? $step['status'] : 'pending',
				'changes'      => isset( $step['changes'] ) && is_array( $step['changes'] ) ? $step['changes'] : array(),
				'snapshot'     => isset( $step['snapshot'] ) && is_array( $step['snapshot'] ) ? $step['snapshot'] : array(),
				'snapshot_at'  => isset( $step['snapshot_at'] ) ? (int) $step['snapshot_at'] : 0,
				'snapshot_sig' => isset( $step['snapshot_sig'] ) && is_string( $step['snapshot_sig'] ) ? $step['snapshot_sig'] : '',
			);
		}
		$state['steps']               = $steps;
		$state['fresh_install']       = ! empty( $state['fresh_install'] );
		$state['banner_dismissed']    = ! empty( $state['banner_dismissed'] );
		$state['checklist_dismissed'] = isset( $state['checklist_dismissed'] ) && is_array( $state['checklist_dismissed'] )
			? array_values( array_filter( array_map( 'strval', $state['checklist_dismissed'] ) ) )
			: array();
		return $state;
	}

	/**
	 * Whether wizard state has ever been stored.
	 *
	 * @return bool
	 */
	public static function has_state() {
		return null !== get_option( self::OPTION_NAME, null );
	}

	/**
	 * Persist wizard state.
	 *
	 * @param array<string,mixed> $state State to store.
	 * @return void
	 */
	private static function save_state( array $state ) {
		update_option( self::OPTION_NAME, $state, false );
	}

	/**
	 * Fresh activation: wizard pending + one-time redirect.
	 * Existing wizard state is never reset by activation.
	 *
	 * @return void
	 */
	public static function initialize_fresh() {
		if ( self::has_state() ) {
			return;
		}
		$state                  = self::default_state();
		$state['status']        = 'pending';
		$state['fresh_install'] = true;
		self::save_state( $state );
		set_transient( self::REDIRECT_TRANSIENT, 1, 300 );
	}

	/**
	 * Upgrade of an existing install that predates the
	 * wizard: show a dismissible banner once, never force a
	 * redirect. Called from Plugin::run() when the stored
	 * version differs, before the version option updates.
	 *
	 * @param mixed $previous_version Stored version before upgrade, or false.
	 * @return void
	 */
	public static function maybe_initialize_for_upgrade( $previous_version ) {
		if ( self::has_state() ) {
			return;
		}
		$state = self::default_state();
		if ( false === $previous_version || '' === $previous_version ) {
			// No recorded version: either a brand-new install
			// that has not activated yet or files copied in.
			// Treat stored settings as the existing-install
			// signal so configured sites only get the banner.
			$has_settings           = null !== get_option( Settings::OPTION_NAME, null );
			$state['status']        = $has_settings ? 'banner' : 'pending';
			$state['fresh_install'] = ! $has_settings;
		} else {
			$state['status'] = 'banner';
		}
		self::save_state( $state );
	}

	/**
	 * Whether the one-time banner should show.
	 *
	 * @return bool
	 */
	public static function should_show_banner() {
		$state = self::get_state();
		return ! $state['banner_dismissed']
			&& in_array( $state['status'], array( 'pending', 'banner', 'in_progress' ), true );
	}

	/**
	 * Dismiss the banner (wizard stays re-runnable).
	 *
	 * @return void
	 */
	public static function dismiss_banner() {
		$state                     = self::get_state();
		$state['banner_dismissed'] = true;
		self::save_state( $state );
	}

	/**
	 * Start or restart the wizard from step one. Applied
	 * settings are not undone; the summary resets so the new
	 * run records only its own changes.
	 *
	 * @return array<string,mixed> New state.
	 */
	public static function start() {
		$previous                     = self::get_state();
		$state                        = self::default_state();
		$state['status']              = 'in_progress';
		$state['fresh_install']       = $previous['fresh_install'];
		$state['banner_dismissed']    = true;
		$state['checklist_dismissed'] = $previous['checklist_dismissed'];
		$state['started_at']          = time();
		self::save_state( $state );
		delete_transient( self::REDIRECT_TRANSIENT );
		return $state;
	}

	/**
	 * Skip the whole wizard. Nothing is changed.
	 *
	 * @return void
	 */
	public static function skip_all() {
		$state                     = self::get_state();
		$state['status']           = 'skipped';
		$state['banner_dismissed'] = true;
		$state['completed_at']     = time();
		self::save_state( $state );
		delete_transient( self::REDIRECT_TRANSIENT );
		( new ActivityLog() )->log(
			'setup_wizard_skipped',
			__( 'Setup wizard skipped; no settings were changed by the wizard.', 'ab-security-shield' )
		);
	}

	/**
	 * Next step key after the given one, or '' at the end.
	 *
	 * @param string $step Current step key.
	 * @return string
	 */
	public static function next_step( $step ) {
		$keys  = self::step_keys();
		$index = array_search( $step, $keys, true );
		if ( false === $index || $index + 1 >= count( $keys ) ) {
			return '';
		}
		return $keys[ $index + 1 ];
	}

	/**
	 * Previous step key, or '' at the start.
	 *
	 * @param string $step Current step key.
	 * @return string
	 */
	public static function previous_step( $step ) {
		$keys  = self::step_keys();
		$index = array_search( $step, $keys, true );
		if ( false === $index || 0 === $index ) {
			return '';
		}
		return $keys[ $index - 1 ];
	}

	/**
	 * How long a wizard step snapshot stays undoable.
	 */
	const UNDO_TTL = 604800; // 7 days.

	/**
	 * Sign a step snapshot so a tampered wizard-state
	 * option cannot inject settings through Undo.
	 *
	 * @param string              $step     Step key.
	 * @param array<string,mixed> $snapshot Pre-step values.
	 * @param int                 $at       Snapshot timestamp.
	 * @return string
	 */
	private static function snapshot_signature( $step, array $snapshot, $at ) {
		$salt = function_exists( 'wp_salt' ) ? wp_salt() : 'abss';
		return hash_hmac( 'sha256', $step . '|' . $at . '|' . (string) wp_json_encode( $snapshot ), $salt );
	}

	/**
	 * Whether a step can currently be undone: it was
	 * applied, a signed snapshot exists and it has not
	 * expired. Secret keys never enter snapshots, so a
	 * step that only changed a secret has nothing to undo.
	 *
	 * @param string                   $step  Step key.
	 * @param array<string,mixed>|null $state Wizard state (loaded when null).
	 * @return bool
	 */
	public static function can_undo_step( $step, $state = null ) {
		if ( null === $state ) {
			$state = self::get_state();
		}
		if ( ! isset( $state['steps'][ $step ] ) ) {
			return false;
		}
		$record = $state['steps'][ $step ];
		return 'applied' === $record['status']
			&& ! empty( $record['snapshot'] )
			&& $record['snapshot_at'] > 0
			&& time() - $record['snapshot_at'] <= self::UNDO_TTL
			&& hash_equals(
				self::snapshot_signature( $step, $record['snapshot'], $record['snapshot_at'] ),
				(string) $record['snapshot_sig']
			);
	}

	/**
	 * Undo one applied step: restore the exact settings
	 * values from before that step was applied, mark the
	 * step undone and return to it so the admin can
	 * choose again (apply differently, skip, or leave).
	 * Caller must verify capability + nonce first.
	 *
	 * @param string $step Step key.
	 * @return bool Whether the undo happened.
	 */
	public static function undo_step( $step ) {
		$state = self::get_state();
		if ( ! self::can_undo_step( $step, $state ) ) {
			return false;
		}
		$snapshot = array_filter(
			$state['steps'][ $step ]['snapshot'],
			static function ( $value, $key ) {
				return SettingsUndo::is_snapshotable( $key );
			},
			ARRAY_FILTER_USE_BOTH
		);
		if ( ! empty( $snapshot ) ) {
			Settings::update( $snapshot );
		}
		$state['steps'][ $step ]['status']       = 'undone';
		$state['steps'][ $step ]['snapshot']     = array();
		$state['steps'][ $step ]['snapshot_at']  = 0;
		$state['steps'][ $step ]['snapshot_sig'] = '';
		$state['current_step']                   = $step;
		if ( 'completed' === $state['status'] || 'skipped' === $state['status'] ) {
			$state['status'] = 'in_progress';
		}
		self::save_state( $state );
		( new ActivityLog() )->log(
			'setup_wizard_undone',
			sprintf(
				/* translators: %s: wizard step title. */
				__( 'Setup wizard step undone: %s. Settings restored to their values from before that step.', 'ab-security-shield' ),
				self::steps()[ $step ]
			)
		);
		return true;
	}

	/**
	 * Move the wizard resume point to a step without
	 * changing anything (Back / Change / Revisit
	 * navigation). Applied steps keep their snapshot, so
	 * Undo stays available after going back.
	 *
	 * @param string $step Step key.
	 * @return string The step, or '' for an unknown step.
	 */
	public static function go_to_step( $step ) {
		if ( ! in_array( $step, self::step_keys(), true ) ) {
			return '';
		}
		$state = self::get_state();
		if ( 'in_progress' !== $state['status'] ) {
			$state = self::start();
		}
		$state['current_step'] = $step;
		self::save_state( $state );
		return $step;
	}

	/**
	 * Settings bundle for a site-type preset. 'custom' (and
	 * unknown names) change nothing. Bundles only use safe
	 * values: monitor modes, no risky hardening, no
	 * auto-update, no central role change.
	 *
	 * @param string $preset Preset key.
	 * @return array<string,mixed>
	 */
	public static function preset_bundle( $preset ) {
		$basic = array(
			'login_protection_enabled'           => true,
			'login_max_attempts'                 => 5,
			'login_lockout_minutes'              => 15,
			'login_ip_max_failures'              => 20,
			'login_progressive_delay'            => true,
			'login_captcha_after'                => 3,
			'login_suspicious_alerts'            => true,
			'waf_enabled'                        => true,
			'waf_mode'                           => 'monitor',
			'bot_protection_enabled'             => true,
			'bot_mode'                           => 'monitor',
			'bot_captcha_provider'               => 'builtin',
			'hardening_hide_wp_version'          => true,
			'hardening_block_author_enumeration' => true,
			'hardening_restrict_rest_users'      => true,
			'hardening_strong_admin_passwords'   => true,
			'hardening_security_headers'         => true,
			'file_integrity_enabled'             => true,
			'file_integrity_schedule'            => 'daily',
			'malware_scan_schedule'              => 'weekly',
			'activity_log_enabled'               => true,
			'alerts_enabled'                     => true,
			'weekly_report_enabled'              => true,
			'backup_schedule'                    => 'weekly',
			'backup_default_type'                => 'full',
			'backup_retention'                   => 5,
		);

		if ( 'basic' === $preset ) {
			return $basic;
		}
		if ( 'woo' === $preset ) {
			return array_merge(
				$basic,
				array(
					'bot_protect_login'         => true,
					'bot_protect_registration'  => true,
					'bot_protect_lost_password' => true,
					'bot_protect_comments'      => true,
					'bot_protect_checkout'      => true,
					'bot_protect_woo_account'   => true,
					'backup_schedule'           => 'daily',
					'backup_retention'          => 7,
					'hardening_csp_mode'        => 'report-only',
				)
			);
		}
		if ( 'agency' === $preset ) {
			return array_merge(
				$basic,
				array(
					'bot_protect_login'           => true,
					'bot_protect_registration'    => true,
					'bot_protect_lost_password'   => true,
					'bot_protect_comments'        => true,
					'bot_protect_checkout'        => true,
					'bot_protect_woo_account'     => true,
					'backup_schedule'             => 'daily',
					'backup_retention'            => 10,
					'malware_scan_schedule'       => 'daily',
					'file_integrity_schedule'     => 'twicedaily',
					'activity_log_retention_days' => 90,
					'hardening_csp_mode'          => 'report-only',
				)
			);
		}
		return array();
	}

	/**
	 * Preset labels and descriptions for the wizard UI.
	 *
	 * @return array<string,array{label:string,description:string}>
	 */
	public static function presets() {
		return array(
			'basic'  => array(
				'label'       => __( 'Blog / basic site', 'ab-security-shield' ),
				'description' => __( 'Login protection, WAF and bot protection in monitor mode, weekly malware scan and weekly backup. Recommended for blogs and brochure sites.', 'ab-security-shield' ),
			),
			'woo'    => array(
				'label'       => __( 'WooCommerce store', 'ab-security-shield' ),
				'description' => __( 'Basic preset plus bot protection on checkout and my-account forms, daily backups (keep 7) and CSP in report-only mode (blocks nothing). Monitor modes stay on so checkout cannot reject real customers yet.', 'ab-security-shield' ),
			),
			'agency' => array(
				'label'       => __( 'Agency / client site', 'ab-security-shield' ),
				'description' => __( 'WooCommerce preset plus daily malware scans, twice-daily file integrity, daily backups (keep 10) and 90-day activity log. Central management is chosen in its own step.', 'ab-security-shield' ),
			),
			'custom' => array(
				'label'       => __( 'Custom — change nothing here', 'ab-security-shield' ),
				'description' => __( 'Keep every current setting. The next steps still let you review each area one by one.', 'ab-security-shield' ),
			),
		);
	}

	/**
	 * Recommended preset for this site.
	 *
	 * @return string
	 */
	public static function recommended_preset() {
		return class_exists( 'WooCommerce' ) ? 'woo' : 'basic';
	}

	/**
	 * Human label for a setting key (wizard diffs/summary).
	 *
	 * @param string $key Setting key.
	 * @return string
	 */
	public static function setting_label( $key ) {
		$labels = array(
			'login_protection_enabled'           => __( 'Login protection', 'ab-security-shield' ),
			'login_max_attempts'                 => __( 'Failed logins before lockout', 'ab-security-shield' ),
			'login_lockout_minutes'              => __( 'Lockout minutes', 'ab-security-shield' ),
			'login_ip_max_failures'              => __( 'Per-IP failure limit (1 hour)', 'ab-security-shield' ),
			'login_progressive_delay'            => __( 'Progressive login delay', 'ab-security-shield' ),
			'login_captcha_after'                => __( 'Login CAPTCHA after failures', 'ab-security-shield' ),
			'login_suspicious_alerts'            => __( 'Suspicious-login alerts', 'ab-security-shield' ),
			'two_factor_enabled'                 => __( 'Authenticator-app two-factor (TOTP)', 'ab-security-shield' ),
			'passkeys_enabled'                   => __( 'Passkeys (second factor)', 'ab-security-shield' ),
			'two_factor_require_admins'          => __( 'Require two-factor for administrators', 'ab-security-shield' ),
			'waf_enabled'                        => __( 'Web application firewall', 'ab-security-shield' ),
			'waf_mode'                           => __( 'WAF mode', 'ab-security-shield' ),
			'bot_protection_enabled'             => __( 'Bot protection', 'ab-security-shield' ),
			'bot_mode'                           => __( 'Bot protection mode', 'ab-security-shield' ),
			'bot_captcha_provider'               => __( 'CAPTCHA provider', 'ab-security-shield' ),
			'bot_captcha_site_key'               => __( 'CAPTCHA site key', 'ab-security-shield' ),
			'bot_captcha_secret_key'             => __( 'CAPTCHA secret key', 'ab-security-shield' ),
			'bot_protect_login'                  => __( 'Bot protection: login form', 'ab-security-shield' ),
			'bot_protect_registration'           => __( 'Bot protection: registration form', 'ab-security-shield' ),
			'bot_protect_lost_password'          => __( 'Bot protection: lost-password form', 'ab-security-shield' ),
			'bot_protect_comments'               => __( 'Bot protection: comment form', 'ab-security-shield' ),
			'bot_protect_checkout'               => __( 'Bot protection: WooCommerce checkout', 'ab-security-shield' ),
			'bot_protect_woo_account'            => __( 'Bot protection: WooCommerce my-account', 'ab-security-shield' ),
			'hardening_hide_wp_version'          => __( 'Hide WordPress version', 'ab-security-shield' ),
			'hardening_block_author_enumeration' => __( 'Block author enumeration', 'ab-security-shield' ),
			'hardening_restrict_rest_users'      => __( 'Restrict REST user listing', 'ab-security-shield' ),
			'hardening_strong_admin_passwords'   => __( 'Strong administrator passwords', 'ab-security-shield' ),
			'hardening_security_headers'         => __( 'Security headers', 'ab-security-shield' ),
			'hardening_csp_mode'                 => __( 'Content Security Policy mode', 'ab-security-shield' ),
			'file_integrity_enabled'             => __( 'File integrity checks', 'ab-security-shield' ),
			'file_integrity_schedule'            => __( 'File integrity schedule', 'ab-security-shield' ),
			'malware_scan_schedule'              => __( 'Malware scan schedule', 'ab-security-shield' ),
			'activity_log_enabled'               => __( 'Activity log', 'ab-security-shield' ),
			'activity_log_retention_days'        => __( 'Activity log retention (days)', 'ab-security-shield' ),
			'alerts_enabled'                     => __( 'Email alerts', 'ab-security-shield' ),
			'alerts_email'                       => __( 'Alert recipient email', 'ab-security-shield' ),
			'weekly_report_enabled'              => __( 'Weekly security report', 'ab-security-shield' ),
			'backup_schedule'                    => __( 'Backup schedule', 'ab-security-shield' ),
			'backup_default_type'                => __( 'Backup type', 'ab-security-shield' ),
			'backup_retention'                   => __( 'Backups to keep', 'ab-security-shield' ),
			'central_role'                       => __( 'Central management role', 'ab-security-shield' ),
		);
		return isset( $labels[ $key ] ) ? $labels[ $key ] : $key;
	}

	/**
	 * Format a setting value for display. Secret values are
	 * never shown.
	 *
	 * @param string $key   Setting key.
	 * @param mixed  $value Value.
	 * @return string
	 */
	public static function format_value( $key, $value ) {
		if ( in_array( $key, array( 'bot_captcha_secret_key', 'vulnerability_api_key' ), true ) ) {
			return '' === (string) $value
				? __( '(not set)', 'ab-security-shield' )
				: __( '(set — hidden)', 'ab-security-shield' );
		}
		if ( is_bool( $value ) ) {
			return $value ? __( 'On', 'ab-security-shield' ) : __( 'Off', 'ab-security-shield' );
		}
		if ( is_array( $value ) ) {
			return sprintf(
				/* translators: %d: number of entries. */
				__( '%d entr(ies)', 'ab-security-shield' ),
				count( $value )
			);
		}
		$value = (string) $value;
		return '' === $value ? __( '(empty)', 'ab-security-shield' ) : $value;
	}

	/**
	 * Diff a settings bundle against current settings.
	 *
	 * @param array<string,mixed> $bundle Proposed values.
	 * @return array<int,array{key:string,label:string,from:string,to:string}>
	 */
	public static function diff_bundle( array $bundle ) {
		$current = Settings::all();
		$diff    = array();
		foreach ( $bundle as $key => $value ) {
			$existing = array_key_exists( $key, $current ) ? $current[ $key ] : null;
			if ( $existing !== $value ) {
				$diff[] = array(
					'key'   => $key,
					'label' => self::setting_label( $key ),
					'from'  => self::format_value( $key, $existing ),
					'to'    => self::format_value( $key, $value ),
				);
			}
		}
		return $diff;
	}

	/**
	 * Apply one wizard step from raw form values.
	 *
	 * Caller must verify capability + nonce first. Settings
	 * changes go through Settings::update() (validated save
	 * path). Returns the next step key, or an error message
	 * when input is invalid (step not advanced).
	 *
	 * @param string              $step Step key.
	 * @param array<string,mixed> $raw  Raw form values.
	 * @return array{ok:bool,next:string,error:string,changes:array<int,array<string,string>>}
	 */
	public static function apply_step( $step, array $raw ) {
		if ( ! in_array( $step, self::step_keys(), true ) ) {
			return array(
				'ok'      => false,
				'next'    => '',
				'error'   => __( 'Unknown setup step.', 'ab-security-shield' ),
				'changes' => array(),
			);
		}

		$state = self::get_state();
		if ( 'in_progress' !== $state['status'] ) {
			$state = self::start();
		}

		$values    = array();
		$notes     = array();
		$run_scan  = false;
		$send_test = false;

		switch ( $step ) {
			case 'preset':
				$preset = isset( $raw['preset'] ) && is_string( $raw['preset'] )
					? sanitize_key( $raw['preset'] ) : 'custom';
				if ( ! array_key_exists( $preset, self::presets() ) ) {
					$preset = 'custom';
				}
				$state['preset'] = $preset;
				$values          = self::preset_bundle( $preset );
				break;

			case 'login':
				$values['login_protection_enabled'] = ! empty( $raw['login_protection_enabled'] );
				$values['two_factor_enabled']       = ! empty( $raw['two_factor_enabled'] );
				$values['passkeys_enabled']         = ! empty( $raw['passkeys_enabled'] );
				$require                            = ! empty( $raw['two_factor_require_admins'] );
				if ( $require && ( $values['two_factor_enabled'] || $values['passkeys_enabled'] )
					&& function_exists( 'get_current_user_id' ) && get_current_user_id() > 0
					&& ! ( new TwoFactor() )->user_enrolled( get_current_user_id() )
					&& ! ( Settings::get( 'passkeys_enabled' ) && ( new WebAuthn() )->credential_count( get_current_user_id() ) > 0 ) ) {
					// Turning the requirement on before the
					// admin running the wizard has enrolled
					// would trap them on their profile mid-
					// wizard. Keep it off, say so, and let
					// them enable it after enrolling.
					$require = false;
					$notes[] = __( 'Require-two-factor stayed off because you have not enrolled yet — turning it on now would lock you out of wp-admin until you enrol. Enrol on your profile first, then enable it under Settings > Two-Factor & Sessions.', 'ab-security-shield' );
				}
				if ( $require && ! $values['two_factor_enabled'] && ! $values['passkeys_enabled'] ) {
					// Requiring a factor nobody can enrol in
					// would be a dead setting; keep it off and
					// say so in the summary.
					$require = false;
					$notes[] = __( 'Require-two-factor stayed off because neither TOTP nor passkeys were enabled in this step.', 'ab-security-shield' );
				}
				$values['two_factor_require_admins'] = $require;
				break;

			case 'waf':
				$values['waf_enabled'] = ! empty( $raw['waf_enabled'] );
				$mode                  = isset( $raw['waf_mode'] ) && is_string( $raw['waf_mode'] )
					? sanitize_key( $raw['waf_mode'] ) : 'monitor';
				$values['waf_mode']    = in_array( $mode, array( 'monitor', 'learning', 'block' ), true ) ? $mode : 'monitor';
				break;

			case 'bot':
				$values['bot_protection_enabled'] = ! empty( $raw['bot_protection_enabled'] );
				$mode                             = isset( $raw['bot_mode'] ) && is_string( $raw['bot_mode'] )
					? sanitize_key( $raw['bot_mode'] ) : 'monitor';
				$values['bot_mode']               = in_array( $mode, array( 'monitor', 'block' ), true ) ? $mode : 'monitor';
				$provider                         = isset( $raw['bot_captcha_provider'] ) && is_string( $raw['bot_captcha_provider'] )
					? sanitize_key( $raw['bot_captcha_provider'] ) : 'builtin';
				$values['bot_captcha_provider']   = in_array( $provider, array( 'builtin', 'turnstile', 'hcaptcha', 'recaptcha_v2', 'recaptcha_v3' ), true )
					? $provider : 'builtin';
				// Blank key fields keep the saved keys; keys are
				// only written when the admin typed new ones.
				// Validate the format here, before saving: an
				// invalid key must never reach Settings::update(),
				// whose sanitiser would store it as '' and wipe
				// the saved key while the diff still claimed
				// "(set — hidden)". Invalid input keeps the saved
				// key and is noted honestly in the summary.
				foreach ( array( 'bot_captcha_site_key', 'bot_captcha_secret_key' ) as $key_field ) {
					if ( ! isset( $raw[ $key_field ] ) || ! is_string( $raw[ $key_field ] ) || '' === trim( $raw[ $key_field ] ) ) {
						continue;
					}
					$typed_key = trim( $raw[ $key_field ] );
					if ( 1 === preg_match( '/^[A-Za-z0-9_\-]{8,256}$/', $typed_key ) ) {
						$values[ $key_field ] = $typed_key;
					} elseif ( '' !== (string) Settings::get( $key_field, '' ) ) {
						$notes[] = 'bot_captcha_secret_key' === $key_field
							? __( 'The CAPTCHA secret key was not saved: it contains characters providers do not issue (or is too short/long). The previously saved secret key was kept.', 'ab-security-shield' )
							: __( 'The CAPTCHA site key was not saved: it contains characters providers do not issue (or is too short/long). The previously saved site key was kept.', 'ab-security-shield' );
					} else {
						$notes[] = 'bot_captcha_secret_key' === $key_field
							? __( 'The CAPTCHA secret key was not saved: it contains characters providers do not issue (or is too short/long). No secret key is saved yet.', 'ab-security-shield' )
							: __( 'The CAPTCHA site key was not saved: it contains characters providers do not issue (or is too short/long). No site key is saved yet.', 'ab-security-shield' );
					}
				}
				if ( 'builtin' !== $values['bot_captcha_provider']
					&& '' === (string) Settings::get( 'bot_captcha_site_key', '' )
					&& ! isset( $values['bot_captcha_site_key'] ) ) {
					$notes[] = __( 'External CAPTCHA provider selected without keys: the built-in question is used until keys are saved under Settings > Bot protection / CAPTCHA.', 'ab-security-shield' );
				}
				break;

			case 'malware':
				$schedule                        = isset( $raw['malware_scan_schedule'] ) && is_string( $raw['malware_scan_schedule'] )
					? sanitize_key( $raw['malware_scan_schedule'] ) : 'weekly';
				$values['malware_scan_schedule'] = in_array( $schedule, array( 'off', 'daily', 'weekly' ), true ) ? $schedule : 'weekly';
				$run_scan                        = ! empty( $raw['run_scan_now'] );
				break;

			case 'backup':
				$schedule                      = isset( $raw['backup_schedule'] ) && is_string( $raw['backup_schedule'] )
					? sanitize_key( $raw['backup_schedule'] ) : 'weekly';
				$values['backup_schedule']     = in_array( $schedule, array( 'off', 'daily', 'weekly' ), true ) ? $schedule : 'weekly';
				$type                          = isset( $raw['backup_default_type'] ) && is_string( $raw['backup_default_type'] )
					? sanitize_key( $raw['backup_default_type'] ) : 'full';
				$values['backup_default_type'] = in_array( $type, array( 'full', 'database', 'files' ), true ) ? $type : 'full';
				$values['backup_retention']    = isset( $raw['backup_retention'] ) && is_numeric( $raw['backup_retention'] )
					? (int) $raw['backup_retention'] : 5;
				break;

			case 'email':
				$email = isset( $raw['alerts_email'] ) && is_string( $raw['alerts_email'] )
					? sanitize_email( trim( $raw['alerts_email'] ) ) : '';
				if ( '' !== $email && ! is_email( $email ) ) {
					return array(
						'ok'      => false,
						'next'    => $step,
						'error'   => __( 'That alert email address is not valid. Fix it or leave it blank to use the site admin email.', 'ab-security-shield' ),
						'changes' => array(),
					);
				}
				$values['alerts_email']          = $email;
				$values['alerts_enabled']        = ! empty( $raw['alerts_enabled'] );
				$values['weekly_report_enabled'] = ! empty( $raw['weekly_report_enabled'] );
				$send_test                       = ! empty( $raw['send_test_email'] );
				break;

			case 'central':
				$role                   = isset( $raw['central_role'] ) && is_string( $raw['central_role'] )
					? sanitize_key( $raw['central_role'] ) : 'standalone';
				$values['central_role'] = in_array( $role, array( 'standalone', 'agent', 'hub' ), true ) ? $role : 'standalone';
				break;

			case 'finish':
				// No settings on the finish step; applying it
				// completes the wizard.
				break;
		}

		$changes = self::diff_bundle( $values );
		// Snapshot the exact pre-step values (secrets
		// excluded) so this step can be undone later.
		$before   = Settings::all();
		$snapshot = array();
		foreach ( array_keys( $values ) as $key ) {
			if ( SettingsUndo::is_snapshotable( $key ) && array_key_exists( $key, $before ) ) {
				$snapshot[ $key ] = $before[ $key ];
			}
		}
		if ( ! empty( $values ) ) {
			Settings::update( $values );
		}

		if ( 'central' === $step && 'standalone' !== $values['central_role'] ) {
			CentralManagement::ensure_tables_if_needed();
			( new CentralManagement() )->sync_cron_schedule();
		}

		if ( $run_scan ) {
			$queued  = self::queue_malware_scan();
			$notes[] = $queued
				? __( 'First malware scan queued in the background. Results appear under Security Shield > Malware Scan.', 'ab-security-shield' )
				: __( 'A malware scan is already queued or running; no duplicate was created.', 'ab-security-shield' );
		}

		if ( $send_test ) {
			$sent    = ( new EmailAlerts() )->send_test_email();
			$notes[] = $sent
				? __( 'Test alert email sent. Check the inbox and spam folder.', 'ab-security-shield' )
				: __( 'Test alert email could not be sent. Check the recipient and site mail delivery (an SMTP plugin is often needed).', 'ab-security-shield' );
		}

		foreach ( $notes as $note ) {
			$changes[] = array(
				'key'   => 'note',
				'label' => __( 'Note', 'ab-security-shield' ),
				'from'  => '',
				'to'    => $note,
			);
		}

		$snapshot_at             = time();
		$state['steps'][ $step ] = array(
			'status'       => 'applied',
			'changes'      => $changes,
			'snapshot'     => $snapshot,
			'snapshot_at'  => $snapshot_at,
			'snapshot_sig' => self::snapshot_signature( $step, $snapshot, $snapshot_at ),
		);

		$next = self::next_step( $step );
		if ( 'finish' === $step || '' === $next ) {
			$state['status']       = 'completed';
			$state['current_step'] = 'finish';
			$state['completed_at'] = time();
			$next                  = '';
			( new ActivityLog() )->log(
				'setup_wizard_completed',
				__( 'Setup wizard completed.', 'ab-security-shield' )
			);
		} else {
			$state['current_step'] = $next;
			( new ActivityLog() )->log(
				'setup_wizard_step',
				sprintf(
					/* translators: 1: wizard step title, 2: number of settings changed. */
					__( 'Setup wizard step applied: %1$s (%2$d setting(s) changed).', 'ab-security-shield' ),
					self::steps()[ $step ],
					count( self::diff_bundle( $values ) )
				)
			);
		}
		self::save_state( $state );

		return array(
			'ok'      => true,
			'next'    => $next,
			'error'   => '',
			'changes' => $changes,
		);
	}

	/**
	 * Skip one step without changing anything.
	 *
	 * @param string $step Step key.
	 * @return string Next step key, or '' when finished.
	 */
	public static function skip_step( $step ) {
		if ( ! in_array( $step, self::step_keys(), true ) ) {
			return '';
		}
		$state = self::get_state();
		if ( 'in_progress' !== $state['status'] ) {
			$state = self::start();
		}
		// Skipping a step that was already applied (went
		// Back, then Skip) must not erase its changes or
		// its undo snapshot; it only advances.
		if ( 'applied' !== $state['steps'][ $step ]['status'] ) {
			$state['steps'][ $step ] = array(
				'status'       => 'skipped',
				'changes'      => array(),
				'snapshot'     => array(),
				'snapshot_at'  => 0,
				'snapshot_sig' => '',
			);
		}
		$next = self::next_step( $step );
		if ( 'finish' === $step || '' === $next ) {
			$state['status']       = 'completed';
			$state['current_step'] = 'finish';
			$state['completed_at'] = time();
			$next                  = '';
			( new ActivityLog() )->log(
				'setup_wizard_completed',
				__( 'Setup wizard completed (finish step skipped).', 'ab-security-shield' )
			);
		} else {
			$state['current_step'] = $next;
		}
		self::save_state( $state );
		return $next;
	}

	/**
	 * Queue one background malware scan (deduped).
	 *
	 * @return bool True when a new scan was queued.
	 */
	public static function queue_malware_scan() {
		if ( ! function_exists( 'wp_next_scheduled' ) || ! function_exists( 'wp_schedule_single_event' ) ) {
			return false;
		}
		if ( wp_next_scheduled( MalwareScan::FORCE_HOOK ) ) {
			return false;
		}
		$state = ( new MalwareScan() )->get_state();
		if ( isset( $state['status'] ) && 'running' === $state['status'] ) {
			return false;
		}
		return false !== wp_schedule_single_event( time() + 5, MalwareScan::FORCE_HOOK );
	}

	/**
	 * Dismiss one dashboard checklist suggestion.
	 *
	 * @param string $item_id Checklist item ID.
	 * @return void
	 */
	public static function dismiss_checklist_item( $item_id ) {
		$state = self::get_state();
		if ( ! in_array( $item_id, $state['checklist_dismissed'], true ) ) {
			$state['checklist_dismissed'][] = $item_id;
			self::save_state( $state );
		}
	}

	/**
	 * Dynamic "suggested next steps" checklist for the
	 * dashboard. Each item carries its real done/todo state
	 * and a direct link to where to click.
	 *
	 * @param int $user_id Current user ID (for 2FA enrolment).
	 * @return array<int,array{id:string,label:string,description:string,url:string,done:bool,dismissed:bool}>
	 */
	public static function suggested_steps( $user_id ) {
		$settings  = Settings::all();
		$state     = self::get_state();
		$dismissed = $state['checklist_dismissed'];

		$wizard_done = in_array( $state['status'], array( 'completed', 'skipped' ), true );
		$two_factor  = new TwoFactor();
		$enrolled    = $user_id > 0 && $two_factor->has_second_factor( $user_id );
		$scan_state  = ( new MalwareScan() )->get_state();
		$scan_done   = isset( $scan_state['status'] ) && 'never' !== $scan_state['status'];
		$backups     = array();
		try {
			$backups = ( new BackupManager() )->list_backups();
		} catch ( \Throwable $e ) {
			$backups = array();
		}

		$items = array(
			array(
				'id'          => 'run_wizard',
				'label'       => __( 'Run the setup wizard', 'ab-security-shield' ),
				'description' => __( 'Nine guided steps with safe recommendations. Every step can be skipped.', 'ab-security-shield' ),
				'url'         => add_query_arg( array( 'page' => 'ab-security-shield-setup' ), admin_url( 'admin.php' ) ),
				'done'        => $wizard_done,
			),
			array(
				'id'          => 'enrol_2fa',
				'label'       => __( 'Enrol in two-factor authentication', 'ab-security-shield' ),
				'description' => ( $settings['two_factor_enabled'] || ! empty( $settings['passkeys_enabled'] ) )
					? __( 'Add an authenticator app or passkey on your profile screen.', 'ab-security-shield' )
					: __( 'Two-factor is off. Enable TOTP or passkeys in settings, then enrol on your profile.', 'ab-security-shield' ),
				'url'         => ( $settings['two_factor_enabled'] || ! empty( $settings['passkeys_enabled'] ) )
					? admin_url( 'profile.php' )
					: Admin\SettingsPage::url_for_section( 'two_factor' ),
				'done'        => $enrolled,
			),
			array(
				'id'          => 'waf_block',
				'label'       => __( 'Switch the WAF from monitor to block', 'ab-security-shield' ),
				'description' => __( 'After a few days in monitor mode with no false positives in the activity log, block mode rejects attack patterns.', 'ab-security-shield' ),
				'url'         => Admin\SettingsPage::url_for_section( 'waf' ),
				'done'        => ! empty( $settings['waf_enabled'] ) && 'block' === $settings['waf_mode'],
			),
			array(
				'id'          => 'bot_block',
				'label'       => __( 'Switch bot protection from monitor to block', 'ab-security-shield' ),
				'description' => __( 'Review bot counters for false positives first, especially checkout, then switch to block.', 'ab-security-shield' ),
				'url'         => Admin\SettingsPage::url_for_section( 'bot' ),
				'done'        => ! empty( $settings['bot_protection_enabled'] ) && 'block' === $settings['bot_mode'],
			),
			array(
				'id'          => 'first_scan',
				'label'       => __( 'Run your first malware scan', 'ab-security-shield' ),
				'description' => __( 'Report-only scan against WordPress.org checksums plus local signatures. Nothing is deleted automatically.', 'ab-security-shield' ),
				'url'         => add_query_arg( array( 'page' => 'ab-security-shield-malware-scan' ), admin_url( 'admin.php' ) ),
				'done'        => $scan_done,
			),
			array(
				'id'          => 'first_backup',
				'label'       => __( 'Create your first backup', 'ab-security-shield' ),
				'description' => __( 'Database + wp-content backup with hash-verified restore. Download a copy off-site.', 'ab-security-shield' ),
				'url'         => add_query_arg( array( 'page' => 'ab-security-shield-backup' ), admin_url( 'admin.php' ) ),
				'done'        => ! empty( $backups ),
			),
			array(
				'id'          => 'backup_schedule',
				'label'       => __( 'Schedule automatic backups', 'ab-security-shield' ),
				'description' => __( 'Daily or weekly scheduled backups with retention, so a way back always exists.', 'ab-security-shield' ),
				'url'         => Admin\SettingsPage::url_for_section( 'backup' ),
				'done'        => 'off' !== $settings['backup_schedule'],
			),
		);

		foreach ( $items as $index => $item ) {
			$items[ $index ]['dismissed'] = in_array( $item['id'], $dismissed, true );
		}
		return $items;
	}
}
