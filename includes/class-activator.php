<?php
/**
 * Runs on plugin activation.
 *
 * Stores default settings, creates the login attempts,
 * activity log, WAF rate-limit, TOTP replay and WebAuthn
 * tables, records the version, and logs the activation
 * itself in the activity log.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use Throwable;

defined( 'ABSPATH' ) || exit;

/**
 * Activation handler.
 */
class Activator {

	/**
	 * Activate the plugin.
	 *
	 * @return void
	 */
	public static function activate() {
		// Fresh install = no stored settings yet. Only then
		// does the setup wizard redirect once on the next
		// admin load; reactivating a configured site never
		// interrupts the admin.
		$is_fresh_install = null === get_option( Settings::OPTION_NAME, null );
		Settings::ensure_defaults();
		if ( $is_fresh_install ) {
			SetupWizard::initialize_fresh();
		}
		LoginProtection::ensure_table_if_needed();
		ActivityLog::ensure_table_if_needed();
		WafRateLimit::ensure_table_if_needed();
		TwoFactor::ensure_replay_table_if_needed();
		WebAuthn::ensure_tables_if_needed();
		// Central tables only when a non-standalone role was
		// already chosen (reactivation); fresh installs stay
		// standalone and grow no central tables.
		if ( 'standalone' !== CentralManagement::role() ) {
			CentralManagement::ensure_tables_if_needed();
		}

		update_option( Settings::VERSION_OPTION, ABSS_VERSION, false );

		self::log_own_activation();
	}

	/**
	 * Record this plugin's own activation in the activity log.
	 *
	 * ActivityLog normally logs plugin activations from the
	 * activated_plugin hook, but on a normal activation that
	 * listener is not registered yet: the plugin was inactive
	 * when plugins_loaded fired, so Plugin::run() never ran
	 * in this request. Log directly here instead — unless
	 * the listener is already registered (the plugin was
	 * already loaded, e.g. network activation), in which
	 * case core fires activated_plugin right after this
	 * hook and the listener logs it, exactly once either
	 * way. The activity table was ensured above; if it
	 * still does not exist or logging fails, activation
	 * must not fail with it.
	 *
	 * @return void
	 */
	private static function log_own_activation() {
		if ( self::activity_log_listener_registered( 'activated_plugin', 'log_plugin_activated' ) ) {
			return;
		}
		try {
			( new ActivityLog() )->log_plugin_activated( ABSS_PLUGIN_BASENAME );
		} catch ( Throwable $e ) {
			unset( $e );
		}
	}

	/**
	 * Whether ActivityLog's listener for a hook is registered.
	 *
	 * Inspects the core $wp_filter registry (WP_Hook objects
	 * since WordPress 4.7; plain arrays tolerated) for an
	 * ActivityLog callback with the given method name.
	 *
	 * @param string $hook   Hook name.
	 * @param string $method ActivityLog method name.
	 * @return bool
	 */
	private static function activity_log_listener_registered( $hook, $method ) {
		global $wp_filter;

		if ( ! isset( $wp_filter[ $hook ] ) ) {
			return false;
		}
		$registered = $wp_filter[ $hook ];
		$callbacks  = is_object( $registered ) && isset( $registered->callbacks ) && is_array( $registered->callbacks )
			? $registered->callbacks
			: ( is_array( $registered ) ? $registered : array() );

		foreach ( $callbacks as $priority_callbacks ) {
			if ( ! is_array( $priority_callbacks ) ) {
				continue;
			}
			foreach ( $priority_callbacks as $entry ) {
				$callback = is_array( $entry ) && isset( $entry['function'] ) ? $entry['function'] : $entry;
				if ( ! is_array( $callback ) || ! isset( $callback[0], $callback[1] ) || $method !== $callback[1] ) {
					continue;
				}
				if ( $callback[0] instanceof ActivityLog
					|| ( is_string( $callback[0] ) && 'ABSecurityShield\ActivityLog' === ltrim( $callback[0], '\\' ) ) ) {
					return true;
				}
			}
		}

		return false;
	}
}
