<?php
/**
 * Standalone smoke test: bootstrap, activation, deactivation, uninstall.
 * Uses WordPress stubs — this is not a substitute for testing in a
 * real local WordPress install with Plugin Check.
 * Run: php tests/unit/smoke-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );

require __DIR__ . '/wp-stubs.php';
require __DIR__ . '/wp-admin-stubs.php';
require __DIR__ . '/fake-wpdb.php';
$GLOBALS['wpdb'] = new ABSS_Fake_WPDB();

$failures = 0;

function check( $label, $condition ) {
	global $failures;
	if ( $condition ) {
		echo "PASS  {$label}\n";
	} else {
		$failures++;
		echo "FAIL  {$label}\n";
	}
}

// Bootstrap the plugin exactly as WordPress would include it.
require dirname( __DIR__, 2 ) . '/ab-security-shield.php';

check( 'version constant defined', defined( 'ABSS_VERSION' ) && '2.4.4' === ABSS_VERSION );
check( 'activation hook registered', isset( $GLOBALS['abss_test_hooks']['activation'] ) );
check( 'deactivation hook registered', isset( $GLOBALS['abss_test_hooks']['deactivation'] ) );
check( 'plugins_loaded hook registered', isset( $GLOBALS['abss_test_hooks']['plugins_loaded'] ) );

// Fire plugins_loaded, then init, as WordPress would.
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}
// Translations must not load before init (that triggers
// WordPress's _load_textdomain_just_in_time notice).
check( 'textdomain not loaded before init', ! isset( $GLOBALS['abss_test_hooks']['textdomain'] ) );
$init_callbacks     = isset( $GLOBALS['abss_test_hooks']['init'] ) ? $GLOBALS['abss_test_hooks']['init'] : array();
$init_has_sensitive = false;
foreach ( $init_callbacks as $cb ) {
	if ( is_array( $cb ) && isset( $cb[1] ) && 'maybe_block_sensitive_file' === $cb[1] ) {
		$init_has_sensitive = true;
	}
}
check( 'init hook includes sensitive-file blocker', $init_has_sensitive );
foreach ( $init_callbacks as $callback ) {
	call_user_func( $callback );
}
check(
	'textdomain loaded on init with languages path',
	isset( $GLOBALS['abss_test_hooks']['textdomain'] )
		&& 'ab-security-shield' === $GLOBALS['abss_test_hooks']['textdomain'][0]
		&& 'ab-security-shield/languages' === $GLOBALS['abss_test_hooks']['textdomain'][1]
);
check( 'admin_menu hook registered in admin', isset( $GLOBALS['abss_test_hooks']['admin_menu'] ) );
check( 'admin_init hook registered in admin', isset( $GLOBALS['abss_test_hooks']['admin_init'] ) );


$activity_rows = static function ( $event_type ) {
	$rows = isset( $GLOBALS['wpdb']->tables['wp_abss_activity_log'] ) ? $GLOBALS['wpdb']->tables['wp_abss_activity_log'] : array();
	return array_values(
		array_filter(
			$rows,
			static function ( $row ) use ( $event_type ) {
				return isset( $row->event_type ) && $event_type === $row->event_type;
			}
		)
	);
};

// Activation stores defaults + version.
call_user_func( $GLOBALS['abss_test_hooks']['activation'] );
check( 'activation stores settings', is_array( get_option( 'abss_settings' ) ) );
check( 'activation stores version', '2.4.4' === get_option( 'abss_version' ) );
check( 'activation creates login table via dbDelta', false !== strpos( implode( ' ', $GLOBALS['abss_test_dbdelta'] ), 'wp_abss_login_attempts' ) );
check( 'rate-limit table created via dbDelta', false !== strpos( implode( ' ', $GLOBALS['abss_test_dbdelta'] ), 'wp_abss_rate_limits' ) );
check( 'totp replay table created via dbDelta', false !== strpos( implode( ' ', $GLOBALS['abss_test_dbdelta'] ), 'wp_abss_totp_replay' ) );
check( 'webauthn tables created via dbDelta', false !== strpos( implode( ' ', $GLOBALS['abss_test_dbdelta'] ), 'wp_abss_webauthn_credentials' ) && false !== strpos( implode( ' ', $GLOBALS['abss_test_dbdelta'] ), 'wp_abss_webauthn_challenges' ) );
check( 'activation stores db version', 3 === (int) get_option( 'abss_db_version' ) );
check( 'activity log table created via dbDelta', false !== strpos( implode( ' ', $GLOBALS['abss_test_dbdelta'] ), 'wp_abss_activity_log' ) );
// Own activation is activity-logged (the activated_plugin
// listener is not registered during a real activation).
$activation_rows = $activity_rows( 'plugin_activated' );
check( 'own activation logged once', 1 === count( $activation_rows ) );
check( 'own activation log names this plugin', 1 === count( $activation_rows ) && false !== strpos( $activation_rows[0]->description, 'ab-security-shield/ab-security-shield.php' ) && false !== strpos( $activation_rows[0]->description, 'activated' ) );

// Deactivation clears cron but keeps settings and transients.
call_user_func( $GLOBALS['abss_test_hooks']['deactivation'] );
check( 'deactivation clears cron hooks', 20 === count( $GLOBALS['abss_test_cleared'] ) );
check( 'deactivation keeps transients (uninstall removes them)', 0 === count( $GLOBALS['abss_test_transients'] ) );
check( 'deactivation keeps settings', is_array( get_option( 'abss_settings' ) ) );
// Own deactivation is activity-logged exactly once. With
// no ActivityLog listener in $wp_filter (this stub world),
// the deactivator logs directly.
$deactivation_rows = $activity_rows( 'plugin_deactivated' );
check( 'own deactivation logged once', 1 === count( $deactivation_rows ) );
check( 'own deactivation log names this plugin', 1 === count( $deactivation_rows ) && false !== strpos( $deactivation_rows[0]->description, 'ab-security-shield/ab-security-shield.php' ) && false !== strpos( $deactivation_rows[0]->description, 'deactivated' ) );

// Real WordPress: the ActivityLog deactivated_plugin
// listener is registered, so the deactivator must not
// log a second row — core fires deactivated_plugin right
// after, and the listener logs it.
$GLOBALS['wp_filter'] = array(
	'deactivated_plugin' => (object) array(
		'callbacks' => array(
			10 => array(
				'listener' => array(
					'function'      => array( new ABSecurityShield\ActivityLog(), 'log_plugin_deactivated' ),
					'accepted_args' => 1,
				),
			),
		),
	),
);
call_user_func( $GLOBALS['abss_test_hooks']['deactivation'] );
check( 'deactivator defers to registered listener (no duplicate)', 1 === count( $activity_rows( 'plugin_deactivated' ) ) );
do_action( 'deactivated_plugin', 'ab-security-shield/ab-security-shield.php' );
check( 'registered listener logs deactivation once', 2 === count( $activity_rows( 'plugin_deactivated' ) ) );
unset( $GLOBALS['wp_filter'] );

// Uninstall removes everything, including dropping plugin tables
// and hashed per-IP/per-component transient rows.
$GLOBALS['wpdb']->tables['wp_options'] = array(
	(object) array( 'option_name' => '_transient_abss_country_abc123' ),
	(object) array( 'option_name' => '_transient_timeout_abss_country_abc123' ),
	(object) array( 'option_name' => '_transient_abss_waf_log_def456' ),
	(object) array( 'option_name' => '_site_transient_abss_vuln_ghi789' ),
	(object) array( 'option_name' => '_transient_other_plugin_keep' ),
	(object) array( 'option_name' => 'siteurl' ),
);
$GLOBALS['wpdb']->queries = array();
define( 'WP_UNINSTALL_PLUGIN', true );
require dirname( __DIR__, 2 ) . '/uninstall.php';

check( 'uninstall deletes settings', false === get_option( 'abss_settings' ) );
check( 'uninstall deletes version', false === get_option( 'abss_version' ) );
check( 'uninstall deletes db version', false === get_option( 'abss_db_version' ) );
$remaining_options = array_map(
	static function ( $row ) {
		return $row->option_name;
	},
	$GLOBALS['wpdb']->tables['wp_options']
);
check(
	'uninstall deletes hashed plugin transients only',
	array( '_transient_other_plugin_keep', 'siteurl' ) === array_values( $remaining_options )
);
$drop_queries = array_values(
	array_filter(
		$GLOBALS['wpdb']->queries,
		static function ( $query ) {
			return 0 === stripos( $query, 'DROP TABLE' );
		}
	)
);
check( 'uninstall drops all plugin tables', 8 === count( $drop_queries ) );
check(
	'uninstall drops only prefixed plugin tables',
	false !== strpos( $drop_queries[0], 'wp_abss_login_attempts' )
		&& false !== strpos( $drop_queries[1], 'wp_abss_activity_log' )
		&& false !== strpos( $drop_queries[2], 'wp_abss_rate_limits' )
		&& false !== strpos( $drop_queries[3], 'wp_abss_totp_replay' )
		&& false !== strpos( $drop_queries[4], 'wp_abss_webauthn_credentials' )
		&& false !== strpos( $drop_queries[5], 'wp_abss_webauthn_challenges' )
		&& false !== strpos( $drop_queries[6], 'wp_abss_central_sites' )
		&& false !== strpos( $drop_queries[7], 'wp_abss_central_nonces' )
);

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll smoke tests passed.\n";
exit( $failures ? 1 : 0 );
