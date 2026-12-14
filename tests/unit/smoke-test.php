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

check( 'version constant defined', defined( 'ABSS_VERSION' ) && '0.13.0' === ABSS_VERSION );
check( 'activation hook registered', isset( $GLOBALS['abss_test_hooks']['activation'] ) );
check( 'deactivation hook registered', isset( $GLOBALS['abss_test_hooks']['deactivation'] ) );
check( 'plugins_loaded hook registered', isset( $GLOBALS['abss_test_hooks']['plugins_loaded'] ) );

// Fire plugins_loaded, then init, as WordPress would.
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}
check( 'no discouraged textdomain loader', empty( $GLOBALS['abss_test_hooks']['init'] ) );
check( 'admin_menu hook registered in admin', isset( $GLOBALS['abss_test_hooks']['admin_menu'] ) );
check( 'admin_init hook registered in admin', isset( $GLOBALS['abss_test_hooks']['admin_init'] ) );


// Activation stores defaults + version.
call_user_func( $GLOBALS['abss_test_hooks']['activation'] );
check( 'activation stores settings', is_array( get_option( 'abss_settings' ) ) );
check( 'activation stores version', '0.13.0' === get_option( 'abss_version' ) );
check( 'activation creates login table via dbDelta', count( $GLOBALS['abss_test_dbdelta'] ) >= 1 && false !== strpos( $GLOBALS['abss_test_dbdelta'][0], 'wp_abss_login_attempts' ) );
check( 'activation stores db version', 2 === (int) get_option( 'abss_db_version' ) );
check( 'activity log table created via dbDelta', false !== strpos( implode( ' ', $GLOBALS['abss_test_dbdelta'] ), 'wp_abss_activity_log' ) );

// Deactivation clears cron/transients but keeps settings.
call_user_func( $GLOBALS['abss_test_hooks']['deactivation'] );
check( 'deactivation clears cron hooks', 4 === count( $GLOBALS['abss_test_cleared'] ) );
check( 'deactivation clears transients', 2 === count( $GLOBALS['abss_test_transients'] ) );
check( 'deactivation keeps settings', is_array( get_option( 'abss_settings' ) ) );

// Uninstall removes everything, including dropping plugin tables.
$GLOBALS['wpdb']->queries = array();
define( 'WP_UNINSTALL_PLUGIN', true );
require dirname( __DIR__, 2 ) . '/uninstall.php';

check( 'uninstall deletes settings', false === get_option( 'abss_settings' ) );
check( 'uninstall deletes version', false === get_option( 'abss_version' ) );
check( 'uninstall deletes db version', false === get_option( 'abss_db_version' ) );
check( 'uninstall drops both plugin tables', 2 === count( $GLOBALS['wpdb']->queries ) );
check(
	'uninstall drops only prefixed plugin tables',
	false !== strpos( $GLOBALS['wpdb']->queries[0], 'wp_abss_login_attempts' )
		&& false !== strpos( $GLOBALS['wpdb']->queries[1], 'wp_abss_activity_log' )
);

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll smoke tests passed.\n";
exit( $failures ? 1 : 0 );
