<?php
/**
 * Standalone test: ABSS_DISABLE_LOGIN_PROTECTION emergency bypass.
 * Separate process because constants cannot be undefined.
 * Run: php tests/unit/login-bypass-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
define( 'ABSS_DISABLE_LOGIN_PROTECTION', true );
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';

require __DIR__ . '/wp-stubs.php';
require __DIR__ . '/wp-admin-stubs.php';
require __DIR__ . '/fake-wpdb.php';
$GLOBALS['wpdb'] = new ABSS_Fake_WPDB();

require dirname( __DIR__, 2 ) . '/ab-security-shield.php';
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}

use ABSecurityShield\Settings;
use ABSecurityShield\LoginProtection;
use ABSecurityShield\IpBlocking;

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

check( 'bypass constant detected', LoginProtection::is_bypassed() );
check( 'login-protection authenticate filter absent under bypass (two-factor + bot protection remain)', isset( $GLOBALS['abss_test_filters']['authenticate'] ) && 2 === count( $GLOBALS['abss_test_filters']['authenticate'] ) );
check( 'activity log still records failed logins under bypass', isset( $GLOBALS['abss_test_hooks']['wp_login_failed'] ) );
check( 'admin menu still registered for unlock access', isset( $GLOBALS['abss_test_hooks']['admin_menu'] ) );

Settings::ensure_defaults();
$protection = new LoginProtection();
check( 'protection reports disabled under bypass', ! $protection->is_enabled() );
check(
	'failures not counted under bypass',
	! $protection->record_failure( 'admin', new WP_Error( 'incorrect_password', 'nope' ) )
);

$fake_user = (object) array( 'user_login' => 'admin' );
check(
	'authentication untouched under bypass',
	$protection->check_authentication( $fake_user, 'admin', 'pw' ) === $fake_user
);

Settings::update( array( 'ip_blocklist' => array( '203.0.113.0/24' ) ) );
check(
	'IP blocking also bypassed by the constant',
	( new IpBlocking() )->check_authentication( $fake_user, 'admin', 'pw' ) === $fake_user
);

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll bypass tests passed.\n";
exit( $failures ? 1 : 0 );
