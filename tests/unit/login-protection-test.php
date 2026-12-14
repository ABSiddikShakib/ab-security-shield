<?php
/**
 * Standalone test: Phase 2 login protection logic.
 * Run: php tests/unit/login-protection-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';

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

function capture( $callback ) {
	ob_start();
	call_user_func( $callback );
	return ob_get_clean();
}

// Bootstrap as WordPress would.
require dirname( __DIR__, 2 ) . '/ab-security-shield.php';
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}

use ABSecurityShield\Settings;
use ABSecurityShield\LoginProtection;
use ABSecurityShield\Admin\LockoutsPage;

check( 'authenticate filter registered at priority 30', 30 === $GLOBALS['abss_test_filters']['authenticate'][0]['priority'] );
check( 'wp_login_failed hook registered', isset( $GLOBALS['abss_test_hooks']['wp_login_failed'] ) );
check( 'wp_login hook registered', isset( $GLOBALS['abss_test_hooks']['wp_login'] ) );
check( 'login table created on load after update', count( $GLOBALS['abss_test_dbdelta'] ) >= 1 );
check(
	'table has unique ip+username key',
	false !== strpos( $GLOBALS['abss_test_dbdelta'][0], 'UNIQUE KEY ip_username (ip_address, username)' )
);

// Known admin account for canonicalisation tests.
$GLOBALS['abss_test_users'][] = (object) array(
	'user_login' => 'SiddikAdmin',
	'user_email' => 'admin@example.com',
);

// Settings: lock after 3 failures for 15 minutes.
Settings::ensure_defaults();
Settings::update(
	array(
		'login_protection_enabled' => true,
		'login_max_attempts'       => 3,
		'login_lockout_minutes'    => 15,
		'login_allowlist'          => array(),
	)
);

// Relative to real time: the lockouts page reads the real clock,
// so a fixed date would expire and fail days later.
$now        = time();
$protection = new LoginProtection(
	static function () use ( &$now ) {
		return $now;
	}
);
$bad_password = new WP_Error( 'incorrect_password', 'The password you entered is incorrect.' );

// Threshold: 2 failures not locked, 3rd locks.
check( 'first failure counted', $protection->record_failure( 'siddikadmin', $bad_password ) );
check( 'second failure counted', $protection->record_failure( 'admin@example.com', $bad_password ) );
check( 'not locked below threshold', ! $protection->is_locked( '203.0.113.10', 'siddikadmin' ) );
check( 'email and username share one counter', $protection->record_failure( 'SIDDIKADMIN', $bad_password ) );
check( 'locked at threshold', $protection->is_locked( '203.0.113.10', 'admin@example.com' ) );
check( 'same username from another IP not locked', ! $protection->is_locked( '198.51.100.7', 'siddikadmin' ) );
check( 'one current lockout', 1 === $protection->count_current_lockouts() );

// Correct password during lockout is rejected with a generic message.
$fake_user = (object) array( 'user_login' => 'SiddikAdmin' );
$result    = $protection->check_authentication( $fake_user, 'siddikadmin', 'correct-password' );
check( 'correct password rejected during lockout', $result instanceof WP_Error && 'abss_login_locked' === $result->get_error_code() );
check(
	'lockout message reveals nothing',
	false === stripos( $result->get_error_message(), 'siddikadmin' )
		&& false === stripos( $result->get_error_message(), 'minute' )
);

// Failures during lockout do not extend it.
$lockouts_before = $protection->current_lockouts();
$now += 60;
check( 'failure during lockout not counted', ! $protection->record_failure( 'siddikadmin', $bad_password ) );
$lockouts_after = $protection->current_lockouts();
check( 'lockout not extended', $lockouts_before[0]->locked_until === $lockouts_after[0]->locked_until );
check( 'attempts not inflated during lockout', 3 === (int) $lockouts_after[0]->attempts );

// Lockouts admin page shows the row with an unlock form.
$html = capture( array( new LockoutsPage(), 'render' ) );
check( 'lockouts page lists IP and username', false !== strpos( $html, '203.0.113.10' ) && false !== strpos( $html, 'siddikadmin' ) );
check( 'lockouts page has unlock nonce form', false !== strpos( $html, 'nonce-for-abss_unlock_login' ) );

// Admin unlock removes it.
check( 'unlock deletes record', $protection->unlock( '203.0.113.10', 'admin@example.com' ) );
check( 'no longer locked after unlock', ! $protection->is_locked( '203.0.113.10', 'siddikadmin' ) );

// Generic credential errors outside lockout; code preserved.
$result = $protection->check_authentication(
	new WP_Error( 'invalid_username', 'Unknown username. Check again or try your email address.' ),
	'ghostuser',
	'whatever'
);
check( 'invalid username message genericised', 'Invalid username or password.' === $result->get_error_message() );
check( 'error code preserved for counting', 'invalid_username' === $result->get_error_code() );

// Non-countable errors and empty usernames are ignored.
check( 'non-countable error ignored', ! $protection->record_failure( 'siddikadmin', new WP_Error( 'abss_login_locked', 'locked' ) ) );
check( 'empty username ignored', ! $protection->record_failure( '', $bad_password ) );

// Successful login clears the counter.
$protection->record_failure( 'siddikadmin', $bad_password );
$protection->record_failure( 'siddikadmin', $bad_password );
$protection->record_success( 'SiddikAdmin', $fake_user );
$protection->record_failure( 'siddikadmin', $bad_password );
check( 'success resets counter', ! $protection->is_locked( '203.0.113.10', 'siddikadmin' ) );

// Expiry: lock again, advance past lockout, fresh count starts.
$protection->record_failure( 'siddikadmin', $bad_password );
$protection->record_failure( 'siddikadmin', $bad_password );
check( 'locked again at threshold', $protection->is_locked( '203.0.113.10', 'siddikadmin' ) );
$now += 16 * 60;
check( 'lockout expires', ! $protection->is_locked( '203.0.113.10', 'siddikadmin' ) );
check( 'expired lockout not listed', 0 === $protection->count_current_lockouts() );
$protection->record_failure( 'siddikadmin', $bad_password );
check( 'post-expiry failure starts fresh count', ! $protection->is_locked( '203.0.113.10', 'siddikadmin' ) );

// Allowlisted IP is never counted or locked.
Settings::update( array( 'login_allowlist' => array( '203.0.113.10' ) ) );
for ( $i = 0; $i < 5; $i++ ) {
	$protection->record_failure( 'siddikadmin', $bad_password );
}
check( 'allowlisted IP never locked', ! $protection->is_locked( '203.0.113.10', 'siddikadmin' ) );
$result = $protection->check_authentication( $fake_user, 'siddikadmin', 'correct-password' );
check( 'allowlisted IP passes authentication check', $result === $fake_user );
Settings::update( array( 'login_allowlist' => array() ) );

// Disabled protection counts nothing and blocks nothing.
Settings::update( array( 'login_protection_enabled' => false ) );
check( 'disabled protection counts nothing', ! $protection->record_failure( 'otheruser', $bad_password ) );
$result = $protection->check_authentication( $fake_user, 'siddikadmin', 'correct-password' );
check( 'disabled protection blocks nothing', $result === $fake_user );
Settings::update( array( 'login_protection_enabled' => true ) );

// Invalid/missing IP: fail open rather than locking everyone.
$_SERVER['REMOTE_ADDR'] = 'not-an-ip';
check( 'invalid IP not counted', ! $protection->record_failure( 'siddikadmin', $bad_password ) );
check( 'current_ip rejects junk', '' === LoginProtection::current_ip() );
$_SERVER['REMOTE_ADDR'] = '2001:db8::5';
check( 'IPv6 accepted', '2001:db8::5' === LoginProtection::current_ip() );
check( 'IPv6 failure counted', $protection->record_failure( 'v6user', $bad_password ) );
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';

// Forwarded headers are ignored.
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.200';
check( 'forwarded header ignored', '203.0.113.10' === LoginProtection::current_ip() );
unset( $_SERVER['HTTP_X_FORWARDED_FOR'] );

// Pruning removes stale rows on write.
$GLOBALS['wpdb']->insert(
	'wp_abss_login_attempts',
	array(
		'ip_address'      => '192.0.2.1',
		'username'        => 'staleuser',
		'attempts'        => 2,
		'locked_until'    => null,
		'last_attempt_at' => gmdate( 'Y-m-d H:i:s', $now - ( 30 * DAY_IN_SECONDS ) ),
		'created_at'      => gmdate( 'Y-m-d H:i:s', $now - ( 30 * DAY_IN_SECONDS ) ),
	)
);
$protection->record_failure( 'freshuser', $bad_password );
$remaining = array_map(
	static function ( $row ) {
		return $row->username;
	},
	$GLOBALS['wpdb']->tables['wp_abss_login_attempts']
);
check( 'stale row pruned on write', ! in_array( 'staleuser', $remaining, true ) );
check( 'fresh row kept', in_array( 'freshuser', $remaining, true ) );

// Unlock handler denies non-admins before nonce verification.
$GLOBALS['abss_test_can']            = false;
$GLOBALS['abss_test_nonce_verified'] = false;
$denied = false;
try {
	( new LockoutsPage() )->handle_unlock();
} catch ( ABSS_Test_WP_Die $e ) {
	$denied = true;
}
check( 'unlock handler denies non-admins first', $denied && false === $GLOBALS['abss_test_nonce_verified'] );
$GLOBALS['abss_test_can'] = true;


// --- M3 regression (2.0.1): atomic increment caps at maximum --------------
$_SERVER['REMOTE_ADDR'] = '203.0.113.200';
$atomic                 = new LoginProtection();
for ( $i = 0; $i < 12; $i++ ) {
	$atomic->record_failure( 'atomic-user', new WP_Error( 'incorrect_password', 'nope' ) );
}
check( 'atomic counting locks after maximum', $atomic->is_locked( '203.0.113.200', 'atomic-user' ) );
$atomic_rows = array_values(
	array_filter(
		$GLOBALS['wpdb']->tables['wp_abss_login_attempts'],
		static function ( $row ) {
			return 'atomic-user' === $row->username;
		}
	)
);
$max_attempts = (int) Settings::get( 'login_max_attempts', 5 );
check(
	'attempts never exceed maximum under repeated failures',
	1 === count( $atomic_rows ) && (int) $atomic_rows[0]->attempts === $max_attempts
);
$atomic_queries = implode( "\n", $GLOBALS['wpdb']->queries );
check(
	'counting uses single atomic UPDATE, locked_until assigned before attempts (MySQL order)',
	false !== strpos( $atomic_queries, 'UPDATE `wp_abss_login_attempts` SET locked_until = CASE' )
);

// --- 2.0.2 regression: max=5 locks on the 5th failure, not 4th -------------
Settings::update( array( 'login_max_attempts' => 5 ) );
$_SERVER['REMOTE_ADDR'] = '203.0.113.201';
$five = new LoginProtection();
for ( $i = 0; $i < 4; $i++ ) {
	$five->record_failure( 'five-user', new WP_Error( 'incorrect_password', 'nope' ) );
}
check( 'max=5: not locked after 4th failure', ! $five->is_locked( '203.0.113.201', 'five-user' ) );
$five->record_failure( 'five-user', new WP_Error( 'incorrect_password', 'nope' ) );
check( 'max=5: locked on 5th failure', $five->is_locked( '203.0.113.201', 'five-user' ) );

// --- Batch A: per-IP distributed brute-force limit -------------------------
check( 'per-IP limit default 20', 20 === Settings::defaults()['login_ip_max_failures'] );
Settings::update( array(
	'login_protection_enabled' => true,
	'login_max_attempts'       => 5,
	'login_lockout_minutes'    => 15,
	'login_ip_max_failures'    => 6,
	'login_allowlist'          => array(),
) );
$_SERVER['REMOTE_ADDR'] = '203.0.113.210';
$dist_now = time();
$dist = new LoginProtection( static function () use ( &$dist_now ) { return $dist_now; } );
// Username rotation: 6 different usernames, none hits per-user max 5.
for ( $i = 1; $i <= 6; $i++ ) {
	$dist->record_failure( 'rotated-user-' . $i, $bad_password );
}
check( 'username rotation locks the IP', $dist->is_ip_locked( '203.0.113.210' ) );
check( 'rotated usernames individually not locked', ! $dist->is_locked( '203.0.113.210', 'rotated-user-1' ) );
$result = $dist->check_authentication( $fake_user, 'brand-new-user', 'correct-password' );
check( 'correct password rejected during per-IP lockout, generic message',
	$result instanceof WP_Error && 'abss_login_locked' === $result->get_error_code()
	&& false === stripos( $result->get_error_message(), 'rotated' ) );
check( 'other IP unaffected by per-IP lockout', ! $dist->is_ip_locked( '203.0.113.211' ) );
// Lockout action fired with the all-usernames label (log + alert path).
$dist_actions = array_filter( $GLOBALS['abss_test_actions_fired'], static function ( $a ) {
	return 'abss_lockout_created' === $a[0] && '(all usernames from this IP)' === $a[1][1];
} );
check( 'per-IP lockout fires lockout action for log/alert', count( $dist_actions ) >= 1 );
// Success does not reset the per-IP counter.
$dist->record_success( 'rotated-user-1', $fake_user );
check( 'success does not clear per-IP lockout', $dist->is_ip_locked( '203.0.113.210' ) );
// Admin unlock of the sentinel row works.
check( 'admin unlock removes per-IP lockout', $dist->unlock( '203.0.113.210', LoginProtection::IP_LIMIT_USERNAME ) && ! $dist->is_ip_locked( '203.0.113.210' ) );
// Sentinel name cannot be addressed by a submission.
check( 'sentinel username canonicalised away', LoginProtection::IP_LIMIT_USERNAME !== LoginProtection::canonical_username( LoginProtection::IP_LIMIT_USERNAME ) );

// Window expiry: failures older than the fixed 1-hour window restart.
$_SERVER['REMOTE_ADDR'] = '203.0.113.212';
for ( $i = 1; $i <= 5; $i++ ) {
	$dist->record_failure( 'window-user-' . $i, $bad_password );
}
check( 'below per-IP limit inside window', ! $dist->is_ip_locked( '203.0.113.212' ) );
$dist_now += 3601;
$dist->record_failure( 'window-user-6', $bad_password );
check( 'window expiry restarts per-IP count', ! $dist->is_ip_locked( '203.0.113.212' ) );
for ( $i = 7; $i <= 11; $i++ ) {
	$dist->record_failure( 'window-user-' . $i, $bad_password );
}
check( 'per-IP limit locks again in new window', $dist->is_ip_locked( '203.0.113.212' ) );

// Allowlist exempt from per-IP limit.
Settings::update( array( 'login_allowlist' => array( '203.0.113.213' ) ) );
$_SERVER['REMOTE_ADDR'] = '203.0.113.213';
for ( $i = 1; $i <= 10; $i++ ) {
	$dist->record_failure( 'allow-user-' . $i, $bad_password );
}
check( 'allowlisted IP exempt from per-IP limit', ! $dist->is_ip_locked( '203.0.113.213' ) );
Settings::update( array( 'login_allowlist' => array() ) );

// Disabled per-IP limit (0) never locks the IP.
Settings::update( array( 'login_ip_max_failures' => 0 ) );
$_SERVER['REMOTE_ADDR'] = '203.0.113.214';
for ( $i = 1; $i <= 10; $i++ ) {
	$dist->record_failure( 'nolimit-user-' . $i, $bad_password );
}
check( 'per-IP limit disabled at 0', ! $dist->is_ip_locked( '203.0.113.214' ) );
Settings::update( array( 'login_ip_max_failures' => 20 ) );
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';


echo $failures ? "\n{$failures} failure(s)\n" : "\nAll login protection tests passed.\n";
exit( $failures ? 1 : 0 );
