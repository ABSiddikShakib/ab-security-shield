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
use ABSecurityShield\SessionManager;

check( 'authenticate filter registered at priority 30', 30 === $GLOBALS['abss_test_filters']['authenticate'][0]['priority'] );
check( 'wp_login_failed hook registered', isset( $GLOBALS['abss_test_hooks']['wp_login_failed'] ) );
check( 'wp_login hook registered', isset( $GLOBALS['abss_test_hooks']['wp_login'] ) );
check( 'login table created on load after update', count( $GLOBALS['abss_test_dbdelta'] ) >= 1 );
check(
	'table has unique ip+username key',
	false !== strpos( implode( ' ', $GLOBALS['abss_test_dbdelta'] ), 'UNIQUE KEY ip_username (ip_address, username)' )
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
	},
	static function ( $seconds ) {
		// No real sleep in tests.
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
$atomic                 = new LoginProtection( null, static function ( $seconds ) {} );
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
$five = new LoginProtection( null, static function ( $seconds ) {} );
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
$dist = new LoginProtection( static function () use ( &$dist_now ) { return $dist_now; }, static function ( $seconds ) {} );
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


// --- Batch C: progressive delay, CAPTCHA, stuffing, suspicious login -------
// Legacy login CAPTCHA path: bot protection (2.3.1) owns the
// login challenge when enabled, so disable it for these checks;
// bot-owned login CAPTCHA is covered in bot-protection-test.php.
Settings::update( array( 'bot_protection_enabled' => false ) );
check( 'delay cap is 5 seconds', 5 === LoginProtection::delay_seconds( 99 ) );
check( 'delay scales with failures', 3 === LoginProtection::delay_seconds( 3 ) );
check( 'delay never negative', 0 === LoginProtection::delay_seconds( -2 ) );

Settings::update( array(
	'login_protection_enabled' => true,
	'login_max_attempts'       => 5,
	'login_lockout_minutes'    => 15,
	'login_ip_max_failures'    => 20,
	'login_allowlist'          => array(),
) );
$c_now  = time();
$delays = array();
$cp     = new LoginProtection(
	static function () use ( &$c_now ) { return $c_now; },
	static function ( $seconds ) use ( &$delays ) { $delays[] = $seconds; }
);
$_SERVER['REMOTE_ADDR'] = '203.0.113.220';
$cp->record_failure( 'captcha-user', $bad_password );
$cp->record_failure( 'captcha-user', $bad_password );
check( 'progressive delay recorded 1s then 2s', array( 1, 2 ) === $delays );
check( 'captcha not required below 3 failures', ! $cp->captcha_required( '203.0.113.220', 'captcha-user' ) );
$html = capture( array( $cp, 'render_captcha_field' ) );
check( 'no captcha field below threshold', false === strpos( $html, 'abss_captcha_answer' ) );
$cp->record_failure( 'captcha-user', $bad_password );
check( 'captcha required after 3 failures from IP', $cp->captcha_required( '203.0.113.220', 'captcha-user' ) );
$html = capture( array( $cp, 'render_captcha_field' ) );
check( 'captcha math question rendered', 1 === preg_match( '/what is (\d+) \+ (\d+)\?/', $html, $qm ) );
check( 'captcha honeypot rendered', false !== strpos( $html, 'name="abss_website"' ) );
preg_match( '/name="abss_captcha_token" value="([^"]+)"/', $html, $tm );
preg_match( '/name="abss_captcha_signature" value="([^"]+)"/', $html, $sm );
// Wrong answer rejected on form submission.
$_POST = array(
	'log'                      => 'captcha-user',
	'abss_captcha_token'       => $tm[1],
	'abss_captcha_signature'   => $sm[1],
	'abss_captcha_answer'      => (string) ( (int) $qm[1] + (int) $qm[2] + 1 ),
	'abss_website'             => '',
);
$result = $cp->check_authentication( $fake_user, 'captcha-user', 'correct-password' );
check( 'wrong captcha answer rejected', $result instanceof WP_Error && 'abss_captcha_failed' === $result->get_error_code() );
// Correct answer passes; challenge is single-use.
$html = capture( array( $cp, 'render_captcha_field' ) );
preg_match( '/what is (\d+) \+ (\d+)\?/', $html, $qm );
preg_match( '/name="abss_captcha_token" value="([^"]+)"/', $html, $tm );
preg_match( '/name="abss_captcha_signature" value="([^"]+)"/', $html, $sm );
$_POST = array(
	'log'                      => 'captcha-user',
	'abss_captcha_token'       => $tm[1],
	'abss_captcha_signature'   => $sm[1],
	'abss_captcha_answer'      => (string) ( (int) $qm[1] + (int) $qm[2] ),
	'abss_website'             => '',
);
check( 'correct captcha answer passes', $fake_user === $cp->check_authentication( $fake_user, 'captcha-user', 'correct-password' ) );
$result = $cp->check_authentication( $fake_user, 'captcha-user', 'correct-password' );
check( 'captcha challenge single-use', $result instanceof WP_Error && 'abss_captcha_failed' === $result->get_error_code() );
// Honeypot filled rejects even with a fresh correct answer.
$html = capture( array( $cp, 'render_captcha_field' ) );
preg_match( '/what is (\d+) \+ (\d+)\?/', $html, $qm );
preg_match( '/name="abss_captcha_token" value="([^"]+)"/', $html, $tm );
preg_match( '/name="abss_captcha_signature" value="([^"]+)"/', $html, $sm );
$_POST = array(
	'username'                 => 'captcha-user',
	'abss_captcha_token'       => $tm[1],
	'abss_captcha_signature'   => $sm[1],
	'abss_captcha_answer'      => (string) ( (int) $qm[1] + (int) $qm[2] ),
	'abss_website'             => 'http://spam.example',
);
$result = $cp->check_authentication( $fake_user, 'captcha-user', 'correct-password' );
check( 'filled honeypot rejected (Woo form shape)', $result instanceof WP_Error && 'abss_captcha_failed' === $result->get_error_code() );
// API-style auth (no form fields) is not captcha-challenged.
$_POST = array();
check( 'non-form auth not captcha challenged', $fake_user === $cp->check_authentication( $fake_user, 'captcha-user', 'correct-password' ) );
// captcha_after = 0 disables.
$opts = get_option( Settings::OPTION_NAME );
$opts['login_captcha_after'] = 0;
update_option( Settings::OPTION_NAME, $opts );
check( 'captcha disabled at 0', ! $cp->captcha_required( '203.0.113.220', 'captcha-user' ) );
unset( $opts['login_captcha_after'] );
update_option( Settings::OPTION_NAME, $opts );
// Progressive delay can be switched off.
$opts['login_progressive_delay'] = false;
update_option( Settings::OPTION_NAME, $opts );
$delays_before = count( $delays );
$cp->record_failure( 'delay-off-user', $bad_password );
check( 'progressive delay off means no wait', count( $delays ) === $delays_before );
unset( $opts['login_progressive_delay'] );
update_option( Settings::OPTION_NAME, $opts );

// Credential stuffing: many usernames from one IP.
$stuffing_actions = static function ( $subject ) {
	return count( array_filter(
		$GLOBALS['abss_test_actions_fired'],
		static function ( $a ) use ( $subject ) {
			return 'abss_credential_stuffing_detected' === $a[0] && $subject === $a[1][0];
		}
	) );
};
$_SERVER['REMOTE_ADDR'] = '203.0.113.221';
for ( $i = 1; $i <= 9; $i++ ) {
	$cp->record_failure( 'stuffed-name-' . $i, $bad_password );
}
check( 'stuffing not flagged at 9 usernames', 0 === $stuffing_actions( 'ip:203.0.113.221' ) );
$cp->record_failure( 'stuffed-name-10', $bad_password );
check( 'stuffing flagged at 10 usernames from one IP', 1 === $stuffing_actions( 'ip:203.0.113.221' ) );
$cp->record_failure( 'stuffed-name-11', $bad_password );
check( 'stuffing alert deduplicated per hour', 1 === $stuffing_actions( 'ip:203.0.113.221' ) );
// Credential stuffing: many IPs against one account.
for ( $i = 1; $i <= 9; $i++ ) {
	$_SERVER['REMOTE_ADDR'] = '198.51.100.' . $i;
	$cp->record_failure( 'stuffed-account', $bad_password );
}
check( 'stuffing not flagged at 9 IPs per account', 0 === $stuffing_actions( 'account:stuffed-account' ) );
$_SERVER['REMOTE_ADDR'] = '198.51.100.10';
$cp->record_failure( 'stuffed-account', $bad_password );
check( 'stuffing flagged at 10 IPs per account', 1 === $stuffing_actions( 'account:stuffed-account' ) );

// Suspicious admin login: new IP+UA combo alerts, trusted device suppresses.
$suspicious_actions = static function () {
	return count( array_filter(
		$GLOBALS['abss_test_actions_fired'],
		static function ( $a ) { return 'abss_suspicious_login' === $a[0]; }
	) );
};
$boss = (object) array( 'ID' => 42, 'user_login' => 'boss', 'roles' => array( 'administrator' ) );
$_SERVER['HTTP_USER_AGENT'] = 'TestBrowser/1.0';
$_SERVER['REMOTE_ADDR']     = '203.0.113.222';
$before_suspicious = $suspicious_actions();
$cp->record_success( 'boss', $boss );
check( 'first admin combo seeds silently', $before_suspicious === $suspicious_actions() );
$cp->record_success( 'boss', $boss );
check( 'known admin combo does not alert', $before_suspicious === $suspicious_actions() );
$_SERVER['REMOTE_ADDR'] = '203.0.113.223';
$cp->record_success( 'boss', $boss );
check( 'new IP combo alerts', $before_suspicious + 1 === $suspicious_actions() );
$known_meta = get_user_meta( 42, SessionManager::META_KNOWN_LOGINS, true );
check( 'raw user agent never stored', false === strpos( implode( ',', (array) $known_meta ), 'TestBrowser' ) );
$trusted_token = ( new SessionManager( static function () use ( &$c_now ) { return $c_now; } ) )->issue_trusted_device( 42 );
$_COOKIE[ SessionManager::COOKIE_NAME ] = $trusted_token;
$_SERVER['REMOTE_ADDR'] = '203.0.113.224';
$cp->record_success( 'boss', $boss );
check( 'trusted device suppresses suspicious alert', $before_suspicious + 1 === $suspicious_actions() );
unset( $_COOKIE[ SessionManager::COOKIE_NAME ] );
$_SERVER['REMOTE_ADDR'] = '203.0.113.225';
$cp->record_success( 'boss', $boss );
check( 'without trusted cookie new combo alerts again', $before_suspicious + 2 === $suspicious_actions() );
unset( $_SERVER['HTTP_USER_AGENT'] );
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
$_POST = array();



// --- Batch C (v2.3.0): distributed-attack CAPTCHA -------------------------
// One failure each from many IPs against one account: no single
// IP reaches the CAPTCHA threshold, but the account is targeted.
$_POST = array();
for ( $i = 1; $i <= 4; $i++ ) {
	$_SERVER['REMOTE_ADDR'] = '198.51.100.' . $i;
	$cp->record_failure( 'targeted-user', $bad_password );
}
check( 'distributed captcha not required at 4 IPs', ! $cp->captcha_required( '198.51.100.250', 'targeted-user' ) );
$_SERVER['REMOTE_ADDR'] = '198.51.100.5';
$cp->record_failure( 'targeted-user', $bad_password );
check( 'distributed captcha required at 5 IPs from fresh IP', $cp->captcha_required( '198.51.100.250', 'targeted-user' ) );
check( 'distributed captcha is per-account', ! $cp->captcha_required( '198.51.100.250', 'other-user' ) );
check( 'distributed captcha needs a username', ! $cp->captcha_required( '198.51.100.250', '' ) );
check( 'distributed attack does not lock the account', ! $cp->is_locked( '198.51.100.250', 'targeted-user' ) );

// Field renders on the re-rendered form (username in POST).
$_SERVER['REMOTE_ADDR'] = '198.51.100.250';
$_POST = array( 'log' => 'targeted-user' );
$html = capture( array( $cp, 'render_captcha_field' ) );
check( 'distributed captcha field renders for targeted account', false !== strpos( $html, 'abss_captcha_answer' ) );
preg_match( '/what is (\d+) \+ (\d+)\?/', $html, $qm );
preg_match( '/name="abss_captcha_token" value="([^"]+)"/', $html, $tm );
preg_match( '/name="abss_captcha_signature" value="([^"]+)"/', $html, $sm );
$_POST = array( 'log' => 'targeted-user' );
$result = $cp->check_authentication( $fake_user, 'targeted-user', 'correct-password' );
check( 'distributed captcha enforced at authentication', $result instanceof WP_Error && 'abss_captcha_failed' === $result->get_error_code() );
$_POST = array(
	'log'                      => 'targeted-user',
	'abss_captcha_token'       => $tm[1],
	'abss_captcha_signature'   => $sm[1],
	'abss_captcha_answer'      => (string) ( (int) $qm[1] + (int) $qm[2] ),
);
check( 'distributed captcha correct answer passes', $fake_user === $cp->check_authentication( $fake_user, 'targeted-user', 'correct-password' ) );
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
$_POST = array();

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll login protection tests passed.\n";
exit( $failures ? 1 : 0 );
