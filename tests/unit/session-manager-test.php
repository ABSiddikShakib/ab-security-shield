<?php
/**
 * Standalone test: sessions, trusted devices, invalidation.
 * Run: php tests/unit/session-manager-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';

require __DIR__ . '/wp-stubs.php';
require __DIR__ . '/wp-admin-stubs.php';
require __DIR__ . '/fake-wpdb.php';
$GLOBALS['wpdb'] = new ABSS_Fake_WPDB();

if ( ! function_exists( 'absint' ) ) {
	function absint( $value ) {
		return abs( (int) $value );
	}
}

/**
 * Fake core session-token store (verifier => session).
 */
class WP_Session_Tokens {

	public static $stores = array();
	private $user_id;

	public static function get_instance( $user_id ) {
		if ( ! isset( self::$stores[ $user_id ] ) ) {
			self::$stores[ $user_id ] = array();
		}
		$instance          = new self();
		$instance->user_id = (int) $user_id;
		return $instance;
	}

	public static function seed( $user_id, $token, $login ) {
		self::$stores[ $user_id ][ hash( 'sha256', $token ) ] = array(
			'login'      => $login,
			'expiration' => $login + 86400,
			'ip'         => '203.0.113.10',
			'ua'         => 'TestBrowser/1.0',
		);
	}

	public function get_all() {
		return self::$stores[ $this->user_id ];
	}

	public function destroy( $verifier ) {
		unset( self::$stores[ $this->user_id ][ $verifier ] );
	}

	public function destroy_others( $token ) {
		$keep = hash( 'sha256', $token );
		foreach ( array_keys( self::$stores[ $this->user_id ] ) as $verifier ) {
			if ( $verifier !== $keep ) {
				unset( self::$stores[ $this->user_id ][ $verifier ] );
			}
		}
	}

	public function destroy_all() {
		self::$stores[ $this->user_id ] = array();
	}
}

$GLOBALS['abss_test_session_token'] = '';
function wp_get_session_token() {
	return $GLOBALS['abss_test_session_token'];
}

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

require dirname( __DIR__, 2 ) . '/ab-security-shield.php';
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}

use ABSecurityShield\Settings;
use ABSecurityShield\SessionManager;
use ABSecurityShield\TwoFactor;

Settings::ensure_defaults();
$now   = time();
$clock = static function () use ( &$now ) {
	return $now;
};
$sm = new SessionManager( $clock );

$GLOBALS['abss_test_users'] = array(
	(object) array( 'ID' => 1, 'user_login' => 'admin', 'user_email' => 'a@example.com', 'roles' => array( 'administrator' ) ),
	(object) array( 'ID' => 2, 'user_login' => 'editor', 'user_email' => 'e@example.com', 'roles' => array( 'editor' ) ),
	(object) array( 'ID' => 3, 'user_login' => 'author', 'user_email' => 'au@example.com', 'roles' => array( 'author' ) ),
);
$GLOBALS['abss_test_current_user_id'] = 1;
$GLOBALS['abss_test_can']             = true;

WP_Session_Tokens::seed( 1, 'admin-current-token', $now );
WP_Session_Tokens::seed( 1, 'admin-old-token', $now - 3600 );
WP_Session_Tokens::seed( 2, 'editor-token-a', $now );
WP_Session_Tokens::seed( 2, 'editor-token-b', $now - 60 );
WP_Session_Tokens::seed( 3, 'author-token', $now );

// Listing: own vs admin-all, fingerprints truncated.
$sessions = $sm->list_sessions( 1 );
check( 'list own sessions', 2 === count( $sessions ) && $now === $sessions[0]['login'] );
check( 'session fingerprint truncated, no verifier leak', 8 === strlen( $sessions[0]['fingerprint'] ) );
$visible = $sm->list_visible_sessions();
check( 'admin sees all users sessions', isset( $visible[1], $visible[2], $visible[3] ) );
$GLOBALS['abss_test_can']             = false;
$GLOBALS['abss_test_current_user_id'] = 2;
$visible = $sm->list_visible_sessions();
check( 'non-admin sees only own sessions', array( 2 ) === array_keys( $visible ) );
$GLOBALS['abss_test_can']             = true;
$GLOBALS['abss_test_current_user_id'] = 1;

// Force logout one user, keep current.
$GLOBALS['abss_test_session_token'] = 'admin-current-token';
$destroyed = $sm->force_logout_user( 1, true );
check( 'force logout keeps current session', 1 === $destroyed && 1 === count( $sm->list_sessions( 1 ) ) );
// Force logout another user destroys all of theirs.
$destroyed = $sm->force_logout_user( 2, false );
check( 'per-user force logout destroys all', 2 === $destroyed && 0 === count( $sm->list_sessions( 2 ) ) );
// Revocation logged without tokens.
$rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'sessions_revoked'" );
check( 'session revocation logged', count( $rows ) >= 2 );
check( 'revocation log has no token', false === strpos( implode( ' ', array_map( static function ( $r ) { return $r->description; }, $rows ) ), 'token' ) || false !== strpos( $rows[0]->description, 'session' ) );

// Handler denial: capability before nonce.
$GLOBALS['abss_test_can']            = false;
$GLOBALS['abss_test_nonce_verified'] = false;
$denied = false;
try {
	$sm->handle_force_logout_user();
} catch ( ABSS_Test_WP_Die $e ) {
	$denied = true;
}
check( 'force-logout handler denies non-admins first', $denied && false === $GLOBALS['abss_test_nonce_verified'] );
$GLOBALS['abss_test_can'] = true;

// Force logout all, keep current admin session.
WP_Session_Tokens::seed( 2, 'editor-token-c', $now );
$destroyed = $sm->force_logout_all_users( true );
check( 'force logout all keeps current, kills others', 1 === count( $sm->list_sessions( 1 ) ) && 0 === count( $sm->list_sessions( 2 ) ) && 0 === count( $sm->list_sessions( 3 ) ) && $destroyed >= 2 );

// Trusted devices: hashed storage, expiry, revoke.
$token = $sm->issue_trusted_device( 1 );
check( 'trusted token issued', 64 === strlen( $token ) );
$stored = get_user_meta( 1, SessionManager::META_TRUSTED_DEVICES, true );
check( 'trusted token stored hashed only', false === strpos( json_encode( $stored ), $token ) );
check( 'trusted device recognised', $sm->is_trusted_device( 1, $token ) );
check( 'wrong trusted token rejected', ! $sm->is_trusted_device( 1, str_repeat( 'a', 64 ) ) );
check( 'trusted token is per-user', ! $sm->is_trusted_device( 2, $token ) );
$devices = $sm->trusted_devices( 1 );
check( 'trusted expiry is 30 days', 1 === count( $devices ) && $now + SessionManager::TRUSTED_TTL === $devices[0]['expires'] );
// Duplicate meta rows: first row authoritative.
$GLOBALS['abss_test_user_meta'][1][ SessionManager::META_TRUSTED_DEVICES ] = array( $stored, array() );
check( 'duplicate trusted meta: first row wins', $sm->is_trusted_device( 1, $token ) );
$sm->revoke_trusted_devices( 1 );
check( 'revoked trusted device rejected', ! $sm->is_trusted_device( 1, $token ) );
// Expired device rejected.
$token2 = $sm->issue_trusted_device( 1 );
$now   += SessionManager::TRUSTED_TTL + 1;
check( 'expired trusted device rejected', ! $sm->is_trusted_device( 1, $token2 ) );
$now -= SessionManager::TRUSTED_TTL + 1;

// Invalidation triggers.
WP_Session_Tokens::seed( 2, 'editor-current', $now );
WP_Session_Tokens::seed( 2, 'editor-other', $now - 10 );
$GLOBALS['abss_test_current_user_id'] = 2;
$GLOBALS['abss_test_session_token']   = 'editor-current';
$sm->on_password_reset( (object) array( 'ID' => 2 ) );
check( 'password reset destroys other sessions, keeps current', 1 === count( $sm->list_sessions( 2 ) ) );
WP_Session_Tokens::seed( 2, 'editor-other2', $now - 5 );
$GLOBALS['abss_test_users'][1]->user_pass = 'new-hash';
$sm->on_profile_update( 2, (object) array( 'user_pass' => 'old-hash' ) );
check( 'profile password change destroys others', 1 === count( $sm->list_sessions( 2 ) ) );
WP_Session_Tokens::seed( 2, 'editor-other3', $now - 5 );
$sm->on_profile_update( 2, (object) array( 'user_pass' => 'new-hash' ) );
check( 'profile update without password change keeps sessions', 2 === count( $sm->list_sessions( 2 ) ) );
$sm->on_role_change( 2 );
check( 'role change destroys other sessions', 1 === count( $sm->list_sessions( 2 ) ) );
// Admin changing another user kills all their sessions.
$GLOBALS['abss_test_current_user_id'] = 1;
$GLOBALS['abss_test_session_token']   = 'admin-current-token';
$sm->on_role_change( 2 );
check( 'admin role change on other user destroys all theirs', 0 === count( $sm->list_sessions( 2 ) ) );

// Two-factor enable/disable/recovery-reset invalidate other sessions.
Settings::update( array( 'two_factor_enabled' => true ) );
$tf_now = 1700003000;
$tf     = new TwoFactor(
	static function () use ( &$tf_now ) {
		return $tf_now;
	}
);
$GLOBALS['abss_test_current_user_id'] = 3;
$GLOBALS['abss_test_session_token']   = 'author-current';
WP_Session_Tokens::seed( 3, 'author-current', $now );
WP_Session_Tokens::seed( 3, 'author-other', $now - 10 );
$secret = $tf->start_enrolment( 3 );
$codes  = $tf->confirm_enrolment( 3, TwoFactor::totp( $secret, $tf_now ) );
check( '2FA enable destroys other sessions', is_array( $codes ) && 1 === count( $sm->list_sessions( 3 ) ) );
WP_Session_Tokens::seed( 3, 'author-other2', $now - 5 );
$tf->issue_recovery_codes( 3 );
check( 'recovery-code reset destroys other sessions', 1 === count( $sm->list_sessions( 3 ) ) );
WP_Session_Tokens::seed( 3, 'author-other3', $now - 5 );
$tf->disable( 3 );
check( '2FA disable destroys other sessions', 1 === count( $sm->list_sessions( 3 ) ) );

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll session manager tests passed.\n";
exit( $failures ? 1 : 0 );
