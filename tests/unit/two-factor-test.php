<?php
/**
 * Standalone test: Phase 9 TOTP two-factor authentication.
 * Run: php tests/unit/two-factor-test.php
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

require dirname( __DIR__, 2 ) . '/ab-security-shield.php';
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}

use ABSecurityShield\Settings;
use ABSecurityShield\QrCode;
use ABSecurityShield\TwoFactor;

Settings::ensure_defaults();

// RFC 6238 test vector: secret ASCII 12345678901234567890, T=59.
$rfc_secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
check( 'base32 decode RFC secret', '12345678901234567890' === TwoFactor::base32_decode( $rfc_secret ) );
check( 'base32 encode roundtrip', $rfc_secret === TwoFactor::base32_encode( '12345678901234567890' ) );
check( 'TOTP RFC6238 vector T=59', '287082' === TwoFactor::totp( $rfc_secret, 59 ) );
check( 'TOTP RFC6238 vector T=1111111109', '081804' === TwoFactor::totp( $rfc_secret, 1111111109 ) );
check( 'bad secret gives empty code', '' === TwoFactor::totp( '!!!', 59 ) );

$now = 1700000000;
$clock = static function () use ( &$now ) {
	return $now;
};
$tf = new TwoFactor( $clock );

// Disabled by default: login untouched, no field.
$user = new WP_User( 7, 'victim' );
check( 'disabled by default', ! $tf->is_enabled() );
check( 'login untouched when disabled', $user === $tf->verify_login( $user, 'victim', 'pass' ) );

Settings::update( array( 'two_factor_enabled' => true ) );
check( 'unenrolled user untouched', $user === $tf->verify_login( $user, 'victim', 'pass' ) );

// Enrolment.
$secret = $tf->start_enrolment( 7 );
check( 'pending secret issued', 32 === strlen( $secret ) );
check( 'pending secret stored encrypted', false === strpos( (string) get_user_meta( 7, TwoFactor::META_PENDING, true ), $secret ) );
check( 'wrong confirmation rejected', false === $tf->confirm_enrolment( 7, '000000' ) || TwoFactor::totp( $secret, $now ) === '000000' );
$codes = $tf->confirm_enrolment( 7, TwoFactor::totp( $secret, $now ) );
check( 'enrolment confirmed with recovery codes', is_array( $codes ) && TwoFactor::RECOVERY_COUNT === count( $codes ) );
check( 'user enrolled', $tf->user_enrolled( 7 ) );
check( 'secret stored encrypted', false === strpos( (string) get_user_meta( 7, TwoFactor::META_SECRET, true ), $secret ) );
check( 'recovery codes stored hashed', false === strpos( implode( ',', get_user_meta( 7, TwoFactor::META_RECOVERY, true ) ), $codes[0] ) );

// Login verification.
unset( $_POST['abss_2fa_code'] );
$result = $tf->verify_login( $user, 'victim', 'pass' );
check( 'missing code rejected', $result instanceof WP_Error );

$now += 30;
$_POST['abss_2fa_code'] = TwoFactor::totp( $secret, $now );
check( 'valid code accepted', $user === $tf->verify_login( $user, 'victim', 'pass' ) );
check( 'same code replay rejected', $tf->verify_login( $user, 'victim', 'pass' ) instanceof WP_Error );

$_POST['abss_2fa_code'] = '999999' === TwoFactor::totp( $secret, $now ) ? '111111' : '999999';
check( 'wrong code rejected', $tf->verify_login( $user, 'victim', 'pass' ) instanceof WP_Error );

// Previous-step code inside window accepted once.
$now += 60;
$_POST['abss_2fa_code'] = TwoFactor::totp( $secret, $now - 30 );
check( 'previous step code accepted', $user === $tf->verify_login( $user, 'victim', 'pass' ) );

// Recovery code works once.
$_POST['abss_2fa_code'] = $codes[0];
check( 'recovery code accepted', $user === $tf->verify_login( $user, 'victim', 'pass' ) );
check( 'recovery code single use', $tf->verify_login( $user, 'victim', 'pass' ) instanceof WP_Error );
check( 'recovery count decremented', TwoFactor::RECOVERY_COUNT - 1 === $tf->recovery_remaining( 7 ) );

// Basic-auth (application passwords) not challenged.
unset( $_POST['abss_2fa_code'] );
$_SERVER['PHP_AUTH_PW'] = 'app-password';
check( 'basic auth not challenged', $user === $tf->verify_login( $user, 'victim', 'pass' ) );
unset( $_SERVER['PHP_AUTH_PW'] );

// Pending enrolment expiry.
$tf->start_enrolment( 8 );
$now += TwoFactor::PENDING_TTL + 1;
check( 'pending secret expires', '' === $tf->pending_secret( 8 ) );

// Disable wipes data.
$tf->disable( 7 );
check( 'disable wipes enrolment', ! $tf->user_enrolled( 7 ) && '' === (string) get_user_meta( 7, TwoFactor::META_SECRET, true ) );
check( 'login untouched after disable', $user === $tf->verify_login( $user, 'victim', 'pass' ) );

// Activity log recorded enrolment changes.
$rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'two_factor_enabled'" );
check( 'enrolment logged', 1 === count( $rows ) );

// QR code generation (decoded externally with zbar during development).
$matrix = QrCode::matrix( 'otpauth://totp/Test%3Aadmin?secret=JBSWY3DPEHPK3PXP&issuer=Test' );
check( 'QR matrix generated', is_array( $matrix ) && 33 === count( $matrix ) );
check( 'QR finder pattern dark corner', true === $matrix[0][0] && true === $matrix[0][6] && false === $matrix[1][1] );
check( 'QR svg rendered', false !== strpos( QrCode::svg( 'HELLO' ), '<svg' ) );
check( 'QR too-long text refused', null === QrCode::matrix( str_repeat( 'A', 300 ) ) && '' === QrCode::svg( str_repeat( 'A', 300 ) ) );

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll two-factor tests passed.\n";
exit( $failures ? 1 : 0 );
