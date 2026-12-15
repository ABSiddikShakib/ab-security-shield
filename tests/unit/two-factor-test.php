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

// CAS-aware fake: recovery-code consumption is a compare-and-swap
// UPDATE on usermeta; simulate it against the user-meta stub store.
class ABSS_Test_CAS_WPDB extends ABSS_Fake_WPDB {
	public function query( $query ) {
		if ( preg_match( "/UPDATE `wp_usermeta` SET meta_value = '(.+?)' WHERE user_id = (\d+) AND meta_key = '([^']*)' AND meta_value = '(.+)'$/s", $query, $m ) ) {
			$this->queries[] = $query;
			$user_id = (int) $m[2];
			$current = $GLOBALS['abss_test_user_meta'][ $user_id ][ $m[3] ] ?? null;
			if ( is_array( $current ) && serialize( array_values( $current ) ) === $m[4] ) {
				$GLOBALS['abss_test_user_meta'][ $user_id ][ $m[3] ] = unserialize( $m[1], array( 'allowed_classes' => false ) );
				return 1;
			}
			return 0;
		}
		return parent::query( $query );
	}
}
$GLOBALS['wpdb'] = new ABSS_Test_CAS_WPDB();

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

// Activity log recorded enrolment changes.
$rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'two_factor_enabled'" );
check( 'enrolment logged', 1 === count( $rows ) );

// C1 regression: a bogus Basic-auth header must NOT exempt anyone.
unset( $_POST['abss_2fa_code'] );
$_SERVER['PHP_AUTH_PW'] = 'bogus-header-value';
check( 'bogus basic header does not bypass 2FA', $tf->verify_login( $user, 'victim', 'pass' ) instanceof WP_Error );
unset( $_SERVER['PHP_AUTH_PW'] );

// Genuine application-password auth (core action) is exempt, per-user.
$tf->note_app_password_auth( new WP_User( 999, 'other' ) );
check( 'app-password auth for another user does not exempt', $tf->verify_login( $user, 'victim', 'pass' ) instanceof WP_Error );
$tf->note_app_password_auth( $user );
check( 'genuine app-password auth not challenged', $user === $tf->verify_login( $user, 'victim', 'pass' ) );

// H2: WooCommerce login form hook registered and field renders.
$woo_hooks = $GLOBALS['abss_test_hooks']['woocommerce_login_form'] ?? array();
check( 'woocommerce_login_form hook registered', count( $woo_hooks ) >= 1 );
ob_start();
$tf->render_woocommerce_login_field();
$woo_field = ob_get_clean();
check( 'woocommerce field renders code input', false !== strpos( $woo_field, 'name="abss_2fa_code"' ) );

// H1: failed 2FA codes count toward lockouts.
$lp = new ABSecurityShield\LoginProtection( $clock, static function ( $seconds ) {} );
Settings::update( array( 'login_protection_enabled' => true, 'login_max_attempts' => 3, 'login_lockout_minutes' => 15 ) );
$err = new WP_Error( 'abss_two_factor_failed', 'bad code' );
check( 'failed 2FA counted 1', $lp->record_failure( 'victim', $err ) );
check( 'failed 2FA counted 2', $lp->record_failure( 'victim', $err ) );
check( 'not locked before limit', ! $lp->is_locked( '203.0.113.10', 'victim' ) );
check( 'failed 2FA counted 3', $lp->record_failure( 'victim', $err ) );
check( 'locked after repeated bad codes', $lp->is_locked( '203.0.113.10', 'victim' ) );
$locked = $lp->check_authentication( $user, 'victim', 'pass' );
check( 'correct credentials rejected while locked', $locked instanceof WP_Error && 'abss_login_locked' === $locked->get_error_code() );
check( 'attempts during lockout not counted', ! $lp->record_failure( 'victim', $err ) );

// Pending enrolment expiry.
$tf->start_enrolment( 8 );
$now += TwoFactor::PENDING_TTL + 1;
check( 'pending secret expires', '' === $tf->pending_secret( 8 ) );

// Disable wipes data.
$tf->disable( 7 );
check( 'disable wipes enrolment', ! $tf->user_enrolled( 7 ) && '' === (string) get_user_meta( 7, TwoFactor::META_SECRET, true ) );
check( 'login untouched after disable', $user === $tf->verify_login( $user, 'victim', 'pass' ) );

// QR code generation (decoded externally with zbar during development).
$matrix = QrCode::matrix( 'otpauth://totp/Test%3Aadmin?secret=JBSWY3DPEHPK3PXP&issuer=Test' );
check( 'QR matrix generated', is_array( $matrix ) && 33 === count( $matrix ) );
check( 'QR finder pattern dark corner', true === $matrix[0][0] && true === $matrix[0][6] && false === $matrix[1][1] );
check( 'QR svg rendered', false !== strpos( QrCode::svg( 'HELLO' ), '<svg' ) );
check( 'QR too-long text refused', null === QrCode::matrix( str_repeat( 'A', 300 ) ) && '' === QrCode::svg( str_repeat( 'A', 300 ) ) );

// --- Batch A: atomic replay claim + recovery-code failure path -------------
// Concurrent replay simulation: two claims for the same step, only
// the first may win (single guarded UPDATE, affected-rows check).
$now = 1700001000;
$tf2 = new TwoFactor( $clock );
$secret2 = $tf2->start_enrolment( 21 );
$codes2 = $tf2->confirm_enrolment( 21, TwoFactor::totp( $secret2, $now ) );
check( 'second enrolment confirmed', is_array( $codes2 ) );
$now += 30;
$code2 = TwoFactor::totp( $secret2, $now );
check( 'first claim of step accepted', $tf2->verify_code( 21, $code2 ) );
check( 'concurrent replay of same step rejected', ! $tf2->verify_code( 21, $code2 ) );
check( 'third replay also rejected', ! $tf2->verify_code( 21, $code2 ) );
$claim_queries = implode( "\n", $GLOBALS['wpdb']->queries );
check( 'replay claim is one guarded UPDATE on the replay table',
	false !== strpos( $claim_queries, 'UPDATE `wp_abss_totp_replay` SET last_step =' )
	&& false !== strpos( $claim_queries, 'AND last_step <' ) );
// Absent meta row: first claim inserts, replay rejected.
unset( $GLOBALS['abss_test_user_meta'][21][ TwoFactor::META_LAST_STEP ] );
$now += 30;
$code3 = TwoFactor::totp( $secret2, $now );
check( 'absent last-step row: first claim accepted via insert', $tf2->verify_code( 21, $code3 ) );
check( 'absent-row claim replay rejected', ! $tf2->verify_code( 21, $code3 ) );

// Recovery codes: random_bytes failure fails closed, no weak fallback.
$tf_fail = new TwoFactor( $clock, static function () { throw new Exception( 'no randomness' ); } );
$before_hashes = get_user_meta( 21, TwoFactor::META_RECOVERY, true );
check( 'recovery regeneration fails when randomness unavailable', false === $tf_fail->issue_recovery_codes( 21 ) );
check( 'existing recovery codes untouched on failure', $before_hashes === get_user_meta( 21, TwoFactor::META_RECOVERY, true ) );
// Enrolment with failing randomness at confirm time does not enable 2FA.
// (Pending secret created with working randomness, confirm with failing.)
$secret3 = $tf2->start_enrolment( 22 );
check( 'enrolment confirm fails closed without randomness',
	false === $tf_fail->confirm_enrolment( 22, TwoFactor::totp( $secret3, $now ) )
	&& ! $tf2->user_enrolled( 22 ) );


// --- Batch C: duplicate meta, atomic recovery, trusted device vs 2FA -----
$now = 1700002000;
$tf3 = new TwoFactor( $clock );
$secret31 = $tf3->start_enrolment( 31 );
$codes31  = $tf3->confirm_enrolment( 31, TwoFactor::totp( $secret31, $now ) );
check( 'batch C enrolment confirmed', is_array( $codes31 ) );
// Duplicate rows: first row wins, second cannot resurrect/disable.
$encrypted31 = get_user_meta( 31, TwoFactor::META_SECRET, true );
$GLOBALS['abss_test_user_meta'][31][ TwoFactor::META_SECRET ]  = array( $encrypted31, 'garbage-second-row' );
$GLOBALS['abss_test_user_meta'][31][ TwoFactor::META_ENABLED ] = array( 1, 0 );
check( 'duplicate meta rows: first row authoritative', $tf3->user_enrolled( 31 ) );
$now += 30;
check( 'duplicate secret row does not break verification', $tf3->verify_code( 31, TwoFactor::totp( $secret31, $now ) ) );
// Write cleans duplicates: recovery list becomes a single hash list.
$GLOBALS['abss_test_user_meta'][31][ TwoFactor::META_RECOVERY ] = array( $codes31, $codes31 );
$codes31b = $tf3->issue_recovery_codes( 31 );
$stored31 = get_user_meta( 31, TwoFactor::META_RECOVERY, true );
check( 'write cleans duplicate recovery rows', is_array( $codes31b ) && isset( $stored31[0] ) && is_string( $stored31[0] ) && 0 === strpos( $stored31[0], '$' ) );
// Atomic recovery consumption: reuse rejected, CAS query shape used.
check( 'recovery code consumed once (CAS)', $tf3->verify_code( 31, $codes31b[0] ) );
check( 'recovery code reuse rejected (CAS)', ! $tf3->verify_code( 31, $codes31b[0] ) );
check( 'recovery remaining decremented after CAS', TwoFactor::RECOVERY_COUNT - 1 === $tf3->recovery_remaining( 31 ) );
$cas_queries = implode( "\n", $GLOBALS['wpdb']->queries );
check( 'recovery consumption is compare-and-swap UPDATE', false !== strpos( $cas_queries, "meta_key = 'abss_2fa_recovery' AND meta_value =" ) );
// Trusted-device cookie must NOT skip two-factor.
$trusted31 = ( new ABSecurityShield\SessionManager( $clock ) )->issue_trusted_device( 31 );
$_COOKIE[ ABSecurityShield\SessionManager::COOKIE_NAME ] = $trusted31;
unset( $_POST['abss_2fa_code'] );
$user31 = new WP_User( 31, 'trusteduser' );
check( 'trusted device does not skip 2FA', $tf3->verify_login( $user31, 'trusteduser', 'pass' ) instanceof WP_Error );
unset( $_COOKIE[ ABSecurityShield\SessionManager::COOKIE_NAME ] );



// --- Batch C: dedicated TOTP replay table -------------------------------
function replay_row( $user_id ) {
	foreach ( $GLOBALS['wpdb']->tables['wp_abss_totp_replay'] ?? array() as $row ) {
		if ( (int) $row->user_id === (int) $user_id ) {
			return $row;
		}
	}
	return null;
}
function drop_replay_row( $user_id ) {
	$GLOBALS['wpdb']->tables['wp_abss_totp_replay'] = array_values(
		array_filter(
			$GLOBALS['wpdb']->tables['wp_abss_totp_replay'] ?? array(),
			static function ( $row ) use ( $user_id ) {
				return (int) $row->user_id !== (int) $user_id;
			}
		)
	);
}

$now = 1700003000;
$tf4 = new TwoFactor( $clock );
$secret41 = $tf4->start_enrolment( 41 );
$tf4->confirm_enrolment( 41, TwoFactor::totp( $secret41, $now ) );
check( 'enrolment claims step in replay table', null !== replay_row( 41 ) && intdiv( $now, 30 ) === (int) replay_row( 41 )->last_step );
check( 'claim mirrors step to usermeta for downgrade compat', intdiv( $now, 30 ) === (int) get_user_meta( 41, TwoFactor::META_LAST_STEP, true ) );
$now += 30;
check( 'next step accepted via table', $tf4->verify_code( 41, TwoFactor::totp( $secret41, $now ) ) );
check( 'replay table advanced', intdiv( $now, 30 ) === (int) replay_row( 41 )->last_step );

// Legacy-only user (pre-upgrade): usermeta step seeds the table,
// a code at that step is refused, the next step is accepted.
$secret42 = $tf4->start_enrolment( 42 );
$tf4->confirm_enrolment( 42, TwoFactor::totp( $secret42, $now ) );
drop_replay_row( 42 );
check( 'legacy step code refused and seeds table', ! $tf4->verify_code( 42, TwoFactor::totp( $secret42, $now ) ) && intdiv( $now, 30 ) === (int) replay_row( 42 )->last_step );
$now += 30;
check( 'post-migration next code accepted', $tf4->verify_code( 42, TwoFactor::totp( $secret42, $now ) ) );

// Concurrent first claim, competing request wins the insert with
// the same step: this request must lose the retry.
$secret43 = $tf4->start_enrolment( 43 );
$tf4->confirm_enrolment( 43, TwoFactor::totp( $secret43, $now ) );
drop_replay_row( 43 );
unset( $GLOBALS['abss_test_user_meta'][43][ TwoFactor::META_LAST_STEP ] );
$now += 30;
$GLOBALS['wpdb']->simulate_replay_insert_race_step = intdiv( $now, 30 );
check( 'insert race same step: loser rejected', ! $tf4->verify_code( 43, TwoFactor::totp( $secret43, $now ) ) );
check( 'insert race winner row stands', intdiv( $now, 30 ) === (int) replay_row( 43 )->last_step );

// Concurrent first claim, competing row is an older step: the
// retry UPDATE wins and the code is accepted.
$secret44 = $tf4->start_enrolment( 44 );
$tf4->confirm_enrolment( 44, TwoFactor::totp( $secret44, $now ) );
drop_replay_row( 44 );
unset( $GLOBALS['abss_test_user_meta'][44][ TwoFactor::META_LAST_STEP ] );
$now += 30;
$GLOBALS['wpdb']->simulate_replay_insert_race_step = intdiv( $now, 30 ) - 1;
check( 'insert race older step: retry update accepted', $tf4->verify_code( 44, TwoFactor::totp( $secret44, $now ) ) );
check( 'insert race retry replay rejected', ! $tf4->verify_code( 44, TwoFactor::totp( $secret44, $now ) ) );

// Table unavailable: atomic usermeta fallback still protects,
// and its claim is honoured after the table recovers.
$secret45 = $tf4->start_enrolment( 45 );
$tf4->confirm_enrolment( 45, TwoFactor::totp( $secret45, $now ) );
$now += 30;
$code45 = TwoFactor::totp( $secret45, $now );
$GLOBALS['wpdb']->simulate_replay_error = true;
check( 'table error falls back to usermeta claim', $tf4->verify_code( 45, $code45 ) );
check( 'fallback replay rejected', ! $tf4->verify_code( 45, $code45 ) );
$GLOBALS['wpdb']->simulate_replay_error = false;
check( 'fallback claim honoured after table recovers', ! $tf4->verify_code( 45, $code45 ) );
$now += 30;
check( 'next code accepted after recovery', $tf4->verify_code( 45, TwoFactor::totp( $secret45, $now ) ) );

// Bounded bulk migration: first duplicate row wins.
$GLOBALS['wpdb']->tables['wp_usermeta'] = array(
	(object) array( 'user_id' => 51, 'meta_key' => 'abss_2fa_last_step', 'meta_value' => '1000' ),
	(object) array( 'user_id' => 51, 'meta_key' => 'abss_2fa_last_step', 'meta_value' => '2000' ),
	(object) array( 'user_id' => 52, 'meta_key' => 'abss_2fa_last_step', 'meta_value' => '1500' ),
	(object) array( 'user_id' => 53, 'meta_key' => 'other_key', 'meta_value' => '9999' ),
);
TwoFactor::create_replay_table();
check( 'bulk migration first duplicate row wins', 1000 === (int) replay_row( 51 )->last_step );
check( 'bulk migration second user migrated', 1500 === (int) replay_row( 52 )->last_step );
check( 'bulk migration ignores other meta keys', null === replay_row( 53 ) );

// Deleted-user cleanup removes the replay row (Batch D).
$tf4->cleanup_deleted_user( 51 );
check( 'deleted user replay row removed', null === replay_row( 51 ) );

// Disable removes the replay row.
$tf4->disable( 41 );
check( 'disable deletes replay row', null === replay_row( 41 ) );


// --- 2.3.6 regression: login code field gating -------------------------
// Enrol a fresh user while TOTP is on, then walk all four
// TOTP x passkeys combinations for rendering + acceptance.
Settings::update( array( 'two_factor_enabled' => true, 'passkeys_enabled' => false ) );
$secret61 = $tf->start_enrolment( 61 );
$codes61  = $tf->confirm_enrolment( 61, TwoFactor::totp( $secret61, $now ) );
check( 'field-gating fixture enrolled', is_array( $codes61 ) );
$render = static function ( $method ) use ( $tf ) {
	ob_start();
	$tf->$method();
	return ob_get_clean();
};
// TOTP on, passkeys off: two-factor field.
$html = $render( 'render_login_field' );
check( 'TOTP-only: two-factor field shown', false !== strpos( $html, 'Two-factor code' ) && false !== strpos( $html, 'inputmode="numeric"' ) );
// Both on: still the two-factor field (recovery also accepted there).
Settings::update( array( 'two_factor_enabled' => true, 'passkeys_enabled' => true ) );
$html = $render( 'render_login_field' );
check( 'both on: two-factor field shown', false !== strpos( $html, 'Two-factor code' ) );
$html = $render( 'render_woocommerce_login_field' );
check( 'both on: Woo two-factor field shown', false !== strpos( $html, 'Two-factor code' ) );
// Passkey-only: recovery-labelled field, no TOTP label/numeric hint.
Settings::update( array( 'two_factor_enabled' => false, 'passkeys_enabled' => true ) );
$html = $render( 'render_login_field' );
check( 'passkey-only: recovery field shown', false !== strpos( $html, 'Recovery code' ) && false !== strpos( $html, 'name="abss_2fa_code"' ) );
check( 'passkey-only: no two-factor label or numeric hint', false === strpos( $html, 'Two-factor code' ) && false === strpos( $html, 'inputmode="numeric"' ) );
$html = $render( 'render_woocommerce_login_field' );
check( 'passkey-only: Woo recovery field shown', false !== strpos( $html, 'Recovery code' ) && false === strpos( $html, 'Two-factor code' ) );
// Passkey-only acceptance: recovery code works, leftover
// authenticator code does not.
$now += 30;
check( 'passkey-only: TOTP code rejected', ! $tf->verify_code( 61, TwoFactor::totp( $secret61, $now ) ) );
check( 'passkey-only: recovery code accepted', $tf->verify_code( 61, $codes61[0] ) );
check( 'passkey-only: recovery code single use', ! $tf->verify_code( 61, $codes61[0] ) );
// Neither on: no field at all.
Settings::update( array( 'two_factor_enabled' => false, 'passkeys_enabled' => false ) );
check( 'neither on: no login field', '' === trim( $render( 'render_login_field' ) ) );
check( 'neither on: no Woo login field', '' === trim( $render( 'render_woocommerce_login_field' ) ) );
Settings::update( array( 'two_factor_enabled' => true, 'passkeys_enabled' => false ) );

// 2.3.7: TOTP enrolment step-up authentication.
$profile   = new ABSecurityShield\Admin\TwoFactorProfile();
$step_up   = new ReflectionMethod( $profile, 'verify_step_up' );
$step_up->setAccessible( true );
$step_user = new WP_User( 71, 'stepup' );
$step_user->user_pass = wp_hash_password( 'correct horse battery' );
$GLOBALS['abss_test_users'][]          = $step_user;
$GLOBALS['abss_test_current_user_id']  = 71;
$GLOBALS['abss_test_logged_in']        = true;
delete_transient( 'abss_2fa_stepup_71' );

$_POST = array();
check( 'step-up: enrol without password rejected', ! $step_up->invoke( $profile, 'start' ) );
$_POST = array( 'abss_current_password' => 'wrong password' );
check( 'step-up: enrol with wrong password rejected', ! $step_up->invoke( $profile, 'start' ) );
$_POST = array( 'abss_current_password' => 'correct horse battery' );
check( 'step-up: enrol with correct password accepted', $step_up->invoke( $profile, 'start' ) );

// Already enrolled: existing authenticator code also required.
$real_tf   = new TwoFactor();
$secret71  = $real_tf->start_enrolment( 71 );
$codes71   = $real_tf->confirm_enrolment( 71, TwoFactor::totp( $secret71, time() ) );
check( 'step-up fixture enrolled', is_array( $codes71 ) );
$_POST = array( 'abss_current_password' => 'correct horse battery' );
check( 'step-up: re-enrol without existing code rejected', ! $step_up->invoke( $profile, 'confirm' ) );
$_POST = array(
	'abss_current_password'   => 'correct horse battery',
	'abss_2fa_existing_code'  => TwoFactor::totp( $secret71, time() + 30 ),
);
check( 'step-up: re-enrol with password + existing code accepted', $step_up->invoke( $profile, 'confirm' ) );

// Recovery regeneration: password step-up (existing code is
// verified by the handler itself, so it is not consumed here).
$_POST = array( 'abss_current_password' => 'wrong password' );
check( 'step-up: recovery regen with wrong password rejected', ! $step_up->invoke( $profile, 'recovery', false ) );
$_POST = array( 'abss_current_password' => 'correct horse battery' );
check( 'step-up: recovery regen with correct password accepted', $step_up->invoke( $profile, 'recovery', false ) );
check( 'step-up: recovery codes not consumed by step-up', $real_tf->recovery_remaining( 71 ) === count( $codes71 ) );

// Rate limiting: 5 failures pause further attempts, even
// with the correct password, and failures are logged.
delete_transient( 'abss_2fa_stepup_71' );
$_POST = array( 'abss_current_password' => 'wrong password' );
for ( $i = 0; $i < 5; $i++ ) {
	$step_up->invoke( $profile, 'start' );
}
$_POST = array( 'abss_current_password' => 'correct horse battery' );
check( 'step-up: rate limited after 5 failures', ! $step_up->invoke( $profile, 'start' ) );
$rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'two_factor_step_up_failed'" );
check( 'step-up failures logged', count( $rows ) >= 5 );
delete_transient( 'abss_2fa_stepup_71' );
$_POST = array();

// --- Audit 1: no nested forms on the profile screen ----------------------
// show_user_profile/edit_user_profile fire inside core's
// #your-profile form, so the section must queue there and
// render on admin_footer, after core closes its form.
Settings::update( array( 'two_factor_enabled' => true, 'passkeys_enabled' => true ) );
$GLOBALS['abss_test_current_user_id'] = 71;
$GLOBALS['abss_test_can']             = true;
$_GET                                 = array();

$queued_profile = new ABSecurityShield\Admin\TwoFactorProfile();
$queued_profile->register();
$show_callbacks = $GLOBALS['abss_test_hooks']['show_user_profile'] ?? array();
$last_show      = end( $show_callbacks );
check( 'profile hook queues instead of rendering inside core form',
	is_array( $last_show ) && 'queue_render' === $last_show[1] );

ob_start();
$queued_profile->queue_render( $step_user );
$inside_core_form = ob_get_clean();
check( 'nothing rendered inside core profile form', '' === $inside_core_form );
$footer_callbacks = $GLOBALS['abss_test_hooks']['admin_footer'] ?? array();
$last_footer      = end( $footer_callbacks );
check( 'section queued on admin_footer',
	is_array( $last_footer ) && 'render_queued' === $last_footer[1] );

ob_start();
$queued_profile->render_queued();
$footer_html = ob_get_clean();
check( 'footer render contains section, forms and move script',
	false !== strpos( $footer_html, 'id="abss-two-factor-section"' )
	&& false !== strpos( $footer_html, 'abss_2fa_disable' )
	&& false !== strpos( $footer_html, "getElementById('your-profile')" )
	&& false !== strpos( $footer_html, 'insertBefore(section, profileForm.nextSibling)' ) );

// Structure in context: core form (with Update Profile),
// then the footer-rendered section. Form depth must never
// exceed 1 (no form inside a form) and must end balanced.
$page_html = '<form id="your-profile" method="post" action="profile.php">'
	. '<input type="hidden" name="action" value="update" />'
	. '<input type="submit" name="submit" value="Update Profile" /></form>'
	. $footer_html;
preg_match_all( '/<\/?form\b[^>]*>/i', $page_html, $form_tags );
$depth     = 0;
$max_depth = 0;
foreach ( $form_tags[0] as $tag ) {
	$depth     += 0 === stripos( $tag, '</form' ) ? -1 : 1;
	$max_depth  = max( $max_depth, $depth );
}
check( 'no nested form in profile page context', 1 === $max_depth && 0 === $depth );
check( 'core Update Profile intact before section',
	strpos( $page_html, 'Update Profile' ) < strpos( $page_html, 'abss-two-factor-section' ) );

// Cross-user forms carry password step-up + confirmation;
// self forms do not gain a confirmation field.
$victim72            = new WP_User( 72, 'victim72' );
$GLOBALS['abss_test_users'][] = $victim72;
$secret72 = $real_tf->start_enrolment( 72 );
$real_tf->confirm_enrolment( 72, TwoFactor::totp( $secret72, time() ) );
$GLOBALS['wpdb']->insert(
	'wp_abss_webauthn_credentials',
	array(
		'user_id'            => 72,
		'credential_id_hash' => hash( 'sha256', 'victim72-credential' ),
		'credential_id'      => 'victim72-credential',
		'public_key_pem'     => 'unused',
		'label'              => 'Victim key',
		'transports'         => '',
		'created_at'         => time(),
		'last_used_at'       => 0,
	)
);
ob_start();
$profile->render( $victim72 );
$cross_html = ob_get_clean();
check( 'cross-user reset/passkey forms require password + confirmation',
	substr_count( $cross_html, 'name="abss_confirm_cross_user"' ) >= 3
	&& false !== strpos( $cross_html, 'Your current password:' ) );
ob_start();
$profile->render( $step_user );
$self_html = ob_get_clean();
check( 'self profile has no cross-user confirmation field',
	false === strpos( $self_html, 'abss_confirm_cross_user' ) );

// --- Audit 6: cross-user handler guards (subprocess fixture) -------------
// Handlers redirect + exit, so each scenario runs in the
// fixture process and reports state as JSON.
$run_fixture = static function ( $scenario ) {
	$cmd    = escapeshellarg( PHP_BINARY ) . ' '
		. escapeshellarg( __DIR__ . '/two-factor-profile-handler-fixture.php' ) . ' '
		. escapeshellarg( $scenario ) . ' 2>/dev/null';
	$output = shell_exec( $cmd );
	$lines  = array_values( array_filter( array_map( 'trim', explode( "\n", (string) $output ) ) ) );
	$json   = $lines ? end( $lines ) : '';
	$state  = json_decode( $json, true );
	return is_array( $state ) ? $state : array();
};
$log_has = static function ( $state, $needle ) {
	foreach ( $state['log'] ?? array() as $row ) {
		if ( false !== strpos( $row['description'] ?? '', $needle ) ) {
			return true;
		}
	}
	return false;
};

$s = $run_fixture( 'whitelist_cross_disable' );
check( 'whitelist: unenrolled admin cannot reset another user',
	! empty( $s['died'] ) && ! empty( $s['victim_enrolled'] ) && 1 === ( $s['victim_passkeys'] ?? 0 ) );
$s = $run_fixture( 'whitelist_cross_passkey_delete' );
check( 'whitelist: unenrolled admin cannot delete another user passkey',
	! empty( $s['died'] ) && 1 === ( $s['victim_passkeys'] ?? 0 ) );
$s = $run_fixture( 'enforce_whitelist_cross' );
check( 'whitelist: cross-user admin-post not whitelisted',
	false === ( $s['returned'] ?? true )
	&& false !== strpos( (string) ( $s['redirect'] ?? '' ), 'abss_2fa_required=1' ) );
$s = $run_fixture( 'enforce_whitelist_self' );
check( 'whitelist: self admin-post still whitelisted', true === ( $s['returned'] ?? false ) );

$s = $run_fixture( 'cross_disable_no_stepup' );
check( 'cross-user reset without step-up blocked',
	! empty( $s['victim_enrolled'] )
	&& false !== strpos( (string) ( $s['redirect'] ?? '' ), 'cross_user_error' ) );
$s = $run_fixture( 'cross_disable_wrong_password' );
check( 'cross-user reset with wrong password blocked',
	! empty( $s['victim_enrolled'] )
	&& false !== strpos( (string) ( $s['redirect'] ?? '' ), 'cross_user_error' ) );
$s = $run_fixture( 'cross_disable_no_confirm' );
check( 'cross-user reset without confirmation blocked',
	! empty( $s['victim_enrolled'] )
	&& false !== strpos( (string) ( $s['redirect'] ?? '' ), 'cross_user_error' ) );
$s = $run_fixture( 'cross_disable_no_capability' );
check( 'cross-user reset without manage_options blocked',
	! empty( $s['died'] ) && ! empty( $s['victim_enrolled'] ) );
$s = $run_fixture( 'cross_disable_ok' );
check( 'cross-user reset with step-up + confirmation works and is logged',
	empty( $s['victim_enrolled'] ) && 0 === ( $s['victim_passkeys'] ?? -1 )
	&& false !== strpos( (string) ( $s['redirect'] ?? '' ), 'abss_2fa=disabled' )
	&& $log_has( $s, 'Administrator actoradmin reset two-factor authentication and passkeys for user victimadmin.' ) );

$s = $run_fixture( 'cross_passkey_no_stepup' );
check( 'cross-user passkey delete without step-up blocked',
	1 === ( $s['victim_passkeys'] ?? 0 )
	&& false !== strpos( (string) ( $s['redirect'] ?? '' ), 'cross_user_error' ) );
$s = $run_fixture( 'cross_passkey_ok' );
check( 'cross-user passkey delete with step-up + confirmation works and is logged',
	0 === ( $s['victim_passkeys'] ?? -1 )
	&& $log_has( $s, 'Administrator actoradmin removed a passkey for user victimadmin.' ) );

$s = $run_fixture( 'self_disable_ok' );
check( 'self disable with code still works', empty( $s['actor_enrolled'] ) );
$s = $run_fixture( 'self_disable_wrong_code' );
check( 'self disable with wrong code still blocked', ! empty( $s['actor_enrolled'] ) );
$s = $run_fixture( 'self_passkey_delete_ok' );
check( 'self passkey delete with password only still works',
	0 === ( $s['actor_passkeys'] ?? -1 ) );

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll two-factor tests passed.\n";
exit( $failures ? 1 : 0 );
