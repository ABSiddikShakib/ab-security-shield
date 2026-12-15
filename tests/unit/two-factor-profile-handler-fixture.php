<?php
/**
 * Subprocess fixture for TwoFactorProfile handler tests.
 *
 * The handlers redirect and exit, so they cannot run inside
 * the main test process. Each scenario runs here in its own
 * process; a shutdown handler prints one JSON line with the
 * resulting state (redirect, wp_die message, enrolment,
 * passkey count, activity-log rows) for the parent test to
 * assert on. Run: php two-factor-profile-handler-fixture.php <scenario>
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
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
use ABSecurityShield\TwoFactor;
use ABSecurityShield\WebAuthn;
use ABSecurityShield\Admin\TwoFactorProfile;

$scenario = $argv[1] ?? '';
$state    = array(
	'scenario' => $scenario,
	'died'     => null,
	'returned' => false,
);

Settings::ensure_defaults();
Settings::update(
	array(
		'two_factor_enabled'       => true,
		'passkeys_enabled'         => true,
		'two_factor_require_admins' => false,
	)
);

$actor            = new WP_User( 11, 'actoradmin' );
$actor->user_pass = wp_hash_password( 'actor password' );
$victim            = new WP_User( 12, 'victimadmin' );
$victim->user_pass = wp_hash_password( 'victim password' );
$GLOBALS['abss_test_users']           = array( $actor, $victim );
$GLOBALS['abss_test_current_user_id'] = 11;
$GLOBALS['abss_test_can']             = true;
$GLOBALS['abss_test_logged_in']       = true;

$tf = new TwoFactor();

// Victim is enrolled and has a passkey.
$victim_secret = $tf->start_enrolment( 12 );
$tf->confirm_enrolment( 12, TwoFactor::totp( $victim_secret, time() ) );
$GLOBALS['wpdb']->insert(
	'wp_abss_webauthn_credentials',
	array(
		'user_id'            => 12,
		'credential_id_hash' => hash( 'sha256', 'victim-credential' ),
		'credential_id'      => 'victim-credential',
		'public_key_pem'     => 'unused',
		'label'              => 'Victim key',
		'transports'         => '',
		'created_at'         => time(),
		'last_used_at'       => 0,
	)
);
$victim_credential_id = (int) $GLOBALS['wpdb']->insert_id;

// Actor enrolment / passkey, for the scenarios that need them.
$actor_secret = '';
if ( in_array( $scenario, array( 'cross_disable_ok', 'self_disable_ok', 'self_disable_wrong_code' ), true ) ) {
	$actor_secret = $tf->start_enrolment( 11 );
	$tf->confirm_enrolment( 11, TwoFactor::totp( $actor_secret, time() ) );
}
// Only seed an actor passkey where the scenario needs one:
// a passkey counts as a second factor, so seeding it generally
// would make the actor "enrolled" and mask the forced-
// enrolment whitelist scenarios.
$actor_credential_id = 0;
if ( 'self_passkey_delete_ok' === $scenario ) {
	$GLOBALS['wpdb']->insert(
		'wp_abss_webauthn_credentials',
		array(
			'user_id'            => 11,
			'credential_id_hash' => hash( 'sha256', 'actor-credential' ),
			'credential_id'      => 'actor-credential',
			'public_key_pem'     => 'unused',
			'label'              => 'Actor key',
			'transports'         => '',
			'created_at'         => time(),
			'last_used_at'       => 0,
		)
	);
	$actor_credential_id = (int) $GLOBALS['wpdb']->insert_id;
}

register_shutdown_function(
	static function () use ( &$state, $tf ) {
		$log = array();
		foreach ( $GLOBALS['wpdb']->tables['wp_abss_activity_log'] ?? array() as $row ) {
			$log[] = array(
				'event_type'  => $row->event_type ?? '',
				'description' => $row->description ?? '',
				'user_login'  => $row->user_login ?? '',
			);
		}
		$state['redirect']        = $GLOBALS['abss_test_redirect'];
		$state['victim_enrolled'] = $tf->user_enrolled( 12 );
		$state['actor_enrolled']  = $tf->user_enrolled( 11 );
		$state['victim_passkeys'] = ( new WebAuthn() )->credential_count( 12 );
		$state['actor_passkeys']  = ( new WebAuthn() )->credential_count( 11 );
		$state['log']             = $log;
		echo "\n" . json_encode( $state ) . "\n";
	}
);

$profile = new TwoFactorProfile();

try {
	switch ( $scenario ) {
		case 'whitelist_cross_disable':
		case 'whitelist_cross_passkey_delete':
			// Unenrolled admin under forced enrolment, even
			// with correct password + confirmation.
			Settings::update( array( 'two_factor_require_admins' => true ) );
			$_POST = array(
				'abss_2fa_user'          => '12',
				'abss_passkey_id'        => (string) $victim_credential_id,
				'abss_current_password'  => 'actor password',
				'abss_confirm_cross_user' => '1',
			);
			if ( 'whitelist_cross_disable' === $scenario ) {
				$profile->handle_disable();
			} else {
				$profile->handle_passkey_delete();
			}
			break;

		case 'enforce_whitelist_cross':
		case 'enforce_whitelist_self':
			Settings::update( array( 'two_factor_require_admins' => true ) );
			$GLOBALS['pagenow'] = 'admin-post.php';
			$_REQUEST           = array(
				'action'        => 'abss_2fa_disable',
				'abss_2fa_user' => 'enforce_whitelist_cross' === $scenario ? '12' : '11',
			);
			$tf->enforce_admin_enrolment();
			$state['returned'] = true;
			break;

		case 'cross_disable_no_stepup':
			$_POST = array(
				'abss_2fa_user'           => '12',
				'abss_confirm_cross_user' => '1',
			);
			$profile->handle_disable();
			break;

		case 'cross_disable_wrong_password':
			$_POST = array(
				'abss_2fa_user'           => '12',
				'abss_current_password'   => 'not the password',
				'abss_confirm_cross_user' => '1',
			);
			$profile->handle_disable();
			break;

		case 'cross_disable_no_confirm':
			$_POST = array(
				'abss_2fa_user'         => '12',
				'abss_current_password' => 'actor password',
			);
			$profile->handle_disable();
			break;

		case 'cross_disable_no_capability':
			$GLOBALS['abss_test_can'] = false;
			$_POST                    = array(
				'abss_2fa_user'           => '12',
				'abss_current_password'   => 'actor password',
				'abss_confirm_cross_user' => '1',
			);
			$profile->handle_disable();
			break;

		case 'cross_disable_ok':
			// Enrolled admin under forced enrolment: the
			// legitimate lost-device reset path.
			Settings::update( array( 'two_factor_require_admins' => true ) );
			$_POST = array(
				'abss_2fa_user'           => '12',
				'abss_current_password'   => 'actor password',
				'abss_confirm_cross_user' => '1',
			);
			$profile->handle_disable();
			break;

		case 'cross_passkey_no_stepup':
			$_POST = array(
				'abss_2fa_user'           => '12',
				'abss_passkey_id'         => (string) $victim_credential_id,
				'abss_confirm_cross_user' => '1',
			);
			$profile->handle_passkey_delete();
			break;

		case 'cross_passkey_ok':
			$_POST = array(
				'abss_2fa_user'           => '12',
				'abss_passkey_id'         => (string) $victim_credential_id,
				'abss_current_password'   => 'actor password',
				'abss_confirm_cross_user' => '1',
			);
			$profile->handle_passkey_delete();
			break;

		case 'self_disable_ok':
			$_POST = array( 'abss_2fa_code' => TwoFactor::totp( $actor_secret, time() + 30 ) );
			$profile->handle_disable();
			break;

		case 'self_disable_wrong_code':
			$valid  = TwoFactor::totp( $actor_secret, time() + 30 );
			$_POST  = array( 'abss_2fa_code' => '999999' === $valid ? '111111' : '999999' );
			$profile->handle_disable();
			break;

		case 'self_passkey_delete_ok':
			// Self rules unchanged: password only, no
			// confirmation field required.
			$_POST = array(
				'abss_passkey_id'       => (string) $actor_credential_id,
				'abss_current_password' => 'actor password',
			);
			$profile->handle_passkey_delete();
			break;

		default:
			$state['died'] = 'unknown scenario';
	}
} catch ( ABSS_Test_WP_Die $e ) {
	$state['died'] = $e->getMessage();
}
