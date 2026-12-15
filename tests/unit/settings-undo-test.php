<?php
/**
 * Standalone test: settings undo snapshots (2.4.4).
 * Run: php tests/unit/settings-undo-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
$_SERVER['REMOTE_ADDR'] = '203.0.113.99';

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
use ABSecurityShield\SettingsUndo;
use ABSecurityShield\TwoFactor;
use ABSecurityShield\Admin\SettingsPage;

Settings::ensure_defaults();
Settings::update(
	array(
		'two_factor_enabled'        => false,
		'passkeys_enabled'          => false,
		'two_factor_require_admins' => false,
		'bot_captcha_secret_key'    => 'before-secret-123',
	)
);

// Capture + revert restores exact previous values.
$before = Settings::all();
Settings::update(
	array(
		'two_factor_enabled'        => true,
		'passkeys_enabled'          => true,
		'two_factor_require_admins' => true,
		'bot_captcha_secret_key'    => 'after-secret-456',
	)
);
check( 'capture stores snapshot', SettingsUndo::capture( 'test save', $before, Settings::all() ) );
$snapshot = SettingsUndo::current();
check( 'snapshot present', null !== $snapshot );
check( 'snapshot holds no secret value', false === strpos( (string) wp_json_encode( $snapshot ), 'before-secret-123' ) && false === strpos( (string) wp_json_encode( $snapshot ), 'after-secret-456' ) );
check( 'snapshot flags secret change', ! empty( $snapshot['secrets_changed'] ) );
$result = SettingsUndo::revert();
check( 'revert succeeds', $result['ok'] && 3 === $result['restored'] );
check( 'revert restores 2FA settings', false === Settings::get( 'two_factor_enabled' ) && false === Settings::get( 'passkeys_enabled' ) && false === Settings::get( 'two_factor_require_admins' ) );
check( 'revert does not resurrect secret', 'after-secret-456' === Settings::get( 'bot_captcha_secret_key' ) );
check( 'snapshot single-use', null === SettingsUndo::current() && ! SettingsUndo::revert()['ok'] );

// No change -> no snapshot.
check( 'no-change capture is no-op', ! SettingsUndo::capture( 'noop', Settings::all(), Settings::all() ) );
check( 'no snapshot after noop', null === SettingsUndo::current() );

// Tampered snapshot refused + deleted.
$before = Settings::all();
Settings::update( array( 'waf_mode' => 'block' ) );
SettingsUndo::capture( 'tamper test', $before, Settings::all() );
$stored = get_option( SettingsUndo::OPTION_NAME );
$stored['values']['waf_mode'] = 'monitor';
$stored['values']['two_factor_require_admins'] = true;
update_option( SettingsUndo::OPTION_NAME, $stored, false );
check( 'tampered snapshot refused', null === SettingsUndo::current() );
check( 'tampered snapshot deleted', null === get_option( SettingsUndo::OPTION_NAME, null ) );
check( 'tamper changed nothing', 'block' === Settings::get( 'waf_mode' ) && false === Settings::get( 'two_factor_require_admins' ) );

// Expired snapshot refused.
$before = Settings::all();
Settings::update( array( 'waf_mode' => 'monitor' ) );
SettingsUndo::capture( 'expiry test', $before, Settings::all() );
$stored = get_option( SettingsUndo::OPTION_NAME );
$stored['expires_at'] = time() - 10;
// Re-sign so only expiry is under test.
$ref = new ReflectionMethod( SettingsUndo::class, 'sign' );
$ref->setAccessible( true );
$payload = $stored;
unset( $payload['signature'] );
$stored['signature'] = $ref->invoke( null, $payload );
update_option( SettingsUndo::OPTION_NAME, $stored, false );
check( 'expired snapshot refused', null === SettingsUndo::current() );

// Settings form save captures undo automatically.
$page  = new SettingsPage();
$input = array(
	'_abss_form'   => '1',
	'_abss_scope'  => 'tab-two-factor',
	'_abss_sentinel' => '1',
	'two_factor_enabled'    => '1',
	'passkeys_enabled'      => '1',
);
$sanitized = $page->sanitize_settings( $input );
check( 'form save applied', ! empty( $sanitized['two_factor_enabled'] ) );
check( 'form save captured undo', null !== SettingsUndo::current() );
Settings::update( $sanitized );
$result = SettingsUndo::revert();
check( 'form save undo restores', $result['ok'] && false === Settings::get( 'two_factor_enabled' ) && false === Settings::get( 'passkeys_enabled' ) );

// Pending enrolment cancel deletes pending secret only.
$two_factor = new TwoFactor();
$secret     = $two_factor->start_enrolment( 42 );
check( 'pending secret created', '' !== $secret && '' !== $two_factor->pending_secret( 42 ) );
$two_factor->cancel_pending_enrolment( 42 );
check( 'cancel pending clears secret', '' === $two_factor->pending_secret( 42 ) );
check( 'cancel pending does not enrol', ! $two_factor->user_enrolled( 42 ) );

echo $failures ? "\n{$failures} FAILURE(S)\n" : "\nALL PASS\n";
exit( $failures ? 1 : 0 );
