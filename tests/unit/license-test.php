<?php
/**
 * Standalone test: license keys (2.4.1).
 * Run: php tests/unit/license-test.php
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

use ABSecurityShield\License;
use ABSecurityShield\Settings;
use ABSecurityShield\SettingsTransfer;
use ABSecurityShield\CentralManagement;
use ABSecurityShield\Admin\SettingsPage;

// Test keypair (never the owner key).
$keypair = sodium_crypto_sign_keypair();
$secret  = sodium_crypto_sign_secretkey( $keypair );
$public  = base64_encode( sodium_crypto_sign_publickey( $keypair ) );

function mint( $secret, $tier_code, $sites, $issued, $expiry ) {
	$payload   = chr( 1 ) . chr( $tier_code ) . pack( 'n', $sites )
		. pack( 'N', $issued ) . pack( 'N', $expiry ) . random_bytes( 8 );
	$signature = sodium_crypto_sign_detached( "ABSS-LICENSE-v1\0" . $payload, $secret );
	return 'ABSS-' . implode( '-', str_split( License::base32_encode( $payload . $signature ), 4 ) );
}

$now   = 1800000000;
$clock = static function () use ( &$now ) {
	return $now;
};

// --- Defaults: Free, nothing locked -----------------------------------
delete_option( License::OPTION_NAME );
$license = new License( $clock, $public, static function () { return array( '93.184.216.34' ); } );
$status  = $license->status();
check( 'no key = free tier', 'free' === $status['tier'] && 'free' === $status['state'] );
check( 'free hub limit is 3', 3 === $license->hub_site_limit() );
check( 'free can add below limit', $license->can_add_hub_site( 2 ) );
check( 'free cannot add at limit', ! $license->can_add_hub_site( 3 ) );
check( 'contact email default', 'contact@absiddikshakib.com' === License::contact_email() );
check( 'embedded public key is 32 bytes', 32 === strlen( (string) base64_decode( License::PUBLIC_KEY_B64, true ) ) );

// --- Mint / verify round-trip ------------------------------------------
$pro_key = mint( $secret, 1, 25, $now - 86400, $now + 364 * 86400 );
check( 'key format', 1 === preg_match( '/^ABSS(-[0-9A-Z]{4})+-[0-9A-Z]{1,4}$/', $pro_key ) );
$payload = License::verify_key( $pro_key, $public );
check( 'pro key verifies', is_array( $payload ) && 'pro' === $payload['tier'] && 25 === $payload['sites'] );
check( 'lowercase/spaced key verifies', null !== License::verify_key( strtolower( str_replace( '-', ' - ', $pro_key ) ), $public ) );
check( 'wrong public key rejected', null === License::verify_key( $pro_key ) );
$tampered = substr_replace( $pro_key, 'A' === $pro_key[20] ? 'B' : 'A', 20, 1 );
check( 'tampered key rejected', null === License::verify_key( $tampered, $public ) );
check( 'garbage rejected', null === License::verify_key( 'ABSS-XXXX-XXXX', $public ) );
check( 'missing prefix rejected', null === License::verify_key( substr( $pro_key, 5 ), $public ) );

// --- Activation ---------------------------------------------------------
$result = $license->activate( $pro_key, '203.0.113.1' );
check( 'activation succeeds', $result['ok'] );
$status = $license->status();
check( 'status active pro', 'active' === $status['state'] && 'pro' === $status['tier'] );
check( 'pro hub limit 25', 25 === $license->hub_site_limit() && $license->can_add_hub_site( 24 ) && ! $license->can_add_hub_site( 25 ) );
check( 'days left sane', $status['days_left'] >= 363 && $status['days_left'] <= 365 );
check( 'last4 stored', substr( str_replace( '-', '', $pro_key ), -4 ) === $status['last4'] );
$record = get_option( License::OPTION_NAME );
check( 'full key not stored', false === strpos( wp_json_encode( $record ), str_replace( '-', '', $pro_key ) ) && false === strpos( wp_json_encode( $record ), $pro_key ) );
check( 'key hash stored', hash( 'sha256', License::normalize_key( $pro_key ) ) === $record['key_hash'] );

// Invalid activation keeps existing license.
$result = $license->activate( $tampered, '203.0.113.1' );
check( 'invalid activation rejected', ! $result['ok'] );
check( 'existing license kept after invalid attempt', 'pro' === $license->tier() );
check( 'error mentions contact email', false !== strpos( $result['error'], 'contact@absiddikshakib.com' ) );

// --- Expiry / grace / grandfathering ------------------------------------
$grace_key = mint( $secret, 2, 0, $now - 400 * 86400, $now - 7 * 86400 );
$license->activate( $grace_key, '203.0.113.2' );
$status = $license->status();
check( 'expired within 14d = grace, agency kept', 'grace' === $status['state'] && 'agency' === $status['tier'] );
check( 'agency unlimited in grace', 0 === $license->hub_site_limit() && $license->can_add_hub_site( 199 ) );
check( 'grace days left', $status['grace_days_left'] >= 6 && $status['grace_days_left'] <= 8 );

$old_key = mint( $secret, 1, 25, $now - 800 * 86400, $now - 30 * 86400 );
$license->activate( $old_key, '203.0.113.3' );
$status = $license->status();
check( 'expired past grace = free limits', 'expired' === $status['state'] && 'free' === $status['tier'] && 3 === $license->hub_site_limit() );
check( 'grandfathered sites: add gated only', ! $license->can_add_hub_site( 10 ) );

// Lifetime.
$life_key = mint( $secret, 2, 0, $now, 0 );
$license->activate( $life_key, '203.0.113.4' );
check( 'lifetime agency active', 'active' === $license->status()['state'] && 0 === $license->hub_site_limit() );

// Stored-record tamper degrades to free, never locks.
$record               = get_option( License::OPTION_NAME );
$record['payload_enc'] = str_repeat( 'ab', 60 );
update_option( License::OPTION_NAME, $record );
check( 'tampered record = invalid/free', 'invalid' === $license->status()['state'] && 'free' === $license->tier() );

// Deactivate.
$license->activate( $pro_key, '203.0.113.5' );
$license->deactivate();
check( 'deactivate returns to free', 'free' === $license->tier() && false === get_option( License::OPTION_NAME, false ) );

// --- Activation rate limit ----------------------------------------------
for ( $i = 0; $i < License::MAX_ATTEMPTS_PER_HOUR; $i++ ) {
	$license->activate( 'ABSS-XXXX-XXXX-XXXX-XXXX', '198.51.100.7' );
}
$result = $license->activate( $pro_key, '198.51.100.7' );
check( 'rate limited after max attempts', ! $result['ok'] && false !== strpos( $result['error'], 'Too many' ) );
check( 'other IP not rate limited', $license->activate( $pro_key, '198.51.100.8' )['ok'] );

// --- Settings / transfer exclusion ---------------------------------------
Settings::ensure_defaults();
check( 'online check off by default', false === Settings::get( 'license_online_enabled' ) && '' === Settings::get( 'license_online_url' ) );
Settings::update(
	array(
		'license_online_enabled' => true,
		'license_online_url'     => 'https://licenses.example.com/check',
	)
);
check( 'online settings save', true === Settings::get( 'license_online_enabled' ) );
$exportable = SettingsTransfer::exportable_settings();
check( 'license settings not exported', ! isset( $exportable['license_online_enabled'] ) && ! isset( $exportable['license_online_url'] ) );
check( 'license key not in export', false === strpos( wp_json_encode( $exportable ), 'ABSS-' ) );
$transfer = new SettingsTransfer( $clock );
$valid    = $transfer->validate_settings_map( array( 'license_online_url' => 'https://evil.example.com/' ) );
check( 'license settings not importable', empty( $valid['ok'] ) || ! isset( $valid['settings']['license_online_url'] ) );
Settings::update(
	array(
		'license_online_enabled' => false,
		'license_online_url'     => 'http://insecure.example.com/',
	)
);
check( 'insecure license URL rejected', '' === Settings::get( 'license_online_url' ) );

// --- Online check (signed response, stubbed HTTP) -------------------------
$license->activate( $pro_key, '203.0.113.9' );
Settings::update(
	array(
		'license_online_enabled' => true,
		'license_online_url'     => 'https://licenses.example.com/check',
	)
);
$status        = $license->status();
$online_payload = array(
	'license_id' => $status['license_id'],
	'status'     => 'revoked',
);
$online_sig     = base64_encode(
	sodium_crypto_sign_detached(
		"ABSS-LICENSE-ONLINE-v1\0" . License::canonical_online_payload( $online_payload ),
		$secret
	)
);
$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => wp_json_encode(
		array(
			'payload'   => $online_payload,
			'signature' => $online_sig,
		)
	),
);
$result = $license->online_check();
check( 'signed revoked response accepted', $result['ok'] );
check( 'revoked = free limits, record kept', 'revoked' === $license->status()['state'] && 'free' === $license->tier() );

// Unsigned/forged response ignored.
$GLOBALS['abss_test_remote'] = array( 'code' => 503, 'body' => '' );
$license->activate( $pro_key, '203.0.113.10' );
$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => wp_json_encode(
		array(
			'payload'   => $online_payload,
			'signature' => base64_encode( str_repeat( "\0", 64 ) ),
		)
	),
);
$result = $license->online_check();
check( 'forged online response rejected', ! $result['ok'] && 'pro' === $license->tier() );
Settings::update( array( 'license_online_enabled' => false ) );
check( 'online check off = no call', ! $license->online_check()['ok'] );

// --- Central hub enforcement + status tier --------------------------------
Settings::update( array( 'central_role' => 'hub' ) );
$central = new CentralManagement( $clock );
$payload = $central->agent_status_payload( $license );
check( 'central status carries tier only', isset( $payload['license_tier'] ) && 'pro' === $payload['license_tier'] );
check( 'central status has no key material', false === strpos( wp_json_encode( $payload ), 'ABSS-' ) );

// Free limit blocks adding the 4th site before any network call.
$license->deactivate();
global $wpdb;
CentralManagement::ensure_tables_if_needed();
for ( $i = 1; $i <= 3; $i++ ) {
	$wpdb->insert(
		CentralManagement::sites_table_name(),
		array(
			'name'             => 'Site ' . $i,
			'site_url'         => 'https://client' . $i . '.example.com',
			'rest_base'        => 'https://client' . $i . '.example.com/wp-json',
			'secret_encrypted' => 'x',
			'health'           => 'unknown',
			'plugin_version'   => '2.4.1',
			'last_status'      => '',
			'last_error'       => '',
			'added_at'         => $now,
			'last_seen_at'     => 0,
			'last_checked_at'  => 0,
		)
	);
}
$result = $central->add_site( 'Fourth', 'https://client4.example.com', 'CODE' );
check( 'free hub cannot add 4th site', ! $result['ok'] && false !== strpos( $result['error'], 'contact@absiddikshakib.com' ) );
check( 'existing 3 sites untouched (grandfathered)', 3 === count( $central->list_sites() ) );

// --- Settings tab registered ----------------------------------------------
$tabs = SettingsPage::tabs();
check( 'license settings tab exists', isset( $tabs['license'] ) );
check( 'license tab URL resolves', false !== strpos( SettingsPage::tab_url( 'license' ), 'tab=license' ) );

// --- Generator script (temp copy, test keypair) ---------------------------
$tmp = sys_get_temp_dir() . '/abss-license-gen-' . getmypid();
mkdir( $tmp, 0700, true );
copy( dirname( __DIR__, 3 ) . '/license-owner/mint-license.php', $tmp . '/mint-license.php' );
file_put_contents( $tmp . '/private-key.b64', base64_encode( $secret ) . "\n" );
$output = shell_exec(
	escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $tmp . '/mint-license.php' )
	. ' --tier=agency --lifetime --label=' . escapeshellarg( 'Test Customer' ) . ' 2>&1'
);
check( 'generator mints a key', is_string( $output ) && 1 === preg_match( '/ABSS(-[0-9A-Z]{4})+-[0-9A-Z]{1,4}/', $output, $m ) );
if ( isset( $m[0] ) ) {
	$gen_payload = License::verify_key( $m[0], $public );
	check( 'generated key verifies as agency unlimited lifetime', is_array( $gen_payload ) && 'agency' === $gen_payload['tier'] && 0 === $gen_payload['sites'] && 0 === $gen_payload['expiry'] );
}
check( 'generator ledger written', file_exists( $tmp . '/ledger.tsv' ) );
foreach ( glob( $tmp . '/*' ) as $file ) {
	unlink( $file );
}
rmdir( $tmp );

// Owner public key in plugin matches owner folder public key when present.
$owner_public = dirname( __DIR__, 3 ) . '/license-owner/public-key.b64';
if ( file_exists( $owner_public ) ) {
	check( 'embedded public key matches owner public key', trim( (string) file_get_contents( $owner_public ) ) === License::PUBLIC_KEY_B64 );
	check( 'private key not in plugin dir', ! file_exists( dirname( __DIR__, 2 ) . '/private-key.b64' ) );
}

echo $failures ? "\n{$failures} FAILURE(S)\n" : "\nALL PASS\n";
exit( $failures ? 1 : 0 );
