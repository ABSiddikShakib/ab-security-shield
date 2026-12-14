<?php
/**
 * Standalone test: Batch C WebAuthn passkeys + CBOR decoder.
 * Simulates an authenticator in PHP (openssl EC/RSA keypairs,
 * hand-encoded CBOR attestation/assertion). This verifies the
 * server-side cryptography and protocol checks; it is NOT a
 * substitute for real browser/authenticator testing.
 * Run: php tests/unit/webauthn-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';

require __DIR__ . '/wp-stubs.php';
require __DIR__ . '/wp-admin-stubs.php';
require __DIR__ . '/fake-wpdb.php';
$GLOBALS['wpdb'] = new ABSS_Fake_WPDB();

// Fake core session-token store (same shape as session tests).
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
	public static function seed( $user_id, $token ) {
		self::$stores[ $user_id ][ hash( 'sha256', $token ) ] = array(
			'login'      => 1700000000,
			'expiration' => 1700086400,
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

use ABSecurityShield\Cbor;
use ABSecurityShield\LoginProtection;
use ABSecurityShield\Settings;
use ABSecurityShield\TwoFactor;
use ABSecurityShield\WebAuthn;

Settings::ensure_defaults();
Settings::update(
	array(
		'two_factor_enabled'       => true,
		'passkeys_enabled'         => true,
		'login_protection_enabled' => true,
		'login_progressive_delay'  => false,
		'login_max_attempts'       => 20,
		'login_ip_max_failures'    => 0,
		'login_lockout_minutes'    => 15,
	)
);

$now   = 1700000000;
$clock = static function () use ( &$now ) {
	return $now;
};
$wa = new WebAuthn( $clock );
$tf = new TwoFactor( $clock );

// --- Users ---------------------------------------------------------------
function make_user( $id, $login, $roles = array( 'administrator' ) ) {
	$user               = new WP_User( $id, $login );
	$user->user_email   = $login . '@example.test';
	$user->display_name = ucfirst( $login );
	$user->roles        = $roles;
	$user->user_pass    = wp_hash_password( 'correct horse battery' );
	$GLOBALS['abss_test_users'][] = $user;
	return $user;
}
$alice = make_user( 101, 'alice' );
$bob   = make_user( 102, 'bob', array( 'subscriber' ) );
$carol = make_user( 103, 'carol' );

// --- CBOR decoder: RFC 8949 vectors --------------------------------------
$vectors = array(
	array( '00', 0 ),
	array( '17', 23 ),
	array( '1818', 24 ),
	array( '1903e8', 1000 ),
	array( '1a000f4240', 1000000 ),
	array( '20', -1 ),
	array( '3863', -100 ),
	array( '40', '' ),
	array( '4401020304', "\x01\x02\x03\x04" ),
	array( '60', '' ),
	array( '6449455446', 'IETF' ),
	array( '80', array() ),
	array( '83010203', array( 1, 2, 3 ) ),
	array( '8301820203820405', array( 1, array( 2, 3 ), array( 4, 5 ) ) ),
	array( 'a0', array() ),
	array( 'a201020304', array( 1 => 2, 3 => 4 ) ),
	array( 'a1616101', array( 'a' => 1 ) ),
	array( 'f4', false ),
	array( 'f5', true ),
	array( 'f6', null ),
	array( '81f6', array( null ) ),
	array( 'a163666d74646e6f6e65', array( 'fmt' => 'none' ) ),
);
foreach ( $vectors as $i => $vector ) {
	$result = Cbor::decode( hex2bin( $vector[0] ) );
	check( 'CBOR vector ' . $i . ' (' . $vector[0] . ')', $result['ok'] && $result['value'] === $vector[1] );
}
$prefix = Cbor::decode_prefix( hex2bin( 'a10102' ) . 'JUNK' );
check( 'CBOR prefix reports consumed bytes', $prefix['ok'] && 3 === $prefix['consumed'] );
check( 'CBOR strict decode rejects trailing bytes', ! Cbor::decode( hex2bin( 'a10102' ) . 'JUNK' )['ok'] );

// --- CBOR decoder: malformed inputs fail closed ---------------------------
$malformed = array(
	'empty'              => '',
	'truncated argument' => hex2bin( '18' ),
	'truncated string'   => hex2bin( '45' . '0102' ),
	'indefinite bytes'   => hex2bin( '5f4100ff' ),
	'indefinite text'    => hex2bin( '7f6161ff' ),
	'indefinite array'   => hex2bin( '9f01ff' ),
	'indefinite map'     => hex2bin( 'bf616101ff' ),
	'tag'                => hex2bin( 'c000' ),
	'float16'            => hex2bin( 'f93c00' ),
	'float64'            => hex2bin( 'fb3ff199999999999a' ),
	'simple value'       => hex2bin( 'f0' ),
	'reserved info 28'   => hex2bin( '1c' ),
	'break'              => hex2bin( 'ff' ),
	'duplicate map keys' => hex2bin( 'a201010102' ),
	'huge byte string'   => hex2bin( '5affffffff' ),
	'overflow integer'   => hex2bin( '1bffffffffffffffff' ),
	'invalid utf8 text'  => hex2bin( '62fffe' ),
	'array map key'      => hex2bin( 'a18001' ),
	'null map key'       => hex2bin( 'a1f601' ),
	'bool map key'       => hex2bin( 'a1f501' ),
	'oversized input'    => str_repeat( "\x00", Cbor::MAX_INPUT + 1 ),
	'deep nesting'       => str_repeat( "\x81", 20 ) . "\x00",
	'too many items'     => hex2bin( '98' ) . chr( 200 ) . str_repeat( "\x00", 200 ),
);
foreach ( $malformed as $label => $bytes ) {
	check( 'CBOR rejects ' . $label, ! Cbor::decode( $bytes )['ok'] );
}

// Fuzz-ish: deterministic mutations of a valid attestation-shaped
// document must never crash or warn, only decode or reject.
$seed_doc = hex2bin( 'a363666d74646e6e6f6e656761747453746d74a068617574684461746158' )
	. str_repeat( "\x01", 60 );
mt_srand( 20261214 );
$fuzz_ok = true;
for ( $i = 0; $i < 500; $i++ ) {
	$mutated = $seed_doc;
	$flips   = mt_rand( 1, 4 );
	for ( $j = 0; $j < $flips; $j++ ) {
		$pos             = mt_rand( 0, strlen( $mutated ) - 1 );
		$mutated[ $pos ] = chr( mt_rand( 0, 255 ) );
	}
	if ( 0 === $i % 3 ) {
		$mutated = substr( $mutated, 0, mt_rand( 1, strlen( $mutated ) ) );
	}
	$result = Cbor::decode( $mutated );
	if ( ! is_array( $result ) || ! isset( $result['ok'] ) || ! is_bool( $result['ok'] ) ) {
		$fuzz_ok = false;
		break;
	}
}
check( 'CBOR fuzz mutations never crash (500 cases)', $fuzz_ok );

// --- Authenticator simulation helpers -------------------------------------
function cb_head( $major, $argument ) {
	if ( $argument < 24 ) {
		return chr( ( $major << 5 ) | $argument );
	}
	if ( $argument < 256 ) {
		return chr( ( $major << 5 ) | 24 ) . chr( $argument );
	}
	if ( $argument < 65536 ) {
		return chr( ( $major << 5 ) | 25 ) . pack( 'n', $argument );
	}
	return chr( ( $major << 5 ) | 26 ) . pack( 'N', $argument );
}
function cb_int( $value ) {
	return $value >= 0 ? cb_head( 0, $value ) : cb_head( 1, -1 - $value );
}
function cb_bytes( $bytes ) {
	return cb_head( 2, strlen( $bytes ) ) . $bytes;
}
function cb_text( $text ) {
	return cb_head( 3, strlen( $text ) ) . $text;
}
function cb_map( $pairs ) {
	$out = cb_head( 5, count( $pairs ) );
	foreach ( $pairs as $pair ) {
		$out .= $pair[0] . $pair[1];
	}
	return $out;
}

function ec_keypair() {
	$key     = openssl_pkey_new(
		array(
			'curve_name'       => 'prime256v1',
			'private_key_type' => OPENSSL_KEYTYPE_EC,
		)
	);
	$details = openssl_pkey_get_details( $key );
	return array(
		'key' => $key,
		'x'   => str_pad( $details['ec']['x'], 32, "\x00", STR_PAD_LEFT ),
		'y'   => str_pad( $details['ec']['y'], 32, "\x00", STR_PAD_LEFT ),
		'alg' => WebAuthn::ALG_ES256,
	);
}
function rsa_keypair() {
	$key     = openssl_pkey_new(
		array(
			'private_key_bits' => 2048,
			'private_key_type' => OPENSSL_KEYTYPE_RSA,
		)
	);
	$details = openssl_pkey_get_details( $key );
	return array(
		'key' => $key,
		'n'   => $details['rsa']['n'],
		'e'   => $details['rsa']['e'],
		'alg' => WebAuthn::ALG_RS256,
	);
}
function cose_bytes( $pair ) {
	if ( WebAuthn::ALG_ES256 === $pair['alg'] ) {
		return cb_map(
			array(
				array( cb_int( 1 ), cb_int( 2 ) ),
				array( cb_int( 3 ), cb_int( -7 ) ),
				array( cb_int( -1 ), cb_int( 1 ) ),
				array( cb_int( -2 ), cb_bytes( $pair['x'] ) ),
				array( cb_int( -3 ), cb_bytes( $pair['y'] ) ),
			)
		);
	}
	return cb_map(
		array(
			array( cb_int( 1 ), cb_int( 3 ) ),
			array( cb_int( 3 ), cb_int( -257 ) ),
			array( cb_int( -1 ), cb_bytes( $pair['n'] ) ),
			array( cb_int( -2 ), cb_bytes( $pair['e'] ) ),
		)
	);
}
function client_data( $type, $challenge_b64, $origin = 'https://example.test' ) {
	return json_encode(
		array(
			'type'        => $type,
			'challenge'   => $challenge_b64,
			'origin'      => $origin,
			'crossOrigin' => false,
		)
	);
}
function attested_auth_data( $credential_id, $pair, $sign_count = 0, $flags = 0x45, $rp = 'example.test' ) {
	return hash( 'sha256', $rp, true )
		. chr( $flags )
		. pack( 'N', $sign_count )
		. str_repeat( "\x00", 16 )
		. pack( 'n', strlen( $credential_id ) )
		. $credential_id
		. cose_bytes( $pair );
}
function attestation_object( $format, $auth_data, $statement_pairs = array() ) {
	return cb_map(
		array(
			array( cb_text( 'fmt' ), cb_text( $format ) ),
			array( cb_text( 'attStmt' ), cb_map( $statement_pairs ) ),
			array( cb_text( 'authData' ), cb_bytes( $auth_data ) ),
		)
	);
}

/**
 * Run one registration ceremony against the server.
 * $mutate may adjust the response before verification.
 */
function register_passkey( $wa, $user, $pair, $credential_id, $label = 'Test key', $format = 'none', $mutate = null ) {
	$options = $wa->registration_options( $user );
	if ( $options instanceof WP_Error ) {
		return $options;
	}
	$auth_data   = attested_auth_data( $credential_id, $pair );
	$client      = client_data( 'webauthn.create', $options['challenge'] );
	$statement   = array();
	if ( 'packed' === $format ) {
		openssl_sign( $auth_data . hash( 'sha256', $client, true ), $signature, $pair['key'], OPENSSL_ALGO_SHA256 );
		$statement = array(
			array( cb_text( 'alg' ), cb_int( $pair['alg'] ) ),
			array( cb_text( 'sig' ), cb_bytes( $signature ) ),
		);
	}
	$response = array(
		'client_data_json'   => $client,
		'attestation_object' => attestation_object( $format, $auth_data, $statement ),
		'transports'         => array( 'internal', 'hybrid', 'bogus' ),
	);
	if ( null !== $mutate ) {
		$response = call_user_func( $mutate, $response, $options, $auth_data, $client );
	}
	return $wa->verify_registration( $user->ID, $options['challenge_token'], $response, $label );
}

/**
 * Run one assertion ceremony; returns verify_assertion result.
 */
function assert_passkey( $wa, $username, $pair, $credential_id, $sign_count, $mutate = null ) {
	$options = $wa->assertion_options( $username );
	if ( $options instanceof WP_Error ) {
		return $options;
	}
	$auth_data = hash( 'sha256', 'example.test', true ) . chr( 0x05 ) . pack( 'N', $sign_count );
	$client    = client_data( 'webauthn.get', $options['challenge'] );
	openssl_sign( $auth_data . hash( 'sha256', $client, true ), $signature, $pair['key'], OPENSSL_ALGO_SHA256 );
	$response = array(
		'credential_id'      => $credential_id,
		'client_data_json'   => $client,
		'authenticator_data' => $auth_data,
		'signature'          => $signature,
		'user_handle'        => '',
	);
	if ( null !== $mutate ) {
		$response = call_user_func( $mutate, $response, $options );
	}
	return $wa->verify_assertion( $options['challenge_token'], $response );
}

// --- Registration: ES256 attestation none ---------------------------------
$GLOBALS['abss_test_current_user_id'] = $alice->ID;
WP_Session_Tokens::seed( $alice->ID, 'current-session' );
WP_Session_Tokens::seed( $alice->ID, 'other-session' );
$GLOBALS['abss_test_session_token'] = 'current-session';

$alice_key  = ec_keypair();
$alice_cred = random_bytes( 32 );
$result     = register_passkey( $wa, $alice, $alice_key, $alice_cred, 'Phone' );
check( 'ES256 none registration succeeds', is_array( $result ) && $result['credential_id'] > 0 );
check( 'first factor issues recovery codes once', isset( $result['recovery_codes'] ) && TwoFactor::RECOVERY_COUNT === count( $result['recovery_codes'] ) );
$alice_recovery = $result['recovery_codes'];
check( 'credential counted', 1 === $wa->credential_count( $alice->ID ) );
check( 'passkey-only user has second factor', $tf->has_second_factor( $alice->ID ) && ! $tf->user_enrolled( $alice->ID ) );
$listed = $wa->credentials_for_user( $alice->ID );
check( 'credential listed with label/transports filtered', 'Phone' === $listed[0]->label && 'internal,hybrid' === $listed[0]->transports );
check( 'registration destroys other sessions, keeps current', 1 === count( WP_Session_Tokens::$stores[ $alice->ID ] ) );
$log_rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'passkey_registered'" );
check( 'registration logged', 1 === count( $log_rows ) );

// Duplicate credential (same ID, fresh challenge) rejected.
$dup = register_passkey( $wa, $alice, $alice_key, $alice_cred, 'Again' );
check( 'duplicate credential rejected', $dup instanceof WP_Error );
check( 'duplicate did not add a row', 1 === $wa->credential_count( $alice->ID ) );

// Same credential for another user also rejected (unique hash).
$dup2 = register_passkey( $wa, $bob, $alice_key, $alice_cred, 'Stolen' );
check( 'credential cannot move to another account', $dup2 instanceof WP_Error && 0 === $wa->credential_count( $bob->ID ) );

// Second credential: packed self-attestation, no new recovery codes.
$alice_key2  = ec_keypair();
$alice_cred2 = random_bytes( 32 );
$result2     = register_passkey( $wa, $alice, $alice_key2, $alice_cred2, 'Security key', 'packed' );
check( 'packed self-attestation registration succeeds', is_array( $result2 ) );
check( 'second credential issues no recovery codes', is_array( $result2 ) && null === $result2['recovery_codes'] );

// Packed with x5c chain rejected; other formats rejected.
$x5c = register_passkey(
	$wa,
	$bob,
	ec_keypair(),
	random_bytes( 32 ),
	'Chain',
	'packed',
	static function ( $response, $options, $auth_data, $client ) {
		// Rebuild with an x5c entry in attStmt.
		$statement = array(
			array( cb_text( 'alg' ), cb_int( -7 ) ),
			array( cb_text( 'sig' ), cb_bytes( 'sig' ) ),
			array( cb_text( 'x5c' ), cb_head( 4, 1 ) . cb_bytes( 'cert' ) ),
		);
		$response['attestation_object'] = attestation_object( 'packed', $auth_data, $statement );
		return $response;
	}
);
check( 'packed x5c chain rejected (documented limit)', $x5c instanceof WP_Error );

$tpm = register_passkey( $wa, $bob, ec_keypair(), random_bytes( 32 ), 'TPM', 'tpm' );
check( 'tpm attestation rejected (documented limit)', $tpm instanceof WP_Error );

// Origin / challenge / RP / flags mismatches rejected.
$bad_origin = register_passkey(
	$wa,
	$bob,
	ec_keypair(),
	random_bytes( 32 ),
	'Origin',
	'none',
	static function ( $response, $options ) {
		$response['client_data_json'] = client_data( 'webauthn.create', $options['challenge'], 'https://evil.example' );
		return $response;
	}
);
check( 'origin mismatch rejected', $bad_origin instanceof WP_Error );

$bad_challenge = register_passkey(
	$wa,
	$bob,
	ec_keypair(),
	random_bytes( 32 ),
	'Challenge',
	'none',
	static function ( $response ) {
		$response['client_data_json'] = client_data( 'webauthn.create', WebAuthn::base64url_encode( random_bytes( 32 ) ) );
		return $response;
	}
);
check( 'challenge mismatch rejected', $bad_challenge instanceof WP_Error );

$bad_rp = register_passkey(
	$wa,
	$bob,
	ec_keypair(),
	random_bytes( 32 ),
	'RP',
	'none',
	static function ( $response, $options, $auth_data ) {
		$pair = ec_keypair();
		// authData bound to a different RP ID.
		$wrong = attested_auth_data( random_bytes( 32 ), $pair, 0, 0x45, 'other.example' );
		$response['attestation_object'] = attestation_object( 'none', $wrong );
		return $response;
	}
);
check( 'rpIdHash mismatch rejected', $bad_rp instanceof WP_Error );

$no_up = register_passkey(
	$wa,
	$bob,
	ec_keypair(),
	random_bytes( 32 ),
	'NoUP',
	'none',
	static function ( $response, $options, $auth_data ) {
		$pair  = ec_keypair();
		$wrong = attested_auth_data( random_bytes( 32 ), $pair, 0, 0x44 ); // AT+UV, no UP.
		$response['attestation_object'] = attestation_object( 'none', $wrong );
		return $response;
	}
);
check( 'missing user-presence flag rejected', $no_up instanceof WP_Error );

// Challenge replay: same token twice.
$options = $wa->registration_options( $bob );
$bob_key = ec_keypair();
$bob_cred = random_bytes( 32 );
$auth_data = attested_auth_data( $bob_cred, $bob_key );
$response  = array(
	'client_data_json'   => client_data( 'webauthn.create', $options['challenge'] ),
	'attestation_object' => attestation_object( 'none', $auth_data ),
	'transports'         => array( 'usb' ),
);
$first  = $wa->verify_registration( $bob->ID, $options['challenge_token'], $response, 'Bob key' );
$second = $wa->verify_registration( $bob->ID, $options['challenge_token'], $response, 'Bob key replay' );
check( 'registration challenge single-use', is_array( $first ) && $second instanceof WP_Error );

// Expired challenge rejected.
$options = $wa->registration_options( $bob );
$now    += WebAuthn::CHALLENGE_TTL + 1;
$expired = $wa->verify_registration(
	$bob->ID,
	$options['challenge_token'],
	array(
		'client_data_json'   => client_data( 'webauthn.create', $options['challenge'] ),
		'attestation_object' => attestation_object( 'none', attested_auth_data( random_bytes( 32 ), ec_keypair() ) ),
		'transports'         => array(),
	),
	'Expired'
);
check( 'expired registration challenge rejected', $expired instanceof WP_Error );
$now -= WebAuthn::CHALLENGE_TTL + 1;

// Challenge owner binding: Alice cannot spend Bob's challenge.
$options = $wa->registration_options( $bob );
$wrong_owner = $wa->verify_registration(
	$alice->ID,
	$options['challenge_token'],
	array(
		'client_data_json'   => client_data( 'webauthn.create', $options['challenge'] ),
		'attestation_object' => attestation_object( 'none', attested_auth_data( random_bytes( 32 ), ec_keypair() ) ),
		'transports'         => array(),
	),
	'Wrong owner'
);
check( 'registration challenge owner-bound', $wrong_owner instanceof WP_Error );

// COSE parsing rejects bad keys directly.
check( 'COSE wrong curve rejected', null === WebAuthn::parse_cose_key( array( 1 => 2, 3 => -7, -1 => 2, -2 => str_repeat( "\x01", 32 ), -3 => str_repeat( "\x01", 32 ) ) ) );
check( 'COSE short x rejected', null === WebAuthn::parse_cose_key( array( 1 => 2, 3 => -7, -1 => 1, -2 => 'short', -3 => str_repeat( "\x01", 32 ) ) ) );
check( 'COSE off-curve point rejected', null === WebAuthn::parse_cose_key( array( 1 => 2, 3 => -7, -1 => 1, -2 => str_repeat( "\x01", 32 ), -3 => str_repeat( "\x01", 32 ) ) ) );
check( 'COSE EdDSA rejected', null === WebAuthn::parse_cose_key( array( 1 => 1, 3 => -8, -1 => 6, -2 => str_repeat( "\x01", 32 ) ) ) );
check( 'COSE small RSA modulus rejected', null === WebAuthn::parse_cose_key( array( 1 => 3, 3 => -257, -1 => str_repeat( "\x01", 128 ), -2 => "\x01\x00\x01" ) ) );
check( 'COSE even RSA exponent rejected', null === WebAuthn::parse_cose_key( array( 1 => 3, 3 => -257, -1 => str_repeat( "\x01", 256 ), -2 => "\x02" ) ) );

// --- RS256 registration + assertion ---------------------------------------
$carol_key  = rsa_keypair();
$carol_cred = random_bytes( 32 );
$rs_result  = register_passkey( $wa, $carol, $carol_key, $carol_cred, 'RSA key', 'packed' );
check( 'RS256 packed registration succeeds', is_array( $rs_result ) );
$rs_assert = assert_passkey( $wa, 'carol', $carol_key, $carol_cred, 1 );
check( 'RS256 assertion succeeds', is_array( $rs_assert ) && ! empty( $rs_assert['verified_token'] ) );

// --- Assertion options: enumeration safety --------------------------------
$GLOBALS['abss_test_transient_store'] = array();
$unknown_options = $wa->assertion_options( 'no-such-user' );
$alice_options   = $wa->assertion_options( 'alice' );
check( 'unknown user gets padded allowCredentials', is_array( $unknown_options ) && WebAuthn::MAX_CREDENTIALS === count( $unknown_options['allowCredentials'] ) );
check( 'known user gets same-size allowCredentials', is_array( $alice_options ) && WebAuthn::MAX_CREDENTIALS === count( $alice_options['allowCredentials'] ) );
$unknown_again = $wa->assertion_options( 'no-such-user' );
check(
	'fake credential IDs are deterministic',
	$unknown_options['allowCredentials'][0]['id'] === $unknown_again['allowCredentials'][0]['id']
);
check(
	'real credential IDs present for owner',
	in_array( WebAuthn::base64url_encode( $alice_cred ), array_column( $alice_options['allowCredentials'], 'id' ), true )
);

// --- Assertion + verified token + login integration ------------------------
$assert = assert_passkey( $wa, 'alice', $alice_key, $alice_cred, 5 );
check( 'ES256 assertion succeeds', is_array( $assert ) && $alice->ID === $assert['user_id'] );
$token = $assert['verified_token'];

unset( $_POST['abss_2fa_code'], $_POST['abss_passkey_token'] );
check( 'passkey-only login without factor rejected', $tf->verify_login( $alice, 'alice', 'pw' ) instanceof WP_Error );
$_POST['abss_passkey_token'] = $token;
check( 'password + passkey token accepted', $alice === $tf->verify_login( $alice, 'alice', 'pw' ) );
check( 'verified token single-use', $tf->verify_login( $alice, 'alice', 'pw' ) instanceof WP_Error );
unset( $_POST['abss_passkey_token'] );

// Token bound to account: Bob cannot spend Alice's token.
$assert = assert_passkey( $wa, 'alice', $alice_key, $alice_cred, 6 );
$_POST['abss_passkey_token'] = $assert['verified_token'];
check( 'verified token bound to account', $tf->verify_login( $bob, 'bob', 'pw' ) instanceof WP_Error );
check( 'token still usable by owner after foreign attempt', $alice === $tf->verify_login( $alice, 'alice', 'pw' ) );
unset( $_POST['abss_passkey_token'] );

// Token expiry.
$assert = assert_passkey( $wa, 'alice', $alice_key, $alice_cred, 7 );
$now   += WebAuthn::VERIFIED_TTL + 1;
check( 'verified token expires', ! $wa->consume_verified_token( $assert['verified_token'], $alice->ID ) );
$now -= WebAuthn::VERIFIED_TTL + 1;

// Recovery code still works for a passkey-only account.
$_POST['abss_2fa_code'] = $alice_recovery[0];
check( 'recovery code works passkey-only', $alice === $tf->verify_login( $alice, 'alice', 'pw' ) );
check( 'recovery code single-use passkey-only', $tf->verify_login( $alice, 'alice', 'pw' ) instanceof WP_Error );
unset( $_POST['abss_2fa_code'] );

// App-password exemption unchanged.
$tf->note_app_password_auth( $alice );
check( 'app-password auth not challenged (passkey user)', $alice === $tf->verify_login( $alice, 'alice', 'pw' ) );

// Assertion replay: same challenge token twice.
$options   = $wa->assertion_options( 'alice' );
$auth_data = hash( 'sha256', 'example.test', true ) . chr( 0x05 ) . pack( 'N', 8 );
$client    = client_data( 'webauthn.get', $options['challenge'] );
openssl_sign( $auth_data . hash( 'sha256', $client, true ), $signature, $alice_key['key'], OPENSSL_ALGO_SHA256 );
$response = array(
	'credential_id'      => $alice_cred,
	'client_data_json'   => $client,
	'authenticator_data' => $auth_data,
	'signature'          => $signature,
	'user_handle'        => $wa->user_handle( $alice->ID ),
);
$first  = $wa->verify_assertion( $options['challenge_token'], $response );
$second = $wa->verify_assertion( $options['challenge_token'], $response );
check( 'assertion challenge single-use', is_array( $first ) && $second instanceof WP_Error );

// Sign-count clone detection: count goes backwards.
$clone = assert_passkey( $wa, 'alice', $alice_key, $alice_cred, 3 );
check( 'sign-count regression rejected as clone', $clone instanceof WP_Error );
$clone_rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'passkey_clone_suspected'" );
check( 'clone suspicion logged', 1 === count( $clone_rows ) );
$after_clone = assert_passkey( $wa, 'alice', $alice_key, $alice_cred, 9 );
check( 'higher sign count accepted after clone rejection', is_array( $after_clone ) );

// Zero-counter authenticator (platform passkey) repeatedly OK.
$zero1 = assert_passkey( $wa, 'alice', $alice_key2, $alice_cred2, 0 );
$zero2 = assert_passkey( $wa, 'alice', $alice_key2, $alice_cred2, 0 );
check( 'zero sign count assertions accepted', is_array( $zero1 ) && is_array( $zero2 ) );

// Tampered signature / origin / user handle / foreign credential.
$tampered = assert_passkey(
	$wa,
	'alice',
	$alice_key,
	$alice_cred,
	10,
	static function ( $response ) {
		$response['signature'] = str_repeat( "\x01", strlen( $response['signature'] ) );
		return $response;
	}
);
check( 'tampered signature rejected', $tampered instanceof WP_Error );

$bad_origin = assert_passkey(
	$wa,
	'alice',
	$alice_key,
	$alice_cred,
	10,
	static function ( $response, $options ) {
		$response['client_data_json'] = client_data( 'webauthn.get', $options['challenge'], 'https://evil.example' );
		return $response;
	}
);
check( 'assertion origin mismatch rejected', $bad_origin instanceof WP_Error );

$bad_handle = assert_passkey(
	$wa,
	'alice',
	$alice_key,
	$alice_cred,
	10,
	static function ( $response ) use ( $wa, $bob ) {
		$response['user_handle'] = $wa->user_handle( $bob->ID );
		return $response;
	}
);
check( 'user handle mismatch rejected', $bad_handle instanceof WP_Error );

$foreign = assert_passkey( $wa, 'bob', $alice_key, $alice_cred, 11 );
check( 'foreign credential rejected for account', $foreign instanceof WP_Error );

$unknown = assert_passkey( $wa, 'no-such-user', $alice_key, $alice_cred, 12 );
check( 'unknown user assertion rejected generically', $unknown instanceof WP_Error );

// Expired assertion challenge.
$options = $wa->assertion_options( 'alice' );
$now    += WebAuthn::CHALLENGE_TTL + 1;
$auth_data = hash( 'sha256', 'example.test', true ) . chr( 0x05 ) . pack( 'N', 13 );
$client    = client_data( 'webauthn.get', $options['challenge'] );
openssl_sign( $auth_data . hash( 'sha256', $client, true ), $signature, $alice_key['key'], OPENSSL_ALGO_SHA256 );
$expired = $wa->verify_assertion(
	$options['challenge_token'],
	array(
		'credential_id'      => $alice_cred,
		'client_data_json'   => $client,
		'authenticator_data' => $auth_data,
		'signature'          => $signature,
		'user_handle'        => '',
	)
);
check( 'expired assertion challenge rejected', $expired instanceof WP_Error );
$now -= WebAuthn::CHALLENGE_TTL + 1;

// Failed assertions count toward lockouts; locked pair gets no ceremony.
Settings::update( array( 'login_max_attempts' => 3 ) );
$GLOBALS['abss_test_transient_store'] = array();
$lp = new LoginProtection( $clock, static function ( $seconds ) {} );
for ( $i = 0; $i < 3; $i++ ) {
	assert_passkey(
		$wa,
		'carol',
		$carol_key,
		$carol_cred,
		50 + $i,
		static function ( $response ) {
			$response['signature'] = str_repeat( "\x02", strlen( $response['signature'] ) );
			return $response;
		}
	);
}
check( 'failed assertions count toward lockout', $lp->is_locked( '203.0.113.10', 'carol' ) );
$locked_options = $wa->assertion_options( 'carol' );
check( 'locked account gets no assertion ceremony', $locked_options instanceof WP_Error );
$lp->unlock( '203.0.113.10', 'carol' );
Settings::update( array( 'login_max_attempts' => 20 ) );

// --- Credential management -------------------------------------------------
$GLOBALS['abss_test_current_user_id'] = $alice->ID;
WP_Session_Tokens::seed( $alice->ID, 'another-session' );
$alice_rows = $wa->credentials_for_user( $alice->ID );
check( 'delete own credential', $wa->delete_credential( $alice->ID, $alice_rows[1]->id ) );
check( 'credential count after delete', 1 === $wa->credential_count( $alice->ID ) );
check( 'delete destroys other sessions', 1 === count( WP_Session_Tokens::$stores[ $alice->ID ] ) );
check( 'delete foreign credential refused', ! $wa->delete_credential( $bob->ID, $alice_rows[0]->id ) );

// Admin reset composition: disable TOTP + delete all credentials.
$tf->disable( $bob->ID );
$removed = $wa->delete_all_credentials( $bob->ID );
check( 'admin reset removes all credentials', 1 === $removed && 0 === $wa->credential_count( $bob->ID ) );
check( 'bob no longer has second factor', ! $tf->has_second_factor( $bob->ID ) );

// Credential cap.
$dave = make_user( 104, 'dave', array( 'subscriber' ) );
for ( $i = 0; $i < WebAuthn::MAX_CREDENTIALS; $i++ ) {
	register_passkey( $wa, $dave, ec_keypair(), random_bytes( 32 ), 'Key ' . $i );
}
check( 'credential cap reached', WebAuthn::MAX_CREDENTIALS === $wa->credential_count( $dave->ID ) );
$over_cap = $wa->registration_options( $dave );
check( 'registration beyond cap refused', $over_cap instanceof WP_Error );

// --- Secure context ---------------------------------------------------------
$http = new WebAuthn( $clock, null, 'http://example.test/' );
check( 'http site is not a secure context', ! $http->is_secure_context() );
check( 'http registration refused', $http->registration_options( $alice ) instanceof WP_Error );
check( 'http assertion refused', $http->assertion_options( 'alice' ) instanceof WP_Error );
$local = new WebAuthn( $clock, null, 'http://localhost:8080/' );
check( 'localhost is a secure context', $local->is_secure_context() && 'localhost' === $local->rp_id() && 'http://localhost:8080' === $local->expected_origin() );
check( 'https origin/rp derived from home_url', 'example.test' === $wa->rp_id() && 'https://example.test' === $wa->expected_origin() );

// --- AJAX handlers ----------------------------------------------------------
$GLOBALS['abss_test_current_user_id'] = $alice->ID;
$GLOBALS['abss_test_logged_in']       = true;
$GLOBALS['abss_test_can']             = true;

$_POST = array(
	'_wpnonce'         => 'nonce-for-abss_passkey_register',
	'current_password' => 'wrong password',
);
try {
	$wa->ajax_register_options();
	check( 'ajax register options wrong password refused', false );
} catch ( ABSS_Test_JSON $json ) {
	check( 'ajax register options wrong password refused', ! $json->success && 403 === $json->status );
}

$_POST['current_password'] = 'correct horse battery';
try {
	$wa->ajax_register_options();
	check( 'ajax register options correct password accepted', false );
} catch ( ABSS_Test_JSON $json ) {
	check( 'ajax register options correct password accepted', $json->success && ! empty( $json->data['challenge'] ) );
}

$_POST = array( '_wpnonce' => 'bogus', 'username' => 'alice' );
try {
	$wa->ajax_assert_options();
	check( 'ajax assert options bad nonce refused', false );
} catch ( ABSS_Test_JSON $json ) {
	check( 'ajax assert options bad nonce refused', ! $json->success && 403 === $json->status );
}

$GLOBALS['abss_test_transient_store'] = array();
$_POST = array(
	'_wpnonce' => 'nonce-for-abss_passkey_assert',
	'username' => 'alice',
);
try {
	$wa->ajax_assert_options();
	check( 'ajax assert options issued', false );
} catch ( ABSS_Test_JSON $json ) {
	check( 'ajax assert options issued', $json->success && WebAuthn::MAX_CREDENTIALS === count( $json->data['allowCredentials'] ) );
}

// Login button renders only when enabled + secure.
ob_start();
$wa->render_login_button();
$button_html = ob_get_clean();
check( 'login passkey button rendered', false !== strpos( $button_html, 'abss-passkey-button' ) && false !== strpos( $button_html, 'abss_passkey_token' ) );

// --- Require-admins enforcement ---------------------------------------------
Settings::update( array( 'two_factor_require_admins' => true ) );
$erin = make_user( 105, 'erin' );
$GLOBALS['abss_test_current_user_id'] = $erin->ID;
$GLOBALS['abss_test_can']             = true;
$GLOBALS['abss_test_logged_in']       = true;

$rest = $tf->enforce_admin_enrolment_rest( null );
check( 'unenrolled admin REST blocked', $rest instanceof WP_Error && 403 === $rest->get_error_data()['status'] );

$GLOBALS['abss_test_doing_ajax'] = true;
$_REQUEST['action']             = 'install-plugin';
try {
	$tf->enforce_admin_enrolment();
	check( 'unenrolled admin AJAX blocked', false );
} catch ( ABSS_Test_JSON $json ) {
	check( 'unenrolled admin AJAX blocked', ! $json->success && 403 === $json->status );
}
$_REQUEST['action'] = 'abss_passkey_register_options';
$tf->enforce_admin_enrolment();
check( 'passkey enrolment AJAX allowed while unenrolled', true );
$_REQUEST['action'] = 'heartbeat';
$tf->enforce_admin_enrolment();
check( 'heartbeat allowed while unenrolled', true );
$GLOBALS['abss_test_doing_ajax'] = false;

// Passkey enrolment satisfies require-admins.
register_passkey( $wa, $erin, ec_keypair(), random_bytes( 32 ), 'Erin key' );
check( 'passkey counts as enrolled for require-admins', $tf->has_second_factor( $erin->ID ) );
check( 'enrolled admin REST allowed', null === $tf->enforce_admin_enrolment_rest( null ) );
Settings::update( array( 'two_factor_require_admins' => false ) );

// --- Profile UI renders passkey section -------------------------------------
$GLOBALS['abss_test_current_user_id'] = $alice->ID;
$profile = new ABSecurityShield\Admin\TwoFactorProfile();
ob_start();
$profile->render( $alice );
$profile_html = ob_get_clean();
check( 'profile shows passkey section', false !== strpos( $profile_html, 'Passkeys' ) && false !== strpos( $profile_html, 'Phone' ) );
check( 'profile shows add-passkey controls', false !== strpos( $profile_html, 'abss-passkey-register-button' ) );
check( 'profile shows remove with password step-up', false !== strpos( $profile_html, 'abss_passkey_delete' ) && false !== strpos( $profile_html, 'abss_current_password' ) );

// Deleted-user cleanup removes credentials (Batch D).
$before_cleanup = $wa->credential_count( $alice->ID );
$wa->cleanup_deleted_user( $alice->ID );
check( 'deleted user credentials removed', $before_cleanup > 0 && 0 === $wa->credential_count( $alice->ID ) );

// Settings default/sanitise.
check( 'passkeys setting sanitised boolean', true === Settings::sanitize( array( 'passkeys_enabled' => 1 ) )['passkeys_enabled'] );
check( 'passkeys default off', false === Settings::defaults()['passkeys_enabled'] );

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll WebAuthn tests passed.\n";
exit( $failures ? 1 : 0 );
