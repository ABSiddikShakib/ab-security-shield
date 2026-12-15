<?php
/**
 * Standalone test: central management (2.3.2).
 * Run: php tests/unit/central-management-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
$_SERVER['REMOTE_ADDR']     = '203.0.113.50';
$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36';

require __DIR__ . '/wp-stubs.php';
require __DIR__ . '/wp-admin-stubs.php';
require __DIR__ . '/fake-wpdb.php';

// Fake wpdb extended for the agent-state CAS writes: plain
// INSERT-if-absent on the options table (unique option_name,
// like MySQL) and a one-shot interleaving hook that runs a
// competing writer just before a CAS UPDATE/INSERT lands,
// simulating concurrent requests with stale snapshots.
class ABSS_Central_Test_WPDB extends ABSS_Fake_WPDB {
	public $before_agent_state_write = null;

	public function query( $query ) {
		$is_agent_write = ( false !== strpos( $query, 'abss_central_agent' ) )
			&& ( 0 === strpos( $query, 'UPDATE `wp_options`' )
				|| 0 === strpos( $query, 'INSERT INTO `wp_options`' ) );
		if ( $is_agent_write && null !== $this->before_agent_state_write ) {
			$hook                            = $this->before_agent_state_write;
			$this->before_agent_state_write = null;
			call_user_func( $hook );
		}
		if ( preg_match( "/INSERT INTO `wp_options` \\(option_name, option_value, autoload\\) VALUES \\('([^']*)', '((?:[^']|'')*)', '([^']*)'\\)/", $query, $m ) ) {
			$this->queries[] = $query;
			if ( array_key_exists( $m[1], $GLOBALS['abss_test_options'] ) ) {
				return false; // Duplicate key: concurrent creator won.
			}
			$GLOBALS['abss_test_options'][ $m[1] ] = unserialize( str_replace( "''", "'", $m[2] ), array( 'allowed_classes' => false ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- Test fake only.
			return 1;
		}
		return parent::query( $query );
	}
}
$GLOBALS['wpdb'] = new ABSS_Central_Test_WPDB();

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

require dirname( __DIR__, 2 ) . '/ab-security-shield.php';
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}

use ABSecurityShield\Settings;
use ABSecurityShield\CentralManagement;
use ABSecurityShield\SettingsTransfer;
use ABSecurityShield\Waf;
use ABSecurityShield\Admin\CentralPage;

Settings::ensure_defaults();
$GLOBALS['abss_test_can']       = true;
$GLOBALS['abss_test_logged_in'] = true;

$now     = time();
$clock   = static function () use ( &$now ) {
	return $now;
};
$resolver = static function ( $host ) {
	if ( 'client.example.com' === $host ) {
		return array( '93.184.216.34' );
	}
	if ( 'sneaky.example.com' === $host ) {
		return array( '10.0.0.5' );
	}
	return array();
};
$central = new CentralManagement( $clock, $resolver );

// --- Defaults: standalone, inert -------------------------------------------
$defaults = Settings::defaults();
check( 'central role standalone default', 'standalone' === $defaults['central_role'] );
check( 'private sites off default', false === $defaults['central_allow_private_sites'] );
check( 'central alerts on default', true === $defaults['central_alerts_enabled'] );
check( '137 settings keys', 137 === count( $defaults ) );
check( 'standalone: agent disabled', ! CentralManagement::agent_enabled() );
check( 'standalone: hub disabled', ! CentralManagement::hub_enabled() );
$central->register_routes();
check( 'standalone: no REST routes registered', empty( $GLOBALS['abss_test_rest_routes'] ) );
check( 'standalone: no hub cron', false === wp_next_scheduled( CentralManagement::CRON_HOOK ) );
$pair = $central->generate_pairing_code();
check( 'standalone: pairing code refused', ! $pair['ok'] && '' === $pair['code'] );

// --- Agent pairing -----------------------------------------------------------
Settings::update( array( 'central_role' => 'agent' ) );
check( 'agent enabled', CentralManagement::agent_enabled() );
$central->register_routes();
check( 'agent: 7 REST routes', 7 === count( $GLOBALS['abss_test_rest_routes'] ) );
check( 'agent: pair route exists', isset( $GLOBALS['abss_test_rest_routes']['abss/v1/agent/pair'] ) );

$pair = $central->generate_pairing_code();
check( 'pairing code generated', $pair['ok'] && 1 === preg_match( '/^ABSS-[A-F0-9]{8}(-[A-F0-9]{8}){3}$/', $pair['code'] ) );
$state = $central->agent_state();
check( 'pairing code stored hashed only', '' !== $state['pairing_hash']
	&& false === strpos( (string) json_encode( $state ), str_replace( '-', '', $pair['code'] ) ) );
check( 'pairing expiry 15 minutes', $pair['expires_at'] === $now + 900 );

$wrong = $central->pair_exchange( array( 'code' => 'ABSS-00000000-00000000-00000000-00000000' ), '198.51.100.9' );
check( 'wrong pairing code generic 403', 403 === $wrong['status'] && 'pairing_failed' === $wrong['payload']['error'] );

$exchange = $central->pair_exchange(
	array(
		'code'     => strtolower( $pair['code'] ),
		'hub_url'  => 'https://hub.example.com/',
		'hub_name' => 'Hub',
	),
	'198.51.100.9'
);
check( 'pairing exchange succeeds (case/dash tolerant)', 200 === $exchange['status'] && ! empty( $exchange['payload']['secret'] ) );
$secret = $exchange['payload']['secret'];
check( 'secret is 256-bit hex', 1 === preg_match( '/^[a-f0-9]{64}$/', $secret ) );
$state = $central->agent_state();
check( 'agent secret encrypted at rest', '' !== $state['secret_encrypted'] && false === strpos( $state['secret_encrypted'], $secret ) );
check( 'agent paired flag', $central->agent_is_paired() );

$reuse = $central->pair_exchange( array( 'code' => $pair['code'] ), '198.51.100.10' );
check( 'pairing code reuse rejected', 403 === $reuse['status'] );

// Expired code.
$pair2 = $central->generate_pairing_code();
$now  += 901;
$expired = $central->pair_exchange( array( 'code' => $pair2['code'] ), '198.51.100.11' );
check( 'expired pairing code rejected', 403 === $expired['status'] );
$now -= 901;

// --- Signed request verification ---------------------------------------------
$route   = '/abss/v1/agent/status';
$nonce   = bin2hex( random_bytes( 16 ) );
$headers = array(
	'x-abss-timestamp' => (string) $now,
	'x-abss-nonce'     => $nonce,
	'x-abss-signature' => CentralManagement::sign_request( $secret, 'GET', $route, $now, $nonce, '' ),
);
$verified = $central->verify_signed_request( 'GET', $route, $headers, '', '198.51.100.9' );
check( 'valid signature accepted', $verified['ok'] );

$replay = $central->verify_signed_request( 'GET', $route, $headers, '', '198.51.100.9' );
check( 'nonce replay rejected', ! $replay['ok'] && 403 === $replay['status'] );

$nonce2   = bin2hex( random_bytes( 16 ) );
$tampered = array(
	'x-abss-timestamp' => (string) $now,
	'x-abss-nonce'     => $nonce2,
	'x-abss-signature' => CentralManagement::sign_request( $secret, 'GET', $route, $now, $nonce2, 'tampered-body' ),
);
check( 'tampered body rejected', ! $central->verify_signed_request( 'GET', $route, $tampered, '', '198.51.100.9' )['ok'] );

$nonce3    = bin2hex( random_bytes( 16 ) );
$wrong_sec = array(
	'x-abss-timestamp' => (string) $now,
	'x-abss-nonce'     => $nonce3,
	'x-abss-signature' => CentralManagement::sign_request( str_repeat( 'a', 64 ), 'GET', $route, $now, $nonce3, '' ),
);
check( 'wrong secret rejected', ! $central->verify_signed_request( 'GET', $route, $wrong_sec, '', '198.51.100.9' )['ok'] );

$nonce4  = bin2hex( random_bytes( 16 ) );
$old_ts  = $now - 301;
$stale   = array(
	'x-abss-timestamp' => (string) $old_ts,
	'x-abss-nonce'     => $nonce4,
	'x-abss-signature' => CentralManagement::sign_request( $secret, 'GET', $route, $old_ts, $nonce4, '' ),
);
check( 'expired timestamp rejected', ! $central->verify_signed_request( 'GET', $route, $stale, '', '198.51.100.9' )['ok'] );

$nonce5     = bin2hex( random_bytes( 16 ) );
$wrong_route = array(
	'x-abss-timestamp' => (string) $now,
	'x-abss-nonce'     => $nonce5,
	'x-abss-signature' => CentralManagement::sign_request( $secret, 'GET', '/abss/v1/agent/alerts', $now, $nonce5, '' ),
);
check( 'signature bound to route', ! $central->verify_signed_request( 'GET', $route, $wrong_route, '', '198.51.100.9' )['ok'] );
check( 'oversized body 413', 413 === $central->verify_signed_request( 'POST', $route, $headers, str_repeat( 'x', 262145 ), '198.51.100.9' )['status'] );

// --- Agent payloads ------------------------------------------------------------
$status = $central->agent_status_payload();
check( 'status has versions', isset( $status['plugin_version'], $status['wordpress_version'], $status['php_version'] ) );
check( 'status counts only, no findings', isset( $status['malware_scan']['counts'] ) && ! isset( $status['malware_scan']['findings'] ) );
check( 'status health present', in_array( $status['health'], array( 'ok', 'warning', 'critical' ), true ) );
$status_json = (string) json_encode( $status );
check( 'status contains no secret', false === strpos( $status_json, $secret ) );

$alerts = $central->agent_alerts_payload();
check( 'alerts counts only', isset( $alerts['counts'] ) && 7 === $alerts['window_days'] );

// --- Settings pull/push validation ---------------------------------------------
Settings::update( array( 'vulnerability_api_key' => 'wpscan-secret-value-123' ) );
$exportable = SettingsTransfer::exportable_settings();
check( 'export excludes API key', ! isset( $exportable['vulnerability_api_key'] ) );
check( 'export excludes central role', ! isset( $exportable['central_role'] ) );
check( 'export excludes private toggle', ! isset( $exportable['central_allow_private_sites'] ) );
$export = ( new SettingsTransfer( $clock ) )->build_export();
check( 'signed export has no central keys', ! isset( $export['settings']['central_role'] ) );

$push_secret = $central->apply_pushed_settings( array( 'bot_captcha_secret_key' => 'abcdefgh12345678' ) );
check( 'push with secret key rejected', ! $push_secret['ok'] );
$push_role = $central->apply_pushed_settings( array( 'central_role' => 'standalone' ) );
check( 'push changing central role rejected', ! $push_role['ok'] && 'agent' === CentralManagement::role() );
$push_unknown = $central->apply_pushed_settings( array( 'nope_setting' => true ) );
check( 'push unknown key rejected', ! $push_unknown['ok'] );
$push_bad_enum = $central->apply_pushed_settings( array( 'waf_mode' => 'banana' ) );
check( 'push bad enum rejected', ! $push_bad_enum['ok'] );
$push_ok = $central->apply_pushed_settings( array( 'waf_mode' => 'block', 'login_max_attempts' => 7 ) );
check( 'valid push applied', $push_ok['ok'] && 'block' === Settings::get( 'waf_mode' ) && 7 === Settings::get( 'login_max_attempts' ) );
check( 'push preserved API key', 'wpscan-secret-value-123' === Settings::get( 'vulnerability_api_key' ) );
check( 'push preserved role', 'agent' === CentralManagement::role() );
Settings::update( array( 'waf_mode' => 'monitor' ) );

// Scan queue (2.3.7: dedicated force hooks, deduped).
unset( $GLOBALS['abss_test_cron']['abss_malware_scan_force'], $GLOBALS['abss_test_cron']['abss_file_integrity_force'] );
$queued = $central->queue_scan( 'malware' );
check( 'malware scan queued on force hook', $queued['ok'] && 'queued' === $queued['status'] && false !== wp_next_scheduled( 'abss_malware_scan_force' ) );
check( 'recurring malware hook untouched by trigger', ! isset( $GLOBALS['abss_test_schedules']['abss_malware_scan'] ) || 'weekly' === $GLOBALS['abss_test_schedules']['abss_malware_scan'] );
$again = $central->queue_scan( 'malware' );
check( 'repeated trigger dedupes as already_queued', $again['ok'] && 'already_queued' === $again['status'] );
check( 'force event timestamp unchanged by repeat', wp_next_scheduled( 'abss_malware_scan_force' ) === $now + 10 );
$integrity = $central->queue_scan( 'integrity' );
check( 'integrity scan queued on force hook', $integrity['ok'] && 'queued' === $integrity['status'] && false !== wp_next_scheduled( 'abss_file_integrity_force' ) );
check( 'unknown scan rejected', ! $central->queue_scan( 'everything' )['ok'] );

// Health computation.
$health = CentralManagement::compute_health(
	array(
		'malware_scan'    => array( 'finished_at' => $now, 'counts' => array( 'critical' => 1, 'high' => 0 ) ),
		'vulnerabilities' => array( 'counts' => array( 'vulnerable' => 0 ) ),
		'file_integrity'  => array( 'counts' => array() ),
		'plugin_version'  => '2.3.2',
		'waf_enabled'     => true,
	),
	'2.3.2',
	$now
);
check( 'health critical on malware critical', 'critical' === $health['health'] );
$health = CentralManagement::compute_health(
	array(
		'malware_scan'    => array( 'finished_at' => $now, 'counts' => array( 'critical' => 0, 'high' => 0 ) ),
		'vulnerabilities' => array( 'counts' => array( 'vulnerable' => 0 ) ),
		'file_integrity'  => array( 'counts' => array() ),
		'plugin_version'  => '2.0.0',
		'waf_enabled'     => true,
	),
	'2.3.2',
	$now
);
check( 'health warning on outdated plugin', 'warning' === $health['health'] && in_array( 'plugin_outdated', $health['reasons'], true ) );

// --- WAF exemption for signed agent routes -------------------------------------
$waf  = new Waf( $clock );
$hit  = $waf->evaluate(
	array(
		'uri'         => '/wp-json/abss/v1/agent/settings/push',
		'method'      => 'POST',
		'ip'          => '198.51.100.9',
		'get'         => array(),
		'post'        => array(),
		'raw_body'    => '{"settings":{"waf_custom_rules":[{"pattern":"union select"}]}}',
		'headers'     => array( 'content-type' => 'application/json' ),
		'user_agent'  => 'WordPress/6.8',
		'logged_in'   => false,
	)
);
check( 'WAF does not inspect agent route bodies', null === $hit );

// --- Revoke ----------------------------------------------------------------------
$central->revoke_agent();
check( 'revoke clears pairing', ! $central->agent_is_paired() );
$nonce6   = bin2hex( random_bytes( 16 ) );
$after    = array(
	'x-abss-timestamp' => (string) $now,
	'x-abss-nonce'     => $nonce6,
	'x-abss-signature' => CentralManagement::sign_request( $secret, 'GET', $route, $now, $nonce6, '' ),
);
check( 'revoked secret no longer verifies', ! $central->verify_signed_request( 'GET', $route, $after, '', '198.51.100.9' )['ok'] );

// --- Pairing/revoke races (audit item 7) -------------------------------------------
// Interleaved writers via the fake-wpdb hook: a competing
// state change lands between this request's snapshot read
// and its CAS write, exactly like a concurrent request.
$race_ip = 20;
$next_ip = static function () use ( &$race_ip ) {
	return '198.51.100.' . ( $race_ip++ );
};

// Generation increments on generate/exchange/revoke.
$gen_before = $central->agent_state()['generation'];
$pair_race  = $central->generate_pairing_code();
check( 'generate bumps generation', $central->agent_state()['generation'] === $gen_before + 1 );
$exchange_race = $central->pair_exchange( array( 'code' => $pair_race['code'], 'hub_url' => 'https://hub.example.com/', 'hub_name' => 'Hub' ), $next_ip() );
check( 'race-test pairing succeeds', 200 === $exchange_race['status'] );
check( 'exchange bumps generation', $central->agent_state()['generation'] === $gen_before + 2 );
$secret_race = $exchange_race['payload']['secret'];

// Last-contact touch does not bump generation and updates
// only that field on fresh state: a concurrent rename
// landing during the touch must survive it.
$now += 60;
$GLOBALS['wpdb']->before_agent_state_write = static function () {
	$state             = get_option( 'abss_central_agent' );
	$state['hub_name'] = 'Renamed Hub';
	update_option( 'abss_central_agent', $state, false );
};
$nonce_touch   = bin2hex( random_bytes( 16 ) );
$touch_headers = array(
	'x-abss-timestamp' => (string) $now,
	'x-abss-nonce'     => $nonce_touch,
	'x-abss-signature' => CentralManagement::sign_request( $secret_race, 'GET', $route, $now, $nonce_touch, '' ),
);
check( 'signed request survives last-contact contention', $central->verify_signed_request( 'GET', $route, $touch_headers, '', $next_ip() )['ok'] );
$state = $central->agent_state();
check( 'last-contact update is targeted (concurrent rename kept)', 'Renamed Hub' === $state['hub_name'] && $state['last_contact_at'] === $now );
check( 'last-contact does not bump generation', $state['generation'] === $gen_before + 2 );

// Revoke landing during a signed request's last-contact
// write wins: request rejected, secret stays revoked.
$now += 60;
$GLOBALS['wpdb']->before_agent_state_write = static function () use ( $central ) {
	$central->revoke_agent();
};
$nonce_revoke   = bin2hex( random_bytes( 16 ) );
$revoke_headers = array(
	'x-abss-timestamp' => (string) $now,
	'x-abss-nonce'     => $nonce_revoke,
	'x-abss-signature' => CentralManagement::sign_request( $secret_race, 'GET', $route, $now, $nonce_revoke, '' ),
);
check( 'revoke during verify rejects request', ! $central->verify_signed_request( 'GET', $route, $revoke_headers, '', $next_ip() )['ok'] );
check( 'stale last-contact save cannot resurrect revoked secret', ! $central->agent_is_paired() && '' === $central->agent_state()['secret_encrypted'] );

// Code-reuse race: a competing exchange consumes the code
// first; this exchange's CAS loses and mints nothing.
$pair_reuse = $central->generate_pairing_code();
$GLOBALS['wpdb']->before_agent_state_write = static function () {
	$state                        = get_option( 'abss_central_agent' );
	$state['pairing_hash']        = '';
	$state['pairing_expires_at']  = 0;
	$state['secret_encrypted']    = 'competitor-secret';
	$state['generation']          = (int) $state['generation'] + 1;
	update_option( 'abss_central_agent', $state, false );
};
$loser = $central->pair_exchange( array( 'code' => $pair_reuse['code'] ), $next_ip() );
check( 'concurrent code consumption: loser gets generic 403', 403 === $loser['status'] && ! isset( $loser['payload']['secret'] ) );
check( 'concurrent code consumption: winner state kept', 'competitor-secret' === $central->agent_state()['secret_encrypted'] );
$central->revoke_agent();

// Revoke wins over a concurrent exchange: code valid at
// snapshot time, revoked before the claim lands.
$pair_revoke = $central->generate_pairing_code();
$GLOBALS['wpdb']->before_agent_state_write = static function () use ( $central ) {
	$central->revoke_agent();
};
$revoked_exchange = $central->pair_exchange( array( 'code' => $pair_revoke['code'] ), $next_ip() );
check( 'revoke during exchange: exchange fails', 403 === $revoked_exchange['status'] && ! isset( $revoked_exchange['payload']['secret'] ) );
check( 'revoke during exchange: no secret resurrected', ! $central->agent_is_paired() && '' === $central->agent_state()['pairing_hash'] );

// Generate racing a revoke must not resurrect a code.
$pair_gen = $central->generate_pairing_code();
check( 'pre-race code generated', $pair_gen['ok'] );
$GLOBALS['wpdb']->before_agent_state_write = static function () use ( $central ) {
	$central->revoke_agent();
};
$gen_loser = $central->generate_pairing_code();
check( 'generate racing revoke fails cleanly', ! $gen_loser['ok'] && '' === $gen_loser['code'] );
check( 'generate racing revoke stores no code', '' === $central->agent_state()['pairing_hash'] && ! $central->agent_is_paired() );

// Rotation is atomic: pairing again replaces the secret in
// the same claim; old secret dies, code cannot be reused.
$pair_rot1     = $central->generate_pairing_code();
$exchange_rot1 = $central->pair_exchange( array( 'code' => $pair_rot1['code'], 'hub_url' => 'https://hub.example.com/' ), $next_ip() );
$secret_rot1   = $exchange_rot1['payload']['secret'];
$pair_rot2     = $central->generate_pairing_code();
check( 'rotate code generated while paired', $pair_rot2['ok'] && $central->agent_is_paired() );
$exchange_rot2 = $central->pair_exchange( array( 'code' => $pair_rot2['code'], 'hub_url' => 'https://hub.example.com/' ), $next_ip() );
$secret_rot2   = $exchange_rot2['payload']['secret'];
check( 'rotation mints a different secret', 200 === $exchange_rot2['status'] && $secret_rot2 !== $secret_rot1 );
$nonce_old   = bin2hex( random_bytes( 16 ) );
$old_headers = array(
	'x-abss-timestamp' => (string) $now,
	'x-abss-nonce'     => $nonce_old,
	'x-abss-signature' => CentralManagement::sign_request( $secret_rot1, 'GET', $route, $now, $nonce_old, '' ),
);
check( 'rotated-out secret rejected', ! $central->verify_signed_request( 'GET', $route, $old_headers, '', $next_ip() )['ok'] );
$nonce_new   = bin2hex( random_bytes( 16 ) );
$new_headers = array(
	'x-abss-timestamp' => (string) $now,
	'x-abss-nonce'     => $nonce_new,
	'x-abss-signature' => CentralManagement::sign_request( $secret_rot2, 'GET', $route, $now, $nonce_new, '' ),
);
check( 'rotated-in secret accepted', $central->verify_signed_request( 'GET', $route, $new_headers, '', $next_ip() )['ok'] );
check( 'rotation code reuse rejected', 403 === $central->pair_exchange( array( 'code' => $pair_rot2['code'] ), $next_ip() )['status'] );

// Revoke during a rotation exchange kills both secrets.
$pair_rot3 = $central->generate_pairing_code();
$GLOBALS['wpdb']->before_agent_state_write = static function () use ( $central ) {
	$central->revoke_agent();
};
check( 'revoke during rotation exchange fails it', 403 === $central->pair_exchange( array( 'code' => $pair_rot3['code'] ), $next_ip() )['status'] );
check( 'revoke during rotation leaves nothing paired', ! $central->agent_is_paired() );

// First-ever state creation is insert-if-absent: a
// concurrent creator wins and is not overwritten.
delete_option( 'abss_central_agent' );
$GLOBALS['wpdb']->before_agent_state_write = static function () {
	update_option(
		'abss_central_agent',
		array(
			'pairing_hash'       => 'competitor-hash',
			'pairing_expires_at' => 9999999999,
			'secret_encrypted'   => '',
			'hub_url'            => '',
			'hub_name'           => '',
			'paired_at'          => 0,
			'last_contact_at'    => 0,
			'generation'         => 7,
		),
		false
	);
};
$insert_loser = $central->generate_pairing_code();
check( 'insert race: concurrent creator not overwritten', ! $insert_loser['ok'] && 'competitor-hash' === $central->agent_state()['pairing_hash'] );
delete_option( 'abss_central_agent' );
$pair_fresh = $central->generate_pairing_code();
check( 'insert path creates first state', $pair_fresh['ok'] && 1 === $central->agent_state()['generation'] );

// Legacy state without a generation key still pairs, and
// gains generation 1 from the exchange.
$legacy_code = 'ABSS-01234567-89ABCDEF-01234567-89ABCDEF';
update_option(
	'abss_central_agent',
	array(
		'pairing_hash'       => hash( 'sha256', CentralManagement::normalize_pairing_code( $legacy_code ) ),
		'pairing_expires_at' => $now + 900,
		'secret_encrypted'   => '',
		'hub_url'            => '',
		'hub_name'           => '',
		'paired_at'          => 0,
		'last_contact_at'    => 0,
	),
	false
);
$legacy_exchange = $central->pair_exchange( array( 'code' => $legacy_code ), $next_ip() );
check( 'legacy state (no generation) pairs', 200 === $legacy_exchange['status'] && 1 === $central->agent_state()['generation'] );
$central->revoke_agent();
check( 'revoke leaves tombstone, not a missing option', false !== get_option( 'abss_central_agent', false ) && ! $central->agent_is_paired() );

// --- Hub SSRF validation -----------------------------------------------------------
Settings::update( array( 'central_role' => 'hub' ) );
check( 'hub enabled', CentralManagement::hub_enabled() );
check( 'public https site valid', null === $central->validate_site_url( 'https://client.example.com', false ) );
check( 'http site refused', 'https_required' === $central->validate_site_url( 'http://client.example.com', false ) );
check( 'private IP refused', 'private_host' === $central->validate_site_url( 'https://10.0.0.5', false ) );
check( 'loopback refused', null !== $central->validate_site_url( 'https://127.0.0.1', false ) );
check( 'DNS to private refused', 'private_host' === $central->validate_site_url( 'https://sneaky.example.com', false ) );
check( 'unresolvable refused', 'dns_failed' === $central->validate_site_url( 'https://missing.example.com', false ) );
check( 'credentials refused', 'credentials_not_allowed' === $central->validate_site_url( 'https://user:pass@client.example.com', false ) );
check( 'non-443 port refused', 'port_not_allowed' === $central->validate_site_url( 'https://client.example.com:8443', false ) );
check( 'private allowed with toggle', null === $central->validate_site_url( 'http://localhost:8080/site', true ) );
check( 'metadata endpoint refused even with toggle', 'private_host' === $central->validate_site_url( 'http://169.254.169.254', true ) );
check( 'normalize strips wp-json', 'https://client.example.com' === CentralManagement::normalize_site_url( 'https://Client.Example.com/wp-json/' ) );

// --- Hub add site end-to-end (stubbed HTTP to the agent logic) ---------------------
// Fresh agent pairing code, then hub adds the site; the HTTP stub
// flips the role to agent while handling the request, like a
// second site would.
Settings::update( array( 'central_role' => 'agent' ) );
$pair3 = $central->generate_pairing_code();
Settings::update( array( 'central_role' => 'hub' ) );

$GLOBALS['abss_test_remote'] = static function ( $url, $args ) use ( $central ) {
	$route = '';
	foreach ( array( '/abss/v1/agent/pair', '/abss/v1/agent/status', '/abss/v1/agent/settings/push', '/abss/v1/agent/scan/malware', '/abss/v1/agent/scan/integrity' ) as $candidate ) {
		if ( false !== strpos( $url, $candidate ) ) {
			$route = $candidate;
			break;
		}
	}
	$body    = isset( $args['body'] ) ? (string) $args['body'] : '';
	$headers = array();
	foreach ( (array) $args['headers'] as $name => $value ) {
		$headers[ strtolower( $name ) ] = $value;
	}
	Settings::update( array( 'central_role' => 'agent' ) );
	if ( '/abss/v1/agent/pair' === $route ) {
		$result = $central->pair_exchange( json_decode( $body, true ), '198.51.100.9' );
		Settings::update( array( 'central_role' => 'hub' ) );
		return array( 'code' => $result['status'], 'body' => json_encode( $result['payload'] ) );
	}
	$verified = $central->verify_signed_request( $args['method'], $route, $headers, $body, '198.51.100.9' );
	if ( ! $verified['ok'] ) {
		Settings::update( array( 'central_role' => 'hub' ) );
		return array( 'code' => $verified['status'], 'body' => json_encode( array( 'error' => $verified['error'] ) ) );
	}
	if ( '/abss/v1/agent/status' === $route ) {
		$payload = $central->agent_status_payload();
	} elseif ( '/abss/v1/agent/settings/push' === $route ) {
		$decoded = json_decode( $body, true );
		$payload = $central->apply_pushed_settings( $decoded['settings'] );
	} else {
		$payload = $central->queue_scan( false !== strpos( $route, 'integrity' ) ? 'integrity' : 'malware' );
	}
	Settings::update( array( 'central_role' => 'hub' ) );
	return array( 'code' => 200, 'body' => json_encode( $payload ) );
};

$added = $central->add_site( 'Client One', 'https://client.example.com/', $pair3['code'] );
check( 'hub adds site via pairing', $added['ok'] && $added['site_id'] > 0 );
$sites = $central->list_sites();
check( 'site registered', 1 === count( $sites ) && 'Client One' === $sites[0]['name'] );
check( 'hub secret encrypted at rest', '' !== $sites[0]['secret_encrypted']
	&& 1 === preg_match( '/^[a-f0-9]+$/', $sites[0]['secret_encrypted'] ) );
check( 'first status refresh ran', $sites[0]['last_seen_at'] > 0 && 'unknown' !== $sites[0]['health'] );
check( 'duplicate site refused', ! $central->add_site( 'Dupe', 'https://client.example.com', 'ABSS-00000000' )['ok'] );

$site = $sites[0];
$push = $central->push_settings_to_site( $site, array( 'login_max_attempts' => 9, 'vulnerability_api_key' => 'should-not-send' ), 'test' );
check( 'hub push applied on agent', $push['ok'] );
Settings::update( array( 'central_role' => 'agent' ) );
check( 'agent received pushed value', 9 === Settings::get( 'login_max_attempts' ) );
check( 'agent API key untouched by push', 'wpscan-secret-value-123' === Settings::get( 'vulnerability_api_key' ) );
Settings::update( array( 'central_role' => 'hub' ) );

$scan = $central->trigger_scan_on_site( $site, 'malware' );
check( 'hub triggers scan', $scan['ok'] );

// Profiles.
$saved = $central->save_profile( 'Agency baseline' );
check( 'profile saved', $saved['ok'] && isset( $central->list_profiles()['Agency baseline'] ) );
$profile = $central->list_profiles()['Agency baseline'];
check( 'profile has no secrets/central keys', ! isset( $profile['settings']['vulnerability_api_key'], $profile['settings']['central_role'] ) );
check( 'profile deleted', $central->delete_profile( 'Agency baseline' ) && empty( $central->list_profiles() ) );

// Offline transition + alert dedupe.
$GLOBALS['abss_test_mail']   = array();
$GLOBALS['abss_test_remote'] = static function () {
	return new WP_Error( 'http_request_failed', 'down' );
};
$site = $central->get_site( $site['id'] );
$down = $central->refresh_site( $site );
check( 'unreachable site marked offline', ! $down['ok'] && 'offline' === $down['health'] );
check( 'offline alert emailed once', 1 === count( $GLOBALS['abss_test_mail'] ) );
$site = $central->get_site( $site['id'] );
$central->refresh_site( $site );
check( 'staying offline does not re-email', 1 === count( $GLOBALS['abss_test_mail'] ) );
check( 'last good status kept while offline', ! empty( $central->get_site( $site['id'] )['last_status'] ) );

check( 'site removed', $central->remove_site( $site['id'] ) && empty( $central->list_sites() ) );

// --- Admin page capability + rendering ---------------------------------------------
$GLOBALS['abss_test_can'] = false;
$denied = false;
try {
	( new CentralPage() )->handle_role();
} catch ( ABSS_Test_WP_Die $e ) {
	$denied = true;
}
check( 'handler requires capability', $denied );
$GLOBALS['abss_test_can'] = true;

Settings::update( array( 'central_role' => 'hub' ) );
$html = capture(
	static function () {
		( new CentralPage() )->render();
	}
);
check( 'hub page renders add-site form', false !== strpos( $html, 'Add a client site' ) );
check( 'hub page renders profiles', false !== strpos( $html, 'Settings profiles' ) );

Settings::update( array( 'central_role' => 'agent' ) );
$html = capture(
	static function () {
		( new CentralPage() )->render();
	}
);
check( 'agent page renders pairing', false !== strpos( $html, 'Generate pairing code' ) );

Settings::update( array( 'central_role' => 'standalone' ) );
$central->sync_cron_schedule();
check( 'standalone clears hub cron', false === wp_next_scheduled( CentralManagement::CRON_HOOK ) );

echo $failures ? "\n{$failures} FAILURE(S)\n" : "\nALL PASS\n";
exit( $failures ? 1 : 0 );
