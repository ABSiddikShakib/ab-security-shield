<?php
/**
 * Standalone test: Settings defaults and sanitisation.
 * Run: php tests/unit/settings-sanitize-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
define( 'ABSS_PLUGIN_DIR', dirname( __DIR__, 2 ) . '/' );

require __DIR__ . '/wp-stubs.php';
require ABSS_PLUGIN_DIR . 'includes/class-autoloader.php';

\ABSecurityShield\Autoloader::register();

use ABSecurityShield\Settings;

$failures = 0;

function check( $label, $actual, $expected ) {
	global $failures;
	if ( $actual === $expected ) {
		echo "PASS  {$label}\n";
	} else {
		$failures++;
		echo "FAIL  {$label}\n";
		echo '      expected: ' . var_export( $expected, true ) . "\n";
		echo '      actual:   ' . var_export( $actual, true ) . "\n";
	}
}

// Defaults: risky features off, safe features on.
$defaults = Settings::defaults();
check( 'login protection on by default', $defaults['login_protection_enabled'], true );
check( 'XML-RPC hardening off by default', $defaults['hardening_disable_xmlrpc'], false );
check( 'vulnerability check off by default', $defaults['vulnerability_check_enabled'], false );
check( 'default max attempts', $defaults['login_max_attempts'], 5 );

// Clamping.
$clean = Settings::sanitize(
	array(
		'login_max_attempts'          => 999,
		'login_lockout_minutes'       => 0,
		'activity_log_retention_days' => 'not-a-number',
		'alerts_throttle_minutes'     => 30,
	)
);
check( 'max attempts clamped to 20', $clean['login_max_attempts'], 20 );
check( 'lockout clamped to minimum 1', $clean['login_lockout_minutes'], 1 );
check( 'non-numeric retention falls back to default', $clean['activity_log_retention_days'], 30 );
check( 'valid throttle kept', $clean['alerts_throttle_minutes'], 30 );

// Enums.
$clean = Settings::sanitize(
	array(
		'hardening_frame_options' => 'DENY',
		'file_integrity_schedule' => 'every-minute',
	)
);
check( 'frame options enum normalised', $clean['hardening_frame_options'], 'deny' );
check( 'invalid schedule falls back to daily', $clean['file_integrity_schedule'], 'daily' );

// IP allowlist: valid v4/v6 kept, junk and duplicates removed.
$clean = Settings::sanitize(
	array(
		'login_allowlist' => array( '203.0.113.10', 'not-an-ip', '2001:db8::1', '203.0.113.10', '' ),
	)
);
check( 'allowlist keeps valid unique IPs', $clean['login_allowlist'], array( '203.0.113.10', '2001:db8::1' ) );

$clean = Settings::sanitize( array( 'login_allowlist' => "203.0.113.10\n198.51.100.5, junk" ) );
check( 'allowlist accepts string input', $clean['login_allowlist'], array( '203.0.113.10', '198.51.100.5' ) );

// Email and API key.
$clean = Settings::sanitize(
	array(
		'alerts_email'          => 'not an email',
		'vulnerability_api_key' => '  abc123  ',
	)
);
check( 'invalid alert email cleared', $clean['alerts_email'], '' );
check( 'api key trimmed', $clean['vulnerability_api_key'], 'abc123' );

$clean = Settings::sanitize( array( 'alerts_email' => 'admin@example.com' ) );
check( 'valid alert email kept', $clean['alerts_email'], 'admin@example.com' );

// Unknown keys never survive; every known key is present.
$clean = Settings::sanitize( array( 'evil_key' => 'x', 'login_max_attempts' => 7 ) );
check( 'unknown key removed', array_key_exists( 'evil_key', $clean ), false );
check( 'all default keys present', array_keys( $clean ), array_keys( $defaults ) );

// ensure_defaults + update + reset round-trip through stubbed options.
Settings::ensure_defaults();
check( 'ensure_defaults stores defaults', get_option( Settings::OPTION_NAME ), $defaults );

Settings::update( array( 'login_max_attempts' => 8, 'evil_key' => true ) );
check( 'update stores sanitised value', Settings::get( 'login_max_attempts' ), 8 );
check( 'update ignores unknown key', Settings::get( 'evil_key', 'missing' ), 'missing' );

// Existing user choice survives ensure_defaults (upgrade path).
Settings::ensure_defaults();
check( 'ensure_defaults preserves user choice', Settings::get( 'login_max_attempts' ), 8 );

Settings::reset_defaults();
check( 'reset restores defaults', Settings::all(), $defaults );

// Batch C defaults + enums.
check( 'PP conservative default', $defaults['hardening_permissions_policy'], 'conservative' );
check( 'COOP off default', $defaults['hardening_coop'], 'off' );
check( 'CSP mode off default', $defaults['hardening_csp_mode'], 'off' );
check( 'correlation on default', $defaults['activity_correlation_enabled'], true );
$clean = Settings::sanitize(
	array(
		'hardening_coop'     => 'SAME-ORIGIN-ALLOW-POPUPS',
		'hardening_csp_mode' => 'enforce',
	)
);
check( 'COOP enum normalised', $clean['hardening_coop'], 'same-origin-allow-popups' );
check( 'CSP enforce kept when explicit', $clean['hardening_csp_mode'], 'enforce' );
check( 'enum options exposed for import validation', isset( Settings::enum_options()['hardening_csp_mode'] ), true );

// --- Batch C: signed settings export/import ---------------------------------
if ( ! function_exists( '__' ) ) {
	function __( $text, $domain = 'default' ) { return $text; }
}
if ( ! function_exists( 'home_url' ) ) {
	function home_url( $path = '/' ) { return 'https://example.test' . $path; }
}
if ( ! function_exists( 'wp_salt' ) ) {
	function wp_salt( $scheme = 'auth' ) { return 'test-salt-' . $scheme; }
}
if ( ! function_exists( 'wp_json_encode' ) ) {
	function wp_json_encode( $data, $options = 0 ) { return json_encode( $data, $options ); }
}
Settings::update( array( 'login_max_attempts' => 9, 'vulnerability_api_key' => 'TOP-SECRET-API-KEY' ) );
$transfer    = new ABSecurityShield\SettingsTransfer( static function () { return 1700000000; } );
$export_json = $transfer->export_json();
$export      = json_decode( $export_json, true );
check( 'export format version 2 (signed)', $export['format_version'], 2 );
check( 'export carries signature', isset( $export['signature'] ) && 64 === strlen( $export['signature'] ), true );
check( 'export never contains api key value', strpos( $export_json, 'TOP-SECRET-API-KEY' ), false );
check( 'export omits api key setting', array_key_exists( 'vulnerability_api_key', $export['settings'] ), false );
check( 'signed export validates', $transfer->validate_import( $export_json )['ok'], true );
$tampered = $export;
$tampered['settings']['login_max_attempts'] = 3;
check( 'tampered settings rejected', $transfer->validate_import( json_encode( $tampered ) )['ok'], false );
$tampered = $export;
$tampered['scan_state']['file_integrity']['status'] = 'clean';
check( 'tampered scan state rejected', $transfer->validate_import( json_encode( $tampered ) )['ok'], false );
$unsigned = $export;
unset( $unsigned['signature'] );
check( 'unsigned export rejected', $transfer->validate_import( json_encode( $unsigned ) )['ok'], false );
$legacy = $export;
$legacy['format_version'] = 1;
unset( $legacy['signature'], $legacy['signature_algorithm'] );
check( 'legacy unsigned format-1 export rejected', $transfer->validate_import( json_encode( $legacy ) )['ok'], false );
$forged = $export;
$forged['signature'] = str_repeat( '0', 64 );
check( 'forged signature rejected', $transfer->validate_import( json_encode( $forged ) )['ok'], false );

// --- v2.2.1 integration settings ---
$clean = Settings::sanitize( array(
	'waf_mode' => 'learning', 'waf_max_body_kb' => 99999,
	'waf_custom_rules' => array( array( 'pattern' => 'evilbot', 'action' => 'block', 'label' => 'bot' ), array( 'pattern' => '(a+)+', 'action' => 'block', 'label' => 'bad' ) ),
	'waf_exclusions' => array( array( 'path' => '/checkout/', 'param' => 'note', 'rule' => 'xss_script_tag' ), array( 'path' => '', 'param' => '', 'rule' => '' ) ),
	'waf_rate_limit_per_minute' => -5, 'hsts_max_age' => 999999999,
	'xmlrpc_mode' => 'disable_pingback', 'malware_max_file_mb' => 99,
	'integrity_custom_paths' => array_merge( array( 'custom/file.php', 'custom/file.php' ), array_fill( 0, 60, 'x.php' ) ),
	'login_captcha_after' => 99, 'activity_log_max_rows' => 5,
) );
check( 'learning mode enum kept', $clean['waf_mode'], 'learning' );
check( 'waf_max_body_kb clamped', $clean['waf_max_body_kb'], 1024 );
check( 'custom rules sanitized (nested quantifier dropped)', count( $clean['waf_custom_rules'] ), 1 );
check( 'exclusions sanitized (empty dropped)', count( $clean['waf_exclusions'] ), 1 );
check( 'rate limit clamped low', $clean['waf_rate_limit_per_minute'], 0 );
check( 'hsts max age clamped', $clean['hsts_max_age'], 63072000 );
check( 'xmlrpc pingback mode, legacy off', array( $clean['xmlrpc_mode'], $clean['hardening_disable_xmlrpc'] ), array( 'disable_pingback', false ) );
check( 'malware max file clamped', $clean['malware_max_file_mb'], 10 );
check( 'custom paths capped 50 deduped', count( $clean['integrity_custom_paths'] ), 2 );
check( 'captcha after clamped', $clean['login_captcha_after'], 20 );
check( 'log max rows clamped', $clean['activity_log_max_rows'], 100 );
$clean = Settings::sanitize( array( 'hardening_disable_xmlrpc' => true ) );
check( 'legacy xmlrpc toggle maps disable_all', $clean['xmlrpc_mode'], 'disable_all' );
Settings::update( array( 'waf_custom_rules' => array( array( 'pattern' => 'evilbot', 'action' => 'monitor', 'label' => 'bot' ) ), 'waf_exclusions' => array( array( 'path' => '/x/', 'param' => '', 'rule' => 'r1' ) ) ) );
$export2 = json_decode( $transfer->export_json(), true );
check( 'export includes custom rules+exclusions', isset( $export2['settings']['waf_custom_rules'][0]['pattern'], $export2['settings']['waf_exclusions'][0]['path'] ), true );
check( 'export with nested rules validates import', $transfer->validate_import( $transfer->export_json() )['ok'], true );


// --- Per-request cache invalidation (audit perf item) ---
// Warm the cache, then every write path within the same
// request must be visible on the next read.
Settings::update( array( 'login_max_attempts' => 6 ) );
check( 'cache warm read', Settings::get( 'login_max_attempts' ), 6 );
check( 'cache warm read again', Settings::get( 'login_max_attempts' ), 6 );
Settings::update( array( 'login_max_attempts' => 11 ) );
check( 'Settings::update invalidates cache', Settings::get( 'login_max_attempts' ), 11 );
// Direct option writes by other modules (central push,
// settings import, WAF exclusions) bypass Settings::update;
// the identity guard in all() must still catch them.
$direct                      = get_option( Settings::OPTION_NAME );
$direct['login_max_attempts'] = 13;
update_option( Settings::OPTION_NAME, $direct, false );
check( 'direct update_option invalidates cache', Settings::get( 'login_max_attempts' ), 13 );
delete_option( Settings::OPTION_NAME );
check( 'deleted option falls back to defaults', Settings::get( 'login_max_attempts' ), $defaults['login_max_attempts'] );
Settings::ensure_defaults();
check( 'ensure_defaults after delete restores defaults', Settings::all(), $defaults );
Settings::update( array( 'login_max_attempts' => 14 ) );
Settings::reset_defaults();
check( 'reset_defaults invalidates cache', Settings::get( 'login_max_attempts' ), $defaults['login_max_attempts'] );
// Mutating a returned array must not poison the cache.
$mutated                      = Settings::all();
$mutated['login_max_attempts'] = 99;
check( 'returned array mutation does not poison cache', Settings::get( 'login_max_attempts' ), $defaults['login_max_attempts'] );
Settings::clear_cache();
check( 'clear_cache forces recompute with same result', Settings::all(), $defaults );

// --- 2.3.8 bot-mode default migration ---
// Fresh install: monitor. Existing stored settings without
// bot_mode: pinned to the old block default. Saved mode kept.
delete_option( Settings::OPTION_NAME );
Settings::ensure_defaults();
check( 'fresh install bot mode monitor', Settings::get( 'bot_mode' ), 'monitor' );
$legacy = Settings::defaults();
unset( $legacy['bot_mode'] );
update_option( Settings::OPTION_NAME, $legacy, false );
Settings::clear_cache();
Settings::ensure_defaults();
check( 'existing install without bot_mode keeps block', Settings::get( 'bot_mode' ), 'block' );
Settings::update( array( 'bot_mode' => 'monitor' ) );
Settings::ensure_defaults();
check( 'saved monitor survives ensure_defaults', Settings::get( 'bot_mode' ), 'monitor' );
Settings::update( array( 'bot_mode' => 'block' ) );
Settings::ensure_defaults();
check( 'saved block survives ensure_defaults', Settings::get( 'bot_mode' ), 'block' );
Settings::reset_defaults();
check( 'reset defaults bot mode monitor', Settings::get( 'bot_mode' ), 'monitor' );

// --- Audit item 3: XML-RPC mode / derived legacy key ---
// A valid xmlrpc_mode present in the input is authoritative:
// a stale legacy hardening_disable_xmlrpc=true must never
// force default/disable_pingback back to disable_all. Every
// transition round-trips through sanitize() and update().
foreach ( array( 'default', 'disable_pingback', 'disable_all', 'default', 'disable_all', 'disable_pingback', 'default' ) as $mode ) {
	$clean = Settings::sanitize(
		array(
			'xmlrpc_mode'              => $mode,
			'hardening_disable_xmlrpc' => true,
		)
	);
	check( "sanitize xmlrpc {$mode} wins over stale legacy on", array( $clean['xmlrpc_mode'], $clean['hardening_disable_xmlrpc'] ), array( $mode, 'disable_all' === $mode ) );
	$clean = Settings::sanitize(
		array(
			'xmlrpc_mode'              => $mode,
			'hardening_disable_xmlrpc' => false,
		)
	);
	check( "sanitize xmlrpc {$mode} derives legacy", array( $clean['xmlrpc_mode'], $clean['hardening_disable_xmlrpc'] ), array( $mode, 'disable_all' === $mode ) );
	Settings::update( array( 'xmlrpc_mode' => $mode ) );
	check( "update xmlrpc {$mode} round-trips", array( Settings::get( 'xmlrpc_mode' ), Settings::get( 'hardening_disable_xmlrpc' ) ), array( $mode, 'disable_all' === $mode ) );
}
// Legacy-only writes still map onto the mode both ways.
Settings::update( array( 'hardening_disable_xmlrpc' => true ) );
check( 'legacy-only on maps disable_all', array( Settings::get( 'xmlrpc_mode' ), Settings::get( 'hardening_disable_xmlrpc' ) ), array( 'disable_all', true ) );
Settings::update( array( 'hardening_disable_xmlrpc' => false ) );
check( 'legacy-only off maps default', array( Settings::get( 'xmlrpc_mode' ), Settings::get( 'hardening_disable_xmlrpc' ) ), array( 'default', false ) );
$clean = Settings::sanitize( array( 'hardening_disable_xmlrpc' => false ) );
check( 'sanitize legacy-only off stays default', array( $clean['xmlrpc_mode'], $clean['hardening_disable_xmlrpc'] ), array( 'default', false ) );
// An invalid mode is not authoritative: legacy on still
// protects (never silently re-enables XML-RPC).
$clean = Settings::sanitize(
	array(
		'xmlrpc_mode'              => 'bogus',
		'hardening_disable_xmlrpc' => true,
	)
);
check( 'invalid mode plus legacy on stays disable_all', array( $clean['xmlrpc_mode'], $clean['hardening_disable_xmlrpc'] ), array( 'disable_all', true ) );
// Stored stuck state (mode default + legacy on, written by
// the old hidden carry) heals on read; pre-mode stored
// settings (legacy on, no mode key) stay disable_all.
$stuck                            = Settings::defaults();
$stuck['xmlrpc_mode']             = 'default';
$stuck['hardening_disable_xmlrpc'] = true;
update_option( Settings::OPTION_NAME, $stuck, false );
Settings::clear_cache();
check( 'stored stuck default+legacy heals to default', array( Settings::get( 'xmlrpc_mode' ), Settings::get( 'hardening_disable_xmlrpc' ) ), array( 'default', false ) );
$pre_mode = Settings::defaults();
unset( $pre_mode['xmlrpc_mode'] );
$pre_mode['hardening_disable_xmlrpc'] = true;
update_option( Settings::OPTION_NAME, $pre_mode, false );
Settings::clear_cache();
check( 'pre-mode stored legacy on stays disable_all', array( Settings::get( 'xmlrpc_mode' ), Settings::get( 'hardening_disable_xmlrpc' ) ), array( 'disable_all', true ) );
Settings::reset_defaults();

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll settings tests passed.\n";
exit( $failures ? 1 : 0 );
