<?php
/**
 * Standalone test: trusted-proxy visitor IP detection.
 * Run: php tests/unit/client-ip-test.php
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

use ABSecurityShield\ClientIp;
use ABSecurityShield\LoginProtection;
use ABSecurityShield\Settings;

Settings::ensure_defaults();

// Defaults: off, REMOTE_ADDR only, headers ignored.
check( 'trusted proxy off by default', 'off' === Settings::defaults()['trusted_proxy_mode'] );
check( 'plain REMOTE_ADDR', '203.0.113.10' === ClientIp::current_ip( array( 'REMOTE_ADDR' => '203.0.113.10' ) ) );
check(
	'off mode ignores spoofed CF and XFF headers',
	'203.0.113.10' === ClientIp::current_ip( array(
		'REMOTE_ADDR'           => '203.0.113.10',
		'HTTP_CF_CONNECTING_IP' => '198.51.100.1',
		'HTTP_X_FORWARDED_FOR'  => '198.51.100.2',
	) )
);
check( 'invalid REMOTE_ADDR gives empty', '' === ClientIp::current_ip( array( 'REMOTE_ADDR' => 'junk' ) ) );
check( 'missing REMOTE_ADDR gives empty', '' === ClientIp::current_ip( array() ) );
check( 'IPv4-mapped IPv6 canonicalised', '203.0.113.10' === ClientIp::current_ip( array( 'REMOTE_ADDR' => '::ffff:203.0.113.10' ) ) );
check( 'IPv6 canonicalised', '2001:db8::1' === ClientIp::canonical_ip( '2001:0DB8:0000:0000:0000:0000:0000:0001' ) );

// Cloudflare ranges bundled.
check( 'cloudflare v4 range recognised', ClientIp::is_cloudflare_ip( '104.16.0.5' ) );
check( 'cloudflare v6 range recognised', ClientIp::is_cloudflare_ip( '2606:4700::1234' ) );
check( 'non-cloudflare not recognised', ! ClientIp::is_cloudflare_ip( '203.0.113.10' ) );

// Cloudflare mode.
Settings::update( array( 'trusted_proxy_mode' => 'cloudflare' ) );
check(
	'cloudflare mode honours CF-Connecting-IP from CF edge',
	'198.51.100.7' === ClientIp::current_ip( array(
		'REMOTE_ADDR'           => '104.16.0.5',
		'HTTP_CF_CONNECTING_IP' => '198.51.100.7',
	) )
);
check(
	'cloudflare mode ignores spoofed header from non-CF address',
	'203.0.113.10' === ClientIp::current_ip( array(
		'REMOTE_ADDR'           => '203.0.113.10',
		'HTTP_CF_CONNECTING_IP' => '198.51.100.7',
	) )
);
check(
	'cloudflare mode malformed header falls back to REMOTE_ADDR',
	'104.16.0.5' === ClientIp::current_ip( array(
		'REMOTE_ADDR'           => '104.16.0.5',
		'HTTP_CF_CONNECTING_IP' => 'not-an-ip, 198.51.100.7',
	) )
);
check(
	'cloudflare mode missing header falls back',
	'104.16.0.5' === ClientIp::current_ip( array( 'REMOTE_ADDR' => '104.16.0.5' ) )
);
check(
	'cloudflare mode honours IPv6 visitor',
	'2001:db8::99' === ClientIp::current_ip( array(
		'REMOTE_ADDR'           => '2606:4700::1',
		'HTTP_CF_CONNECTING_IP' => '2001:db8::99',
	) )
);

// Custom mode.
Settings::update( array(
	'trusted_proxy_mode'  => 'custom',
	'trusted_proxy_cidrs' => array( '10.0.0.0/8', '203.0.113.5' ),
) );
check(
	'custom mode honours XFF via trusted proxy',
	'198.51.100.7' === ClientIp::current_ip( array(
		'REMOTE_ADDR'          => '203.0.113.5',
		'HTTP_X_FORWARDED_FOR' => '198.51.100.7',
	) )
);
check(
	'custom mode walks right skipping trusted hops',
	'198.51.100.7' === ClientIp::current_ip( array(
		'REMOTE_ADDR'          => '203.0.113.5',
		'HTTP_X_FORWARDED_FOR' => '192.0.2.1, 198.51.100.7, 10.0.0.9',
	) )
);
check(
	'custom mode all hops trusted gives leftmost',
	'10.0.0.1' === ClientIp::current_ip( array(
		'REMOTE_ADDR'          => '203.0.113.5',
		'HTTP_X_FORWARDED_FOR' => '10.0.0.1, 10.0.0.9',
	) )
);
check(
	'custom mode ignores XFF from untrusted peer (spoof)',
	'203.0.113.10' === ClientIp::current_ip( array(
		'REMOTE_ADDR'          => '203.0.113.10',
		'HTTP_X_FORWARDED_FOR' => '198.51.100.7',
	) )
);
check(
	'custom mode malformed XFF falls back to REMOTE_ADDR',
	'203.0.113.5' === ClientIp::current_ip( array(
		'REMOTE_ADDR'          => '203.0.113.5',
		'HTTP_X_FORWARDED_FOR' => '198.51.100.7, junk',
	) )
);
Settings::update( array(
	'trusted_proxy_mode'  => 'custom',
	'trusted_proxy_cidrs' => array( '2001:db8:ffff::/48' ),
) );
check(
	'custom mode IPv6 CIDR trusted proxy honoured',
	'2001:db8::7' === ClientIp::current_ip( array(
		'REMOTE_ADDR'          => '2001:db8:ffff::1',
		'HTTP_X_FORWARDED_FOR' => '2001:db8::7',
	) )
);

// Settings sanitisation.
$clean = Settings::sanitize( array(
	'trusted_proxy_mode'  => 'everything',
	'trusted_proxy_cidrs' => "10.0.0.0/8\nnot-a-cidr\n203.0.113.0/33\n2001:db8::/32",
) );
check( 'invalid proxy mode falls back to off', 'off' === $clean['trusted_proxy_mode'] );
check( 'proxy CIDRs validated', array( '10.0.0.0/8', '2001:db8::/32' ) === $clean['trusted_proxy_cidrs'] );

// Allowlist canonical matching (IPv6 forms + mapped).
Settings::update( array(
	'trusted_proxy_mode' => 'off',
	'login_allowlist'    => array( '2001:0db8::1', '203.0.113.10' ),
) );
$protection = new LoginProtection();
check( 'allowlist matches canonical IPv6', $protection->is_allowlisted( '2001:DB8::1' ) );
check( 'allowlist matches IPv4-mapped form', $protection->is_allowlisted( '::ffff:203.0.113.10' ) );
check( 'allowlist rejects other IP', ! $protection->is_allowlisted( '203.0.113.11' ) );
Settings::update( array( 'login_allowlist' => array() ) );

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll client IP tests passed.\n";
exit( $failures ? 1 : 0 );
