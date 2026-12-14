<?php
/**
 * Standalone test: multisite deactivation + uninstall
 * (audit item 9). Stubbed multisite with 205 sites proves
 * bounded-batch iteration cleans every subsite, and that
 * the single-site path is unchanged.
 * Run: php tests/unit/multisite-uninstall-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
define( 'WP_UNINSTALL_PLUGIN', true );

// --- Stubbed multisite state ---------------------------------------------
$GLOBALS['abss_ms_is_multisite']  = true;
$GLOBALS['abss_ms_site_ids']      = range( 1, 205 );
$GLOBALS['abss_ms_current_blog']  = 1;
$GLOBALS['abss_ms_blog_stack']    = array();
$GLOBALS['abss_ms_options']       = array(); // blog id => name => value.
$GLOBALS['abss_ms_site_options']  = array();
$GLOBALS['abss_ms_cleared']       = array(); // blog id => hooks cleared.
$GLOBALS['abss_ms_meta_deleted']  = array(); // blog id => meta keys.
$GLOBALS['abss_ms_get_sites']     = array(); // get_sites() call args.
$GLOBALS['abss_ms_switches']      = 0;
$GLOBALS['abss_ms_restores']      = 0;

function is_multisite() {
	return $GLOBALS['abss_ms_is_multisite'];
}

function get_sites( $args = array() ) {
	$GLOBALS['abss_ms_get_sites'][] = $args;
	$number                         = isset( $args['number'] ) ? (int) $args['number'] : 100;
	$offset                         = isset( $args['offset'] ) ? (int) $args['offset'] : 0;
	return array_slice( $GLOBALS['abss_ms_site_ids'], $offset, $number );
}

function switch_to_blog( $blog_id ) {
	$GLOBALS['abss_ms_blog_stack'][] = $GLOBALS['abss_ms_current_blog'];
	$GLOBALS['abss_ms_current_blog'] = (int) $blog_id;
	$GLOBALS['abss_ms_switches']++;
	$GLOBALS['wpdb']->prefix = 1 === (int) $blog_id ? 'wp_' : 'wp_' . (int) $blog_id . '_';
	return true;
}

function restore_current_blog() {
	$GLOBALS['abss_ms_current_blog'] = array_pop( $GLOBALS['abss_ms_blog_stack'] );
	$GLOBALS['abss_ms_restores']++;
	$blog_id                 = $GLOBALS['abss_ms_current_blog'];
	$GLOBALS['wpdb']->prefix = 1 === (int) $blog_id ? 'wp_' : 'wp_' . (int) $blog_id . '_';
	return true;
}

function delete_option( $key ) {
	unset( $GLOBALS['abss_ms_options'][ $GLOBALS['abss_ms_current_blog'] ][ $key ] );
	return true;
}

function delete_site_option( $key ) {
	unset( $GLOBALS['abss_ms_site_options'][ $key ] );
	return true;
}

function wp_clear_scheduled_hook( $hook ) {
	$GLOBALS['abss_ms_cleared'][ $GLOBALS['abss_ms_current_blog'] ][] = $hook;
	return 1;
}

function delete_metadata( $type, $id, $key, $value = '', $delete_all = false ) {
	$GLOBALS['abss_ms_meta_deleted'][ $GLOBALS['abss_ms_current_blog'] ][] = $key;
	return true;
}

// Minimal wpdb: records queries, applies transient-row
// deletes against per-table row stores.
class ABSS_MS_Test_WPDB {
	public $prefix = 'wp_';
	public $sitemeta = 'wp_sitemeta';
	public $queries = array();
	public $tables = array(); // table => option/meta names present.

	public function esc_like( $text ) {
		return addcslashes( $text, '_%\\' );
	}

	public function prepare( $query, ...$args ) {
		$index = 0;
		return preg_replace_callback(
			'/%([si])/',
			static function ( $m ) use ( $args, &$index ) {
				$arg = $args[ $index++ ];
				return 'i' === $m[1] ? '`' . $arg . '`' : "'" . str_replace( "'", "''", (string) $arg ) . "'";
			},
			$query
		);
	}

	public function query( $query ) {
		$this->queries[] = $query;
		if ( preg_match( "/DELETE FROM `([a-z0-9_]+)` WHERE (?:option_name|meta_key) LIKE '([^']*)'/", $query, $m ) ) {
			$prefix = str_replace( '\\_', '_', rtrim( $m[2], '%' ) );
			$before = isset( $this->tables[ $m[1] ] ) ? $this->tables[ $m[1] ] : array();
			$this->tables[ $m[1] ] = array_values(
				array_filter(
					$before,
					static function ( $name ) use ( $prefix ) {
						return 0 !== strpos( $name, $prefix );
					}
				)
			);
			return count( $before ) - count( $this->tables[ $m[1] ] );
		}
		return true;
	}
}
$GLOBALS['wpdb'] = new ABSS_MS_Test_WPDB();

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

require dirname( __DIR__, 2 ) . '/includes/class-deactivator.php';

use ABSecurityShield\Deactivator;

// --- Network deactivation clears cron on every subsite -------------------
Deactivator::deactivate( true );
check( 'network deactivation: bounded batches (100/100/5)', 3 === count( $GLOBALS['abss_ms_get_sites'] )
	&& 100 === $GLOBALS['abss_ms_get_sites'][0]['number']
	&& 0 === $GLOBALS['abss_ms_get_sites'][0]['offset']
	&& 100 === $GLOBALS['abss_ms_get_sites'][1]['offset']
	&& 200 === $GLOBALS['abss_ms_get_sites'][2]['offset'] );
check( 'network deactivation: every subsite cleared', 205 === count( $GLOBALS['abss_ms_cleared'] ) );
check( 'network deactivation: all hooks per subsite', 20 === count( $GLOBALS['abss_ms_cleared'][205] )
	&& in_array( 'abss_backup_schedule', $GLOBALS['abss_ms_cleared'][205], true ) );
check( 'network deactivation: blog context restored', 1 === $GLOBALS['abss_ms_current_blog']
	&& $GLOBALS['abss_ms_switches'] === $GLOBALS['abss_ms_restores'] );

// Per-site deactivation touches only the current site.
$GLOBALS['abss_ms_cleared']   = array();
$GLOBALS['abss_ms_get_sites'] = array();
Deactivator::deactivate( false );
check( 'per-site deactivation: current site only', array( 1 ) === array_keys( $GLOBALS['abss_ms_cleared'] )
	&& empty( $GLOBALS['abss_ms_get_sites'] ) );

// --- Multisite uninstall cleans every subsite + network ------------------
foreach ( $GLOBALS['abss_ms_site_ids'] as $blog_id ) {
	$GLOBALS['abss_ms_options'][ $blog_id ] = array(
		'abss_settings'       => array( 'x' => 1 ),
		'abss_central_agent'  => array( 'secret_encrypted' => 'x' ),
		'abss_backup_state'   => array(),
		'other_plugin_option' => 'keep',
	);
	$prefix                                 = 1 === $blog_id ? 'wp_' : 'wp_' . $blog_id . '_';
	$GLOBALS['wpdb']->tables[ $prefix . 'options' ] = array(
		'_transient_abss_country_abc',
		'_transient_timeout_abss_country_abc',
		'_transient_other_keep',
		'siteurl',
	);
}
$GLOBALS['abss_ms_site_options'] = array(
	'abss_settings'      => array(),
	'abss_version'       => '2.3.7',
	'other_network_keep' => 'keep',
);
$GLOBALS['wpdb']->tables['wp_sitemeta'] = array(
	'_site_transient_abss_vuln_xyz',
	'_site_transient_timeout_abss_vuln_xyz',
	'_site_transient_other_keep',
);
$GLOBALS['abss_ms_cleared']      = array();
$GLOBALS['abss_ms_meta_deleted'] = array();
$GLOBALS['abss_ms_get_sites']    = array();
$GLOBALS['wpdb']->queries        = array();
$GLOBALS['abss_ms_switches']     = 0;
$GLOBALS['abss_ms_restores']     = 0;

require dirname( __DIR__, 2 ) . '/uninstall.php';

$all_sites_clean = true;
foreach ( $GLOBALS['abss_ms_site_ids'] as $blog_id ) {
	$options = $GLOBALS['abss_ms_options'][ $blog_id ];
	$prefix  = 1 === $blog_id ? 'wp_' : 'wp_' . $blog_id . '_';
	if ( isset( $options['abss_settings'] ) || isset( $options['abss_central_agent'] ) || isset( $options['abss_backup_state'] )
		|| ! isset( $options['other_plugin_option'] )
		|| 20 !== count( $GLOBALS['abss_ms_cleared'][ $blog_id ] )
		|| 8 !== count( $GLOBALS['abss_ms_meta_deleted'][ $blog_id ] )
		|| array( '_transient_other_keep', 'siteurl' ) !== $GLOBALS['wpdb']->tables[ $prefix . 'options' ] ) {
		$all_sites_clean = false;
		break;
	}
}
check( 'multisite uninstall: options/cron/usermeta/transients cleaned on all 205 subsites', $all_sites_clean );
check( 'multisite uninstall: bounded batches', 3 === count( $GLOBALS['abss_ms_get_sites'] )
	&& 100 === $GLOBALS['abss_ms_get_sites'][0]['number'] );
check( 'multisite uninstall: blog context restored', 1 === $GLOBALS['abss_ms_current_blog']
	&& $GLOBALS['abss_ms_switches'] === $GLOBALS['abss_ms_restores'] && 205 === $GLOBALS['abss_ms_switches'] );
$drop_queries = array_values(
	array_filter(
		$GLOBALS['wpdb']->queries,
		static function ( $query ) {
			return 0 === stripos( $query, 'DROP TABLE' );
		}
	)
);
check( 'multisite uninstall: 8 tables dropped per subsite', 205 * 8 === count( $drop_queries ) );
check( 'multisite uninstall: subsite table prefixes used', false !== strpos( implode( ' ', $drop_queries ), 'wp_205_abss_central_nonces' )
	&& false !== strpos( implode( ' ', $drop_queries ), 'wp_abss_login_attempts' ) );
check( 'multisite uninstall: network options removed, others kept', array( 'other_network_keep' => 'keep' ) === $GLOBALS['abss_ms_site_options'] );
check( 'multisite uninstall: site transients removed from sitemeta', array( '_site_transient_other_keep' ) === $GLOBALS['wpdb']->tables['wp_sitemeta'] );

// --- Single-site path unchanged -------------------------------------------
$GLOBALS['abss_ms_is_multisite'] = false;
$GLOBALS['abss_ms_options']      = array(
	1 => array(
		'abss_settings'       => array(),
		'abss_version'        => '2.3.7',
		'other_plugin_option' => 'keep',
	),
);
$GLOBALS['wpdb']->tables['wp_options'] = array( '_transient_abss_x', 'siteurl' );
$GLOBALS['abss_ms_cleared']            = array();
$GLOBALS['abss_ms_meta_deleted']       = array();
$GLOBALS['abss_ms_get_sites']          = array();
$GLOBALS['wpdb']->queries              = array();

require dirname( __DIR__, 2 ) . '/uninstall.php';

check( 'single-site uninstall: no site iteration', empty( $GLOBALS['abss_ms_get_sites'] ) );
check( 'single-site uninstall: options removed, others kept', array( 'other_plugin_option' => 'keep' ) === $GLOBALS['abss_ms_options'][1] );
check( 'single-site uninstall: cron/usermeta cleaned', 20 === count( $GLOBALS['abss_ms_cleared'][1] )
	&& 8 === count( $GLOBALS['abss_ms_meta_deleted'][1] ) );
$drop_queries = array_values(
	array_filter(
		$GLOBALS['wpdb']->queries,
		static function ( $query ) {
			return 0 === stripos( $query, 'DROP TABLE' );
		}
	)
);
check( 'single-site uninstall: 8 tables dropped once', 8 === count( $drop_queries ) );
check( 'single-site uninstall: transients removed', array( 'siteurl' ) === $GLOBALS['wpdb']->tables['wp_options'] );

$GLOBALS['abss_ms_cleared'] = array();
Deactivator::deactivate( true );
check( 'single-site deactivation ignores network flag safely', array( 1 ) === array_keys( $GLOBALS['abss_ms_cleared'] )
	&& 20 === count( $GLOBALS['abss_ms_cleared'][1] ) );

echo $failures ? "\n{$failures} FAILURE(S)\n" : "\nALL PASS\n";
exit( $failures ? 1 : 0 );
