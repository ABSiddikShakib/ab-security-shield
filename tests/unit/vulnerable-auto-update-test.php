<?php
/**
 * Standalone test: vulnerable-component auto-update (2.3.3).
 * Run: php tests/unit/vulnerable-auto-update-test.php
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
use ABSecurityShield\SettingsTransfer;
use ABSecurityShield\VulnerableAutoUpdate;
use ABSecurityShield\Admin\VulnerabilityPage;

Settings::ensure_defaults();
update_option( 'admin_email', 'owner@example.test' );

$now   = strtotime( '2026-12-14 03:00:00 UTC' );
$clock = static function () use ( &$now ) {
	return $now;
};

// Mutable fixtures shared by providers.
$GLOBALS['fx_items']   = array();
$GLOBALS['fx_plugins'] = array();
$GLOBALS['fx_themes']  = array();
$GLOBALS['fx_pupd']    = array();
$GLOBALS['fx_tupd']    = array();
$GLOBALS['fx_env']     = array();
$GLOBALS['fx_upgrade'] = null;
$GLOBALS['fx_calls']   = array();

function fx_reset() {
	$GLOBALS['fx_items'] = array(
		array(
			'type' => 'plugin', 'slug' => 'contact-form-7', 'name' => 'Contact Form 7',
			'version' => '5.9', 'active' => true, 'result' => 'vulnerable',
			'vulns' => array( array( 'title' => 'CF7 XSS', 'fixed_in' => '5.9.5', 'type' => 'XSS', 'cvss' => '' ) ),
		),
	);
	$GLOBALS['fx_plugins'] = array(
		'contact-form-7/wp-contact-form-7.php' => array( 'Name' => 'Contact Form 7', 'Version' => '5.9', '__active' => true ),
	);
	$GLOBALS['fx_themes'] = array(
		'twentytwentyfive' => array( 'name' => 'Twenty Twenty-Five', 'version' => '1.0', 'active' => true ),
	);
	$GLOBALS['fx_pupd'] = array(
		'contact-form-7/wp-contact-form-7.php' => array(
			'new_version' => '5.9.8',
			'package'     => 'https://downloads.wordpress.org/plugin/contact-form-7.5.9.8.zip',
		),
	);
	$GLOBALS['fx_tupd']    = array();
	$GLOBALS['fx_env']     = array( 'site_hour' => 3 );
	$GLOBALS['fx_calls']   = array();
	$GLOBALS['fx_upgrade'] = static function ( $candidate ) {
		$GLOBALS['fx_calls'][] = $candidate['slug'];
		return array( 'ok' => true, 'error' => '', 'version_after' => $candidate['new_version'], 'active_after' => true );
	};
	delete_option( VulnerableAutoUpdate::STATE_OPTION );
	delete_option( VulnerableAutoUpdate::LOCK_OPTION );
	$GLOBALS['abss_test_mail'] = array();
	Settings::update(
		array(
			'vuln_auto_update_enabled'          => false,
			'vuln_auto_update_delay_hours'      => 0,
			'vuln_auto_update_exclude'          => array(),
			'vuln_auto_update_allow_major'      => false,
			'vuln_auto_update_include_themes'   => false,
			'vuln_auto_update_notify'           => true,
			'vuln_auto_update_maintenance_hour' => -1,
			'backup_before_auto_update'         => false,
			'alerts_enabled'                    => true,
		)
	);
}

function fx_module( $clock ) {
	return new VulnerableAutoUpdate(
		$clock,
		array(
			'vuln_state'     => static function () {
				return array( 'items' => $GLOBALS['fx_items'] );
			},
			'plugins'        => static function () {
				return $GLOBALS['fx_plugins'];
			},
			'themes'         => static function () {
				return $GLOBALS['fx_themes'];
			},
			'plugin_updates' => static function () {
				return $GLOBALS['fx_pupd'];
			},
			'theme_updates'  => static function () {
				return $GLOBALS['fx_tupd'];
			},
			'environment'    => static function () {
				return $GLOBALS['fx_env'];
			},
			'upgrader'       => static function ( $candidate ) {
				return call_user_func( $GLOBALS['fx_upgrade'], $candidate );
			},
		)
	);
}

function fx_reason( $clock ) {
	$candidates = fx_module( $clock )->evaluate( false );
	return isset( $candidates[0] ) ? $candidates[0]['decision'] . ':' . $candidates[0]['reason'] : 'none';
}

// Defaults + sanitisation.
fx_reset();
check( 'off by default', false === Settings::get( 'vuln_auto_update_enabled' ) );
check( 'disabled decision', 'skip:disabled' === fx_reason( $clock ) );
$summary = fx_module( $clock )->run( 'cron' );
check( 'cron run blocked while disabled', 'disabled' === $summary['blocked'] && 0 === count( $GLOBALS['fx_calls'] ) );
$sanitised = Settings::sanitize(
	array_merge(
		Settings::defaults(),
		array(
			'vuln_auto_update_delay_hours'      => 9999,
			'vuln_auto_update_maintenance_hour' => 99,
			'vuln_auto_update_exclude'          => "WooCommerce\n../evil\nwoocommerce, akismet",
		)
	)
);
check( 'delay clamped', 168 === $sanitised['vuln_auto_update_delay_hours'] );
check( 'maintenance hour clamped', 23 === $sanitised['vuln_auto_update_maintenance_hour'] );
check( 'exclude list sanitised+deduped', array( 'woocommerce', 'akismet' ) === $sanitised['vuln_auto_update_exclude'] );

// Major-jump helper.
check( 'minor jump not major', false === VulnerableAutoUpdate::is_major_jump( '5.9', '5.9.8' ) );
check( 'major jump detected', true === VulnerableAutoUpdate::is_major_jump( '1.9', '2.0' ) );
check( '0.x second component is major', true === VulnerableAutoUpdate::is_major_jump( '0.9.1', '0.10.0' ) );
check( '0.x patch not major', false === VulnerableAutoUpdate::is_major_jump( '0.9.1', '0.9.2' ) );

// Happy path: enable, run, verify update + mail + log + history.
fx_reset();
Settings::update( array( 'vuln_auto_update_enabled' => true ) );
check( 'eligible candidate updates', 'update:' === fx_reason( $clock ) );
$summary = fx_module( $clock )->run( 'cron' );
check( 'one updated', 1 === count( $summary['updated'] ) && 0 === count( $summary['failed'] ) );
check( 'upgrader called once', array( 'contact-form-7' ) === $GLOBALS['fx_calls'] );
check( 'before+after emails sent', 2 === count( $GLOBALS['abss_test_mail'] ) );
check( 'emails name versions', false !== strpos( $GLOBALS['abss_test_mail'][0][2], '5.9 -> 5.9.8' ) );
$history = fx_module( $clock )->history();
check( 'history recorded', 1 === count( $history ) && 'updated' === $history[0]['result'] && '5.9' === $history[0]['from_version'] );
$rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'plugin_auto_updated'" );
check( 'activity log event stored', 1 === count( $rows ) );
$summary = fx_module( $clock )->run( 'cron' );
check( 'no retry same day', 0 === count( $summary['updated'] ) && 'recent_attempt' === $summary['skipped'][0]['reason'] );
check( 'summary counts', 1 === fx_module( $clock )->summary_counts()['updated_7d'] );

// Notify off: no mail, still updates.
fx_reset();
Settings::update( array( 'vuln_auto_update_enabled' => true, 'vuln_auto_update_notify' => false ) );
fx_module( $clock )->run( 'cron' );
check( 'notify off sends no mail', 0 === count( $GLOBALS['abss_test_mail'] ) && 1 === count( $GLOBALS['fx_calls'] ) );

// Decision matrix.
$matrix = array(
	'excluded'             => static function () {
		Settings::update( array( 'vuln_auto_update_exclude' => array( 'contact-form-7' ) ) );
	},
	'no_update'            => static function () {
		$GLOBALS['fx_pupd'] = array();
	},
	'no_fix'               => static function () {
		$GLOBALS['fx_items'][0]['vulns'][0]['fixed_in'] = '';
	},
	'update_does_not_fix'  => static function () {
		$GLOBALS['fx_pupd']['contact-form-7/wp-contact-form-7.php']['new_version'] = '5.9.2';
	},
	'non_wporg_package'    => static function () {
		$GLOBALS['fx_pupd']['contact-form-7/wp-contact-form-7.php']['package'] = 'https://premium.example.com/cf7.zip';
	},
	'major_jump'           => static function () {
		$GLOBALS['fx_pupd']['contact-form-7/wp-contact-form-7.php']['new_version'] = '6.0';
	},
	'file_mods_disabled'   => static function () {
		$GLOBALS['fx_env']['file_mods_disabled'] = true;
	},
	'credentials_required' => static function () {
		$GLOBALS['fx_env']['fs_method'] = 'ftpext';
	},
	'maintenance_mode'     => static function () {
		$GLOBALS['fx_env']['maintenance_mode'] = true;
	},
	'update_in_progress'   => static function () {
		$GLOBALS['fx_env']['update_in_progress'] = true;
	},
	'not_installed'        => static function () {
		$GLOBALS['fx_plugins'] = array();
	},
	'ambiguous'            => static function () {
		$GLOBALS['fx_plugins']['contact-form-7/other.php'] = array( 'Name' => 'Copy', 'Version' => '5.9', '__active' => false );
	},
	'self'                 => static function () {
		$GLOBALS['fx_items'][0]['slug'] = 'ab-security-shield';
		$GLOBALS['fx_plugins'] = array(
			'ab-security-shield/ab-security-shield.php' => array( 'Name' => 'AB Security Shield', 'Version' => '5.9', '__active' => true ),
		);
		$GLOBALS['fx_pupd'] = array(
			'ab-security-shield/ab-security-shield.php' => array(
				'new_version' => '5.9.8',
				'package'     => 'https://downloads.wordpress.org/plugin/ab-security-shield.5.9.8.zip',
			),
		);
	},
);
foreach ( $matrix as $reason => $mutate ) {
	fx_reset();
	Settings::update( array( 'vuln_auto_update_enabled' => true ) );
	call_user_func( $mutate );
	check( 'skip reason: ' . $reason, 'skip:' . $reason === fx_reason( $clock ) );
}

// Allow-major opt-in.
fx_reset();
Settings::update( array( 'vuln_auto_update_enabled' => true, 'vuln_auto_update_allow_major' => true ) );
$GLOBALS['fx_pupd']['contact-form-7/wp-contact-form-7.php']['new_version'] = '6.0';
check( 'major allowed when opted in', 'update:' === fx_reason( $clock ) );

// Themes: excluded by default, included on opt-in.
fx_reset();
Settings::update( array( 'vuln_auto_update_enabled' => true ) );
$GLOBALS['fx_items'] = array(
	array(
		'type' => 'theme', 'slug' => 'twentytwentyfive', 'name' => 'Twenty Twenty-Five',
		'version' => '1.0', 'active' => true, 'result' => 'vulnerable',
		'vulns' => array( array( 'title' => 'Theme XSS', 'fixed_in' => '1.1', 'type' => 'XSS', 'cvss' => '' ) ),
	),
);
$GLOBALS['fx_tupd'] = array(
	'twentytwentyfive' => array( 'new_version' => '1.1', 'package' => 'https://downloads.wordpress.org/theme/twentytwentyfive.1.1.zip' ),
);
check( 'theme skipped by default', 'skip:themes_disabled' === fx_reason( $clock ) );
Settings::update( array( 'vuln_auto_update_include_themes' => true ) );
check( 'theme updates when included', 'update:' === fx_reason( $clock ) );
$summary = fx_module( $clock )->run( 'cron' );
check( 'theme update runs', 1 === count( $summary['updated'] ) && 'theme' === $summary['updated'][0]['type'] );

// Delay window with first-seen tracking.
fx_reset();
Settings::update( array( 'vuln_auto_update_enabled' => true, 'vuln_auto_update_delay_hours' => 24 ) );
$summary = fx_module( $clock )->run( 'cron' );
check( 'delay window skips first run', 0 === count( $summary['updated'] ) && 'delay_window' === $summary['skipped'][0]['reason'] );
$now += 25 * HOUR_IN_SECONDS;
$summary = fx_module( $clock )->run( 'cron' );
check( 'updates after delay', 1 === count( $summary['updated'] ) );
$now -= 25 * HOUR_IN_SECONDS;

// Maintenance hour: cron waits, manual check bypasses.
fx_reset();
Settings::update( array( 'vuln_auto_update_enabled' => true, 'vuln_auto_update_maintenance_hour' => 4 ) );
check( 'outside maintenance hour', 'skip:maintenance_window' === fx_reason( $clock ) );
$summary = fx_module( $clock )->run( 'cron' );
check( 'cron respects maintenance hour', 0 === count( $summary['updated'] ) );
$summary = fx_module( $clock )->run( 'manual' );
check( 'manual check bypasses maintenance hour', 1 === count( $summary['updated'] ) );

// Manual per-component update bypasses owner-preference gates.
fx_reset();
Settings::update(
	array(
		'vuln_auto_update_enabled'     => false,
		'vuln_auto_update_exclude'     => array( 'contact-form-7' ),
		'vuln_auto_update_delay_hours' => 72,
	)
);
$GLOBALS['fx_pupd']['contact-form-7/wp-contact-form-7.php']['new_version'] = '6.0';
$result = fx_module( $clock )->manual_update( 'plugin', 'contact-form-7' );
check( 'manual update bypasses disabled/exclude/delay/major', true === $result['ok'] );
$result = fx_module( $clock )->manual_update( 'plugin', 'not-a-plugin' );
check( 'manual update unknown component', false === $result['ok'] && 'not_vulnerable' === $result['error'] );

// Manual update still respects package gate.
fx_reset();
$GLOBALS['fx_pupd']['contact-form-7/wp-contact-form-7.php']['package'] = 'https://premium.example.com/cf7.zip';
$result = fx_module( $clock )->manual_update( 'plugin', 'contact-form-7' );
check( 'manual update respects wp.org package gate', false === $result['ok'] && 'non_wporg_package' === $result['error'] );

// Upgrader failure / verification failures.
fx_reset();
Settings::update( array( 'vuln_auto_update_enabled' => true ) );
$GLOBALS['fx_upgrade'] = static function () {
	return array( 'ok' => false, 'error' => 'download_failed' );
};
$summary = fx_module( $clock )->run( 'cron' );
check( 'upgrader failure recorded', 1 === count( $summary['failed'] ) && 'download_failed' === $summary['failed'][0]['error'] );
$rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'plugin_auto_update_failed'" );
check( 'failure logged', count( $rows ) >= 1 );

fx_reset();
Settings::update( array( 'vuln_auto_update_enabled' => true ) );
$GLOBALS['fx_upgrade'] = static function () {
	return array( 'ok' => true, 'error' => '', 'version_after' => '5.9', 'active_after' => true );
};
$summary = fx_module( $clock )->run( 'cron' );
check( 'unchanged version is failure', 'version_unchanged' === $summary['failed'][0]['error'] );

fx_reset();
Settings::update( array( 'vuln_auto_update_enabled' => true ) );
$GLOBALS['fx_upgrade'] = static function ( $candidate ) {
	return array( 'ok' => true, 'error' => '', 'version_after' => $candidate['new_version'], 'active_after' => false );
};
$summary = fx_module( $clock )->run( 'cron' );
check( 'inactive after update is failure', 'plugin_inactive_after' === $summary['failed'][0]['error'] );

// Bounded per run: 4 eligible, max 3.
fx_reset();
Settings::update( array( 'vuln_auto_update_enabled' => true ) );
$GLOBALS['fx_items']   = array();
$GLOBALS['fx_plugins'] = array();
$GLOBALS['fx_pupd']    = array();
foreach ( array( 'plug-a', 'plug-b', 'plug-c', 'plug-d' ) as $slug ) {
	$GLOBALS['fx_items'][] = array(
		'type' => 'plugin', 'slug' => $slug, 'name' => $slug, 'version' => '1.0',
		'active' => true, 'result' => 'vulnerable',
		'vulns' => array( array( 'title' => 'Bug', 'fixed_in' => '1.1', 'type' => 'XSS', 'cvss' => '' ) ),
	);
	$GLOBALS['fx_plugins'][ $slug . '/' . $slug . '.php' ] = array( 'Name' => $slug, 'Version' => '1.0', '__active' => true );
	$GLOBALS['fx_pupd'][ $slug . '/' . $slug . '.php' ]    = array(
		'new_version' => '1.1',
		'package'     => 'https://downloads.wordpress.org/plugin/' . $slug . '.1.1.zip',
	);
}
$summary = fx_module( $clock )->run( 'cron' );
check( 'max 3 updates per run', 3 === count( $summary['updated'] ) && 3 === count( $GLOBALS['fx_calls'] ) );

// Run lock.
fx_reset();
Settings::update( array( 'vuln_auto_update_enabled' => true ) );
update_option( VulnerableAutoUpdate::LOCK_OPTION, $now );
$summary = fx_module( $clock )->run( 'cron' );
check( 'fresh lock blocks run', 'already_running' === $summary['blocked'] );
update_option( VulnerableAutoUpdate::LOCK_OPTION, $now - 7200 );
$summary = fx_module( $clock )->run( 'cron' );
check( 'stale lock stolen', 1 === count( $summary['updated'] ) );

// Enable toggle is non-transferable (hub/import cannot switch it on).
$exportable = SettingsTransfer::exportable_settings( Settings::all() );
check( 'enable toggle excluded from export', ! isset( $exportable['vuln_auto_update_enabled'] ) );
check( 'exclude list exportable', isset( $exportable['vuln_auto_update_exclude'] ) );
$validated = ( new SettingsTransfer( $clock ) )->validate_settings_map( array( 'vuln_auto_update_enabled' => true ) );
check( 'hub push cannot enable auto-update', false === $validated['ok'] );

// Admin page panel renders pending + history; handlers enforce capability.
fx_reset();
Settings::update(
	array(
		'vulnerability_check_enabled' => true,
		'vulnerability_api_key'       => 'TEST-TOKEN',
		'vuln_auto_update_enabled'    => true,
	)
);
update_option(
	'abss_vulnerability_state',
	array(
		'status' => 'complete', 'last_run' => $now, 'lookups' => 1,
		'counts' => array( 'vulnerable' => 1, 'clean' => 0, 'unknown' => 0, 'deferred' => 0, 'total' => 1 ),
		'items'  => array(
			'plugin:contact-form-7' => array(
				'type' => 'plugin', 'slug' => 'contact-form-7', 'name' => 'Contact Form 7',
				'version' => '5.9', 'active' => true, 'result' => 'vulnerable', 'error' => '',
				'last_checked' => $now, 'details_at' => $now,
				'vulns' => array( array( 'title' => 'CF7 XSS', 'fixed_in' => '5.9.5', 'type' => 'XSS', 'cvss' => '' ) ),
			),
		),
	)
);
// Page uses the real module (no providers): pending comes
// from stored state + stubbed plugin inventory/transients.
$GLOBALS['abss_test_plugins'] = array(
	'contact-form-7/wp-contact-form-7.php' => array( 'Name' => 'Contact Form 7', 'Version' => '5.9', '__active' => true ),
);
$html = capture( array( new VulnerabilityPage(), 'render' ) );
check( 'page shows auto-update panel', false !== strpos( $html, 'Auto-update vulnerable components' ) );
check( 'page shows check-now button', false !== strpos( $html, 'Check for auto-updates now' ) );
check( 'page shows pending component', false !== strpos( $html, 'Contact Form 7' ) );

$GLOBALS['abss_test_can'] = false;
$denied = false;
try {
	( new VulnerabilityPage() )->handle_auto_update_check();
} catch ( ABSS_Test_WP_Die $e ) {
	$denied = true;
}
check( 'check-now handler denies non-admins', $denied );
$denied = false;
try {
	( new VulnerabilityPage() )->handle_auto_update_now();
} catch ( ABSS_Test_WP_Die $e ) {
	$denied = true;
}
check( 'update-now handler denies non-admins', $denied );
$GLOBALS['abss_test_can'] = true;

// --- 2.3.5 regression: maintenance hour reschedules cron -------------------
// Enable first (no hour: scheduled now + 1h = 04:00 UTC), then
// choose 03:00. The daily event must move to 03:05; before the
// fix it stayed at 04:00 and every run hit maintenance_window.
fx_reset();
unset( $GLOBALS['abss_test_cron'][ VulnerableAutoUpdate::CRON_HOOK ], $GLOBALS['abss_test_schedules'][ VulnerableAutoUpdate::CRON_HOOK ] );
delete_option( 'cron' );
$GLOBALS['abss_test_cleared']     = array();
$GLOBALS['abss_test_unscheduled'] = array();
Settings::update( array( 'vuln_auto_update_enabled' => true, 'vuln_auto_update_maintenance_hour' => -1 ) );
$module = fx_module( $clock );
$module->sync_schedule();
$first = $GLOBALS['abss_test_cron'][ VulnerableAutoUpdate::CRON_HOOK ] ?? 0;
check( 'enable without hour schedules now+1h', $now + 3600 === $first );
update_option( 'cron', array( $first => array( VulnerableAutoUpdate::CRON_HOOK => array( 'k' => array( 'schedule' => 'daily', 'args' => array() ) ) ) ) );
Settings::update( array( 'vuln_auto_update_maintenance_hour' => 3 ) );
$module->sync_schedule();
$moved = $GLOBALS['abss_test_cron'][ VulnerableAutoUpdate::CRON_HOOK ] ?? 0;
check( 'changing maintenance hour moves cron', strtotime( '2026-12-14 03:05:00 UTC' ) === $moved );
check( 'old daily event unscheduled', in_array( array( $first, VulnerableAutoUpdate::CRON_HOOK ), $GLOBALS['abss_test_unscheduled'], true ) );
// Same hour again: untouched (no clear, no unschedule, same time).
update_option( 'cron', array( $moved => array( VulnerableAutoUpdate::CRON_HOOK => array( 'k' => array( 'schedule' => 'daily', 'args' => array() ) ) ) ) );
$GLOBALS['abss_test_cleared']     = array();
$GLOBALS['abss_test_unscheduled'] = array();
$module->sync_schedule();
check( 'same maintenance hour leaves cron untouched', $moved === ( $GLOBALS['abss_test_cron'][ VulnerableAutoUpdate::CRON_HOOK ] ?? 0 )
	&& array() === $GLOBALS['abss_test_unscheduled'] && array() === $GLOBALS['abss_test_cleared'] );
// Clearing the hour keeps the existing daily event (old behaviour).
Settings::update( array( 'vuln_auto_update_maintenance_hour' => -1 ) );
$module->sync_schedule();
check( 'no maintenance hour keeps existing cron', $moved === ( $GLOBALS['abss_test_cron'][ VulnerableAutoUpdate::CRON_HOOK ] ?? 0 )
	&& array() === $GLOBALS['abss_test_unscheduled'] );
// Settings-save hook is registered and reschedules on save.
check( 'sync hooked on settings update', isset( $GLOBALS['abss_test_hooks']['update_option_abss_settings'] ) );
Settings::update( array( 'vuln_auto_update_maintenance_hour' => 5 ) );
do_action( 'update_option_abss_settings', array(), Settings::all(), 'abss_settings' );
$hooked = $GLOBALS['abss_test_cron'][ VulnerableAutoUpdate::CRON_HOOK ] ?? 0;
check( 'settings save reschedules to new hour', 5 === (int) gmdate( 'G', $hooked ) );
Settings::update( array( 'vuln_auto_update_enabled' => false, 'vuln_auto_update_maintenance_hour' => -1 ) );
delete_option( 'cron' );

// --- 2.3.5 regression: network activation preserved on upgrade -------------
// Fake wp-admin includes under ABSPATH (/tmp) with a stub
// upgrader that deactivates like core does outside cron.
$fx_admin = ABSPATH . 'wp-admin/includes';
if ( ! is_dir( $fx_admin ) ) {
	mkdir( $fx_admin, 0777, true );
}
foreach ( array( 'file.php', 'misc.php', 'plugin.php' ) as $fx_file ) {
	file_put_contents( $fx_admin . '/' . $fx_file, "<?php\n" );
}
file_put_contents( $fx_admin . '/class-wp-upgrader.php', "<?php\nclass WP_Upgrader {}\n" );
file_put_contents(
	$fx_admin . '/class-automatic-upgrader-skin.php',
	"<?php\nclass Automatic_Upgrader_Skin {\n\tpublic function __construct( \$args = array() ) {}\n\tpublic function error( \$errors ) {}\n\tpublic function feedback( \$feedback, ...\$args ) {}\n}\n"
);
file_put_contents(
	$fx_admin . '/class-plugin-upgrader.php',
	"<?php\nclass Plugin_Upgrader {\n\tprivate \$skin;\n\tpublic function __construct( \$skin = null ) { \$this->skin = \$skin; }\n\tpublic function upgrade( \$basename ) {\n\t\tif ( ! empty( \$GLOBALS['abss_test_upgrader_skin_error'] ) ) { \$this->skin->error( new WP_Error( \$GLOBALS['abss_test_upgrader_skin_error'], 'stub failure' ) ); return false; }\n\t\tif ( ! empty( \$GLOBALS['abss_test_upgrader_feedback_error'] ) ) { \$this->skin->feedback( new WP_Error( \$GLOBALS['abss_test_upgrader_feedback_error'], 'stub failure' ) ); return false; }\n\t\tif ( ! empty( \$GLOBALS['abss_test_upgrader_return_error'] ) ) { return new WP_Error( \$GLOBALS['abss_test_upgrader_return_error'], 'stub failure' ); }\n\t\tif ( ! empty( \$GLOBALS['abss_test_upgrader_plain_false'] ) ) { return false; }\n\t\t\$GLOBALS['abss_test_plugins'][ \$basename ]['__active'] = false;\n\t\t\$GLOBALS['abss_test_network_plugins'] = array_values( array_diff( \$GLOBALS['abss_test_network_plugins'], array( \$basename ) ) );\n\t\t\$GLOBALS['abss_test_plugins'][ \$basename ]['Version'] = '5.9.8';\n\t\treturn true;\n\t}\n}\n"
);
$fx_candidate = array(
	'type' => 'plugin', 'basename' => 'contact-form-7/wp-contact-form-7.php',
	'active' => true, 'installed_version' => '5.9', 'new_version' => '5.9.8',
);
$fx_do_upgrade = new ReflectionMethod( VulnerableAutoUpdate::class, 'do_upgrade' );
$fx_do_upgrade->setAccessible( true );
$fx_bare = new VulnerableAutoUpdate( $clock );
// Network-activated: reactivation must be network-wide.
$GLOBALS['abss_test_plugins']         = array( 'contact-form-7/wp-contact-form-7.php' => array( 'Name' => 'CF7', 'Version' => '5.9', '__active' => true ) );
$GLOBALS['abss_test_network_plugins'] = array( 'contact-form-7/wp-contact-form-7.php' );
$GLOBALS['abss_test_activations']     = array();
$outcome = $fx_do_upgrade->invoke( $fx_bare, $fx_candidate );
check( 'network upgrade ok + active after', true === $outcome['ok'] && true === $outcome['active_after'] );
check( 'network activation restored network-wide', 1 === count( $GLOBALS['abss_test_activations'] )
	&& true === $GLOBALS['abss_test_activations'][0][2]
	&& is_plugin_active_for_network( 'contact-form-7/wp-contact-form-7.php' ) );
// Site-activated only: reactivation stays site-only.
$GLOBALS['abss_test_plugins']         = array( 'contact-form-7/wp-contact-form-7.php' => array( 'Name' => 'CF7', 'Version' => '5.9', '__active' => true ) );
$GLOBALS['abss_test_network_plugins'] = array();
$GLOBALS['abss_test_activations']     = array();
$outcome = $fx_do_upgrade->invoke( $fx_bare, $fx_candidate );
check( 'site activation restored site-only', 1 === count( $GLOBALS['abss_test_activations'] )
	&& false === $GLOBALS['abss_test_activations'][0][2]
	&& ! is_plugin_active_for_network( 'contact-form-7/wp-contact-form-7.php' ) );
foreach ( array( 'file.php', 'misc.php', 'plugin.php', 'class-wp-upgrader.php', 'class-automatic-upgrader-skin.php', 'class-plugin-upgrader.php' ) as $fx_file ) {
	unlink( $fx_admin . '/' . $fx_file );
}



// --- 2.3.6 regression: specific upgrader error codes ------------------
// upgrade() returning false with the real WP_Error passed
// through the skin must surface that code, not the generic
// upgrader_failed. Core's Automatic_Upgrader_Skin has no
// get_errors(); AutoUpdateSkin captures codes in error()/
// feedback(). Fixture stubs mirror that core surface.
$fx_admin = ABSPATH . 'wp-admin/includes';
if ( ! is_dir( $fx_admin ) ) {
	mkdir( $fx_admin, 0777, true );
}
foreach ( array( 'file.php', 'misc.php', 'plugin.php', 'theme.php' ) as $fx_file ) {
	file_put_contents( $fx_admin . '/' . $fx_file, "<?php\n" );
}
file_put_contents( $fx_admin . '/class-wp-upgrader.php', "<?php\nclass WP_Upgrader {}\n" );
file_put_contents(
	$fx_admin . '/class-automatic-upgrader-skin.php',
	"<?php\nclass Automatic_Upgrader_Skin {\n\tpublic function __construct( \$args = array() ) {}\n\tpublic function error( \$errors ) {}\n\tpublic function feedback( \$feedback, ...\$args ) {}\n}\n"
);
$fx_upgrader_stub = static function ( $class ) {
	return "<?php\nclass {$class} {\n\tprivate \$skin;\n\tpublic function __construct( \$skin = null ) { \$this->skin = \$skin; }\n\tpublic function upgrade( \$basename ) {\n\t\tif ( ! empty( \$GLOBALS['abss_test_upgrader_skin_error'] ) ) {\n\t\t\t\$this->skin->error( new WP_Error( \$GLOBALS['abss_test_upgrader_skin_error'], 'stub failure' ) );\n\t\t\treturn false;\n\t\t}\n\t\tif ( ! empty( \$GLOBALS['abss_test_upgrader_feedback_error'] ) ) {\n\t\t\t\$this->skin->feedback( new WP_Error( \$GLOBALS['abss_test_upgrader_feedback_error'], 'stub failure' ) );\n\t\t\treturn false;\n\t\t}\n\t\tif ( ! empty( \$GLOBALS['abss_test_upgrader_return_error'] ) ) {\n\t\t\treturn new WP_Error( \$GLOBALS['abss_test_upgrader_return_error'], 'stub failure' );\n\t\t}\n\t\treturn false;\n\t}\n}\n";
};
file_put_contents( $fx_admin . '/class-plugin-upgrader.php', $fx_upgrader_stub( 'Plugin_Upgrader' ) );
file_put_contents( $fx_admin . '/class-theme-upgrader.php', $fx_upgrader_stub( 'Theme_Upgrader' ) );
$fx_theme_candidate = array(
	'type' => 'theme', 'basename' => 'twentytwentyfive',
	'active' => false, 'installed_version' => '1.0', 'new_version' => '1.1',
);
// Plugin: false + skin error -> specific code.
$GLOBALS['abss_test_upgrader_skin_error'] = 'download_failed';
$outcome = $fx_do_upgrade->invoke( $fx_bare, $fx_candidate );
check( 'plugin false+skin error surfaces code', false === $outcome['ok'] && 'download_failed' === $outcome['error'] );
// Theme: false + skin error -> specific code.
$GLOBALS['abss_test_upgrader_skin_error'] = 'copy_failed';
$outcome = $fx_do_upgrade->invoke( $fx_bare, $fx_theme_candidate );
check( 'theme false+skin error surfaces code', false === $outcome['ok'] && 'copy_failed' === $outcome['error'] );
$GLOBALS['abss_test_upgrader_skin_error'] = '';
// Feedback-path WP_Error is captured too.
$GLOBALS['abss_test_upgrader_feedback_error'] = 'incompatible_archive';
$outcome = $fx_do_upgrade->invoke( $fx_bare, $fx_candidate );
check( 'feedback error surfaces code', 'incompatible_archive' === $outcome['error'] );
$GLOBALS['abss_test_upgrader_feedback_error'] = '';
// WP_Error return value keeps its code.
$GLOBALS['abss_test_upgrader_return_error'] = 'fs_unavailable';
$outcome = $fx_do_upgrade->invoke( $fx_bare, $fx_candidate );
check( 'WP_Error outcome keeps code', 'fs_unavailable' === $outcome['error'] );
$GLOBALS['abss_test_upgrader_return_error'] = '';
// Plain false, nothing recorded: generic code remains.
$GLOBALS['abss_test_upgrader_plain_false'] = true;
$outcome = $fx_do_upgrade->invoke( $fx_bare, $fx_candidate );
check( 'plain false stays generic', 'upgrader_failed' === $outcome['error'] );
$GLOBALS['abss_test_upgrader_plain_false'] = false;
foreach ( array( 'file.php', 'misc.php', 'plugin.php', 'theme.php', 'class-wp-upgrader.php', 'class-automatic-upgrader-skin.php', 'class-plugin-upgrader.php', 'class-theme-upgrader.php' ) as $fx_file ) {
	unlink( $fx_admin . '/' . $fx_file );
}

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll vulnerable auto-update tests passed.\n";
exit( $failures ? 1 : 0 );
