<?php
/**
 * Plugin Name:       AB Security Shield
 * Plugin URI:        https://absiddikshakib.com/
 * Description:       Lightweight WordPress security: web application firewall (monitor/block), login protection, bot protection/CAPTCHA and IP/country blocking, hardening, file integrity, malware scan (plugin checksums + signatures), vulnerability alerts with opt-in auto-update of vulnerable plugins, activity log, email alerts and a weekly security report, TOTP two-factor authentication, passkeys (second factor), signed rule/threat feeds (off by default, no built-in endpoint), central management for client sites (standalone by default), backup/restore (database + wp-content, scheduled/manual/encrypted, hash-verified restore), guided setup wizard with site-type presets and suggested next steps, offline-signed license tiers (Free/Pro/Agency; security features free at every tier, license only raises the central hub site limit), and database check/cleanup.
 * Version:           2.4.3
 * Author:            AB Siddik Shakib
 * Author URI:        https://absiddikshakib.com/
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       ab-security-shield
 * Domain Path:       /languages
 * Requires at least: 6.5
 * Requires PHP:      8.1
 *
 * @package ABSecurityShield
 */

defined( 'ABSPATH' ) || exit;

define( 'ABSS_VERSION', '2.4.3' );
define( 'ABSS_PLUGIN_FILE', __FILE__ );
define( 'ABSS_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'ABSS_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
define( 'ABSS_PLUGIN_BASENAME', plugin_basename( __FILE__ ) );

require_once ABSS_PLUGIN_DIR . 'includes/class-autoloader.php';

\ABSecurityShield\Autoloader::register();

// The WAF must inspect at plugins_loaded priority 1, so it is
// registered here, before plugins_loaded fires. Every other
// module registers from Plugin::run() at the default priority.
( new \ABSecurityShield\Waf() )->register();

register_activation_hook( __FILE__, array( '\ABSecurityShield\Activator', 'activate' ) );
register_deactivation_hook( __FILE__, array( '\ABSecurityShield\Deactivator', 'deactivate' ) );

add_action(
	'plugins_loaded',
	static function () {
		\ABSecurityShield\Plugin::instance()->run();
	}
);

// Load translations on init, never earlier: translating
// before init triggers WordPress's
// _load_textdomain_just_in_time "called incorrectly"
// notice (the WAF path at plugins_loaded priority 1
// therefore stays untranslated). Loading explicitly on
// init also makes bundled /languages translations work
// for zip/GitHub installs, where just-in-time loading
// only finds language packs under WP_LANG_DIR; on
// WordPress.org installs the same domain/path resolves
// to the language pack as usual.
add_action(
	'init',
	static function () {
		load_plugin_textdomain(
			'ab-security-shield',
			false,
			dirname( ABSS_PLUGIN_BASENAME ) . '/languages'
		);
	}
);
