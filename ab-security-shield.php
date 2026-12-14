<?php
/**
 * Plugin Name:       AB Security Shield
 * Plugin URI:        https://absiddikshakib.com/
 * Description:       Lightweight WordPress security: login protection, safe hardening, file integrity checks, vulnerability alerts and an activity log. Pre-release build — login protection, hardening, activity log, file integrity, vulnerability check, email alerts, TOTP two-factor authentication and login IP/country blocking and database check/cleanup.
 * Version:           0.13.0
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

define( 'ABSS_VERSION', '0.13.0' );
define( 'ABSS_PLUGIN_FILE', __FILE__ );
define( 'ABSS_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'ABSS_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
define( 'ABSS_PLUGIN_BASENAME', plugin_basename( __FILE__ ) );

require_once ABSS_PLUGIN_DIR . 'includes/class-autoloader.php';

\ABSecurityShield\Autoloader::register();

register_activation_hook( __FILE__, array( '\ABSecurityShield\Activator', 'activate' ) );
register_deactivation_hook( __FILE__, array( '\ABSecurityShield\Deactivator', 'deactivate' ) );

add_action(
	'plugins_loaded',
	static function () {
		\ABSecurityShield\Plugin::instance()->run();
	}
);
