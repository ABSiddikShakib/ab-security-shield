<?php
/**
 * Simple class autoloader.
 *
 * Maps ABSecurityShield\Settings          -> includes/class-settings.php
 * Maps ABSecurityShield\Admin\AdminMenu   -> includes/admin/class-admin-menu.php
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Autoloader for plugin classes. No Composer runtime dependency in v1.
 */
class Autoloader {

	/**
	 * Register the autoloader with SPL.
	 *
	 * @return void
	 */
	public static function register() {
		spl_autoload_register( array( __CLASS__, 'autoload' ) );
	}

	/**
	 * Load a class file if it belongs to this plugin.
	 *
	 * @param string $class_name Fully qualified class name.
	 * @return void
	 */
	public static function autoload( $class_name ) {
		$prefix = 'ABSecurityShield\\';

		if ( 0 !== strpos( $class_name, $prefix ) ) {
			return;
		}

		$relative = substr( $class_name, strlen( $prefix ) );
		$parts    = explode( '\\', $relative );
		$class    = array_pop( $parts );

		// Convert CamelCase to kebab-case: LoginProtection -> login-protection.
		$file = 'class-' . strtolower( preg_replace( '/(?<!^)[A-Z]/', '-$0', $class ) ) . '.php';

		$directory = ABSS_PLUGIN_DIR . 'includes/';
		if ( ! empty( $parts ) ) {
			$directory .= strtolower( implode( '/', $parts ) ) . '/';
		}

		$path = $directory . $file;

		if ( is_readable( $path ) ) {
			require_once $path;
		}
	}
}
