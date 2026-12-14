<?php
/**
 * Upgrader skin that keeps error codes.
 *
 * Core's Automatic_Upgrader_Skin stores only message
 * strings: error() flattens a WP_Error to its messages and
 * feedback() does the same, so the specific error code
 * (download_failed, copy_failed, ...) is lost and callers
 * can only report a generic failure. This skin captures
 * the codes as they pass through and exposes them via
 * get_errors(), mirroring WP_Ajax_Upgrader_Skin.
 *
 * Loaded manually by VulnerableAutoUpdate::do_upgrade()
 * after core's upgrader classes, since the parent class
 * does not exist until then.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Automatic upgrader skin with error-code capture.
 */
class AutoUpdateSkin extends \Automatic_Upgrader_Skin {

	/**
	 * Captured errors.
	 *
	 * @var \WP_Error
	 */
	private $errors;

	/**
	 * Constructor.
	 *
	 * @param array<string,mixed> $args Skin arguments.
	 */
	public function __construct( $args = array() ) {
		parent::__construct( $args );
		$this->errors = new \WP_Error();
	}

	/**
	 * Errors captured during the upgrade.
	 *
	 * @return \WP_Error
	 */
	public function get_errors() {
		return $this->errors;
	}

	/**
	 * Capture error codes, then let core handle display.
	 *
	 * @param string|\WP_Error $errors Error(s) to report.
	 * @return void
	 */
	public function error( $errors ) {
		$this->capture( $errors );
		parent::error( $errors );
	}

	/**
	 * Capture error codes, then let core handle display.
	 *
	 * @param string|array|\WP_Error $feedback Message data.
	 * @param mixed                  ...$args  Optional text replacements.
	 * @return void
	 */
	public function feedback( $feedback, ...$args ) {
		$this->capture( $feedback );
		parent::feedback( $feedback, ...$args );
	}

	/**
	 * Record every code/message from a WP_Error.
	 *
	 * @param mixed $errors Possible WP_Error.
	 * @return void
	 */
	private function capture( $errors ) {
		if ( ! is_wp_error( $errors ) ) {
			return;
		}
		foreach ( $errors->get_error_codes() as $code ) {
			foreach ( $errors->get_error_messages( $code ) as $message ) {
				$this->errors->add( $code, $message );
			}
		}
	}
}
