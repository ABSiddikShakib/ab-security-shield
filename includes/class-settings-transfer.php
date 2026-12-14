<?php
/**
 * Settings export/import for recovery and site moves.
 *
 * Export: every setting EXCEPT the vulnerability API key
 * (secrets never leave the site: no API key, no TOTP
 * secrets or recovery codes — those are not settings and
 * are never included), plus a read-only summary of scan
 * state (status/counts/timestamps and baseline metadata,
 * never findings, manifests or provider data).
 *
 * Import: settings only. Scan state in an import file is
 * ignored on purpose — importing it could fake a clean
 * scan on a compromised site. Validation is strict:
 * unknown keys, wrong types, invalid enum values and any
 * attempt to import the API key reject the whole import.
 * Accepted values then pass through Settings::sanitize()
 * like every other write. The current API key is kept.
 *
 * Capability/nonce checks belong to the admin handlers.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Builds export payloads and validates/applies imports.
 */
class SettingsTransfer {

	/**
	 * Export format identifier.
	 */
	const FORMAT = 'ab-security-shield-export';

	/**
	 * Export format version.
	 */
	const FORMAT_VERSION = 1;

	/**
	 * Maximum accepted import size in bytes.
	 */
	const MAX_IMPORT_BYTES = 262144;

	/**
	 * Settings keys that must never be exported or imported.
	 *
	 * @var string[]
	 */
	const SECRET_KEYS = array( 'vulnerability_api_key' );

	/**
	 * Clock callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock Optional clock for tests.
	 */
	public function __construct( $clock = null ) {
		$this->clock = $clock;
	}

	/**
	 * Build the export payload (no secrets).
	 *
	 * @return array<string,mixed>
	 */
	public function build_export() {
		$settings = Settings::all();
		foreach ( self::SECRET_KEYS as $key ) {
			unset( $settings[ $key ] );
		}

		return array(
			'format'         => self::FORMAT,
			'format_version' => self::FORMAT_VERSION,
			'exported_at'    => gmdate( 'Y-m-d\TH:i:s\Z', $this->now() ),
			'site_url'       => home_url( '/' ),
			'plugin_version' => defined( 'ABSS_VERSION' ) ? ABSS_VERSION : '',
			'settings'       => $settings,
			'scan_state'     => $this->scan_state_summary(),
		);
	}

	/**
	 * Export payload as pretty JSON.
	 *
	 * @return string
	 */
	public function export_json() {
		$json = wp_json_encode( $this->build_export(), JSON_PRETTY_PRINT );

		return is_string( $json ) ? $json . "\n" : '';
	}

	/**
	 * Read-only scan-state summary for the export.
	 * Summaries only: no findings, no baseline manifest,
	 * no vulnerability provider details.
	 *
	 * @return array<string,mixed>
	 */
	private function scan_state_summary() {
		$integrity = ( new FileIntegrity() )->get_state();
		$malware   = ( new MalwareScan() )->get_state();
		$vuln      = ( new VulnerabilityCheck() )->get_state();
		$baseline  = ( new IntegrityBaseline() )->summary();
		$database  = DatabaseCheck::last_summary();

		return array(
			'file_integrity' => array(
				'status'      => isset( $integrity['status'] ) ? (string) $integrity['status'] : 'never',
				'finished_at' => isset( $integrity['finished_at'] ) ? (int) $integrity['finished_at'] : 0,
				'checked'     => isset( $integrity['checked'] ) ? (int) $integrity['checked'] : 0,
				'counts'      => isset( $integrity['counts'] ) && is_array( $integrity['counts'] ) ? $integrity['counts'] : array(),
			),
			'malware_scan'   => array(
				'status'        => isset( $malware['status'] ) ? (string) $malware['status'] : 'never',
				'finished_at'   => isset( $malware['finished_at'] ) ? (int) $malware['finished_at'] : 0,
				'checked_files' => isset( $malware['checked_files'] ) ? (int) $malware['checked_files'] : 0,
				'counts'        => isset( $malware['counts'] ) && is_array( $malware['counts'] ) ? $malware['counts'] : array(),
			),
			'vulnerability'  => array(
				'status'   => isset( $vuln['status'] ) ? (string) $vuln['status'] : 'never',
				'last_run' => isset( $vuln['last_run'] ) ? (int) $vuln['last_run'] : 0,
				'counts'   => isset( $vuln['counts'] ) && is_array( $vuln['counts'] ) ? $vuln['counts'] : array(),
			),
			'baseline'       => null !== $baseline ? $baseline : null,
			'database_check' => null !== $database ? $database : null,
		);
	}

	/**
	 * Parse and strictly validate an import payload.
	 *
	 * @param string $json Raw JSON text.
	 * @return array{ok:bool,errors:string[],settings:array<string,mixed>,changes:array<string,array{from:mixed,to:mixed}>}
	 *         On success, settings is the full sanitised
	 *         settings array that would be stored (current
	 *         API key preserved) and changes lists the keys
	 *         that differ from current settings.
	 */
	public function validate_import( $json ) {
		$result = array(
			'ok'       => false,
			'errors'   => array(),
			'settings' => array(),
			'changes'  => array(),
		);

		$json = (string) $json;
		if ( '' === trim( $json ) ) {
			$result['errors'][] = __( 'No import data was provided. Paste the export JSON or choose the export file.', 'ab-security-shield' );
			return $result;
		}
		if ( strlen( $json ) > self::MAX_IMPORT_BYTES ) {
			$result['errors'][] = __( 'The import data is too large to be a Security Shield export.', 'ab-security-shield' );
			return $result;
		}

		$decoded = json_decode( $json, true );
		if ( ! is_array( $decoded ) ) {
			$result['errors'][] = __( 'The import data is not valid JSON.', 'ab-security-shield' );
			return $result;
		}

		if ( ! isset( $decoded['format'] ) || self::FORMAT !== $decoded['format'] ) {
			$result['errors'][] = __( 'This is not an AB Security Shield export file.', 'ab-security-shield' );
			return $result;
		}
		if ( ! isset( $decoded['format_version'] ) || (int) $decoded['format_version'] > self::FORMAT_VERSION ) {
			$result['errors'][] = __( 'This export was made by a newer version of the plugin. Update the plugin first, then import.', 'ab-security-shield' );
			return $result;
		}
		if ( ! isset( $decoded['settings'] ) || ! is_array( $decoded['settings'] ) ) {
			$result['errors'][] = __( 'The export contains no settings.', 'ab-security-shield' );
			return $result;
		}

		$incoming = $decoded['settings'];
		$defaults = Settings::defaults();
		$enums    = Settings::enum_options();

		foreach ( $incoming as $key => $value ) {
			if ( in_array( $key, self::SECRET_KEYS, true ) ) {
				$result['errors'][] = sprintf(
					/* translators: %s: setting key name. */
					__( 'Setting %s can never be imported (secrets stay on the site they belong to). Remove it and try again.', 'ab-security-shield' ),
					$key
				);
				continue;
			}
			if ( ! array_key_exists( $key, $defaults ) ) {
				$result['errors'][] = sprintf(
					/* translators: %s: setting key name. */
					__( 'Unknown setting: %s. The import was rejected so nothing is applied partially.', 'ab-security-shield' ),
					(string) $key
				);
				continue;
			}
			if ( ! self::type_matches( $value, $defaults[ $key ] ) ) {
				$result['errors'][] = sprintf(
					/* translators: %s: setting key name. */
					__( 'Setting %s has the wrong type of value.', 'ab-security-shield' ),
					(string) $key
				);
				continue;
			}
			if ( isset( $enums[ $key ] ) && ! in_array( sanitize_key( (string) $value ), $enums[ $key ], true ) ) {
				$result['errors'][] = sprintf(
					/* translators: 1: setting key name, 2: allowed values. */
					__( 'Setting %1$s must be one of: %2$s.', 'ab-security-shield' ),
					(string) $key,
					implode( ', ', $enums[ $key ] )
				);
			}
		}

		if ( ! empty( $result['errors'] ) ) {
			return $result;
		}

		// Merge over current settings (so a partial export
		// cannot reset unrelated choices), keep the current
		// API key, then run the one true sanitiser.
		$current = Settings::all();
		$merged  = array_merge( $current, $incoming );
		foreach ( self::SECRET_KEYS as $key ) {
			$merged[ $key ] = $current[ $key ];
		}
		$sanitised = Settings::sanitize( $merged );

		$changes = array();
		foreach ( $sanitised as $key => $value ) {
			if ( ! array_key_exists( $key, $current ) || $current[ $key ] !== $value ) {
				$changes[ $key ] = array(
					'from' => isset( $current[ $key ] ) ? $current[ $key ] : null,
					'to'   => $value,
				);
			}
		}

		$result['ok']       = true;
		$result['settings'] = $sanitised;
		$result['changes']  = $changes;

		return $result;
	}

	/**
	 * Apply a previously validated import and log it.
	 * Re-validates from the raw JSON: the confirm step must
	 * never trust data round-tripped through the browser
	 * without checking it again.
	 *
	 * @param string $json Raw JSON text.
	 * @return array{ok:bool,errors:string[],changes:array<string,mixed>}
	 */
	public function apply_import( $json ) {
		$validated = $this->validate_import( $json );

		if ( ! $validated['ok'] ) {
			return array(
				'ok'      => false,
				'errors'  => $validated['errors'],
				'changes' => array(),
			);
		}

		update_option( Settings::OPTION_NAME, $validated['settings'], false );

		( new ActivityLog( $this->clock ) )->log(
			'settings_imported',
			sprintf(
				/* translators: %s: comma-separated changed setting key names, or none. */
				__( 'Security Shield settings imported from an export file. Changed: %s.', 'ab-security-shield' ),
				! empty( $validated['changes'] )
					? implode( ', ', array_keys( $validated['changes'] ) )
					: __( 'nothing (already identical)', 'ab-security-shield' )
			)
		);

		return array(
			'ok'      => true,
			'errors'  => array(),
			'changes' => $validated['changes'],
		);
	}

	/**
	 * Whether an imported value has the same broad type as
	 * the setting's default. Integers may arrive as JSON
	 * numbers; lists must be lists of strings.
	 *
	 * @param mixed $value   Imported value.
	 * @param mixed $default_value Default value for the setting.
	 * @return bool
	 */
	private static function type_matches( $value, $default_value ) {
		if ( is_bool( $default_value ) ) {
			return is_bool( $value );
		}
		if ( is_int( $default_value ) ) {
			return is_int( $value ) || ( is_float( $value ) && floor( $value ) === $value );
		}
		if ( is_string( $default_value ) ) {
			return is_string( $value );
		}
		if ( is_array( $default_value ) ) {
			if ( ! is_array( $value ) ) {
				return false;
			}
			foreach ( $value as $item ) {
				if ( ! is_string( $item ) ) {
					return false;
				}
			}
			return true;
		}
		return false;
	}

	/**
	 * Current Unix timestamp (injectable clock for tests).
	 *
	 * @return int
	 */
	private function now() {
		return null !== $this->clock ? (int) call_user_func( $this->clock ) : time();
	}
}
