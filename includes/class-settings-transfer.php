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
 * Signed exports (format 2): the payload carries an
 * HMAC-SHA256 signature over its canonical JSON, keyed
 * from the site salts. Import verifies the signature
 * before anything else: tampered and unsigned exports are
 * rejected, including pre-signing format-1 exports.
 * Consequence, deliberately strict: an export only
 * verifies on the site that made it (same salts), so this
 * is same-site recovery, not a cross-site move format,
 * and rotating salts invalidates old exports. Re-export
 * after either change instead of weakening verification.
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
	const FORMAT_VERSION = 2;

	/**
	 * Maximum accepted import size in bytes.
	 */
	const MAX_IMPORT_BYTES = 262144;

	/**
	 * Settings keys that must never be exported or imported.
	 *
	 * @var string[]
	 */
	const SECRET_KEYS = array( 'vulnerability_api_key', 'waf_rule_feed_secret', 'threat_signature_feed_secret', 'threat_hash_feed_secret', 'threat_ip_feed_secret', 'threat_report_secret', 'bot_captcha_secret_key' );

	/**
	 * Settings keys that must never be exported, imported
	 * or pushed by a central-management hub. Not secrets,
	 * but site-local trust decisions: a hub must never be
	 * able to change a client site's central role, allow
	 * private-site pairing on it, silence its alerts, or
	 * switch on automatic updates of vulnerable
	 * components (installing code on a client site must
	 * be that site owner's own decision).
	 *
	 * @var string[]
	 */
	const NON_TRANSFERABLE_KEYS = array( 'central_role', 'central_allow_private_sites', 'central_alerts_enabled', 'vuln_auto_update_enabled', 'backup_schedule', 'backup_retention', 'backup_before_auto_update', 'license_online_enabled', 'license_online_url' );

	/**
	 * Signature algorithm identifier stored in exports.
	 */
	const SIGNATURE_ALGORITHM = 'HMAC-SHA256';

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
	/**
	 * The export-safe subset of a settings array: every
	 * known setting except secrets, secret-looking keys
	 * and non-transferable central-management keys. This
	 * is the only settings shape that may leave the site
	 * (export file, hub settings pull, hub profile).
	 *
	 * @param array<string,mixed>|null $settings Settings to filter; current settings when null.
	 * @return array<string,mixed>
	 */
	public static function exportable_settings( $settings = null ) {
		$settings = is_array( $settings ) ? $settings : Settings::all();
		$defaults = Settings::defaults();
		foreach ( array_keys( $settings ) as $key ) {
			// Belt and braces: named secret keys plus any
			// key that merely looks secret-bearing never
			// leave the site, even if a future setting is
			// added before this list is updated. Unknown
			// keys are dropped too.
			if ( ! array_key_exists( $key, $defaults )
				|| in_array( $key, self::SECRET_KEYS, true )
				|| in_array( $key, self::NON_TRANSFERABLE_KEYS, true )
				|| self::looks_secret_key( $key ) ) {
				unset( $settings[ $key ] );
			}
		}
		return $settings;
	}

	/**
	 * Build the export payload (no secrets).
	 *
	 * @return array<string,mixed>
	 */
	public function build_export() {
		$settings = self::exportable_settings();

		$payload = array(
			'format'              => self::FORMAT,
			'format_version'      => self::FORMAT_VERSION,
			'exported_at'         => gmdate( 'Y-m-d\TH:i:s\Z', $this->now() ),
			'site_url'            => home_url( '/' ),
			'plugin_version'      => defined( 'ABSS_VERSION' ) ? ABSS_VERSION : '',
			'settings'            => $settings,
			'scan_state'          => $this->scan_state_summary(),
			'signature_algorithm' => self::SIGNATURE_ALGORITHM,
		);

		$payload['signature'] = self::sign_payload( $payload );

		return $payload;
	}

	/**
	 * Whether a settings key name looks secret-bearing.
	 *
	 * @param string $key Setting key.
	 * @return bool
	 */
	private static function looks_secret_key( $key ) {
		return 1 === preg_match( '/(api[_-]?key|secret|token|password|passwd|private[_-]?key)/i', (string) $key );
	}

	/**
	 * HMAC-SHA256 over the canonical JSON of a payload
	 * without its signature field, keyed from the salts.
	 * The signature itself is never an input.
	 *
	 * @param array<string,mixed> $payload Export payload.
	 * @return string Hex signature.
	 */
	public static function sign_payload( array $payload ) {
		unset( $payload['signature'] );

		$key = hash( 'sha256', wp_salt( 'auth' ) . '|' . wp_salt( 'secure_auth' ) . '|abss-settings-export', true );

		return hash_hmac( 'sha256', self::canonical_json( $payload ), $key );
	}

	/**
	 * Canonical JSON: associative keys sorted recursively,
	 * list order preserved, so signing and verifying agree
	 * after a JSON round trip.
	 *
	 * @param mixed $value Value to encode.
	 * @return string
	 */
	private static function canonical_json( $value ) {
		$json = wp_json_encode( self::canonicalise( $value ) );

		return is_string( $json ) ? $json : '';
	}

	/**
	 * Recursively sort associative arrays by key.
	 *
	 * @param mixed $value Value to canonicalise.
	 * @return mixed
	 */
	private static function canonicalise( $value ) {
		if ( ! is_array( $value ) ) {
			return $value;
		}

		$is_list = array_keys( $value ) === range( 0, count( $value ) - 1 );

		if ( ! $is_list ) {
			ksort( $value );
		}

		foreach ( $value as $key => $item ) {
			$value[ $key ] = self::canonicalise( $item );
		}

		return $value;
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

		$json = is_string( $json ) ? $json : '';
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
		if ( ! isset( $decoded['signature'] ) || ! is_string( $decoded['signature'] ) || '' === $decoded['signature'] ) {
			$result['errors'][] = __( 'This export is not signed. Unsigned exports are rejected; create a fresh export on this site and import that.', 'ab-security-shield' );
			return $result;
		}
		if ( isset( $decoded['signature_algorithm'] ) && self::SIGNATURE_ALGORITHM !== $decoded['signature_algorithm'] ) {
			$result['errors'][] = __( 'This export uses an unknown signature algorithm and was rejected.', 'ab-security-shield' );
			return $result;
		}
		if ( ! hash_equals( self::sign_payload( $decoded ), $decoded['signature'] ) ) {
			$result['errors'][] = __( 'This export failed signature verification: it was changed after export, or it was made by a different site. The import was rejected and nothing was applied.', 'ab-security-shield' );
			return $result;
		}
		if ( ! isset( $decoded['settings'] ) || ! is_array( $decoded['settings'] ) ) {
			$result['errors'][] = __( 'The export contains no settings.', 'ab-security-shield' );
			return $result;
		}

		return $this->validate_settings_map( $decoded['settings'] );
	}

	/**
	 * Strictly validate an incoming settings map (import
	 * file contents or a central-management hub push).
	 * Unknown keys, secret keys, non-transferable keys,
	 * wrong types and invalid enum values reject the
	 * whole map; nothing is applied partially. On success
	 * the returned settings are the full sanitised array
	 * that would be stored, with this site's secrets and
	 * central-management keys preserved.
	 *
	 * @param array<string,mixed> $incoming Incoming settings.
	 * @return array{ok:bool,errors:string[],settings:array<string,mixed>,changes:array<string,array{from:mixed,to:mixed}>}
	 */
	public function validate_settings_map( array $incoming ) {
		$result = array(
			'ok'       => false,
			'errors'   => array(),
			'settings' => array(),
			'changes'  => array(),
		);

		if ( empty( $incoming ) ) {
			$result['errors'][] = __( 'No settings were provided.', 'ab-security-shield' );
			return $result;
		}

		$defaults = Settings::defaults();
		$enums    = Settings::enum_options();

		foreach ( $incoming as $key => $value ) {
			if ( in_array( $key, self::SECRET_KEYS, true )
				|| in_array( $key, self::NON_TRANSFERABLE_KEYS, true )
				|| self::looks_secret_key( $key ) ) {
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
		// cannot reset unrelated choices), keep this site's
		// secrets and central-management keys, then run the
		// one true sanitiser.
		$current = Settings::all();
		$merged  = array_merge( $current, $incoming );
		foreach ( array_merge( self::SECRET_KEYS, self::NON_TRANSFERABLE_KEYS ) as $key ) {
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
				// Lists of strings, plus WAF custom rules /
				// exclusions (lists of string maps). Their
				// contents are strictly validated by
				// Settings::sanitize() via Waf sanitizers.
				if ( is_string( $item ) ) {
					continue;
				}
				if ( ! is_array( $item ) ) {
					return false;
				}
				foreach ( $item as $sub_key => $sub_value ) {
					if ( ! is_string( $sub_key ) || ! is_string( $sub_value ) ) {
						return false;
					}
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
