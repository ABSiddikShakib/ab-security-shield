<?php
/**
 * Plugin/theme integrity baseline: an admin-created hash
 * snapshot used for change detection.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/*
 * Plugin/theme integrity baseline: an admin-created hash
 * snapshot used for change detection.
 *
 * A baseline proves only that files changed (or did not)
 * since the snapshot was taken. It is NOT proof of
 * cleanliness: a snapshot of an already-infected site
 * baselines the infection. The UI says this wherever the
 * baseline is shown.
 *
 * Storage: one non-autoloaded option holding, per component
 * (plugin/theme/custom path), a map of relative path =>
 * "sha256:size:perms" (perms as 4-digit octal, so permission
 * changes are reported separately from content changes;
 * baselines created before perms were recorded simply have
 * no perms segment and permission comparison is skipped for
 * those files). That compact form keeps a 20,000-file
 * manifest to a few MB without a custom table. Caps: 20,000
 * files total, 10 MB per file; anything beyond is counted
 * and reported as truncated/skipped, never silently omitted.
 * Uninstall deletes the option.
 *
 * The manifest is HMAC-SHA256 signed with a key derived from
 * the site salts (wp_salt). compare() verifies the signature
 * before trusting the manifest: a tampered manifest raises
 * an integrity alert event and comparison is refused (a
 * forged baseline must not be able to declare a hacked site
 * "unchanged"). Rotating salts therefore invalidates the
 * baseline by design — recreate it afterwards. Baselines
 * created before signing existed have no signature; those
 * are compared once with hmac_status "unsigned-legacy" and
 * an event prompting recreation, because refusing them
 * outright would silently disable change detection on
 * upgrade. An attacker who can write options could strip
 * the signature to reach that legacy path, which is why the
 * unsigned state is always reported, never hidden.
 *
 * Custom monitored paths (setting integrity_custom_paths,
 * array or newline/comma separated) may name files or
 * directories inside ABSPATH, capped at 50 paths and by the
 * same total file cap. Paths outside ABSPATH, symlinks
 * resolving outside, and wp-config.php (its hash in an
 * option would be an offline-cracking oracle for a weak
 * database password) are rejected and reported, never
 * silently monitored or silently dropped.
 *
 */

use Throwable;


/**
 * Creates, compares and deletes the integrity baseline.
 */
class IntegrityBaseline {

	/**
	 * Option storing the baseline manifest (autoload off).
	 */
	const OPTION_NAME = 'abss_integrity_baseline';

	/**
	 * Maximum files recorded in one baseline.
	 */
	const MAX_FILES = 20000;

	/**
	 * Maximum per-file size hashed (10 MB). Larger files are
	 * counted as skipped, not recorded.
	 */
	const MAX_FILE_BYTES = 10485760;

	/**
	 * Findings stored per category in a compare result.
	 * Counts stay exact when capped.
	 */
	const MAX_FINDINGS_STORED = 200;

	/**
	 * Maximum custom monitored paths from settings.
	 */
	const MAX_CUSTOM_PATHS = 50;

	/**
	 * Clock callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Inventory provider: fn() => component list. Injectable.
	 *
	 * @var callable|null
	 */
	private $inventory_provider;

	/**
	 * Content directory path. Injectable for tests.
	 *
	 * @var string
	 */
	private $content_dir;

	/**
	 * Site root (ABSPATH) for custom-path validation.
	 * Injectable for tests.
	 *
	 * @var string
	 */
	private $base_path;

	/**
	 * Custom paths provider: fn() => array|string.
	 * Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $custom_paths_provider;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock                 Optional clock for tests.
	 * @param callable|null $inventory_provider    Optional inventory for tests.
	 * @param string|null   $content_dir           Optional content dir for tests.
	 * @param string|null   $base_path             Optional site root for tests.
	 * @param callable|null $custom_paths_provider Optional custom paths for tests.
	 */
	public function __construct( $clock = null, $inventory_provider = null, $content_dir = null, $base_path = null, $custom_paths_provider = null ) {
		$this->clock                 = $clock;
		$this->inventory_provider    = $inventory_provider;
		$this->custom_paths_provider = $custom_paths_provider;
		$this->base_path             = null !== $base_path ? rtrim( $base_path, '/' ) . '/' : ABSPATH;
		if ( null !== $content_dir ) {
			$this->content_dir = rtrim( $content_dir, '/' ) . '/';
		} elseif ( defined( 'WP_CONTENT_DIR' ) ) {
			$this->content_dir = rtrim( WP_CONTENT_DIR, '/' ) . '/';
		} else {
			$this->content_dir = ABSPATH . 'wp-content/';
		}
	}

	/**
	 * Stored baseline, or null when none exists.
	 *
	 * @return array<string,mixed>|null
	 */
	public function get_baseline() {
		$stored = get_option( self::OPTION_NAME, null );
		if ( ! is_array( $stored ) || empty( $stored['components'] ) || ! is_array( $stored['components'] ) ) {
			return null;
		}
		return $stored;
	}

	/**
	 * Whether a baseline exists.
	 *
	 * @return bool
	 */
	public function exists() {
		return null !== $this->get_baseline();
	}

	/**
	 * Create (or replace) the baseline snapshot.
	 *
	 * Capability/nonce checks belong to the admin handler;
	 * this method only snapshots and logs.
	 *
	 * @return array<string,mixed> Baseline summary (no manifest).
	 */
	public function create() {
		$manifest = $this->build_manifest();
		$user_id  = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;
		$login    = '';
		if ( $user_id > 0 && function_exists( 'wp_get_current_user' ) ) {
			$user  = wp_get_current_user();
			$login = is_object( $user ) && isset( $user->user_login ) ? (string) $user->user_login : '';
		}

		$baseline         = array(
			'created_at'       => $this->now(),
			'created_by'       => $user_id,
			'created_by_login' => $login,
			'total_files'      => $manifest['total_files'],
			'truncated'        => $manifest['truncated'],
			'skipped_large'    => $manifest['skipped_large'],
			'custom_rejected'  => $manifest['custom_rejected'],
			'components'       => $manifest['components'],
		);
		$baseline['hmac'] = $this->sign_manifest( $baseline );

		update_option( self::OPTION_NAME, $baseline, false );

		$this->log_event(
			'baseline_created',
			sprintf(
				/* translators: 1: file count, 2: component count. */
				__( 'Integrity baseline created: %1$d files across %2$d plugins/themes snapshotted for change detection. A baseline is not proof of cleanliness.', 'ab-security-shield' ),
				(int) $baseline['total_files'],
				count( $baseline['components'] )
			)
		);

		return $this->summary( $baseline );
	}

	/**
	 * Delete the baseline.
	 *
	 * @return bool Whether a baseline existed.
	 */
	public function delete() {
		if ( ! $this->exists() ) {
			return false;
		}
		delete_option( self::OPTION_NAME );
		$this->log_event(
			'baseline_deleted',
			__( 'Integrity baseline deleted. Plugin/theme change detection against a snapshot is now off until a new baseline is created.', 'ab-security-shield' )
		);
		return true;
	}

	/**
	 * Baseline metadata without the file manifest.
	 *
	 * @param array<string,mixed>|null $baseline Baseline or null to load.
	 * @return array<string,mixed>|null
	 */
	public function summary( $baseline = null ) {
		if ( null === $baseline ) {
			$baseline = $this->get_baseline();
		}
		if ( null === $baseline ) {
			return null;
		}
		$components = array();
		foreach ( (array) $baseline['components'] as $key => $component ) {
			$type         = isset( $component['type'] ) ? (string) $component['type'] : '';
			$components[] = array(
				'key'          => (string) $key,
				'type'         => $type,
				'slug'         => isset( $component['slug'] ) ? (string) $component['slug'] : '',
				'version'      => isset( $component['version'] ) ? (string) $component['version'] : '',
				'files'        => isset( $component['files'] ) && is_array( $component['files'] ) ? count( $component['files'] ) : 0,
				// How this component can be verified: themes
				// have no WordPress.org checksums, so the
				// baseline is their only integrity reference;
				// plugins may also have official checksums.
				'verification' => 'theme' === $type
					? __( 'Baseline only (WordPress.org publishes no theme checksums)', 'ab-security-shield' )
					: ( 'plugin' === $type
						? __( 'WordPress.org checksums when hosted there, plus this baseline', 'ab-security-shield' )
						: __( 'Baseline only (custom monitored path)', 'ab-security-shield' ) ),
			);
		}
		return array(
			'hmac_status'      => $this->hmac_status( $baseline ),
			'custom_rejected'  => isset( $baseline['custom_rejected'] ) && is_array( $baseline['custom_rejected'] ) ? $baseline['custom_rejected'] : array(),
			'created_at'       => isset( $baseline['created_at'] ) ? (int) $baseline['created_at'] : 0,
			'created_by'       => isset( $baseline['created_by'] ) ? (int) $baseline['created_by'] : 0,
			'created_by_login' => isset( $baseline['created_by_login'] ) ? (string) $baseline['created_by_login'] : '',
			'total_files'      => isset( $baseline['total_files'] ) ? (int) $baseline['total_files'] : 0,
			'truncated'        => ! empty( $baseline['truncated'] ),
			'skipped_large'    => isset( $baseline['skipped_large'] ) ? (int) $baseline['skipped_large'] : 0,
			'components'       => $components,
			'age_days'         => isset( $baseline['created_at'] ) && (int) $baseline['created_at'] > 0
				? max( 0, (int) floor( ( $this->now() - (int) $baseline['created_at'] ) / DAY_IN_SECONDS ) )
				: 0,
		);
	}

	/**
	 * Absolute paths of baseline files, for the near-real-time
	 * watchdog. Returns an empty list when there is no baseline
	 * or its signature is invalid (a tampered manifest must not
	 * define what gets watched). Display keys are
	 * "type:slug/relative/path".
	 *
	 * @param int $max_files Maximum paths returned.
	 * @return array{paths:array<string,string>,truncated:bool,hmac_status:string}
	 */
	public function baseline_file_paths( $max_files = 20000 ) {
		$baseline = $this->get_baseline();
		if ( null === $baseline ) {
			return array(
				'paths'       => array(),
				'truncated'   => false,
				'hmac_status' => 'none',
			);
		}
		$hmac_status = $this->hmac_status( $baseline );
		if ( 'invalid' === $hmac_status ) {
			return array(
				'paths'       => array(),
				'truncated'   => false,
				'hmac_status' => 'invalid',
			);
		}
		$dirs = array();
		foreach ( array_merge( $this->inventory(), $this->custom_components()['components'] ) as $component ) {
			$key          = $component['type'] . ':' . $component['slug'];
			$dirs[ $key ] = $component;
		}
		$paths     = array();
		$truncated = false;
		foreach ( (array) $baseline['components'] as $key => $component ) {
			$base_key = preg_replace( '/#[a-f0-9]{8}$/', '', (string) $key );
			if ( ! isset( $dirs[ $base_key ] ) || ! isset( $component['files'] ) || ! is_array( $component['files'] ) ) {
				continue;
			}
			$inventory_component = $dirs[ $base_key ];
			foreach ( array_keys( $component['files'] ) as $relative ) {
				if ( count( $paths ) >= (int) $max_files ) {
					$truncated = true;
					break 2;
				}
				if ( ! empty( $inventory_component['file'] ) ) {
					$full = (string) $inventory_component['file'];
				} elseif ( ! empty( $inventory_component['dir'] ) ) {
					$full = rtrim( (string) $inventory_component['dir'], '/' ) . '/' . $relative;
				} else {
					continue;
				}
				$paths[ $key . '/' . $relative ] = $full;
			}
		}
		return array(
			'paths'       => $paths,
			'truncated'   => $truncated,
			'hmac_status' => $hmac_status,
		);
	}

	/**
	 * Compare current files against the baseline.
	 *
	 * @return array<string,mixed>|null Null when no baseline.
	 */
	public function compare() {
		$baseline = $this->get_baseline();
		if ( null === $baseline ) {
			return null;
		}

		$hmac_status = $this->hmac_status( $baseline );
		if ( 'invalid' === $hmac_status ) {
			// Tampered (or salt-rotated) manifest: refuse to
			// compare. A forged baseline declaring "no
			// changes" is exactly the attack signing exists
			// to stop.
			$this->log_event(
				'baseline_tampered',
				__( 'Integrity baseline signature verification failed: the stored baseline manifest was modified outside this plugin, or the site salts were rotated. Comparison was refused. If you rotated salts, recreate the baseline; otherwise treat this as a possible compromise and investigate.', 'ab-security-shield' )
			);
			return array(
				'counts'              => array(
					'changed'            => 0,
					'new'                => 0,
					'missing'            => 0,
					'permission_changed' => 0,
				),
				'findings'            => array(
					'changed'            => array(),
					'new'                => array(),
					'missing'            => array(),
					'permission_changed' => array(),
				),
				'components'          => array(),
				'checked_at'          => $this->now(),
				'baseline_created_at' => isset( $baseline['created_at'] ) ? (int) $baseline['created_at'] : 0,
				'baseline_truncated'  => ! empty( $baseline['truncated'] ),
				'current_truncated'   => false,
				'skipped_large'       => 0,
				'hmac_status'         => 'invalid',
				'tampered'            => true,
				'custom_rejected'     => array(),
				'error'               => __( 'Baseline signature verification failed. Comparison refused: the stored baseline may have been tampered with, or the site salts were rotated (recreate the baseline if so).', 'ab-security-shield' ),
			);
		}
		if ( 'unsigned-legacy' === $hmac_status ) {
			$this->log_event(
				'baseline_unsigned',
				__( 'Integrity baseline has no signature (created before baseline signing existed). It was compared, but please recreate the baseline so future tampering can be detected.', 'ab-security-shield' )
			);
		}

		$current = $this->build_manifest();
		$result  = self::compare_manifests(
			(array) $baseline['components'],
			$current['components']
		);

		$result['hmac_status']         = $hmac_status;
		$result['tampered']            = false;
		$result['custom_rejected']     = $current['custom_rejected'];
		$result['error']               = '';
		$result['checked_at']          = $this->now();
		$result['baseline_created_at'] = isset( $baseline['created_at'] ) ? (int) $baseline['created_at'] : 0;
		$result['baseline_truncated']  = ! empty( $baseline['truncated'] );
		$result['current_truncated']   = $current['truncated'];
		$result['skipped_large']       = $current['skipped_large'];

		$changed = (int) $result['counts']['changed'] + (int) $result['counts']['new']
			+ (int) $result['counts']['missing'] + (int) $result['counts']['permission_changed'];
		if ( $changed > 0 ) {
			// baseline_changes is an existing alertable event
			// type: this is the modification-notification path
			// (activity log + abss_security_event + throttled
			// email alerts), reused rather than duplicated.
			$this->log_event(
				'baseline_changes',
				sprintf(
					/* translators: 1: changed count, 2: new count, 3: missing count, 4: permission-changed count. */
					__( 'Integrity baseline comparison found %1$d changed, %2$d new, %3$d missing and %4$d permission-changed files since the baseline snapshot. Updates also change files; review anything you cannot explain under Security Shield > File Integrity.', 'ab-security-shield' ),
					(int) $result['counts']['changed'],
					(int) $result['counts']['new'],
					(int) $result['counts']['missing'],
					(int) $result['counts']['permission_changed']
				)
			);
		}

		return $result;
	}

	/**
	 * Pure manifest comparison, unit-testable with fixtures.
	 *
	 * @param array<string,mixed> $baseline_components Baseline components map.
	 * @param array<string,mixed> $current_components  Current components map.
	 * @return array<string,mixed> Counts, capped findings, per-component rows.
	 */
	public static function compare_manifests( array $baseline_components, array $current_components ) {
		$counts     = array(
			'changed'            => 0,
			'new'                => 0,
			'missing'            => 0,
			'permission_changed' => 0,
		);
		$findings   = array(
			'changed'            => array(),
			'new'                => array(),
			'missing'            => array(),
			'permission_changed' => array(),
		);
		$components = array();
		$keys       = array_unique( array_merge( array_keys( $baseline_components ), array_keys( $current_components ) ) );
		sort( $keys );

		foreach ( $keys as $key ) {
			$before = isset( $baseline_components[ $key ] ) ? (array) $baseline_components[ $key ] : null;
			$after  = isset( $current_components[ $key ] ) ? (array) $current_components[ $key ] : null;
			$row    = array(
				'key'                => (string) $key,
				'type'               => null !== $after && isset( $after['type'] ) ? (string) $after['type'] : ( isset( $before['type'] ) ? (string) $before['type'] : '' ),
				'slug'               => null !== $after && isset( $after['slug'] ) ? (string) $after['slug'] : ( isset( $before['slug'] ) ? (string) $before['slug'] : '' ),
				'version_before'     => null !== $before && isset( $before['version'] ) ? (string) $before['version'] : '',
				'version_after'      => null !== $after && isset( $after['version'] ) ? (string) $after['version'] : '',
				'changed'            => 0,
				'new'                => 0,
				'missing'            => 0,
				'permission_changed' => 0,
			);

			$before_files = null !== $before && isset( $before['files'] ) && is_array( $before['files'] ) ? $before['files'] : array();
			$after_files  = null !== $after && isset( $after['files'] ) && is_array( $after['files'] ) ? $after['files'] : array();

			foreach ( $after_files as $path => $hash_size ) {
				if ( ! isset( $before_files[ $path ] ) ) {
					++$counts['new'];
					++$row['new'];
					if ( count( $findings['new'] ) < self::MAX_FINDINGS_STORED ) {
						$findings['new'][] = $row['slug'] . '/' . $path;
					}
					continue;
				}
				$before_entry = self::parse_manifest_entry( (string) $before_files[ $path ] );
				$after_entry  = self::parse_manifest_entry( (string) $hash_size );
				if ( $before_entry['hash'] !== $after_entry['hash']
					|| $before_entry['size'] !== $after_entry['size'] ) {
					++$counts['changed'];
					++$row['changed'];
					if ( count( $findings['changed'] ) < self::MAX_FINDINGS_STORED ) {
						$findings['changed'][] = $row['slug'] . '/' . $path;
					}
				}
				// Permission changes are reported separately
				// (a chmod to 0777 on an unchanged file is a
				// classic persistence/weakening move). Skipped
				// when either side predates perms recording.
				if ( '' !== $before_entry['perms'] && '' !== $after_entry['perms']
					&& $before_entry['perms'] !== $after_entry['perms'] ) {
					++$counts['permission_changed'];
					++$row['permission_changed'];
					if ( count( $findings['permission_changed'] ) < self::MAX_FINDINGS_STORED ) {
						$findings['permission_changed'][] = $row['slug'] . '/' . $path
							. ' (' . $before_entry['perms'] . ' -> ' . $after_entry['perms'] . ')';
					}
				}
			}
			foreach ( $before_files as $path => $hash_size ) {
				if ( ! isset( $after_files[ $path ] ) ) {
					++$counts['missing'];
					++$row['missing'];
					if ( count( $findings['missing'] ) < self::MAX_FINDINGS_STORED ) {
						$findings['missing'][] = $row['slug'] . '/' . $path;
					}
				}
			}

			$components[] = $row;
		}

		return array(
			'counts'     => $counts,
			'findings'   => $findings,
			'components' => $components,
		);
	}

	/**
	 * Hash every plugin/theme file into a manifest, bounded
	 * by the file-count and per-file-size caps.
	 *
	 * @return array{components:array<string,mixed>,total_files:int,truncated:bool,skipped_large:int,custom_rejected:array<int,array{path:string,reason:string}>}
	 */
	private function build_manifest() {
		$components    = array();
		$total         = 0;
		$truncated     = false;
		$skipped_large = 0;
		$inventory     = $this->inventory();
		$custom        = $this->custom_components();
		$inventory     = array_merge( $inventory, $custom['components'] );

		foreach ( $inventory as $component ) {
			$key = $component['type'] . ':' . $component['slug'];
			if ( isset( $components[ $key ] ) ) {
				// Several custom files in one directory share a
				// slug; keep their manifest entries distinct.
				$key .= '#' . substr( hash( 'sha256', (string) ( ! empty( $component['file'] ) ? $component['file'] : $component['dir'] ) ), 0, 8 );
			}
			$files = array();

			$paths = array();
			if ( ! empty( $component['file'] ) ) {
				// Single-file plugin: just that file.
				$paths[] = array(
					'relative' => basename( $component['file'] ),
					'full'     => $component['file'],
				);
			} elseif ( ! empty( $component['dir'] ) ) {
				$relative_paths = array();
				$this->collect_files( rtrim( $component['dir'], '/' ), '', $relative_paths );
				sort( $relative_paths );
				foreach ( $relative_paths as $relative ) {
					$paths[] = array(
						'relative' => $relative,
						'full'     => rtrim( $component['dir'], '/' ) . '/' . $relative,
					);
				}
			}

			foreach ( $paths as $path ) {
				if ( $total >= self::MAX_FILES ) {
					$truncated = true;
					break;
				}
				$size = is_file( $path['full'] ) ? filesize( $path['full'] ) : false;
				if ( false === $size || ! is_readable( $path['full'] ) ) {
					continue;
				}
				if ( $size > self::MAX_FILE_BYTES ) {
					++$skipped_large;
					continue;
				}
				try {
					$hash = hash_file( 'sha256', $path['full'] );
				} catch ( Throwable $e ) {
					$hash = false;
				}
				if ( false === $hash ) {
					continue;
				}
				if ( 'custom' === $component['type'] ) {
					// A symlinked file inside a monitored
					// directory must not pull in content from
					// outside ABSPATH.
					$real      = realpath( $path['full'] );
					$base_real = realpath( $this->base_path );
					if ( false === $real || false === $base_real
						|| 0 !== strpos( $real, rtrim( $base_real, '/' ) . '/' ) ) {
						continue;
					}
				}
				$perms                      = fileperms( $path['full'] );
				$files[ $path['relative'] ] = strtolower( $hash ) . ':' . (int) $size
					. ':' . ( false !== $perms ? sprintf( '%04o', $perms & 07777 ) : '' );
				++$total;
			}

			$components[ $key ] = array(
				'type'    => $component['type'],
				'slug'    => $component['slug'],
				'version' => $component['version'],
				'files'   => $files,
			);

			if ( $truncated ) {
				break;
			}
		}

		return array(
			'components'      => $components,
			'total_files'     => $total,
			'truncated'       => $truncated,
			'skipped_large'   => $skipped_large,
			'custom_rejected' => $custom['rejected'],
		);
	}

	/**
	 * Parse a manifest entry "sha256:size[:perms]".
	 *
	 * @param string $entry Manifest entry.
	 * @return array{hash:string,size:string,perms:string}
	 */
	public static function parse_manifest_entry( $entry ) {
		$parts = explode( ':', (string) $entry );
		return array(
			'hash'  => isset( $parts[0] ) ? $parts[0] : '',
			'size'  => isset( $parts[1] ) ? $parts[1] : '',
			'perms' => isset( $parts[2] ) ? $parts[2] : '',
		);
	}

	/**
	 * Configured custom monitored paths, raw.
	 *
	 * Setting integrity_custom_paths (fallback: empty until
	 * the settings UI registers the key): array of paths, or
	 * a newline/comma separated string. Paths may be
	 * ABSPATH-relative or absolute inside ABSPATH.
	 *
	 * @return string[]
	 */
	public function configured_custom_paths() {
		$raw = null !== $this->custom_paths_provider
			? call_user_func( $this->custom_paths_provider )
			: Settings::get( 'integrity_custom_paths', array() );
		if ( is_string( $raw ) ) {
			$raw = preg_split( '/[\r\n,]+/', $raw );
		}
		if ( ! is_array( $raw ) ) {
			return array();
		}
		$paths = array();
		foreach ( $raw as $candidate ) {
			if ( is_string( $candidate ) && '' !== trim( $candidate ) ) {
				$paths[] = trim( $candidate );
			}
		}
		return array_values( array_unique( $paths ) );
	}

	/**
	 * Validate custom paths against ABSPATH.
	 *
	 * @param string[]    $paths     Candidate paths.
	 * @param string|null $base_path Site root (defaults to this instance's).
	 * @return array{valid:array<int,array{relative:string,full:string,is_dir:bool}>,rejected:array<int,array{path:string,reason:string}>}
	 */
	public function validate_custom_paths( array $paths, $base_path = null ) {
		$base      = null !== $base_path ? rtrim( $base_path, '/' ) . '/' : $this->base_path;
		$base_real = realpath( $base );
		$valid     = array();
		$rejected  = array();
		foreach ( array_values( $paths ) as $index => $candidate ) {
			$candidate = trim( str_replace( '\\', '/', (string) $candidate ) );
			if ( $index >= self::MAX_CUSTOM_PATHS ) {
				$rejected[] = array(
					'path'   => $candidate,
					'reason' => 'over the ' . self::MAX_CUSTOM_PATHS . '-path cap',
				);
				continue;
			}
			$relative = $candidate;
			if ( 0 === strpos( $candidate, rtrim( str_replace( '\\', '/', $base ), '/' ) . '/' ) ) {
				$relative = substr( $candidate, strlen( rtrim( str_replace( '\\', '/', $base ), '/' ) ) + 1 );
			} elseif ( '/' === substr( $candidate, 0, 1 ) || 1 === preg_match( '/^[A-Za-z]:\//', $candidate ) ) {
				$rejected[] = array(
					'path'   => $candidate,
					'reason' => 'outside ABSPATH',
				);
				continue;
			}
			// Lexical traversal resolution.
			$parts   = array();
			$escaped = false;
			foreach ( explode( '/', $relative ) as $part ) {
				if ( '' === $part || '.' === $part ) {
					continue;
				}
				if ( '..' === $part ) {
					if ( array() === $parts ) {
						$escaped = true;
						break;
					}
					array_pop( $parts );
					continue;
				}
				$parts[] = $part;
			}
			$relative = implode( '/', $parts );
			if ( $escaped || '' === $relative ) {
				$rejected[] = array(
					'path'   => $candidate,
					'reason' => 'outside ABSPATH',
				);
				continue;
			}
			if ( 'wp-config.php' === basename( $relative ) ) {
				$rejected[] = array(
					'path'   => $candidate,
					'reason' => 'wp-config.php is never baselined (hash would aid offline password cracking)',
				);
				continue;
			}
			if ( 'wp-content/' . Quarantine::DIR_NAME === $relative
				|| 0 === strpos( $relative, 'wp-content/' . Quarantine::DIR_NAME . '/' ) ) {
				$rejected[] = array(
					'path'   => $candidate,
					'reason' => 'quarantine storage is not monitored',
				);
				continue;
			}
			$full = $base . $relative;
			if ( ! file_exists( $full ) ) {
				$rejected[] = array(
					'path'   => $candidate,
					'reason' => 'does not exist',
				);
				continue;
			}
			$real = realpath( $full );
			if ( false === $real || false === $base_real
				|| ( rtrim( $base_real, '/' ) !== $real
					&& 0 !== strpos( $real, rtrim( $base_real, '/' ) . '/' ) ) ) {
				$rejected[] = array(
					'path'   => $candidate,
					'reason' => 'resolves outside ABSPATH',
				);
				continue;
			}
			$valid[] = array(
				'relative' => $relative,
				'full'     => $real,
				'is_dir'   => is_dir( $real ),
			);
		}
		return array(
			'valid'    => $valid,
			'rejected' => $rejected,
		);
	}

	/**
	 * Custom paths as manifest components.
	 *
	 * @return array{components:array<int,array<string,string>>,rejected:array<int,array{path:string,reason:string}>}
	 */
	private function custom_components() {
		$validated  = $this->validate_custom_paths( $this->configured_custom_paths() );
		$components = array();
		foreach ( $validated['valid'] as $path ) {
			if ( $path['is_dir'] ) {
				$components[] = array(
					'type'    => 'custom',
					'slug'    => $path['relative'],
					'version' => '',
					'dir'     => rtrim( $path['full'], '/' ) . '/',
					'file'    => '',
				);
			} else {
				$dir          = dirname( $path['relative'] );
				$components[] = array(
					'type'    => 'custom',
					'slug'    => '.' === $dir ? '(site root)' : $dir,
					'version' => '',
					'dir'     => '',
					'file'    => $path['full'],
				);
			}
		}
		return array(
			'components' => $components,
			'rejected'   => $validated['rejected'],
		);
	}

	/**
	 * HMAC-SHA256 signature over the canonical manifest.
	 *
	 * @param array<string,mixed> $baseline Baseline without (or with) hmac.
	 * @return string Hex signature, or '' when no salt is available.
	 */
	public function sign_manifest( array $baseline ) {
		$key = $this->signing_key();
		if ( '' === $key ) {
			return '';
		}
		return hash_hmac( 'sha256', $this->canonical_manifest( $baseline ), $key );
	}

	/**
	 * Signature status: valid|invalid|unsigned-legacy.
	 *
	 * @param array<string,mixed> $baseline Stored baseline.
	 * @return string
	 */
	public function hmac_status( array $baseline ) {
		if ( empty( $baseline['hmac'] ) || ! is_string( $baseline['hmac'] ) ) {
			return 'unsigned-legacy';
		}
		$expected = $this->sign_manifest( $baseline );
		if ( '' === $expected ) {
			return 'invalid';
		}
		return hash_equals( $expected, $baseline['hmac'] ) ? 'valid' : 'invalid';
	}

	/**
	 * Canonical JSON of the signed fields, key-sorted so
	 * option storage round-trips cannot change the bytes.
	 *
	 * @param array<string,mixed> $baseline Baseline.
	 * @return string
	 */
	private function canonical_manifest( array $baseline ) {
		$signed = array(
			'created_at'      => isset( $baseline['created_at'] ) ? (int) $baseline['created_at'] : 0,
			'created_by'      => isset( $baseline['created_by'] ) ? (int) $baseline['created_by'] : 0,
			'total_files'     => isset( $baseline['total_files'] ) ? (int) $baseline['total_files'] : 0,
			'truncated'       => ! empty( $baseline['truncated'] ),
			'skipped_large'   => isset( $baseline['skipped_large'] ) ? (int) $baseline['skipped_large'] : 0,
			'custom_rejected' => isset( $baseline['custom_rejected'] ) ? $baseline['custom_rejected'] : array(),
			'components'      => isset( $baseline['components'] ) ? $baseline['components'] : array(),
		);
		$sorted = $this->sort_recursive( $signed );
		return function_exists( 'wp_json_encode' )
			? (string) wp_json_encode( $sorted )
			// phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- Fallback when wp_json_encode is unavailable.
			: (string) json_encode( $sorted );
	}

	/**
	 * Recursively key-sort an array for canonical encoding.
	 *
	 * @param mixed $value Value.
	 * @return mixed
	 */
	private function sort_recursive( $value ) {
		if ( ! is_array( $value ) ) {
			return $value;
		}
		ksort( $value );
		foreach ( $value as $key => $item ) {
			$value[ $key ] = $this->sort_recursive( $item );
		}
		return $value;
	}

	/**
	 * Salt-derived signing key. Never stored.
	 *
	 * @return string
	 */
	private function signing_key() {
		if ( function_exists( 'wp_salt' ) ) {
			return hash( 'sha256', wp_salt( 'auth' ) . '|' . wp_salt( 'secure_auth' ) . '|abss-integrity-baseline', true );
		}
		if ( defined( 'AUTH_KEY' ) && defined( 'SECURE_AUTH_KEY' ) ) {
			return hash( 'sha256', AUTH_KEY . '|' . SECURE_AUTH_KEY . '|abss-integrity-baseline', true );
		}
		return '';
	}

	/**
	 * Recursively collect files (symlinked dirs skipped).
	 *
	 * @param string   $absolute Absolute directory.
	 * @param string   $relative Relative directory.
	 * @param string[] $found    Collected paths (by reference).
	 * @return void
	 */
	private function collect_files( $absolute, $relative, array &$found ) {
		if ( ! is_dir( $absolute ) || is_link( $absolute ) ) {
			return;
		}
		$entries = scandir( $absolute );
		if ( false === $entries ) {
			return;
		}
		foreach ( $entries as $entry ) {
			if ( '.' === $entry || '..' === $entry || '.git' === $entry ) {
				continue;
			}
			$full = $absolute . '/' . $entry;
			$rel  = '' === $relative ? $entry : $relative . '/' . $entry;
			if ( is_dir( $full ) && ! is_link( $full ) ) {
				$this->collect_files( $full, $rel, $found );
			} elseif ( is_file( $full ) ) {
				$found[] = $rel;
			}
		}
	}

	/**
	 * Installed plugins and themes with their directories.
	 *
	 * @return array<int,array{type:string,slug:string,version:string,dir:string,file:string}>
	 */
	private function inventory() {
		if ( null !== $this->inventory_provider ) {
			$provided = call_user_func( $this->inventory_provider );
			$list     = array();
			foreach ( is_array( $provided ) ? $provided : array() as $component ) {
				$list[] = array(
					'type'    => isset( $component['type'] ) ? (string) $component['type'] : 'plugin',
					'slug'    => isset( $component['slug'] ) ? (string) $component['slug'] : '',
					'version' => isset( $component['version'] ) ? (string) $component['version'] : '',
					'dir'     => isset( $component['dir'] ) ? (string) $component['dir'] : '',
					'file'    => isset( $component['file'] ) ? (string) $component['file'] : '',
				);
			}
			return $list;
		}

		$components = array();

		if ( ! function_exists( 'get_plugins' ) && defined( 'ABSPATH' ) ) {
			$plugin_api = ABSPATH . 'wp-admin/includes/plugin.php';
			if ( is_readable( $plugin_api ) ) {
				require_once $plugin_api;
			}
		}

		if ( function_exists( 'get_plugins' ) ) {
			$plugin_dir = defined( 'WP_PLUGIN_DIR' ) ? rtrim( WP_PLUGIN_DIR, '/' ) . '/' : $this->content_dir . 'plugins/';
			foreach ( get_plugins() as $basename => $headers ) {
				$is_folder    = false !== strpos( $basename, '/' );
				$slug         = $is_folder ? dirname( $basename ) : basename( $basename, '.php' );
				$components[] = array(
					'type'    => 'plugin',
					'slug'    => $slug,
					'version' => isset( $headers['Version'] ) ? (string) $headers['Version'] : '',
					'dir'     => $is_folder ? $plugin_dir . $slug . '/' : '',
					'file'    => $is_folder ? '' : $plugin_dir . $basename,
				);
			}
		}

		if ( function_exists( 'wp_get_themes' ) ) {
			foreach ( wp_get_themes() as $stylesheet => $theme ) {
				$dir = '';
				if ( is_object( $theme ) && method_exists( $theme, 'get_stylesheet_directory' ) ) {
					$dir = (string) $theme->get_stylesheet_directory();
				} elseif ( function_exists( 'get_theme_root' ) ) {
					$dir = rtrim( (string) get_theme_root(), '/' ) . '/' . $stylesheet;
				} else {
					$dir = $this->content_dir . 'themes/' . $stylesheet;
				}
				$components[] = array(
					'type'    => 'theme',
					'slug'    => (string) $stylesheet,
					'version' => is_object( $theme ) && method_exists( $theme, 'get' ) ? (string) $theme->get( 'Version' ) : '',
					'dir'     => '' !== $dir ? rtrim( $dir, '/' ) . '/' : '',
					'file'    => '',
				);
			}
		}

		usort(
			$components,
			static function ( $a, $b ) {
				$by_type = strcmp( $a['type'], $b['type'] );
				return 0 !== $by_type ? $by_type : strcmp( $a['slug'], $b['slug'] );
			}
		);

		return $components;
	}

	/**
	 * Record an activity-log event when the log is available.
	 *
	 * @param string $event_type  Event type key.
	 * @param string $description Event description.
	 * @return void
	 */
	private function log_event( $event_type, $description ) {
		try {
			if ( ActivityLog::is_known_event_type( $event_type ) ) {
				( new ActivityLog( $this->clock ) )->log( $event_type, $description );
				return;
			}
		} catch ( Throwable $e ) {
			return;
		}
		// New event types (baseline_tampered/baseline_unsigned)
		// are not yet in ActivityLog's known list; fire the
		// same abss_security_event action ActivityLog fires,
		// which is what email alerts listen to. Once the types
		// are registered there this path is not taken, so
		// there is no double-firing.
		if ( function_exists( 'do_action' ) ) {
			/** This action is documented in class-activity-log.php. */
			do_action(
				'abss_security_event',
				$event_type,
				array(
					'user_login'  => '',
					'ip_address'  => '',
					'description' => substr( (string) $description, 0, 255 ),
				)
			);
		}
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
