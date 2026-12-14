<?php
/**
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
 * (plugin/theme), a map of relative path => "sha256:size".
 * That compact form keeps a 20,000-file manifest to a few MB
 * without a custom table. Caps: 20,000 files total, 10 MB
 * per file; anything beyond is counted and reported as
 * truncated/skipped, never silently omitted. Uninstall
 * deletes the option.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use Throwable;

defined( 'ABSPATH' ) || exit;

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
	 * Constructor.
	 *
	 * @param callable|null $clock              Optional clock for tests.
	 * @param callable|null $inventory_provider Optional inventory for tests.
	 * @param string|null   $content_dir        Optional content dir for tests.
	 */
	public function __construct( $clock = null, $inventory_provider = null, $content_dir = null ) {
		$this->clock              = $clock;
		$this->inventory_provider = $inventory_provider;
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

		$baseline = array(
			'created_at'       => $this->now(),
			'created_by'       => $user_id,
			'created_by_login' => $login,
			'total_files'      => $manifest['total_files'],
			'truncated'        => $manifest['truncated'],
			'skipped_large'    => $manifest['skipped_large'],
			'components'       => $manifest['components'],
		);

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
			$components[] = array(
				'key'     => (string) $key,
				'type'    => isset( $component['type'] ) ? (string) $component['type'] : '',
				'slug'    => isset( $component['slug'] ) ? (string) $component['slug'] : '',
				'version' => isset( $component['version'] ) ? (string) $component['version'] : '',
				'files'   => isset( $component['files'] ) && is_array( $component['files'] ) ? count( $component['files'] ) : 0,
			);
		}
		return array(
			'created_at'       => isset( $baseline['created_at'] ) ? (int) $baseline['created_at'] : 0,
			'created_by'       => isset( $baseline['created_by'] ) ? (int) $baseline['created_by'] : 0,
			'created_by_login' => isset( $baseline['created_by_login'] ) ? (string) $baseline['created_by_login'] : '',
			'total_files'      => isset( $baseline['total_files'] ) ? (int) $baseline['total_files'] : 0,
			'truncated'        => ! empty( $baseline['truncated'] ),
			'skipped_large'    => isset( $baseline['skipped_large'] ) ? (int) $baseline['skipped_large'] : 0,
			'components'       => $components,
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

		$current = $this->build_manifest();
		$result  = self::compare_manifests(
			(array) $baseline['components'],
			$current['components']
		);

		$result['checked_at']          = $this->now();
		$result['baseline_created_at'] = isset( $baseline['created_at'] ) ? (int) $baseline['created_at'] : 0;
		$result['baseline_truncated']  = ! empty( $baseline['truncated'] );
		$result['current_truncated']   = $current['truncated'];
		$result['skipped_large']       = $current['skipped_large'];

		$changed = (int) $result['counts']['changed'] + (int) $result['counts']['new'] + (int) $result['counts']['missing'];
		if ( $changed > 0 ) {
			$this->log_event(
				'baseline_changes',
				sprintf(
					/* translators: 1: changed count, 2: new count, 3: missing count. */
					__( 'Integrity baseline comparison found %1$d changed, %2$d new and %3$d missing plugin/theme files since the baseline snapshot. Updates also change files; review anything you cannot explain under Security Shield > File Integrity.', 'ab-security-shield' ),
					(int) $result['counts']['changed'],
					(int) $result['counts']['new'],
					(int) $result['counts']['missing']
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
			'changed' => 0,
			'new'     => 0,
			'missing' => 0,
		);
		$findings   = array(
			'changed' => array(),
			'new'     => array(),
			'missing' => array(),
		);
		$components = array();
		$keys       = array_unique( array_merge( array_keys( $baseline_components ), array_keys( $current_components ) ) );
		sort( $keys );

		foreach ( $keys as $key ) {
			$before = isset( $baseline_components[ $key ] ) ? (array) $baseline_components[ $key ] : null;
			$after  = isset( $current_components[ $key ] ) ? (array) $current_components[ $key ] : null;
			$row    = array(
				'key'            => (string) $key,
				'type'           => null !== $after && isset( $after['type'] ) ? (string) $after['type'] : ( isset( $before['type'] ) ? (string) $before['type'] : '' ),
				'slug'           => null !== $after && isset( $after['slug'] ) ? (string) $after['slug'] : ( isset( $before['slug'] ) ? (string) $before['slug'] : '' ),
				'version_before' => null !== $before && isset( $before['version'] ) ? (string) $before['version'] : '',
				'version_after'  => null !== $after && isset( $after['version'] ) ? (string) $after['version'] : '',
				'changed'        => 0,
				'new'            => 0,
				'missing'        => 0,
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
				} elseif ( (string) $before_files[ $path ] !== (string) $hash_size ) {
					++$counts['changed'];
					++$row['changed'];
					if ( count( $findings['changed'] ) < self::MAX_FINDINGS_STORED ) {
						$findings['changed'][] = $row['slug'] . '/' . $path;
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
	 * @return array{components:array<string,mixed>,total_files:int,truncated:bool,skipped_large:int}
	 */
	private function build_manifest() {
		$components    = array();
		$total         = 0;
		$truncated     = false;
		$skipped_large = 0;

		foreach ( $this->inventory() as $component ) {
			$key   = $component['type'] . ':' . $component['slug'];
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
				$files[ $path['relative'] ] = strtolower( $hash ) . ':' . (int) $size;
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
			'components'    => $components,
			'total_files'   => $total,
			'truncated'     => $truncated,
			'skipped_large' => $skipped_large,
		);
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
			( new ActivityLog( $this->clock ) )->log( $event_type, $description );
		} catch ( Throwable $e ) {
			return;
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
