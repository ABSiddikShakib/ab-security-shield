<?php
/**
 * Near-real-time file integrity watchdog.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/*
 * Near-real-time file integrity watchdog.
 *
 * Optional (off by default) 5-minute WP-Cron check over a
 * bounded set of critical files: core entry-point files,
 * wp-config.php, .htaccess files (root, wp-content, uploads),
 * PHP-like files in uploads, and integrity-baseline files
 * (when a valid baseline exists). Each run stats every
 * monitored file (mtime/size/permissions prefilter) and only
 * hashes files whose stat changed, so a quiet site costs one
 * stat per file every five minutes.
 *
 * The first run seeds the snapshot silently (no alert: there is
 * nothing to compare against yet, and seeding is not proof of
 * cleanliness). Later runs report changed / new / missing /
 * permission-changed files, log an integrity_watchdog_change
 * event (email-alertable, throttled by EmailAlerts), and then
 * update the snapshot so each change alerts once; the last
 * change list stays visible on the File Integrity page.
 * World-writable monitored files are counted on every run.
 *
 * wp-config.php is monitored by mtime/size/permissions ONLY:
 * its hash is never stored (a stored hash would be an
 * offline-cracking oracle for a weak database password, the
 * same reason the baseline refuses it). An attacker who
 * preserves mtime and size exactly can evade that one file's
 * check; the signature scan still pattern-scans wp-config.php.
 *
 * Trusted restoration only: this class never repairs, deletes
 * or downloads anything. Restore from quarantine (hash-verified)
 * or manually from an official release / known-good backup —
 * see FileIntegrity::restoration_guidance().
 *
 * Bounds: at most MAX_FILES files, TIME_BUDGET seconds per run;
 * truncation/partial runs are reported, never silent. WP-Cron
 * only runs when the site gets visits (or a real cron hits
 * wp-cron.php), so "5 minutes" is best-effort on low-traffic
 * sites — stated in the settings UI.
 */

use Throwable;

/**
 * Bounded 5-minute critical-file change watcher.
 */
class IntegrityWatchdog {

	/**
	 * Cron hook.
	 */
	const CRON_HOOK = 'abss_integrity_watchdog';

	/**
	 * Custom cron schedule name (5 minutes).
	 */
	const SCHEDULE = 'abss_five_minutes';

	/**
	 * Option storing snapshot + last result.
	 */
	const STATE_OPTION = 'abss_integrity_watchdog_state';

	/**
	 * Maximum monitored files per run.
	 */
	const MAX_FILES = 2000;

	/**
	 * Maximum uploads PHP files collected.
	 */
	const MAX_UPLOADS_PHP = 500;

	/**
	 * Per-run time budget in seconds.
	 */
	const TIME_BUDGET = 20;

	/**
	 * Changes stored per category. Counts stay exact.
	 */
	const MAX_CHANGES_STORED = 100;

	/**
	 * Core critical files (relative to the site root).
	 */
	const CORE_CRITICAL = array(
		'index.php',
		'wp-load.php',
		'wp-settings.php',
		'wp-blog-header.php',
		'wp-login.php',
		'wp-cron.php',
		'xmlrpc.php',
		'wp-admin/admin.php',
		'wp-admin/includes/plugin.php',
		'wp-includes/version.php',
		'wp-includes/load.php',
		'wp-includes/plugin.php',
		'wp-includes/functions.php',
		'wp-includes/pluggable.php',
		'wp-includes/capabilities.php',
		'wp-includes/user.php',
		'wp-includes/post.php',
		'wp-includes/option.php',
		'wp-includes/formatting.php',
		'wp-includes/rest-api.php',
	);

	/**
	 * Clock callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Site root. Injectable for tests.
	 *
	 * @var string
	 */
	private $base_path;

	/**
	 * Content directory. Injectable for tests.
	 *
	 * @var string
	 */
	private $content_dir;

	/**
	 * Baseline instance. Injectable for tests.
	 *
	 * @var IntegrityBaseline|null
	 */
	private $baseline;

	/**
	 * Constructor.
	 *
	 * @param callable|null          $clock       Optional clock for tests.
	 * @param string|null            $base_path   Optional site root for tests.
	 * @param string|null            $content_dir Optional content dir for tests.
	 * @param IntegrityBaseline|null $baseline    Optional baseline for tests.
	 */
	public function __construct( $clock = null, $base_path = null, $content_dir = null, $baseline = null ) {
		$this->clock     = $clock;
		$this->baseline  = $baseline;
		$this->base_path = null !== $base_path ? rtrim( $base_path, '/' ) . '/' : ABSPATH;
		if ( null !== $content_dir ) {
			$this->content_dir = rtrim( $content_dir, '/' ) . '/';
		} elseif ( defined( 'WP_CONTENT_DIR' ) ) {
			$this->content_dir = rtrim( WP_CONTENT_DIR, '/' ) . '/';
		} else {
			$this->content_dir = $this->base_path . 'wp-content/';
		}
	}

	/**
	 * Register the cron, its 5-minute schedule, and keep the
	 * schedule in sync with settings.
	 *
	 * @return void
	 */
	public function register() {
		add_filter( 'cron_schedules', array( $this, 'add_schedule' ) ); // phpcs:ignore WordPress.WP.CronInterval.CronSchedulesInterval -- Deliberate 5-minute watchdog interval, opt-in and bounded; see class docblock.
		add_action( self::CRON_HOOK, array( $this, 'run_scheduled' ) );
		add_action( 'update_option_' . Settings::OPTION_NAME, array( $this, 'sync_schedule' ) );
		$this->sync_schedule();
	}

	/**
	 * Add the 5-minute cron schedule.
	 *
	 * @param array<string,array{interval:int,display:string}> $schedules Existing schedules.
	 * @return array<string,array{interval:int,display:string}>
	 */
	public function add_schedule( $schedules ) {
		$schedules                   = is_array( $schedules ) ? $schedules : array();
		$schedules[ self::SCHEDULE ] = array(
			'interval' => 300,
			// cron_schedules can fire before init (schedule sync at
			// plugins_loaded); translating then triggers a
			// textdomain-too-early notice, so only translate later.
			'display'  => function_exists( 'did_action' ) && did_action( 'init' )
				? __( 'Every 5 minutes (AB Security Shield watchdog)', 'ab-security-shield' )
				: 'Every 5 minutes (AB Security Shield watchdog)',
		);
		return $schedules;
	}

	/**
	 * Whether the watchdog is enabled.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return (bool) Settings::get( 'integrity_watchdog_enabled', false );
	}

	/**
	 * Cron entry point.
	 *
	 * @return void
	 */
	public function run_scheduled() {
		if ( $this->is_enabled() ) {
			$this->check();
		}
	}

	/**
	 * Keep the cron schedule in sync with the setting.
	 *
	 * @return void
	 */
	public function sync_schedule() {
		if ( ! function_exists( 'wp_next_scheduled' ) ) {
			return;
		}
		if ( $this->is_enabled() ) {
			if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
				wp_schedule_event( $this->now() + 300, self::SCHEDULE, self::CRON_HOOK );
			}
		} elseif ( wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
		}
	}

	/**
	 * Monitored files: display path => absolute path, critical
	 * files first so truncation drops baseline files, never
	 * wp-config.php/.htaccess/uploads PHP.
	 *
	 * @return array{paths:array<string,string>,truncated:bool,baseline_hmac:string}
	 */
	public function monitored_paths() {
		$paths = array();
		foreach ( self::CORE_CRITICAL as $relative ) {
			$paths[ $relative ] = $this->base_path . $relative;
		}
		$config = $this->base_path . 'wp-config.php';
		if ( ! is_file( $config ) && is_file( dirname( rtrim( $this->base_path, '/' ) ) . '/wp-config.php' ) ) {
			$config = dirname( rtrim( $this->base_path, '/' ) ) . '/wp-config.php';
		}
		$paths['wp-config.php']        = $config;
		$paths['.htaccess']            = $this->base_path . '.htaccess';
		$paths['wp-content/.htaccess'] = $this->content_dir . '.htaccess';
		$paths['uploads/.htaccess']    = $this->content_dir . 'uploads/.htaccess';
		$paths['.user.ini']            = $this->base_path . '.user.ini';
		$paths['web.config']           = $this->base_path . 'web.config';

		$uploads_php = array();
		$this->collect_uploads_php( $this->content_dir . 'uploads', 'uploads', $uploads_php );
		foreach ( array_slice( $uploads_php, 0, self::MAX_UPLOADS_PHP, true ) as $display => $full ) {
			$paths[ $display ] = $full;
		}

		$baseline     = null !== $this->baseline ? $this->baseline : new IntegrityBaseline( $this->clock );
		$baseline_set = $baseline->baseline_file_paths( self::MAX_FILES );
		foreach ( $baseline_set['paths'] as $display => $full ) {
			if ( ! isset( $paths[ $display ] ) ) {
				$paths[ $display ] = $full;
			}
		}

		$truncated = ! empty( $baseline_set['truncated'] )
			|| count( $uploads_php ) > self::MAX_UPLOADS_PHP
			|| count( $paths ) > self::MAX_FILES;
		if ( count( $paths ) > self::MAX_FILES ) {
			$paths = array_slice( $paths, 0, self::MAX_FILES, true );
		}

		return array(
			'paths'         => $paths,
			'truncated'     => $truncated,
			'baseline_hmac' => $baseline_set['hmac_status'],
		);
	}

	/**
	 * Run one bounded check. First run seeds silently; later
	 * runs alert on change (log event) and update the snapshot.
	 *
	 * @param int|null $max_files Optional file cap for this run (tests).
	 * @return array<string,mixed> Watchdog state after the check.
	 */
	public function check( $max_files = null ) {
		$monitored = $this->monitored_paths();
		$paths     = $monitored['paths'];
		$state     = $this->get_state();
		$seeded    = ! empty( $state['seeded_at'] );
		$snapshot  = isset( $state['snapshot'] ) && is_array( $state['snapshot'] ) ? $state['snapshot'] : array();

		$changes = array(
			'changed'            => array(),
			'new'                => array(),
			'missing'            => array(),
			'permission_changed' => array(),
		);
		$counts  = array(
			'changed'            => 0,
			'new'                => 0,
			'missing'            => 0,
			'permission_changed' => 0,
			'world_writable'     => 0,
			'checked'            => 0,
			'hashed'             => 0,
		);

		$deadline     = $this->now() + self::TIME_BUDGET;
		$partial      = false;
		$new_snapshot = $snapshot;

		foreach ( $paths as $display => $full ) {
			if ( null !== $max_files && $counts['checked'] >= $max_files ) {
				$partial = true;
				break;
			}
			if ( null === $max_files && $counts['checked'] > 0
				&& 0 === $counts['checked'] % 100 && $this->now() >= $deadline ) {
				$partial = true;
				break;
			}
			++$counts['checked'];
			$current = $this->stat_file( $display, $full );
			if ( null !== $current && ! empty( $current['world_writable'] ) ) {
				++$counts['world_writable'];
			}
			$previous = isset( $snapshot[ $display ] ) && is_array( $snapshot[ $display ] )
				? $snapshot[ $display ] : null;

			if ( ! $seeded ) {
				if ( null !== $current ) {
					// Hash on seed so later stat-only changes
					// can be confirmed by content.
					$current['hash']          = $this->hash_if_needed( $display, $full, $current, null );
					$new_snapshot[ $display ] = $current;
					if ( '' !== $current['hash'] ) {
						++$counts['hashed'];
					}
				}
				continue;
			}

			if ( null === $previous && null !== $current ) {
				// New monitored file (e.g. PHP appeared in
				// uploads, or a baseline file was added).
				$current['hash']          = $this->hash_if_needed( $display, $full, $current, null );
				$new_snapshot[ $display ] = $current;
				if ( '' !== $current['hash'] ) {
					++$counts['hashed'];
				}
				// Core-critical files that were missing at seed
				// and appear later are still reported: they
				// were not in the snapshot.
				++$counts['new'];
				if ( count( $changes['new'] ) < self::MAX_CHANGES_STORED ) {
					$changes['new'][] = $display;
				}
				continue;
			}
			if ( null !== $previous && null === $current ) {
				unset( $new_snapshot[ $display ] );
				++$counts['missing'];
				if ( count( $changes['missing'] ) < self::MAX_CHANGES_STORED ) {
					$changes['missing'][] = $display;
				}
				continue;
			}
			if ( null === $previous || null === $current ) {
				continue;
			}

			$stat_changed  = (int) $previous['mtime'] !== (int) $current['mtime']
				|| (int) $previous['size'] !== (int) $current['size'];
			$perms_changed = (string) $previous['perms'] !== (string) $current['perms'];

			if ( $perms_changed ) {
				++$counts['permission_changed'];
				if ( count( $changes['permission_changed'] ) < self::MAX_CHANGES_STORED ) {
					$changes['permission_changed'][] = $display
						. ' (' . $previous['perms'] . ' -> ' . $current['perms'] . ')';
				}
			}

			if ( $stat_changed ) {
				// Prefilter hit: confirm by hash (except
				// wp-config.php, stat-only by design).
				$current['hash'] = $this->hash_if_needed( $display, $full, $current, $previous );
				if ( '' !== $current['hash'] ) {
					++$counts['hashed'];
				}
				$content_changed = 'wp-config.php' === $display
					|| '' === $current['hash']
					|| ! isset( $previous['hash'] ) || '' === $previous['hash']
					|| ! hash_equals( (string) $previous['hash'], $current['hash'] );
				if ( $content_changed ) {
					++$counts['changed'];
					if ( count( $changes['changed'] ) < self::MAX_CHANGES_STORED ) {
						$changes['changed'][] = $display;
					}
				}
			} else {
				$current['hash'] = isset( $previous['hash'] ) ? (string) $previous['hash'] : '';
			}
			$new_snapshot[ $display ] = $current;
		}

		// Snapshot entries no longer in the monitored set: a
		// file that vanished (e.g. uploads PHP removed) is a
		// missing finding; a file that still exists but is no
		// longer monitored (baseline deleted/replaced) is
		// dropped silently. Complete runs only.
		if ( ! $partial && $seeded ) {
			foreach ( array_keys( $new_snapshot ) as $display ) {
				if ( isset( $paths[ $display ] ) ) {
					continue;
				}
				$entry = $new_snapshot[ $display ];
				unset( $new_snapshot[ $display ] );
				if ( is_array( $entry ) && ! empty( $entry['full'] ) && ! is_file( $entry['full'] ) ) {
					++$counts['missing'];
					if ( count( $changes['missing'] ) < self::MAX_CHANGES_STORED ) {
						$changes['missing'][] = $display;
					}
				}
			}
		}

		$total_changes = $counts['changed'] + $counts['new'] + $counts['missing'] + $counts['permission_changed'];

		$state = array(
			'seeded_at'      => $seeded ? (int) $state['seeded_at'] : $this->now(),
			'last_check'     => $this->now(),
			'snapshot'       => $new_snapshot,
			'counts'         => $counts,
			'changes'        => $total_changes > 0 ? $changes : ( isset( $state['changes'] ) && is_array( $state['changes'] ) ? $state['changes'] : $changes ),
			'last_change_at' => $total_changes > 0 ? $this->now() : ( isset( $state['last_change_at'] ) ? (int) $state['last_change_at'] : 0 ),
			'truncated'      => $monitored['truncated'],
			'partial'        => $partial,
			'baseline_hmac'  => $monitored['baseline_hmac'],
			'monitored'      => count( $paths ),
		);
		update_option( self::STATE_OPTION, $state, false );

		if ( $seeded && $total_changes > 0 ) {
			$this->log_event(
				'integrity_watchdog_change',
				sprintf(
					/* translators: 1: changed count, 2: new count, 3: missing count, 4: permission-changed count. */
					__( 'Integrity watchdog detected %1$d changed, %2$d new, %3$d missing and %4$d permission-changed critical file(s) since the previous 5-minute check. Updates also change files; review anything you cannot explain under Security Shield > File Integrity. Restore only from quarantine or an official release/known-good backup.', 'ab-security-shield' ),
					$counts['changed'],
					$counts['new'],
					$counts['missing'],
					$counts['permission_changed']
				)
			);
		}

		return $state;
	}

	/**
	 * Current watchdog state with defaults (snapshot included;
	 * use summary() for display).
	 *
	 * @return array<string,mixed>
	 */
	public function get_state() {
		$defaults = array(
			'seeded_at'      => 0,
			'last_check'     => 0,
			'snapshot'       => array(),
			'counts'         => array(),
			'changes'        => array(),
			'last_change_at' => 0,
			'truncated'      => false,
			'partial'        => false,
			'baseline_hmac'  => 'none',
			'monitored'      => 0,
		);
		$stored   = get_option( self::STATE_OPTION, array() );
		return is_array( $stored ) ? array_merge( $defaults, $stored ) : $defaults;
	}

	/**
	 * Display summary without the snapshot.
	 *
	 * @return array<string,mixed>
	 */
	public function summary() {
		$state = $this->get_state();
		unset( $state['snapshot'] );
		$state['enabled']   = $this->is_enabled();
		$state['scheduled'] = function_exists( 'wp_next_scheduled' )
			? (int) wp_next_scheduled( self::CRON_HOOK ) : 0;
		return $state;
	}

	/**
	 * Stat one monitored file, or null when missing/unreadable
	 * as a file. wp-config.php hash is never taken here.
	 *
	 * @param string $display Display path.
	 * @param string $full    Absolute path.
	 * @return array{mtime:int,size:int,perms:string,hash:string,world_writable:bool}|null
	 */
	private function stat_file( $display, $full ) {
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Missing files are an expected watchdog result.
		if ( ! @is_file( $full ) ) {
			return null;
		}
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Stat failure is reported as missing/unverifiable by the caller.
		$mtime = @filemtime( $full );
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- See above.
		$size = @filesize( $full );
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- See above.
		$perms = @fileperms( $full );
		if ( false === $mtime || false === $size ) {
			return null;
		}
		$perm_bits = false !== $perms ? $perms & 07777 : 0;
		return array(
			'full'           => $full,
			'mtime'          => (int) $mtime,
			'size'           => (int) $size,
			'perms'          => sprintf( '%04o', $perm_bits ),
			'hash'           => '',
			'world_writable' => 0 !== ( $perm_bits & 0002 ),
		);
	}

	/**
	 * Hash a file when needed. wp-config.php is never hashed.
	 *
	 * @param string                   $display  Display path.
	 * @param string                   $full     Absolute path.
	 * @param array<string,mixed>      $current  Current stat.
	 * @param array<string,mixed>|null $previous Previous snapshot entry.
	 * @return string SHA-256 hex, or '' when not hashed.
	 */
	private function hash_if_needed( $display, $full, array $current, $previous ) {
		unset( $current, $previous );
		if ( 'wp-config.php' === $display || ! is_readable( $full ) ) {
			return '';
		}
		try {
			$hash = hash_file( 'sha256', $full );
		} catch ( Throwable $e ) {
			$hash = false;
		}
		return false !== $hash ? strtolower( $hash ) : '';
	}

	/**
	 * Collect PHP-like files under uploads (symlinked dirs
	 * skipped, bounded by the caller).
	 *
	 * @param string               $absolute Absolute directory.
	 * @param string               $relative Relative display prefix.
	 * @param array<string,string> $found    Collected display => full (by reference).
	 * @return void
	 */
	private function collect_uploads_php( $absolute, $relative, array &$found ) {
		if ( count( $found ) > self::MAX_UPLOADS_PHP
			|| ! is_dir( $absolute ) || is_link( $absolute ) ) {
			return;
		}
		$entries = scandir( $absolute );
		if ( false === $entries ) {
			return;
		}
		foreach ( $entries as $entry ) {
			if ( '.' === $entry || '..' === $entry ) {
				continue;
			}
			$full = $absolute . '/' . $entry;
			$rel  = $relative . '/' . $entry;
			if ( is_dir( $full ) && ! is_link( $full ) ) {
				$this->collect_uploads_php( $full, $rel, $found );
			} elseif ( is_file( $full )
				&& 1 === preg_match( '/\.(?:php|phtml|php\d|phar|inc)$/i', $entry ) ) {
				$found[ $rel ] = $full;
			}
			if ( count( $found ) > self::MAX_UPLOADS_PHP ) {
				return;
			}
		}
	}

	/**
	 * Record an activity-log event when available.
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
