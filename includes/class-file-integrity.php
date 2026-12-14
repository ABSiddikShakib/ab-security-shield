<?php
/**
 * Core file integrity check against WordPress.org checksums.
 *
 * Verified against official WordPress documentation:
 * get_core_checksums() in wp-admin/includes/update.php queries
 * https://api.wordpress.org/core/checksums/1.0/?version=X&locale=Y
 * and returns the JSON body's "checksums" map of relative path =>
 * MD5 hash, or false on failure. This class uses the same endpoint
 * with a longer timeout, a neutral user agent and a 12-hour
 * transient cache. Only the WordPress version and locale are sent.
 *
 * MD5 is what WordPress.org publishes; it detects changed files,
 * it is not cryptographic proof against a targeted attacker.
 *
 * Fail-safe rule: anything that cannot be verified is reported as
 * "could not verify" — never as clean and never as infected.
 * No file is repaired or deleted automatically. Safe
 * restoration means exactly two things: restoring a file an
 * administrator previously quarantined (Quarantine::restore,
 * hash-verified), or the administrator manually replacing a
 * file from an official WordPress/plugin/theme release or a
 * known-good backup. This plugin never downloads a
 * replacement file from the internet and never auto-restores:
 * an automated "repair" fetched over the network would be a
 * code-execution channel if the source or connection were
 * compromised, and would destroy evidence of the intrusion.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use Throwable;

defined( 'ABSPATH' ) || exit;

/**
 * Scans WordPress core files against official checksums.
 */
class FileIntegrity {

	/**
	 * Recurring scan cron hook.
	 */
	const CRON_HOOK = 'abss_file_integrity_scan';

	/**
	 * Single-event continuation hook for batched scans.
	 */
	const CONTINUE_HOOK = 'abss_file_integrity_continue';

	/**
	 * Single-event forced-scan hook (central hub trigger).
	 * Dedicated hook, never the recurring CRON_HOOK: see
	 * MalwareScan::FORCE_HOOK for why.
	 */
	const FORCE_HOOK = 'abss_file_integrity_force';

	/**
	 * Option storing scan state and the last result.
	 */
	const STATE_OPTION = 'abss_file_integrity_state';

	/**
	 * Checksum cache lifetime in seconds (12 hours).
	 */
	const CACHE_TTL = 43200;

	/**
	 * Default per-run time budget in seconds. Remaining files are
	 * continued by a scheduled single event, so a scan cannot time
	 * out a cron or admin request on a large install.
	 */
	const TIME_BUDGET = 25;

	/**
	 * Findings stored per category. Counts stay exact even when
	 * the stored list is capped.
	 */
	const MAX_FINDINGS_STORED = 200;

	/**
	 * Clock callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Checksum fetcher: fn(version, locale) => array|false.
	 *
	 * @var callable|null
	 */
	private $checksum_fetcher;

	/**
	 * Base path of the WordPress install. Injectable for tests.
	 *
	 * @var string
	 */
	private $base_path;

	/**
	 * Integrity baseline (plugin/theme change detection).
	 * Injectable for tests.
	 *
	 * @var IntegrityBaseline|null
	 */
	private $baseline;

	/**
	 * Constructor.
	 *
	 * @param callable|null          $clock            Optional clock for tests.
	 * @param callable|null          $checksum_fetcher Optional fetcher for tests.
	 * @param string|null            $base_path        Optional install path for tests.
	 * @param IntegrityBaseline|null $baseline         Optional baseline for tests.
	 */
	public function __construct( $clock = null, $checksum_fetcher = null, $base_path = null, $baseline = null ) {
		$this->clock            = $clock;
		$this->checksum_fetcher = $checksum_fetcher;
		$this->base_path        = null !== $base_path ? rtrim( $base_path, '/' ) . '/' : ABSPATH;
		$this->baseline         = $baseline;
	}

	/**
	 * The integrity baseline instance.
	 *
	 * @return IntegrityBaseline
	 */
	public function baseline() {
		if ( null === $this->baseline ) {
			$this->baseline = new IntegrityBaseline( $this->clock );
		}
		return $this->baseline;
	}

	/**
	 * Run a baseline comparison now and store it in state.
	 *
	 * @return array<string,mixed>|null Null when no baseline.
	 */
	public function record_baseline_compare() {
		$result = $this->baseline()->compare();
		if ( null === $result ) {
			return null;
		}
		$state             = $this->get_state();
		$state['baseline'] = $result;
		$this->save_state( $state );
		return $result;
	}

	/**
	 * Include a baseline comparison in a finishing scan when
	 * a baseline exists. Baseline = change detection since
	 * the snapshot, never proof of cleanliness.
	 *
	 * @param array<string,mixed> $state Scan state (by reference).
	 * @return void
	 */
	private function attach_baseline_compare( array &$state ) {
		try {
			$result = $this->baseline()->compare();
		} catch ( Throwable $e ) {
			$result = null;
		}
		if ( null !== $result ) {
			$state['baseline'] = $result;
		}
	}

	/**
	 * Safe-restoration guidance for integrity findings.
	 *
	 * @return string
	 */
	public static function restoration_guidance() {
		return __( 'Restore only from quarantine (a file you quarantined earlier, hash-verified on restore) or by manually replacing the file from an official WordPress.org release or a known-good backup, then re-run the scan. This plugin never downloads replacement files from the internet and never auto-restores: an automated repair channel would itself be an attack surface, and overwriting files destroys evidence of how the site was compromised.', 'ab-security-shield' );
	}

	/**
	 * Restore a quarantined file (the only restore path this
	 * class offers). Delegates to Quarantine, which verifies
	 * hashes and refuses overwrites without explicit
	 * confirmation. Callers from the web must check
	 * capability + nonce first (Quarantine's admin_post
	 * handler does).
	 *
	 * @param string          $quarantine_id     Quarantine item ID.
	 * @param bool            $confirm_overwrite Explicit overwrite confirmation.
	 * @param Quarantine|null $quarantine        Optional instance for tests.
	 * @return array<string,mixed> Quarantine::restore() result.
	 */
	public function restore_from_quarantine( $quarantine_id, $confirm_overwrite = false, $quarantine = null ) {
		$quarantine = null !== $quarantine ? $quarantine : new Quarantine( $this->clock, $this->base_path );
		return $quarantine->restore( $quarantine_id, $confirm_overwrite );
	}

	/**
	 * Register cron hooks and keep the schedule in sync.
	 *
	 * @return void
	 */
	public function register() {
		add_action( self::CRON_HOOK, array( $this, 'run_scheduled_scan' ) );
		add_action( self::CONTINUE_HOOK, array( $this, 'run_scheduled_scan' ) );
		add_action( self::FORCE_HOOK, array( $this, 'run_forced_scan' ) );
		$this->sync_schedule();
	}

	/**
	 * Whether scheduled scans are switched on.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return (bool) Settings::get( 'file_integrity_enabled', true );
	}

	/**
	 * Cron entry point.
	 *
	 * @return void
	 */
	public function run_scheduled_scan() {
		if ( $this->is_enabled() ) {
			$this->scan();
		}
	}

	/**
	 * Forced-scan entry point (central hub trigger). An
	 * explicit trigger runs even when scheduled integrity
	 * scans are switched off; scan locking still applies.
	 *
	 * @return void
	 */
	public function run_forced_scan() {
		$this->scan();
	}

	/**
	 * Run or continue a scan within a time/file budget.
	 *
	 * @param int|null $max_files Optional file cap for this run (tests).
	 * @return array<string,mixed> Scan state after this run.
	 */
	public function scan( $max_files = null ) {
		$state   = $this->get_state();
		$version = $this->wordpress_version();
		$locale  = get_locale();

		// Resume only a running scan for the same version/locale.
		$resuming = 'running' === $state['status']
			&& $state['version'] === $version
			&& $state['locale'] === $locale;

		$checksums = $this->fetch_checksums( $version, $locale );

		if ( false === $checksums ) {
			$state['status']       = 'error';
			$state['last_attempt'] = $this->now();
			$state['error']        = __( 'Could not download official checksums from WordPress.org. Nothing was verified in this run; the previous result below still stands.', 'ab-security-shield' );
			$this->attach_baseline_compare( $state );
			$this->save_state( $state );
			$this->log_event(
				'file_integrity_error',
				__( 'File integrity scan could not download official checksums. Nothing was verified.', 'ab-security-shield' )
			);
			return $state;
		}

		$checksums = self::filter_checksums( $checksums );
		$paths     = array_keys( $checksums );
		sort( $paths );

		if ( ! $resuming ) {
			$state = array(
				'status'       => 'running',
				'version'      => $version,
				'locale'       => $locale,
				'started_at'   => $this->now(),
				'finished_at'  => 0,
				'last_attempt' => $this->now(),
				'offset'       => 0,
				'total'        => count( $paths ),
				'checked'      => 0,
				'counts'       => array(
					'modified'     => 0,
					'missing'      => 0,
					'unexpected'   => 0,
					'unverifiable' => 0,
				),
				'findings'     => array(
					'modified'     => array(),
					'missing'      => array(),
					'unexpected'   => array(),
					'unverifiable' => array(),
				),
				'error'        => '',
				'baseline'     => isset( $state['baseline'] ) ? $state['baseline'] : null,
			);
		}

		$deadline  = $this->now() + self::TIME_BUDGET;
		$processed = 0;
		$total     = count( $paths );

		while ( $state['offset'] < $total ) {
			if ( null !== $max_files && $processed >= $max_files ) {
				break;
			}
			if ( null === $max_files && $processed > 0 && 0 === $processed % 50 && $this->now() >= $deadline ) {
				break;
			}

			$path   = $paths[ $state['offset'] ];
			$result = $this->evaluate_path( $path, $checksums[ $path ] );

			if ( 'ok' !== $result ) {
				++$state['counts'][ $result ];
				if ( count( $state['findings'][ $result ] ) < self::MAX_FINDINGS_STORED ) {
					$state['findings'][ $result ][] = $path;
				}
			}

			++$state['offset'];
			++$state['checked'];
			++$processed;
		}

		if ( $state['offset'] < $total ) {
			$state['status'] = 'running';
			$this->save_state( $state );
			$this->schedule_continuation();
			return $state;
		}

		// Final step: unexpected PHP files in core locations.
		$unexpected                      = self::find_unexpected(
			$paths,
			$this->list_core_php_files()
		);
		$state['counts']['unexpected']   = count( $unexpected );
		$state['findings']['unexpected'] = array_slice( $unexpected, 0, self::MAX_FINDINGS_STORED );
		$state['status']                 = 'complete';
		$state['finished_at']            = $this->now();
		$state['error']                  = '';
		$this->attach_baseline_compare( $state );
		$this->save_state( $state );

		$issues = $state['counts']['modified'] + $state['counts']['missing'] + $state['counts']['unexpected'];

		if ( $issues > 0 ) {
			$this->log_event(
				'file_integrity_issues',
				sprintf(
					/* translators: 1: modified count, 2: missing count, 3: unexpected count. */
					__( 'File integrity scan found %1$d modified, %2$d missing and %3$d unexpected core files. Review them under Security Shield > File Integrity.', 'ab-security-shield' ),
					$state['counts']['modified'],
					$state['counts']['missing'],
					$state['counts']['unexpected']
				)
			);
		} else {
			$this->log_event(
				'file_integrity_completed',
				sprintf(
					/* translators: %d: number of core files checked. */
					__( 'File integrity scan completed: %d core files checked, no modified, missing or unexpected files found.', 'ab-security-shield' ),
					$state['checked']
				)
			);
		}

		return $state;
	}

	/**
	 * Current scan state with defaults filled in.
	 *
	 * @return array<string,mixed>
	 */
	public function get_state() {
		$defaults = array(
			'status'       => 'never',
			'version'      => '',
			'locale'       => '',
			'started_at'   => 0,
			'finished_at'  => 0,
			'last_attempt' => 0,
			'offset'       => 0,
			'total'        => 0,
			'checked'      => 0,
			'counts'       => array(
				'modified'     => 0,
				'missing'      => 0,
				'unexpected'   => 0,
				'unverifiable' => 0,
			),
			'findings'     => array(
				'modified'     => array(),
				'missing'      => array(),
				'unexpected'   => array(),
				'unverifiable' => array(),
			),
			'error'        => '',
			'baseline'     => null,
		);

		$stored = get_option( self::STATE_OPTION, array() );

		return is_array( $stored ) ? array_merge( $defaults, $stored ) : $defaults;
	}

	/**
	 * Fetch official checksums, cached for 12 hours.
	 *
	 * Endpoint and response shape verified against the official
	 * get_core_checksums() reference: JSON with a "checksums" map
	 * of relative path => MD5, false on any failure.
	 *
	 * @param string $version WordPress version.
	 * @param string $locale  Site locale.
	 * @return array<string,mixed>|false
	 */
	public function fetch_checksums( $version, $locale ) {
		if ( null !== $this->checksum_fetcher ) {
			$result = call_user_func( $this->checksum_fetcher, $version, $locale );
			return is_array( $result ) && ! empty( $result ) ? $result : false;
		}

		$cache_key = 'abss_core_checksums_' . md5( $version . '|' . $locale );
		$cached    = get_transient( $cache_key );

		if ( is_array( $cached ) && ! empty( $cached ) ) {
			return $cached;
		}

		$url = add_query_arg(
			array(
				'version' => $version,
				'locale'  => $locale,
			),
			'https://api.wordpress.org/core/checksums/1.0/'
		);

		$response = wp_remote_get(
			$url,
			array(
				'timeout'    => 15,
				'user-agent' => 'AB Security Shield/' . ABSS_VERSION,
			)
		);

		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return false;
		}

		$body = json_decode( trim( (string) wp_remote_retrieve_body( $response ) ), true );

		if ( ! is_array( $body ) || ! isset( $body['checksums'] ) || ! is_array( $body['checksums'] ) || empty( $body['checksums'] ) ) {
			return false;
		}

		set_transient( $cache_key, $body['checksums'], self::CACHE_TTL );

		return $body['checksums'];
	}

	/**
	 * Keep only core paths this scan is responsible for.
	 * wp-content is excluded: plugins, themes and uploads
	 * legitimately differ from the release package.
	 *
	 * @param array<string,mixed> $checksums Raw checksum map.
	 * @return array<string,mixed>
	 */
	public static function filter_checksums( array $checksums ) {
		$filtered = array();

		foreach ( $checksums as $path => $hash ) {
			$path = ltrim( (string) $path, '/' );

			if ( '' === $path || 0 === strpos( $path, 'wp-content/' ) || false !== strpos( $path, '..' ) ) {
				continue;
			}

			$filtered[ $path ] = $hash;
		}

		return $filtered;
	}

	/**
	 * Evaluate one file against its expected checksum.
	 *
	 * @param mixed       $expected Expected MD5 from WordPress.org.
	 * @param string|null $actual   Actual MD5, or null when unreadable.
	 * @param bool        $exists   Whether the file exists.
	 * @return string ok|modified|missing|unverifiable
	 */
	public static function evaluate( $expected, $actual, $exists ) {
		if ( ! is_string( $expected ) || 1 !== preg_match( '/^[a-f0-9]{32}$/i', $expected ) ) {
			return 'unverifiable';
		}

		if ( ! $exists ) {
			return 'missing';
		}

		if ( null === $actual || '' === $actual ) {
			return 'unverifiable';
		}

		return hash_equals( strtolower( $expected ), strtolower( $actual ) ) ? 'ok' : 'modified';
	}

	/**
	 * PHP files present in core locations but absent from the
	 * official checksum list. wp-config.php is always excluded:
	 * it is site-specific and never part of the release.
	 *
	 * @param string[] $checksum_paths Official core paths.
	 * @param string[] $actual_paths   PHP files found on disk.
	 * @return string[] Unexpected relative paths, sorted.
	 */
	public static function find_unexpected( array $checksum_paths, array $actual_paths ) {
		$known      = array_flip( $checksum_paths );
		$unexpected = array();

		foreach ( $actual_paths as $path ) {
			$path = ltrim( (string) $path, '/' );

			if ( 'wp-config.php' === $path || 0 === strpos( $path, 'wp-content/' ) ) {
				continue;
			}

			if ( ! isset( $known[ $path ] ) ) {
				$unexpected[] = $path;
			}
		}

		sort( $unexpected );

		return array_values( array_unique( $unexpected ) );
	}

	/**
	 * Evaluate one path on disk.
	 *
	 * @param string $path     Relative core path.
	 * @param mixed  $expected Expected MD5.
	 * @return string ok|modified|missing|unverifiable
	 */
	private function evaluate_path( $path, $expected ) {
		$full = $this->base_path . $path;

		if ( ! file_exists( $full ) ) {
			return self::evaluate( $expected, null, false );
		}

		if ( ! is_file( $full ) || ! is_readable( $full ) ) {
			return 'unverifiable';
		}

		try {
			$actual = md5_file( $full );
		} catch ( Throwable $e ) {
			$actual = false;
		}

		return self::evaluate( $expected, false !== $actual ? $actual : null, true );
	}

	/**
	 * List PHP files in core locations: install root, wp-admin
	 * and wp-includes (recursive, symlinked directories skipped).
	 *
	 * @return string[] Relative paths.
	 */
	private function list_core_php_files() {
		$found = array();

		$root_php = glob( $this->base_path . '*.php' );

		foreach ( false !== $root_php ? $root_php : array() as $file ) {
			$found[] = basename( $file );
		}

		foreach ( array( 'wp-admin', 'wp-includes' ) as $directory ) {
			$this->collect_php_files( $this->base_path . $directory, $directory, $found );
		}

		sort( $found );

		return $found;
	}

	/**
	 * Recursively collect PHP files under a directory.
	 *
	 * @param string   $absolute Absolute directory path.
	 * @param string   $relative Relative directory path.
	 * @param string[] $found    Collected relative paths (by reference).
	 * @return void
	 */
	private function collect_php_files( $absolute, $relative, array &$found ) {
		if ( ! is_dir( $absolute ) || is_link( $absolute ) ) {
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
				$this->collect_php_files( $full, $rel, $found );
			} elseif ( is_file( $full ) && '.php' === strtolower( substr( $entry, -4 ) ) ) {
				$found[] = $rel;
			}
		}
	}

	/**
	 * Keep the recurring schedule in sync with settings.
	 *
	 * @return void
	 */
	private function sync_schedule() {
		$schedule = (string) Settings::get( 'file_integrity_schedule', 'daily' );

		if ( ! in_array( $schedule, array( 'twicedaily', 'daily', 'weekly' ), true ) ) {
			$schedule = 'daily';
		}

		if ( ! $this->is_enabled() ) {
			if ( wp_next_scheduled( self::CRON_HOOK ) ) {
				wp_clear_scheduled_hook( self::CRON_HOOK );
			}
			return;
		}

		$existing = wp_get_schedule( self::CRON_HOOK );

		// Also collapse duplicate recurring events left by
		// the pre-2.3.7 central-trigger bug. Exactly one
		// recurring event may exist.
		if ( $existing !== $schedule || $this->scheduled_event_count( self::CRON_HOOK ) > 1 ) {
			if ( false !== $existing || wp_next_scheduled( self::CRON_HOOK ) ) {
				wp_clear_scheduled_hook( self::CRON_HOOK );
			}
			wp_schedule_event( $this->now() + HOUR_IN_SECONDS, $schedule, self::CRON_HOOK );
		}
	}

	/**
	 * Number of scheduled events for a hook.
	 *
	 * @param string $hook Cron hook.
	 * @return int
	 */
	private function scheduled_event_count( $hook ) {
		if ( ! function_exists( '_get_cron_array' ) ) {
			return wp_next_scheduled( $hook ) ? 1 : 0;
		}
		$count = 0;
		foreach ( (array) _get_cron_array() as $events ) {
			if ( is_array( $events ) && isset( $events[ $hook ] ) && is_array( $events[ $hook ] ) ) {
				$count += count( $events[ $hook ] );
			}
		}
		return $count;
	}

	/**
	 * Schedule a continuation run for a batched scan.
	 *
	 * @return void
	 */
	private function schedule_continuation() {
		if ( ! wp_next_scheduled( self::CONTINUE_HOOK ) ) {
			wp_schedule_single_event( $this->now() + 60, self::CONTINUE_HOOK );
		}
	}

	/**
	 * Persist scan state.
	 *
	 * @param array<string,mixed> $state Scan state.
	 * @return void
	 */
	private function save_state( array $state ) {
		update_option( self::STATE_OPTION, $state, false );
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
	 * Installed WordPress version.
	 *
	 * @return string
	 */
	private function wordpress_version() {
		global $wp_version;

		return isset( $wp_version ) ? (string) $wp_version : '';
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
