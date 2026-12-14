<?php
/**
 * Opt-in automatic updates for components with known
 * vulnerabilities (2.3.3). Off by default.
 *
 * When enabled, a daily cron (plus an evaluation after
 * each vulnerability check) updates vulnerable plugins
 * through the WordPress upgrader — only when every gate
 * passes: WordPress.org HTTPS package that fixes every
 * known vulnerability, not excluded, not this plugin,
 * themes only on opt-in, minor/patch unless major is
 * allowed, delay window passed, maintenance hour
 * matched, file modifications allowed, direct
 * filesystem (FTP credentials never requested), no
 * maintenance mode or other updater lock. At most three
 * per run, one attempt per component+version per day,
 * verified afterwards, logged and emailed.
 *
 * Honest limit: WordPress has no automatic rollback
 * for plugin/theme updates and neither does this
 * module. The pre-update version is recorded for
 * manual rollback guidance; keep current backups.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use Throwable;

defined( 'ABSPATH' ) || exit;

/**
 * Automatic updates for vulnerable plugins (and themes).
 */
class VulnerableAutoUpdate {

	/**
	 * Daily cron hook.
	 */
	const CRON_HOOK = 'abss_vulnerable_auto_update';

	/**
	 * Option storing first-seen times, attempts and results.
	 */
	const STATE_OPTION = 'abss_vuln_auto_update_state';

	/**
	 * Option used as a run lock (add_option is atomic).
	 */
	const LOCK_OPTION = 'abss_vuln_auto_update_lock';

	/**
	 * Maximum updates attempted per evaluation run.
	 */
	const MAX_PER_RUN = 3;

	/**
	 * Results history entries kept.
	 */
	const MAX_HISTORY = 50;

	/**
	 * A run lock older than this is treated as abandoned.
	 */
	const LOCK_STALE_SECONDS = 1800;

	/**
	 * Clock callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Test providers: vuln_state, plugins, themes,
	 * plugin_updates, theme_updates, upgrader, environment.
	 *
	 * @var array<string,callable>
	 */
	private $providers;

	/**
	 * Constructor.
	 *
	 * @param callable|null       $clock     Optional clock for tests.
	 * @param array<string,mixed> $providers Optional providers for tests.
	 */
	public function __construct( $clock = null, $providers = array() ) {
		$this->clock     = $clock;
		$this->providers = is_array( $providers ) ? $providers : array();
	}

	/**
	 * Register the cron hook and keep the schedule in sync.
	 *
	 * @return void
	 */
	public function register() {
		add_action( self::CRON_HOOK, array( $this, 'run_scheduled' ) );
		add_action( 'update_option_' . Settings::OPTION_NAME, array( $this, 'sync_schedule' ) );
		$this->sync_schedule();
	}

	/**
	 * Whether automatic updating is switched on.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return (bool) Settings::get( 'vuln_auto_update_enabled', false );
	}

	/**
	 * Cron entry point.
	 *
	 * @return void
	 */
	public function run_scheduled() {
		if ( $this->is_enabled() ) {
			$this->run( 'cron' );
		}
	}

	/**
	 * Schedule a near-term evaluation after a vulnerability
	 * check, when enabled. Called by VulnerabilityCheck.
	 *
	 * @return void
	 */
	public function maybe_schedule_after_check() {
		if ( ! $this->is_enabled() ) {
			return;
		}
		if ( function_exists( 'wp_next_scheduled' ) && ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_single_event( $this->now() + 120, self::CRON_HOOK );
		}
	}

	/**
	 * Keep the daily schedule in sync with settings. The
	 * daily run is scheduled for the maintenance hour when
	 * one is configured, so the window is actually hit.
	 *
	 * @return void
	 */
	public function sync_schedule() {
		static $syncing = false;
		if ( $syncing ) {
			return;
		}
		$syncing = true;
		try {
			if ( ! $this->is_enabled() ) {
				if ( function_exists( 'wp_next_scheduled' ) && wp_next_scheduled( self::CRON_HOOK ) ) {
					wp_clear_scheduled_hook( self::CRON_HOOK );
				}
				return;
			}

			// Inspect every event for the hook when possible: a
			// near-term single evaluation (after a vulnerability
			// check) can coexist with the daily event, and only
			// the daily event should move when the hour changes.
			$daily = $this->scheduled_daily_timestamps();
			if ( null !== $daily ) {
				foreach ( $daily as $timestamp ) {
					if ( $this->matches_schedule( $timestamp ) ) {
						return;
					}
				}
				foreach ( $daily as $timestamp ) {
					if ( function_exists( 'wp_unschedule_event' ) ) {
						wp_unschedule_event( $timestamp, self::CRON_HOOK );
					} else {
						wp_clear_scheduled_hook( self::CRON_HOOK );
						break;
					}
				}
				wp_schedule_event( $this->next_run_timestamp(), 'daily', self::CRON_HOOK );
				return;
			}

			$existing = function_exists( 'wp_next_scheduled' ) ? wp_next_scheduled( self::CRON_HOOK ) : false;
			if ( 'daily' === wp_get_schedule( self::CRON_HOOK )
				&& false !== $existing && $this->matches_schedule( (int) $existing ) ) {
				return;
			}

			if ( false !== wp_get_schedule( self::CRON_HOOK ) ) {
				wp_clear_scheduled_hook( self::CRON_HOOK );
			}
			wp_schedule_event( $this->next_run_timestamp(), 'daily', self::CRON_HOOK );
		} finally {
			$syncing = false;
		}
	}

	/**
	 * Timestamps of daily events for the cron hook, from the
	 * cron array. Null when the cron array is unavailable or
	 * contradicts wp_next_scheduled() (caller falls back).
	 *
	 * @return array<int,int>|null
	 */
	private function scheduled_daily_timestamps() {
		if ( ! function_exists( '_get_cron_array' ) ) {
			return null;
		}
		$cron = _get_cron_array();
		if ( ! is_array( $cron ) ) {
			return null;
		}
		$daily = array();
		$found = false;
		foreach ( $cron as $timestamp => $hooks ) {
			if ( ! is_array( $hooks ) || ! isset( $hooks[ self::CRON_HOOK ] )
				|| ! is_array( $hooks[ self::CRON_HOOK ] ) ) {
				continue;
			}
			foreach ( $hooks[ self::CRON_HOOK ] as $event ) {
				$found = true;
				if ( is_array( $event ) && isset( $event['schedule'] )
					&& 'daily' === $event['schedule'] ) {
					$daily[] = (int) $timestamp;
				}
			}
		}
		if ( ! $found && function_exists( 'wp_next_scheduled' )
			&& wp_next_scheduled( self::CRON_HOOK ) ) {
			return null;
		}

		return $daily;
	}

	/**
	 * Whether an existing daily event already lands in the
	 * configured maintenance hour (site time). With no
	 * maintenance hour configured, any daily event matches,
	 * preserving the original schedule. Without this check,
	 * enabling first and choosing an hour later left the
	 * event at the original hour, permanently outside the
	 * maintenance window.
	 *
	 * @param int $timestamp Next scheduled timestamp.
	 * @return bool
	 */
	private function matches_schedule( $timestamp ) {
		$hour = (int) Settings::get( 'vuln_auto_update_maintenance_hour', -1 );
		if ( $hour < 0 || $hour > 23 ) {
			return true;
		}
		$timezone = function_exists( 'wp_timezone' ) ? wp_timezone() : new \DateTimeZone( 'UTC' );
		$when     = ( new \DateTimeImmutable( '@' . (int) $timestamp ) )->setTimezone( $timezone );

		return $hour === (int) $when->format( 'G' );
	}

	/**
	 * Next daily run: the maintenance hour (site time) when
	 * configured, otherwise in one hour.
	 *
	 * @return int Unix timestamp.
	 */
	private function next_run_timestamp() {
		$hour = (int) Settings::get( 'vuln_auto_update_maintenance_hour', -1 );
		if ( $hour < 0 || $hour > 23 ) {
			return $this->now() + HOUR_IN_SECONDS;
		}

		$timezone = function_exists( 'wp_timezone' ) ? wp_timezone() : new \DateTimeZone( 'UTC' );
		$next     = new \DateTimeImmutable( '@' . $this->now() );
		$next     = $next->setTimezone( $timezone )->setTime( $hour, 5, 0 );
		if ( $next->getTimestamp() <= $this->now() ) {
			$next = $next->modify( '+1 day' );
		}

		return $next->getTimestamp();
	}

	/**
	 * Evaluate every vulnerable component against the
	 * safety gates. Pure decision logic plus first-seen
	 * tracking; performs no updates.
	 *
	 * @param bool $record_first_seen Persist first-seen times.
	 * @return array<int,array<string,mixed>> Candidates with
	 *         decision ('update'|'skip') and reason code.
	 */
	public function evaluate( $record_first_seen = false ) {
		$state      = $this->get_state();
		$settings   = Settings::all();
		$env        = $this->environment();
		$candidates = array();
		$dirty      = false;

		foreach ( $this->vulnerable_items() as $item ) {
			$candidate = $this->build_candidate( $item );

			// First-seen tracking drives the delay window.
			$key = $candidate['key'] . ':' . $candidate['installed_version'];
			if ( ! isset( $state['first_seen'][ $key ] ) ) {
				$state['first_seen'][ $key ] = $this->now();
				$dirty                       = true;
			}
			$candidate['first_seen'] = (int) $state['first_seen'][ $key ];

			$candidate    = $this->decide( $candidate, $settings, $env, $state );
			$candidates[] = $candidate;
		}

		// Prune first-seen entries for components/versions
		// that are no longer vulnerable, so the map cannot
		// grow without bound and a reappearing vulnerability
		// starts a fresh delay window.
		$live_keys = array();
		foreach ( $candidates as $candidate ) {
			$live_keys[ $candidate['key'] . ':' . $candidate['installed_version'] ] = true;
		}
		foreach ( array_keys( $state['first_seen'] ) as $seen_key ) {
			if ( ! isset( $live_keys[ $seen_key ] ) ) {
				unset( $state['first_seen'][ $seen_key ] );
				$dirty = true;
			}
		}

		if ( $record_first_seen && $dirty ) {
			$this->save_state( $state );
		}

		return $candidates;
	}

	/**
	 * Run an evaluation and perform allowed updates.
	 *
	 * @param string $trigger cron|manual (manual = admin
	 *                        "check now": maintenance hour
	 *                        is bypassed, every other gate
	 *                        still applies).
	 * @return array<string,mixed> Run summary.
	 */
	public function run( $trigger = 'cron' ) {
		$summary = array(
			'trigger' => $trigger,
			'ran_at'  => $this->now(),
			'updated' => array(),
			'failed'  => array(),
			'skipped' => array(),
			'blocked' => '',
		);

		if ( ! $this->is_enabled() && 'manual' !== $trigger ) {
			$summary['blocked'] = 'disabled';
			return $summary;
		}

		if ( ! $this->acquire_lock() ) {
			$summary['blocked'] = 'already_running';
			return $summary;
		}

		try {
			$this->refresh_update_transients();
			$candidates = $this->evaluate( true );

			// Maintenance-window candidates carry decision
			// 'skip' with reason 'maintenance_window'; an
			// admin pressing "check now" is present, so
			// those may proceed. Every other skip stands.
			$to_update = array();
			foreach ( $candidates as $candidate ) {
				if ( 'update' === $candidate['decision']
					|| ( 'manual' === $trigger && 'maintenance_window' === $candidate['reason'] ) ) {
					$to_update[] = $candidate;
				}
			}

			foreach ( $candidates as $candidate ) {
				if ( 'skip' === $candidate['decision']
					&& ! ( 'manual' === $trigger && 'maintenance_window' === $candidate['reason'] ) ) {
					$summary['skipped'][] = $candidate;
					$this->log_skip( $candidate );
				}
			}

			$to_update = array_slice( $to_update, 0, self::MAX_PER_RUN );

			if ( ! empty( $to_update ) ) {
				$this->notify_before( $to_update );
			}

			foreach ( $to_update as $candidate ) {
				$result = $this->perform_update( $candidate, 'auto' );
				if ( $result['ok'] ) {
					$summary['updated'][] = $result;
				} else {
					$summary['failed'][] = $result;
				}
			}

			if ( ! empty( $summary['updated'] ) || ! empty( $summary['failed'] ) ) {
				$this->notify_after( $summary );
			}

			$state                 = $this->get_state();
			$state['last_run']     = $this->now();
			$state['last_summary'] = array(
				'trigger' => $trigger,
				'updated' => count( $summary['updated'] ),
				'failed'  => count( $summary['failed'] ),
				'skipped' => count( $summary['skipped'] ),
			);
			$this->save_state( $state );
		} finally {
			$this->release_lock();
		}

		return $summary;
	}

	/**
	 * Manually update one vulnerable component now (admin
	 * action; capability/nonce checked by the handler).
	 * Bypasses the enable toggle, delay, exclude list,
	 * major-jump, themes and maintenance gates — the admin
	 * confirmed this specific update — but never the
	 * WordPress.org package, fix-version, self-update,
	 * file-modification or filesystem gates.
	 *
	 * @param string $type plugin|theme.
	 * @param string $slug Component slug.
	 * @return array<string,mixed> Result with ok/error.
	 */
	public function manual_update( $type, $slug ) {
		$this->refresh_update_transients();
		$settings = Settings::all();
		$env      = $this->environment();
		$state    = $this->get_state();

		foreach ( $this->vulnerable_items() as $item ) {
			if ( $item['type'] !== $type || $item['slug'] !== $slug ) {
				continue;
			}

			$candidate               = $this->build_candidate( $item );
			$candidate['first_seen'] = $this->now();
			$candidate               = $this->decide( $candidate, $settings, $env, $state, true );

			if ( 'update' !== $candidate['decision'] ) {
				$this->log_skip( $candidate );
				return array(
					'ok'    => false,
					'error' => $candidate['reason'],
					'name'  => $candidate['name'],
				);
			}

			if ( ! $this->acquire_lock() ) {
				return array(
					'ok'    => false,
					'error' => 'already_running',
					'name'  => $candidate['name'],
				);
			}

			try {
				return $this->perform_update( $candidate, 'manual' );
			} finally {
				$this->release_lock();
			}
		}

		return array(
			'ok'    => false,
			'error' => 'not_vulnerable',
			'name'  => $slug,
		);
	}

	/**
	 * Pending vulnerable components with an update offered,
	 * for the admin page (decision + reason included).
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public function pending() {
		return $this->evaluate( false );
	}

	/**
	 * Recent auto/manual update results, newest first.
	 *
	 * @param int $limit Maximum entries.
	 * @return array<int,array<string,mixed>>
	 */
	public function history( $limit = 20 ) {
		$state = $this->get_state();
		return array_slice( array_reverse( $state['history'] ), 0, max( 1, (int) $limit ) );
	}

	/**
	 * Counts for weekly report / hub status (counts only).
	 *
	 * @return array<string,int>
	 */
	public function summary_counts() {
		$state  = $this->get_state();
		$counts = array(
			'pending'    => 0,
			'updated_7d' => 0,
			'failed_7d'  => 0,
			'skipped_7d' => 0,
		);

		foreach ( $this->evaluate( false ) as $candidate ) {
			if ( '' !== $candidate['new_version'] ) {
				++$counts['pending'];
			}
		}

		$since = $this->now() - ( 7 * DAY_IN_SECONDS );
		foreach ( $state['history'] as $entry ) {
			if ( ! is_array( $entry ) || (int) $entry['at'] < $since ) {
				continue;
			}
			if ( 'updated' === $entry['result'] ) {
				++$counts['updated_7d'];
			} elseif ( 'failed' === $entry['result'] ) {
				++$counts['failed_7d'];
			}
		}

		return $counts;
	}

	/**
	 * Stored state with defaults.
	 *
	 * @return array<string,mixed>
	 */
	public function get_state() {
		$defaults = array(
			'first_seen'   => array(),
			'attempts'     => array(),
			'history'      => array(),
			'last_run'     => 0,
			'last_summary' => array(),
		);
		$stored   = get_option( self::STATE_OPTION, array() );
		$state    = is_array( $stored ) ? array_merge( $defaults, $stored ) : $defaults;
		foreach ( array( 'first_seen', 'attempts', 'history', 'last_summary' ) as $key ) {
			if ( ! is_array( $state[ $key ] ) ) {
				$state[ $key ] = array();
			}
		}
		return $state;
	}

	/**
	 * Whether a version jump is a major jump. For 0.x
	 * versions the second component is the breaking one.
	 *
	 * @param string $from Installed version.
	 * @param string $to   Offered version.
	 * @return bool
	 */
	public static function is_major_jump( $from, $to ) {
		$from_parts = array_map( 'intval', explode( '.', (string) preg_replace( '/[^0-9.].*$/', '', (string) $from ) ) );
		$to_parts   = array_map( 'intval', explode( '.', (string) preg_replace( '/[^0-9.].*$/', '', (string) $to ) ) );
		$from_major = isset( $from_parts[0] ) ? $from_parts[0] : 0;
		$to_major   = isset( $to_parts[0] ) ? $to_parts[0] : 0;

		if ( $from_major !== $to_major ) {
			return true;
		}
		if ( 0 === $from_major ) {
			$from_minor = isset( $from_parts[1] ) ? $from_parts[1] : 0;
			$to_minor   = isset( $to_parts[1] ) ? $to_parts[1] : 0;
			return $from_minor !== $to_minor;
		}
		return false;
	}

	/**
	 * Human label for a skip/failure reason code.
	 *
	 * @param string $reason Reason code.
	 * @return string
	 */
	public static function reason_label( $reason ) {
		$labels = array(
			'disabled'              => __( 'Automatic updating is switched off', 'ab-security-shield' ),
			'self'                  => __( 'AB Security Shield never updates itself this way; use Dashboard > Updates', 'ab-security-shield' ),
			'themes_disabled'       => __( 'Theme auto-updates are not enabled', 'ab-security-shield' ),
			'excluded'              => __( 'On your exclude list', 'ab-security-shield' ),
			'not_installed'         => __( 'Component not found among installed plugins/themes', 'ab-security-shield' ),
			'ambiguous'             => __( 'More than one installed plugin matches this slug', 'ab-security-shield' ),
			'no_update'             => __( 'No update is offered yet', 'ab-security-shield' ),
			'no_fix'                => __( 'No fixed version exists yet', 'ab-security-shield' ),
			'update_does_not_fix'   => __( 'The offered update does not fix the known vulnerability yet', 'ab-security-shield' ),
			'non_wporg_package'     => __( 'Update package is not from WordPress.org (notify only)', 'ab-security-shield' ),
			'major_jump'            => __( 'Major version jump (notify only unless allowed)', 'ab-security-shield' ),
			'delay_window'          => __( 'Waiting for the configured delay window', 'ab-security-shield' ),
			'maintenance_window'    => __( 'Outside the configured maintenance hour', 'ab-security-shield' ),
			'file_mods_disabled'    => __( 'File modifications are disabled on this site (DISALLOW_FILE_MODS or filter)', 'ab-security-shield' ),
			'credentials_required'  => __( 'Filesystem is not direct; FTP credentials would be needed (never requested)', 'ab-security-shield' ),
			'maintenance_mode'      => __( 'Site is in maintenance mode', 'ab-security-shield' ),
			'update_in_progress'    => __( 'Another update is already in progress', 'ab-security-shield' ),
			'recent_attempt'        => __( 'Already attempted today; will retry tomorrow', 'ab-security-shield' ),
			'already_running'       => __( 'An auto-update run is already in progress', 'ab-security-shield' ),
			'not_vulnerable'        => __( 'No longer reported vulnerable (re-run the check)', 'ab-security-shield' ),
			'upgrader_failed'       => __( 'The WordPress upgrader reported a failure', 'ab-security-shield' ),
			'version_unchanged'     => __( 'Update ran but the installed version did not change', 'ab-security-shield' ),
			'plugin_inactive_after' => __( 'Update ran but the plugin is no longer active', 'ab-security-shield' ),
			'backup_failed'         => __( 'The pre-update backup failed, so the update was skipped rather than running without a way back (see Security Shield > Backup)', 'ab-security-shield' ),
		);
		return isset( $labels[ $reason ] ) ? $labels[ $reason ] : $reason;
	}

	/**
	 * Vulnerable items from the last vulnerability check.
	 * Expired details arrive as unknown (never vulnerable),
	 * so stale data can never trigger an update.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	private function vulnerable_items() {
		if ( isset( $this->providers['vuln_state'] ) ) {
			$state = (array) call_user_func( $this->providers['vuln_state'] );
		} else {
			$state = ( new VulnerabilityCheck( $this->clock ) )->get_state();
		}

		$items = array();
		foreach ( isset( $state['items'] ) && is_array( $state['items'] ) ? $state['items'] : array() as $item ) {
			if ( is_array( $item ) && 'vulnerable' === ( isset( $item['result'] ) ? $item['result'] : '' )
				&& in_array( isset( $item['type'] ) ? $item['type'] : '', array( 'plugin', 'theme' ), true ) ) {
				$items[] = $item;
			}
		}
		return $items;
	}

	/**
	 * Build a candidate record for one vulnerable item:
	 * installed identity, offered update, fix version.
	 *
	 * @param array<string,mixed> $item Vulnerability item.
	 * @return array<string,mixed>
	 */
	private function build_candidate( array $item ) {
		$type = (string) $item['type'];
		$slug = (string) $item['slug'];

		$fixed_in   = '';
		$has_no_fix = false;
		foreach ( isset( $item['vulns'] ) && is_array( $item['vulns'] ) ? $item['vulns'] : array() as $vuln ) {
			$fixed = isset( $vuln['fixed_in'] ) ? trim( (string) $vuln['fixed_in'] ) : '';
			if ( '' === $fixed ) {
				$has_no_fix = true;
			} elseif ( '' === $fixed_in || version_compare( $fixed, $fixed_in, '>' ) ) {
				$fixed_in = $fixed;
			}
		}

		$candidate = array(
			'key'               => $type . ':' . $slug,
			'type'              => $type,
			'slug'              => $slug,
			'name'              => isset( $item['name'] ) ? (string) $item['name'] : $slug,
			'basename'          => '',
			'installed_version' => isset( $item['version'] ) ? (string) $item['version'] : '',
			'active'            => ! empty( $item['active'] ),
			'fixed_in'          => $fixed_in,
			'has_no_fix'        => $has_no_fix,
			'new_version'       => '',
			'package'           => '',
			'first_seen'        => 0,
			'decision'          => 'skip',
			'reason'            => '',
		);

		if ( 'plugin' === $type ) {
			$matches = array();
			foreach ( $this->installed_plugins() as $basename => $data ) {
				$plugin_slug = dirname( $basename );
				if ( '.' === $plugin_slug ) {
					$plugin_slug = basename( $basename, '.php' );
				}
				if ( $plugin_slug === $slug ) {
					$matches[]                      = $basename;
					$candidate['installed_version'] = isset( $data['Version'] ) ? (string) $data['Version'] : $candidate['installed_version'];
					$candidate['active']            = ! empty( $data['__active'] );
					if ( isset( $data['Name'] ) && '' !== (string) $data['Name'] ) {
						$candidate['name'] = (string) $data['Name'];
					}
				}
			}
			if ( 1 === count( $matches ) ) {
				$candidate['basename'] = $matches[0];
			} elseif ( count( $matches ) > 1 ) {
				$candidate['reason'] = 'ambiguous';
			}

			$updates = $this->plugin_updates();
			if ( '' !== $candidate['basename'] && isset( $updates[ $candidate['basename'] ] ) ) {
				$update                   = $updates[ $candidate['basename'] ];
				$candidate['new_version'] = isset( $update['new_version'] ) ? (string) $update['new_version'] : '';
				$candidate['package']     = isset( $update['package'] ) ? (string) $update['package'] : '';
			}
		} else {
			$themes = $this->installed_themes();
			if ( isset( $themes[ $slug ] ) ) {
				$candidate['basename']          = $slug;
				$candidate['installed_version'] = (string) $themes[ $slug ]['version'];
				$candidate['active']            = ! empty( $themes[ $slug ]['active'] );
				$candidate['name']              = (string) $themes[ $slug ]['name'];
			}
			$updates = $this->theme_updates();
			if ( isset( $updates[ $slug ] ) ) {
				$candidate['new_version'] = isset( $updates[ $slug ]['new_version'] ) ? (string) $updates[ $slug ]['new_version'] : '';
				$candidate['package']     = isset( $updates[ $slug ]['package'] ) ? (string) $updates[ $slug ]['package'] : '';
			}
		}

		return $candidate;
	}

	/**
	 * Apply the safety gates to a candidate.
	 *
	 * @param array<string,mixed> $candidate Candidate.
	 * @param array<string,mixed> $settings  Settings.
	 * @param array<string,mixed> $env       Environment.
	 * @param array<string,mixed> $state     Module state.
	 * @param bool                $manual    Manual confirmed update:
	 *                                       owner-preference gates
	 *                                       are bypassed.
	 * @return array<string,mixed>
	 */
	private function decide( array $candidate, array $settings, array $env, array $state, $manual = false ) {
		$skip = static function ( $reason ) use ( $candidate ) {
			$candidate['decision'] = 'skip';
			$candidate['reason']   = $reason;
			return $candidate;
		};

		if ( 'ambiguous' === $candidate['reason'] ) {
			return $skip( 'ambiguous' );
		}
		if ( '' === $candidate['basename'] ) {
			return $skip( 'not_installed' );
		}
		// Never update ourselves through this path.
		if ( 'plugin' === $candidate['type']
			&& ( 'ab-security-shield' === $candidate['slug']
				|| ( defined( 'ABSS_PLUGIN_BASENAME' ) && ABSS_PLUGIN_BASENAME === $candidate['basename'] ) ) ) {
			return $skip( 'self' );
		}
		if ( ! $manual ) {
			if ( empty( $settings['vuln_auto_update_enabled'] ) ) {
				return $skip( 'disabled' );
			}
			if ( 'theme' === $candidate['type'] && empty( $settings['vuln_auto_update_include_themes'] ) ) {
				return $skip( 'themes_disabled' );
			}
			$exclude = isset( $settings['vuln_auto_update_exclude'] ) && is_array( $settings['vuln_auto_update_exclude'] )
				? $settings['vuln_auto_update_exclude'] : array();
			if ( in_array( $candidate['slug'], $exclude, true ) ) {
				return $skip( 'excluded' );
			}
		}
		if ( '' === $candidate['new_version']
			|| ! version_compare( $candidate['new_version'], $candidate['installed_version'], '>' ) ) {
			return $skip( 'no_update' );
		}
		if ( $candidate['has_no_fix'] ) {
			return $skip( 'no_fix' );
		}
		if ( '' !== $candidate['fixed_in']
			&& version_compare( $candidate['new_version'], $candidate['fixed_in'], '<' ) ) {
			return $skip( 'update_does_not_fix' );
		}
		if ( ! $this->package_allowed( $candidate ) ) {
			return $skip( 'non_wporg_package' );
		}
		if ( ! $manual && empty( $settings['vuln_auto_update_allow_major'] )
			&& self::is_major_jump( $candidate['installed_version'], $candidate['new_version'] ) ) {
			return $skip( 'major_jump' );
		}
		if ( ! empty( $env['file_mods_disabled'] ) ) {
			return $skip( 'file_mods_disabled' );
		}
		if ( ! empty( $env['maintenance_mode'] ) ) {
			return $skip( 'maintenance_mode' );
		}
		if ( ! empty( $env['update_in_progress'] ) ) {
			return $skip( 'update_in_progress' );
		}
		if ( 'direct' !== ( isset( $env['fs_method'] ) ? $env['fs_method'] : '' ) ) {
			return $skip( 'credentials_required' );
		}
		if ( ! $manual ) {
			$delay_hours = isset( $settings['vuln_auto_update_delay_hours'] )
				? (int) $settings['vuln_auto_update_delay_hours'] : 0;
			if ( $delay_hours > 0 && $candidate['first_seen'] > 0
				&& ( $this->now() - $candidate['first_seen'] ) < $delay_hours * HOUR_IN_SECONDS ) {
				return $skip( 'delay_window' );
			}
			$hour = isset( $settings['vuln_auto_update_maintenance_hour'] )
				? (int) $settings['vuln_auto_update_maintenance_hour'] : -1;
			if ( $hour >= 0 && $hour <= 23 && (int) $env['site_hour'] !== $hour ) {
				return $skip( 'maintenance_window' );
			}
			// Once per component+target version per day.
			$attempt_key = $candidate['key'] . ':' . $candidate['new_version'];
			if ( isset( $state['attempts'][ $attempt_key ] )
				&& ( $this->now() - (int) $state['attempts'][ $attempt_key ] ) < DAY_IN_SECONDS ) {
				return $skip( 'recent_attempt' );
			}
		}

		$candidate['decision'] = 'update';
		$candidate['reason']   = '';
		return $candidate;
	}

	/**
	 * Whether the offered package may be installed:
	 * HTTPS from downloads.wordpress.org, unless the site
	 * owner overrides via filter (requires code access).
	 *
	 * @param array<string,mixed> $candidate Candidate.
	 * @return bool
	 */
	private function package_allowed( array $candidate ) {
		$package = (string) $candidate['package'];
		$allowed = false;
		if ( '' !== $package ) {
			$host    = function_exists( 'wp_parse_url' )
				? wp_parse_url( $package, PHP_URL_HOST ) : parse_url( $package, PHP_URL_HOST ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Fallback when wp_parse_url is unavailable (unit tests).
			$scheme  = function_exists( 'wp_parse_url' )
				? wp_parse_url( $package, PHP_URL_SCHEME ) : parse_url( $package, PHP_URL_SCHEME ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Fallback when wp_parse_url is unavailable (unit tests).
			$allowed = 'https' === $scheme && 'downloads.wordpress.org' === $host;
		}

		if ( function_exists( 'apply_filters' ) ) {
			$allowed = (bool) apply_filters(
				'abss_vulnerable_auto_update_allow_package',
				$allowed,
				$package,
				$candidate['slug'],
				$candidate['type']
			);
		}

		return $allowed;
	}

	/**
	 * Perform one update, verify the result, record it.
	 *
	 * @param array<string,mixed> $candidate Candidate.
	 * @param string              $mode      auto|manual.
	 * @return array<string,mixed> Result.
	 */
	private function perform_update( array $candidate, $mode ) {
		$state                             = $this->get_state();
		$attempt_key                       = $candidate['key'] . ':' . $candidate['new_version'];
		$state['attempts'][ $attempt_key ] = $this->now();
		// Bound the attempts map.
		if ( count( $state['attempts'] ) > 200 ) {
			asort( $state['attempts'] );
			$state['attempts'] = array_slice( $state['attempts'], -200, null, true );
		}
		$this->save_state( $state );

		$result = array(
			'ok'           => false,
			'mode'         => $mode,
			'type'         => $candidate['type'],
			'slug'         => $candidate['slug'],
			'name'         => $candidate['name'],
			'from_version' => $candidate['installed_version'],
			'to_version'   => $candidate['new_version'],
			'error'        => '',
			'at'           => $this->now(),
		);

		// Pre-update backup (database + this component's
		// files) when enabled: if it fails, the update is
		// skipped rather than running without a way back.
		$result['backup_id'] = '';
		if ( Settings::get( 'backup_before_auto_update', true ) ) {
			$backup = $this->pre_update_backup( $candidate );
			if ( empty( $backup['ok'] ) ) {
				$result['error'] = 'backup_failed';
				$this->record_result( $result );
				return $result;
			}
			$result['backup_id'] = isset( $backup['id'] ) ? (string) $backup['id'] : '';
		}

		try {
			$outcome = $this->do_upgrade( $candidate );
		} catch ( Throwable $e ) {
			$outcome = array(
				'ok'    => false,
				'error' => 'upgrader_failed',
			);
		}

		if ( ! empty( $outcome['ok'] ) ) {
			// Verify: version moved and (for plugins that
			// were active) still active.
			$after_version = isset( $outcome['version_after'] ) ? (string) $outcome['version_after'] : '';
			if ( '' === $after_version
				|| ! version_compare( $after_version, $candidate['installed_version'], '>' ) ) {
				$result['error'] = 'version_unchanged';
			} elseif ( 'plugin' === $candidate['type'] && $candidate['active']
				&& isset( $outcome['active_after'] ) && ! $outcome['active_after'] ) {
				$result['error']      = 'plugin_inactive_after';
				$result['to_version'] = $after_version;
			} else {
				$result['ok']         = true;
				$result['to_version'] = $after_version;
			}
		} else {
			$result['error'] = isset( $outcome['error'] ) && '' !== (string) $outcome['error']
				? (string) $outcome['error'] : 'upgrader_failed';
		}

		$this->record_result( $result );
		return $result;
	}

	/**
	 * Take the pre-update backup for one candidate
	 * (database + the component's files), or the injected
	 * test provider.
	 *
	 * @param array<string,mixed> $candidate Candidate.
	 * @return array<string,mixed> Backup result (ok/id/error).
	 */
	private function pre_update_backup( array $candidate ) {
		if ( isset( $this->providers['backup'] ) ) {
			return (array) call_user_func( $this->providers['backup'], $candidate );
		}
		$component_dir = '';
		if ( 'plugin' === $candidate['type'] ) {
			$dirname       = dirname( (string) $candidate['basename'] );
			$component_dir = '.' === $dirname ? '' : 'plugins/' . $dirname;
		} else {
			$component_dir = 'themes/' . $candidate['basename'];
		}
		try {
			return ( new BackupManager( $this->clock ) )->create_backup(
				array(
					'type'          => 'pre_update',
					'trigger'       => 'pre_update',
					'component_dir' => $component_dir,
					'label'         => sprintf(
						/* translators: 1: component name, 2: old version, 3: new version. */
						__( 'Before updating %1$s %2$s -> %3$s', 'ab-security-shield' ),
						$candidate['name'],
						$candidate['installed_version'],
						$candidate['new_version']
					),
				)
			);
		} catch ( Throwable $e ) {
			return array(
				'ok'    => false,
				'error' => 'backup_failed',
			);
		}
	}

	/**
	 * Run the WordPress upgrader for one candidate (or the
	 * injected test upgrader).
	 *
	 * @param array<string,mixed> $candidate Candidate.
	 * @return array<string,mixed> ok, error, version_after, active_after.
	 */
	private function do_upgrade( array $candidate ) {
		if ( isset( $this->providers['upgrader'] ) ) {
			return (array) call_user_func( $this->providers['upgrader'], $candidate );
		}

		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		require_once ABSPATH . 'wp-admin/includes/class-automatic-upgrader-skin.php';

		// AutoUpdateSkin captures the specific WP_Error
		// codes core's Automatic_Upgrader_Skin discards
		// (it keeps only message strings and has no
		// get_errors()), so failures can be reported
		// precisely instead of as a generic failure.
		require_once ABSS_PLUGIN_DIR . 'includes/class-auto-update-skin.php';
		$skin = new AutoUpdateSkin();

		if ( 'plugin' === $candidate['type'] ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
			require_once ABSPATH . 'wp-admin/includes/class-plugin-upgrader.php';
			// Record network activation before upgrading: the
			// upgrader deactivates the plugin, after which this
			// can no longer be detected, and reactivating a
			// network-activated plugin on one site only would
			// silently drop it from every other site.
			$network_wide = function_exists( 'is_plugin_active_for_network' )
				&& is_plugin_active_for_network( $candidate['basename'] );
			$upgrader     = new \Plugin_Upgrader( $skin );
			$outcome      = $upgrader->upgrade( $candidate['basename'] );
			if ( true !== $outcome ) {
				return array(
					'ok'    => false,
					'error' => $this->upgrader_error_code( $outcome, $skin ),
				);
			}
			wp_clean_plugins_cache( true );
			// Outside cron the core upgrader deactivates an
			// active plugin before upgrading and does not
			// reactivate it (the admin UI flow does that).
			// Restore the previous active state silently;
			// if activation fails, verification below
			// reports plugin_inactive_after honestly.
			if ( $candidate['active'] && ! is_plugin_active( $candidate['basename'] )
				&& function_exists( 'activate_plugin' ) ) {
				activate_plugin( $candidate['basename'], '', $network_wide, true );
			}
			$plugins = get_plugins();
			$version = isset( $plugins[ $candidate['basename'] ]['Version'] )
				? (string) $plugins[ $candidate['basename'] ]['Version'] : '';
			return array(
				'ok'            => true,
				'error'         => '',
				'version_after' => $version,
				'active_after'  => is_plugin_active( $candidate['basename'] ),
			);
		}

		require_once ABSPATH . 'wp-admin/includes/theme.php';
		require_once ABSPATH . 'wp-admin/includes/class-theme-upgrader.php';
		$upgrader = new \Theme_Upgrader( $skin );
		$outcome  = $upgrader->upgrade( $candidate['basename'] );
		if ( true !== $outcome ) {
			return array(
				'ok'    => false,
				'error' => $this->upgrader_error_code( $outcome, $skin ),
			);
		}
		wp_clean_themes_cache( true );
		$theme   = wp_get_theme( $candidate['basename'] );
		$version = $theme && $theme->exists() ? (string) $theme->get( 'Version' ) : '';
		return array(
			'ok'            => true,
			'error'         => '',
			'version_after' => $version,
			'active_after'  => get_stylesheet() === $candidate['basename'],
		);
	}

	/**
	 * Specific error code for a failed upgrade.
	 *
	 * The upgrade() call often returns plain false on download or
	 * filesystem errors, with the real WP_Error having
	 * passed through the skin; surface its code(s) so logs
	 * and the UI say what actually failed. The generic
	 * code remains only when nothing specific was recorded.
	 *
	 * @param mixed $outcome Upgrader return value.
	 * @param mixed $skin    Upgrader skin used.
	 * @return string Error code(s), comma-separated.
	 */
	private function upgrader_error_code( $outcome, $skin ) {
		if ( is_wp_error( $outcome ) && '' !== (string) $outcome->get_error_code() ) {
			return (string) $outcome->get_error_code();
		}

		if ( is_object( $skin ) && method_exists( $skin, 'get_errors' ) ) {
			$errors = $skin->get_errors();
			if ( is_wp_error( $errors ) ) {
				$codes = array();
				foreach ( $errors->get_error_codes() as $code ) {
					$code = (string) $code;
					if ( '' !== $code && ! in_array( $code, $codes, true ) ) {
						$codes[] = $code;
					}
				}
				if ( array() !== $codes ) {
					return implode( ', ', $codes );
				}
			}
		}

		return 'upgrader_failed';
	}

	/**
	 * Record a result in history + activity log.
	 *
	 * @param array<string,mixed> $result Result.
	 * @return void
	 */
	private function record_result( array $result ) {
		$state              = $this->get_state();
		$state['history'][] = array(
			'at'           => (int) $result['at'],
			'mode'         => (string) $result['mode'],
			'type'         => (string) $result['type'],
			'slug'         => (string) $result['slug'],
			'name'         => (string) $result['name'],
			'from_version' => (string) $result['from_version'],
			'to_version'   => (string) $result['to_version'],
			'result'       => $result['ok'] ? 'updated' : 'failed',
			'error'        => (string) $result['error'],
			'backup_id'    => isset( $result['backup_id'] ) ? (string) $result['backup_id'] : '',
		);
		if ( count( $state['history'] ) > self::MAX_HISTORY ) {
			$state['history'] = array_slice( $state['history'], -self::MAX_HISTORY );
		}
		$this->save_state( $state );

		$prefix = 'theme' === $result['type'] ? 'theme' : 'plugin';
		if ( $result['ok'] ) {
			$this->log_event(
				$prefix . '_auto_updated',
				sprintf(
					/* translators: 1: component name, 2: old version, 3: new version, 4: auto or manual. */
					__( 'Vulnerable component updated (%4$s): %1$s %2$s -> %3$s. The pre-update version was %2$s; WordPress has no automatic rollback, so restore from backup if this update causes problems.', 'ab-security-shield' ),
					$result['name'],
					$result['from_version'],
					$result['to_version'],
					$result['mode']
				)
			);
		} else {
			$this->log_event(
				$prefix . '_auto_update_failed',
				sprintf(
					/* translators: 1: component name, 2: old version, 3: target version, 4: reason. */
					__( 'Automatic update of vulnerable component failed: %1$s %2$s -> %3$s (%4$s). It will not be retried today; update manually from Dashboard > Updates.', 'ab-security-shield' ),
					$result['name'],
					$result['from_version'],
					$result['to_version'],
					self::reason_label( $result['error'] )
				)
			);
		}
	}

	/**
	 * Log a skipped candidate (throttled by the activity
	 * log's own sampling; reason included, no secrets).
	 *
	 * @param array<string,mixed> $candidate Candidate.
	 * @return void
	 */
	private function log_skip( array $candidate ) {
		// Routine skips that would flood the log daily are
		// shown on the Vulnerabilities page instead.
		if ( in_array( $candidate['reason'], array( 'disabled', 'delay_window', 'maintenance_window', 'recent_attempt', 'no_update' ), true ) ) {
			return;
		}
		$prefix = 'theme' === $candidate['type'] ? 'theme' : 'plugin';
		$this->log_event(
			$prefix . '_auto_update_skipped',
			sprintf(
				/* translators: 1: component name, 2: installed version, 3: offered version or none, 4: reason. */
				__( 'Vulnerable component not auto-updated: %1$s %2$s (offered: %3$s) — %4$s.', 'ab-security-shield' ),
				$candidate['name'],
				$candidate['installed_version'],
				'' !== $candidate['new_version'] ? $candidate['new_version'] : __( 'none', 'ab-security-shield' ),
				self::reason_label( $candidate['reason'] )
			)
		);
	}

	/**
	 * Email the owner before a run updates anything.
	 *
	 * @param array<int,array<string,mixed>> $to_update Candidates.
	 * @return void
	 */
	private function notify_before( array $to_update ) {
		if ( ! $this->notifications_on() ) {
			return;
		}
		$lines = array(
			sprintf(
				/* translators: 1: site name, 2: site URL. */
				__( 'AB Security Shield is about to update vulnerable components on %1$s (%2$s):', 'ab-security-shield' ),
				$this->site_name(),
				home_url( '/' )
			),
			'',
		);
		foreach ( $to_update as $candidate ) {
			$lines[] = sprintf(
				'- %s (%s) %s -> %s',
				$candidate['name'],
				$candidate['type'],
				$candidate['installed_version'],
				$candidate['new_version']
			);
		}
		$lines[] = '';
		$lines[] = __( 'WordPress has no automatic rollback for these updates. If an update causes problems, restore from your backup. A summary email follows when the run finishes.', 'ab-security-shield' );

		$this->send_mail(
			sprintf(
				/* translators: %s: site name. */
				__( '[%s] Updating vulnerable components', 'ab-security-shield' ),
				$this->site_name()
			),
			implode( "\n", $lines )
		);
	}

	/**
	 * Email the owner the run summary.
	 *
	 * @param array<string,mixed> $summary Run summary.
	 * @return void
	 */
	private function notify_after( array $summary ) {
		if ( ! $this->notifications_on() ) {
			return;
		}
		$lines = array(
			sprintf(
				/* translators: 1: site name, 2: site URL. */
				__( 'Vulnerable-component auto-update finished on %1$s (%2$s).', 'ab-security-shield' ),
				$this->site_name(),
				home_url( '/' )
			),
			'',
		);
		foreach ( $summary['updated'] as $result ) {
			$lines[] = sprintf(
				/* translators: 1: name, 2: old version, 3: new version. */
				__( 'Updated: %1$s %2$s -> %3$s', 'ab-security-shield' ),
				$result['name'],
				$result['from_version'],
				$result['to_version']
			);
		}
		foreach ( $summary['failed'] as $result ) {
			$lines[] = sprintf(
				/* translators: 1: name, 2: old version, 3: target version, 4: reason. */
				__( 'FAILED: %1$s %2$s -> %3$s (%4$s). Update manually from Dashboard > Updates.', 'ab-security-shield' ),
				$result['name'],
				$result['from_version'],
				$result['to_version'],
				self::reason_label( $result['error'] )
			);
		}
		if ( ! empty( $summary['skipped'] ) ) {
			$lines[] = '';
			$lines[] = sprintf(
				/* translators: %d: skipped count. */
				__( '%d vulnerable component(s) were skipped; reasons are listed under Security Shield > Vulnerabilities.', 'ab-security-shield' ),
				count( $summary['skipped'] )
			);
		}

		$this->send_mail(
			sprintf(
				/* translators: %s: site name. */
				__( '[%s] Vulnerable-component update summary', 'ab-security-shield' ),
				$this->site_name()
			),
			implode( "\n", $lines )
		);
	}

	/**
	 * Whether before/after emails are on (module toggle
	 * plus the global alerts master switch).
	 *
	 * @return bool
	 */
	private function notifications_on() {
		return (bool) Settings::get( 'vuln_auto_update_notify', true )
			&& (bool) Settings::get( 'alerts_enabled', true );
	}

	/**
	 * Send one email to the alerts recipient.
	 *
	 * @param string $subject Subject.
	 * @param string $body    Plain-text body.
	 * @return void
	 */
	private function send_mail( $subject, $body ) {
		$recipient = ( new EmailAlerts( $this->clock ) )->recipient();
		if ( '' === $recipient || ! function_exists( 'wp_mail' ) ) {
			return;
		}
		wp_mail( $recipient, $subject, $body );
	}

	/**
	 * Site name for emails.
	 *
	 * @return string
	 */
	private function site_name() {
		$name = function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'name' ) : '';
		return '' !== $name ? $name : __( 'your site', 'ab-security-shield' );
	}

	/**
	 * Refresh WordPress.org update transients (real WP
	 * only; a no-op with test providers).
	 *
	 * @return void
	 */
	private function refresh_update_transients() {
		if ( isset( $this->providers['plugin_updates'] ) || isset( $this->providers['theme_updates'] ) ) {
			return;
		}
		if ( ! function_exists( 'wp_update_plugins' ) && defined( 'ABSPATH' ) ) {
			require_once ABSPATH . 'wp-admin/includes/update.php';
		}
		if ( function_exists( 'wp_update_plugins' ) ) {
			wp_update_plugins();
		}
		if ( function_exists( 'wp_update_themes' ) ) {
			wp_update_themes();
		}
	}

	/**
	 * Installed plugins: basename => data (+ __active).
	 *
	 * @return array<string,array<string,mixed>>
	 */
	private function installed_plugins() {
		if ( isset( $this->providers['plugins'] ) ) {
			return (array) call_user_func( $this->providers['plugins'] );
		}
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$plugins = array();
		foreach ( get_plugins() as $basename => $data ) {
			$data['__active']     = is_plugin_active( $basename );
			$plugins[ $basename ] = $data;
		}
		return $plugins;
	}

	/**
	 * Installed themes: stylesheet => name/version/active.
	 *
	 * @return array<string,array<string,mixed>>
	 */
	private function installed_themes() {
		if ( isset( $this->providers['themes'] ) ) {
			return (array) call_user_func( $this->providers['themes'] );
		}
		$themes = array();
		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			$themes[ $stylesheet ] = array(
				'name'    => (string) $theme->get( 'Name' ),
				'version' => (string) $theme->get( 'Version' ),
				'active'  => get_stylesheet() === $stylesheet,
			);
		}
		return $themes;
	}

	/**
	 * Offered plugin updates: basename => new_version/package.
	 *
	 * @return array<string,array<string,string>>
	 */
	private function plugin_updates() {
		if ( isset( $this->providers['plugin_updates'] ) ) {
			return (array) call_user_func( $this->providers['plugin_updates'] );
		}
		return $this->transient_updates( 'update_plugins' );
	}

	/**
	 * Offered theme updates: stylesheet => new_version/package.
	 *
	 * @return array<string,array<string,string>>
	 */
	private function theme_updates() {
		if ( isset( $this->providers['theme_updates'] ) ) {
			return (array) call_user_func( $this->providers['theme_updates'] );
		}
		return $this->transient_updates( 'update_themes' );
	}

	/**
	 * Normalise an update transient response map.
	 *
	 * @param string $transient Transient name.
	 * @return array<string,array<string,string>>
	 */
	private function transient_updates( $transient ) {
		$updates = array();
		if ( ! function_exists( 'get_site_transient' ) ) {
			return $updates;
		}
		$current = get_site_transient( $transient );
		if ( ! is_object( $current ) || empty( $current->response ) || ! is_array( $current->response ) ) {
			return $updates;
		}
		foreach ( $current->response as $key => $response ) {
			$response        = is_object( $response ) ? get_object_vars( $response ) : (array) $response;
			$updates[ $key ] = array(
				'new_version' => isset( $response['new_version'] ) ? (string) $response['new_version'] : '',
				'package'     => isset( $response['package'] ) ? (string) $response['package'] : '',
			);
		}
		return $updates;
	}

	/**
	 * Environment gates: file mods, filesystem method,
	 * maintenance mode, other updater, site hour.
	 *
	 * @return array<string,mixed>
	 */
	private function environment() {
		if ( isset( $this->providers['environment'] ) ) {
			return array_merge(
				array(
					'file_mods_disabled' => false,
					'fs_method'          => 'direct',
					'maintenance_mode'   => false,
					'update_in_progress' => false,
					'site_hour'          => 0,
				),
				(array) call_user_func( $this->providers['environment'] )
			);
		}

		$file_mods_disabled = defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS;
		if ( ! $file_mods_disabled && function_exists( 'apply_filters' ) ) {
			// Same filter core uses: false means file
			// modifications are not allowed on this site.
			$file_mods_disabled = ! apply_filters( 'file_mod_allowed', true, 'abss_vulnerable_auto_update' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core filter, deliberately respected.
		}

		$fs_method = '';
		if ( function_exists( 'get_filesystem_method' ) ) {
			$fs_method = (string) get_filesystem_method();
		} elseif ( defined( 'ABSPATH' ) && file_exists( ABSPATH . 'wp-admin/includes/file.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
			if ( function_exists( 'get_filesystem_method' ) ) {
				$fs_method = (string) get_filesystem_method();
			}
		}

		$maintenance = defined( 'ABSPATH' ) && file_exists( ABSPATH . '.maintenance' );

		$update_in_progress = false;
		if ( function_exists( 'get_option' ) ) {
			$lock = get_option( 'auto_updater.lock' );
			// Core lock value is a timestamp; treat a fresh
			// one (under an hour) as another updater running.
			$update_in_progress = is_numeric( $lock ) && ( $this->now() - (int) $lock ) < HOUR_IN_SECONDS;
		}

		$timezone  = function_exists( 'wp_timezone' ) ? wp_timezone() : new \DateTimeZone( 'UTC' );
		$site_hour = (int) ( new \DateTimeImmutable( '@' . $this->now() ) )
			->setTimezone( $timezone )->format( 'G' );

		return array(
			'file_mods_disabled' => $file_mods_disabled,
			'fs_method'          => $fs_method,
			'maintenance_mode'   => $maintenance,
			'update_in_progress' => $update_in_progress,
			'site_hour'          => $site_hour,
		);
	}

	/**
	 * Acquire the run lock (atomic add_option; stale locks
	 * are stolen so a crashed run cannot wedge the module).
	 *
	 * @return bool
	 */
	private function acquire_lock() {
		if ( add_option( self::LOCK_OPTION, $this->now(), '', false ) ) {
			return true;
		}
		$existing = (int) get_option( self::LOCK_OPTION, 0 );
		if ( $existing > 0 && ( $this->now() - $existing ) > self::LOCK_STALE_SECONDS ) {
			delete_option( self::LOCK_OPTION );
			return (bool) add_option( self::LOCK_OPTION, $this->now(), '', false );
		}
		return false;
	}

	/**
	 * Release the run lock.
	 *
	 * @return void
	 */
	private function release_lock() {
		delete_option( self::LOCK_OPTION );
	}

	/**
	 * Persist state.
	 *
	 * @param array<string,mixed> $state State.
	 * @return void
	 */
	private function save_state( array $state ) {
		update_option( self::STATE_OPTION, $state, false );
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
