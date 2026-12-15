<?php
/**
 * Weekly email security report.
 *
 * Once a week (chosen day, 09:00 site time, via WP-Cron) the
 * alert recipient gets a plain-text summary built only from
 * data already stored on this site: activity-log counts, the
 * last file-integrity and vulnerability-check state, the last
 * database-check summary and administrator two-factor counts.
 * The report never triggers scans and makes no external calls.
 *
 * Honesty rules match the rest of the plugin: counts that are
 * unavailable (activity log switched off) are reported as
 * unavailable, never as zero; expired vulnerability details are
 * "re-check needed", never "safe"; and there is no invented
 * score or grade. Action items appear only when a real issue
 * exists in the stored state.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use DateTimeImmutable;
use DateTimeZone;
use Throwable;

defined( 'ABSPATH' ) || exit;

/**
 * Builds and sends the weekly security report.
 */
class WeeklyReport {

	/**
	 * WP-Cron hook for the weekly report.
	 */
	const CRON_HOOK = 'abss_weekly_report';

	/**
	 * Option storing the last successful send timestamp.
	 */
	const LAST_SENT_OPTION = 'abss_weekly_report_last_sent';

	/**
	 * Event types counted in the report, last 7 days.
	 *
	 * @var string[]
	 */
	const COUNTED_TYPES = array(
		'failed_login',
		'lockout_created',
		'ip_blocked',
		'plugin_installed',
		'plugin_updated',
		'theme_installed',
		'theme_updated',
		'core_updated',
		'user_created',
		'user_role_changed',
		'settings_changed',
	);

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
	 * Register the cron hook and keep the schedule in sync.
	 *
	 * @return void
	 */
	public function register() {
		add_action( self::CRON_HOOK, array( $this, 'run_scheduled_report' ) );
		$this->sync_schedule();
	}

	/**
	 * Whether the weekly report is switched on.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return (bool) Settings::get( 'weekly_report_enabled', true );
	}

	/**
	 * Chosen send day key (mon..sun).
	 *
	 * @return string
	 */
	public function report_day() {
		$day = (string) Settings::get( 'weekly_report_day', 'mon' );

		return isset( self::day_numbers()[ $day ] ) ? $day : 'mon';
	}

	/**
	 * Day keys mapped to ISO weekday numbers (1 = Monday).
	 *
	 * @return array<string,int>
	 */
	public static function day_numbers() {
		return array(
			'mon' => 1,
			'tue' => 2,
			'wed' => 3,
			'thu' => 4,
			'fri' => 5,
			'sat' => 6,
			'sun' => 7,
		);
	}

	/**
	 * Next scheduled send timestamp, or 0 when not scheduled.
	 *
	 * @return int
	 */
	public function next_scheduled() {
		$next = wp_next_scheduled( self::CRON_HOOK );

		return false === $next ? 0 : (int) $next;
	}

	/**
	 * Last successful send timestamp, or 0 when never sent.
	 *
	 * @return int
	 */
	public function last_sent() {
		return (int) get_option( self::LAST_SENT_OPTION, 0 );
	}

	/**
	 * Keep the weekly cron schedule in sync with settings.
	 *
	 * Uses the core 'weekly' recurrence (WordPress 5.4+; this
	 * plugin requires 6.5+), anchored to the next chosen day at
	 * 09:00 site time. An existing event is kept when it falls
	 * on the chosen day at 09:00 site time — including when it
	 * is already due or overdue. Clearing a due event here
	 * (sync runs on every request, before WP-Cron fires) would
	 * push the report a week out forever and it would never
	 * send; a due matching event must be left for WP-Cron.
	 * Changing the day reschedules and disabling clears it.
	 *
	 * @return void
	 */
	public function sync_schedule() {
		if ( ! $this->is_enabled() ) {
			if ( wp_next_scheduled( self::CRON_HOOK ) ) {
				wp_clear_scheduled_hook( self::CRON_HOOK );
			}
			return;
		}

		$existing = $this->next_scheduled();

		if ( $existing && $this->matches_schedule( $existing ) ) {
			return;
		}

		if ( $existing ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
		}

		wp_schedule_event( $this->next_run_timestamp(), 'weekly', self::CRON_HOOK );
	}

	/**
	 * Timestamp of the next chosen day at 09:00 site time.
	 *
	 * @return int
	 */
	public function next_run_timestamp() {
		$timezone = $this->site_timezone();
		$now      = ( new DateTimeImmutable( '@' . $this->now() ) )->setTimezone( $timezone );
		$target   = self::day_numbers()[ $this->report_day() ];
		$diff     = ( $target - (int) $now->format( 'N' ) + 7 ) % 7;

		$candidate = $now->modify( '+' . $diff . ' days' )->setTime( 9, 0 );

		if ( $candidate->getTimestamp() <= $this->now() ) {
			$candidate = $candidate->modify( '+7 days' );
		}

		return $candidate->getTimestamp();
	}

	/**
	 * Cron entry point. Never throws.
	 *
	 * @return bool Whether the report was sent.
	 */
	public function run_scheduled_report() {
		if ( ! $this->is_enabled() ) {
			return false;
		}

		$sent = $this->send_report();

		// WordPress normally moves the weekly recurrence a
		// week out when the event fires. If the next event is
		// still due (recurrence lost, or a one-off event),
		// schedule the next chosen day explicitly so the
		// report neither repeats on every request nor stops.
		$next = $this->next_scheduled();
		if ( ! $next || $next <= $this->now() ) {
			if ( $next ) {
				wp_clear_scheduled_hook( self::CRON_HOOK );
			}
			wp_schedule_event( $this->next_run_timestamp(), 'weekly', self::CRON_HOOK );
		}

		return $sent;
	}

	/**
	 * Build and send the report to the alert recipient.
	 *
	 * A manual send (dashboard button) works even when the
	 * weekly schedule is switched off. Failures are logged and
	 * never throw, so broken mail cannot break cron.
	 *
	 * @param bool $manual Whether this is a manual send-now.
	 * @return bool Whether wp_mail accepted the message.
	 */
	public function send_report( $manual = false ) {
		try {
			if ( ! $manual && ! $this->is_enabled() ) {
				return false;
			}

			$recipient = ( new EmailAlerts( $this->clock ) )->recipient();

			if ( '' === $recipient ) {
				$this->log_failure();
				return false;
			}

			$sent = false;
			try {
				$sent = (bool) wp_mail( $recipient, $this->subject(), $this->build_body() );
			} catch ( Throwable $e ) {
				$sent = false;
			}

			if ( $sent ) {
				update_option( self::LAST_SENT_OPTION, $this->now(), false );
				$this->log_event(
					'weekly_report_sent',
					__( 'Weekly security report emailed to the alert recipient.', 'ab-security-shield' )
				);
			} else {
				$this->log_failure();
			}

			return $sent;
		} catch ( Throwable $e ) {
			return false;
		}
	}

	/**
	 * Handle the Send report now button: capability, nonce,
	 * send, redirect back to the dashboard with a status flag.
	 *
	 * @return void
	 */
	public function handle_send_now() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_send_weekly_report' );

		$sent = $this->send_report( true );

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'               => 'ab-security-shield',
					'abss-weekly-report' => $sent ? 'sent' : 'failed',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Email subject.
	 *
	 * @return string
	 */
	public function subject() {
		return sprintf(
			/* translators: %s: site name. */
			__( '[%s] Weekly security report', 'ab-security-shield' ),
			$this->site_name()
		);
	}

	/**
	 * Plain-text report body, from stored state only.
	 *
	 * @return string
	 */
	public function build_body() {
		$actions = array();
		$lines   = array();

		$lines[] = sprintf(
			/* translators: 1: site name, 2: site URL. */
			__( 'Weekly security report for %1$s (%2$s).', 'ab-security-shield' ),
			$this->site_name(),
			home_url( '/' )
		);
		$lines[] = sprintf(
			/* translators: 1: period start date, 2: period end date, site timezone. */
			__( 'Period covered: %1$s to %2$s (site timezone).', 'ab-security-shield' ),
			wp_date( get_option( 'date_format', 'Y-m-d' ), $this->now() - ( 7 * DAY_IN_SECONDS ) ),
			wp_date( get_option( 'date_format', 'Y-m-d' ), $this->now() )
		);
		$lines[] = '';

		$lines = array_merge( $lines, $this->login_lines() );
		$lines = array_merge( $lines, $this->waf_lines() );
		$lines = array_merge( $lines, $this->integrity_lines( $actions ) );
		$lines = array_merge( $lines, $this->malware_lines( $actions ) );
		$lines = array_merge( $lines, $this->vulnerability_lines( $actions ) );
		$lines = array_merge( $lines, $this->database_lines( $actions ) );
		$lines = array_merge( $lines, $this->two_factor_lines( $actions ) );
		$lines = array_merge( $lines, $this->highlight_lines() );
		$lines = array_merge( $lines, $this->license_lines( $actions ) );

		$lines[] = __( 'Action items', 'ab-security-shield' );
		if ( empty( $actions ) ) {
			$lines[] = __( 'No action needed this week.', 'ab-security-shield' );
		} else {
			foreach ( $actions as $action ) {
				$lines[] = '- ' . $action;
			}
		}
		$lines[] = '';
		$lines[] = __( '— AB Security Shield. This report is built from data already stored on your site; it triggers no scans and contacts no external service. Turn it off under Security Shield > Settings > Email alerts.', 'ab-security-shield' );

		return implode( "\n", $lines );
	}

	/**
	 * Login protection section.
	 *
	 * @return string[]
	 */
	private function login_lines() {
		$lines  = array( __( 'Login protection (last 7 days)', 'ab-security-shield' ) );
		$counts = $this->event_counts();
		$locked = ( new LoginProtection( $this->clock ) )->count_current_lockouts();

		if ( null === $counts ) {
			$lines[] = __( 'Event counts unavailable: the activity log is switched off, so failed logins, lockouts and blocked attempts were not recorded.', 'ab-security-shield' );
		} else {
			$lines[] = sprintf(
				/* translators: 1: failed login count, 2: lockout count, 3: blocked attempt count. */
				__( 'Failed logins: %1$d (sampled: at most one log entry per IP per 5 minutes, so floods are undercounted). Lockouts created: %2$d. Login attempts blocked by IP/country rules: %3$d.', 'ab-security-shield' ),
				$counts['failed_login'],
				$counts['lockout_created'],
				$counts['ip_blocked']
			);
		}

		$lines[] = sprintf(
			/* translators: %d: currently locked IP + username pairs. */
			__( 'Currently locked out: %d IP + username pair(s).', 'ab-security-shield' ),
			$locked
		);
		$lines[] = '';

		return $lines;
	}

	/**
	 * WAF section, from the stored daily counters.
	 *
	 * @return string[]
	 */
	private function waf_lines() {
		$lines = array( __( 'Web application firewall (last 7 days)', 'ab-security-shield' ) );
		$waf   = new Waf( $this->clock );

		if ( Waf::is_bypassed() ) {
			$lines[] = __( 'WAF bypassed by the ABSS_DISABLE_WAF constant in wp-config.php.', 'ab-security-shield' );
		} elseif ( ! $waf->is_enabled() ) {
			$lines[] = __( 'WAF is switched off.', 'ab-security-shield' );
		} else {
			$counts  = $waf->counts_last_days( 7 );
			$lines[] = sprintf(
				/* translators: 1: mode (monitor/block), 2: monitored count, 3: blocked count. */
				__( 'Mode: %1$s. Requests matching attack patterns: %2$d monitored (allowed), %3$d blocked.', 'ab-security-shield' ),
				$waf->mode(),
				$counts['monitored'],
				$counts['blocked']
			);
		}

		$lines[] = '';

		return $lines;
	}

	/**
	 * File integrity section.
	 *
	 * @param string[] $actions Action items, appended by reference.
	 * @return string[]
	 */
	private function integrity_lines( array &$actions ) {
		$lines = array( __( 'File integrity', 'ab-security-shield' ) );
		$state = ( new FileIntegrity( $this->clock ) )->get_state();

		if ( 'complete' === $state['status'] ) {
			$issues = (int) $state['counts']['modified'] + (int) $state['counts']['missing'] + (int) $state['counts']['unexpected'];
			$when   = ! empty( $state['finished_at'] )
				? wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), (int) $state['finished_at'] )
				: __( 'unknown time', 'ab-security-shield' );

			if ( $issues > 0 ) {
				$lines[] = sprintf(
					/* translators: 1: last scan date/time, 2: issue count, 3: modified, 4: missing, 5: unexpected. */
					__( 'Last scan %1$s found %2$d issue(s): %3$d modified, %4$d missing, %5$d unexpected PHP file(s).', 'ab-security-shield' ),
					$when,
					$issues,
					(int) $state['counts']['modified'],
					(int) $state['counts']['missing'],
					(int) $state['counts']['unexpected']
				);
				$actions[] = sprintf(
					/* translators: %s: admin page URL. */
					__( 'Review the file integrity findings: %s', 'ab-security-shield' ),
					$this->admin_page_url( 'ab-security-shield-file-integrity' )
				);
			} else {
				$lines[] = sprintf(
					/* translators: 1: last scan date/time, 2: files checked. */
					__( 'Last scan %1$s: no issues in %2$d core files.', 'ab-security-shield' ),
					$when,
					(int) $state['checked']
				);
			}

			if ( ! empty( $state['counts']['unverifiable'] ) ) {
				$lines[] = sprintf(
					/* translators: %d: files that could not be verified. */
					__( '%d file(s) could not be verified in that scan.', 'ab-security-shield' ),
					(int) $state['counts']['unverifiable']
				);
			}

			if ( isset( $state['baseline'] ) && is_array( $state['baseline'] ) ) {
				$baseline_changed = (int) $state['baseline']['counts']['changed'] + (int) $state['baseline']['counts']['new'] + (int) $state['baseline']['counts']['missing'];
				if ( $baseline_changed > 0 ) {
					$lines[] = sprintf(
						/* translators: 1: changed count, 2: new count, 3: missing count. */
						__( 'Baseline comparison: %1$d changed, %2$d new and %3$d missing plugin/theme files since your baseline snapshot (updates also change files; a baseline is change detection, not proof of cleanliness).', 'ab-security-shield' ),
						(int) $state['baseline']['counts']['changed'],
						(int) $state['baseline']['counts']['new'],
						(int) $state['baseline']['counts']['missing']
					);
					$actions[] = sprintf(
						/* translators: %s: admin page URL. */
						__( 'Review plugin/theme files changed since your integrity baseline: %s', 'ab-security-shield' ),
						$this->admin_page_url( 'ab-security-shield-file-integrity' )
					);
				} else {
					$lines[] = __( 'Baseline comparison: no plugin/theme files changed since your baseline snapshot.', 'ab-security-shield' );
				}
			}
		} elseif ( 'error' === $state['status'] ) {
			$lines[]   = __( 'The last scan could not verify core files (official checksums could not be downloaded). That is not a clean result.', 'ab-security-shield' );
			$actions[] = sprintf(
				/* translators: %s: admin page URL. */
				__( 'Re-run the file integrity scan: %s', 'ab-security-shield' ),
				$this->admin_page_url( 'ab-security-shield-file-integrity' )
			);
		} elseif ( 'running' === $state['status'] ) {
			$lines[] = __( 'A scan is currently in progress.', 'ab-security-shield' );
		} else {
			$lines[] = __( 'No scan has run yet.', 'ab-security-shield' );
		}

		$lines[] = '';

		return $lines;
	}

	/**
	 * Malware scan section.
	 *
	 * @param string[] $actions Action items, appended by reference.
	 * @return string[]
	 */
	private function malware_lines( array &$actions ) {
		$lines = array( __( 'Malware scan', 'ab-security-shield' ) );
		$state = ( new MalwareScan( $this->clock ) )->get_state();

		if ( 'complete' === $state['status'] ) {
			$counts  = MalwareScan::effective_counts( (array) $state['counts'] );
			$when    = ! empty( $state['finished_at'] )
				? wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), (int) $state['finished_at'] )
				: __( 'unknown time', 'ab-security-shield' );
			$lines[] = sprintf(
				/* translators: 1: last scan date/time, 2: critical, 3: high, 4: medium, 5: could-not-verify components. */
				__( 'Last scan %1$s: %2$d critical, %3$d high, %4$d medium findings; %5$d components could not be checksum-verified. A clean scan is not a guarantee.', 'ab-security-shield' ),
				$when,
				(int) $counts['critical'],
				(int) $counts['high'],
				(int) $counts['medium'],
				(int) $counts['unverifiable']
			);
			if ( ! empty( $counts['partial_files'] ) ) {
				$lines[] = sprintf(
					/* translators: %d: partially scanned file count. */
					__( '%d file(s) were only partially scanned (over 1 MB or NUL bytes; first and last 256 KB checked).', 'ab-security-shield' ),
					(int) $counts['partial_files']
				);
			}
			if ( (int) $counts['critical'] + (int) $counts['high'] > 0 ) {
				$actions[] = sprintf(
					/* translators: %s: admin page URL. */
					__( 'Review the malware scan findings and restore affected files from an official source or backup: %s', 'ab-security-shield' ),
					$this->admin_page_url( 'ab-security-shield-malware-scan' )
				);
			}
		} elseif ( 'running' === $state['status'] ) {
			$lines[] = __( 'A scan is currently in progress.', 'ab-security-shield' );
		} else {
			$lines[] = __( 'No malware scan has run yet.', 'ab-security-shield' );
		}

		$lines[] = '';

		return $lines;
	}

	/**
	 * Vulnerability check section.
	 *
	 * @param string[] $actions Action items, appended by reference.
	 * @return string[]
	 */
	private function vulnerability_lines( array &$actions ) {
		$lines = array( __( 'Vulnerability check', 'ab-security-shield' ) );

		if ( ! Settings::get( 'vulnerability_check_enabled', false ) ) {
			$lines[] = __( 'Switched off, so plugins and themes are not being checked for known vulnerabilities.', 'ab-security-shield' );
			$lines[] = '';
			return $lines;
		}

		if ( '' === (string) Settings::get( 'vulnerability_api_key', '' ) ) {
			$lines[] = __( 'Enabled but no WPScan API token is saved, so no checks can run.', 'ab-security-shield' );
			$lines[] = '';
			return $lines;
		}

		// get_state() applies the 24-hour details expiry, so
		// stale verdicts arrive here as unknown, never clean.
		$state  = ( new VulnerabilityCheck( $this->clock ) )->get_state();
		$counts = $state['counts'];

		if ( 'never' === $state['status'] || empty( $state['last_run'] ) ) {
			$lines[] = __( 'No check has run yet.', 'ab-security-shield' );
			$lines[] = '';
			return $lines;
		}

		$expired = 0;
		foreach ( (array) $state['items'] as $item ) {
			if ( is_array( $item ) && 'unknown' === ( isset( $item['result'] ) ? $item['result'] : '' )
				&& isset( $item['error'] ) && false !== strpos( (string) $item['error'], 'expired' ) ) {
				++$expired;
			}
		}

		$lines[] = sprintf(
			/* translators: 1: last check date/time, 2: vulnerable count, 3: unknown count, 4: deferred count. */
			__( 'Last check %1$s: %2$d vulnerable, %3$d unknown, %4$d deferred (not yet checked). Unknown and deferred are not verified safe.', 'ab-security-shield' ),
			wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), (int) $state['last_run'] ),
			(int) $counts['vulnerable'],
			(int) $counts['unknown'],
			(int) $counts['deferred']
		);

		if ( $expired > 0 ) {
			$lines[] = sprintf(
				/* translators: %d: components whose stored details expired. */
				__( 'Stored details for %d component(s) expired after 24 hours and were deleted; they need a re-check before they can be called clean or vulnerable.', 'ab-security-shield' ),
				$expired
			);
		}

		if ( (int) $counts['vulnerable'] > 0 || $expired > 0 ) {
			$actions[] = sprintf(
				/* translators: %s: admin page URL. */
				__( 'Review vulnerabilities and update affected components: %s', 'ab-security-shield' ),
				$this->admin_page_url( 'ab-security-shield-vulnerabilities' )
			);
		}

		$lines   = array_merge( $lines, $this->auto_update_lines( $actions ) );
		$lines   = array_merge( $lines, $this->backup_lines( $actions ) );
		$lines[] = '';

		return $lines;
	}

	/**
	 * Vulnerable-component auto-update lines (counts only,
	 * from stored history; triggers no updates).
	 *
	 * @param string[] $actions Action items, appended by reference.
	 * @return string[]
	 */
	private function auto_update_lines( array &$actions ) {
		$auto   = new VulnerableAutoUpdate( $this->clock );
		$counts = $auto->summary_counts();

		if ( ! $auto->is_enabled() && 0 === $counts['updated_7d'] && 0 === $counts['failed_7d'] ) {
			return array(
				__( 'Auto-update of vulnerable plugins is switched off; vulnerable components need manual updates.', 'ab-security-shield' ),
			);
		}

		$lines = array(
			sprintf(
				/* translators: 1: on/off, 2: updated count, 3: failed count, 4: pending count. */
				__( 'Auto-update of vulnerable components: %1$s. Last 7 days: %2$d updated, %3$d failed. Currently pending with an update offered: %4$d.', 'ab-security-shield' ),
				$auto->is_enabled() ? __( 'on', 'ab-security-shield' ) : __( 'off', 'ab-security-shield' ),
				$counts['updated_7d'],
				$counts['failed_7d'],
				$counts['pending']
			),
		);

		if ( $counts['failed_7d'] > 0 ) {
			$actions[] = sprintf(
				/* translators: %s: admin page URL. */
				__( 'An automatic update of a vulnerable component failed; update it manually: %s', 'ab-security-shield' ),
				$this->admin_page_url( 'ab-security-shield-vulnerabilities' )
			);
		}

		return $lines;
	}

	/**
	 * Backup lines (counts/age only, from stored manifests;
	 * triggers no backup).
	 *
	 * @param string[] $actions Action items, appended by reference.
	 * @return string[]
	 */
	private function backup_lines( array &$actions ) {
		$counts   = ( new BackupManager( $this->clock ) )->summary_counts();
		$schedule = (string) Settings::get( 'backup_schedule', 'off' );

		if ( 0 === $counts['backups'] ) {
			$actions[] = sprintf(
				/* translators: %s: admin page URL. */
				__( 'No AB Security Shield backups exist yet; create one and download an off-site copy: %s', 'ab-security-shield' ),
				$this->admin_page_url( 'ab-security-shield-backup' )
			);
			return array(
				__( 'Backups: none stored. Scheduled backups are off unless enabled in Settings > Backup.', 'ab-security-shield' ),
			);
		}

		$age_days = max( 0, (int) floor( ( $this->now() - $counts['last_backup_at'] ) / DAY_IN_SECONDS ) );
		$lines    = array(
			sprintf(
				/* translators: 1: backup count, 2: age in days, 3: schedule. */
				__( 'Backups: %1$d stored, newest %2$d day(s) old. Scheduled backups: %3$s. Keep an off-site copy; on-server backups share the server\'s fate.', 'ab-security-shield' ),
				$counts['backups'],
				$age_days,
				$schedule
			),
		);
		if ( $age_days > 7 ) {
			$actions[] = sprintf(
				/* translators: %s: admin page URL. */
				__( 'The newest backup is over a week old; create a fresh one: %s', 'ab-security-shield' ),
				$this->admin_page_url( 'ab-security-shield-backup' )
			);
		}
		return $lines;
	}

	/**
	 * Database check section.
	 *
	 * @param string[] $actions Action items, appended by reference.
	 * @return string[]
	 */
	private function database_lines( array &$actions ) {
		$lines   = array( __( 'Database', 'ab-security-shield' ) );
		$summary = DatabaseCheck::last_summary();

		if ( null === $summary ) {
			$lines[] = __( 'No database check has run yet.', 'ab-security-shield' );
		} elseif ( $summary['warnings'] > 0 ) {
			$lines[] = sprintf(
				/* translators: 1: last check date/time, 2: warning count. */
				__( 'Last check %1$s found %2$d warning(s).', 'ab-security-shield' ),
				wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), $summary['checked_at'] ),
				$summary['warnings']
			);
			$actions[] = sprintf(
				/* translators: %s: admin page URL. */
				__( 'Review the database check warnings: %s', 'ab-security-shield' ),
				$this->admin_page_url( 'ab-security-shield-database' )
			);
		} else {
			$lines[] = sprintf(
				/* translators: %s: last check date/time. */
				__( 'Last check %s found no warnings.', 'ab-security-shield' ),
				wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), $summary['checked_at'] )
			);
		}

		$lines[] = '';

		return $lines;
	}

	/**
	 * Two-factor section: counts only, no usernames.
	 *
	 * @param string[] $actions Action items, appended by reference.
	 * @return string[]
	 */
	private function two_factor_lines( array &$actions ) {
		$lines  = array( __( 'Two-factor authentication', 'ab-security-shield' ) );
		$counts = $this->admin_two_factor_counts();

		if ( ! Settings::get( 'two_factor_enabled', false )
			&& ! Settings::get( 'passkeys_enabled', false ) ) {
			$lines[] = sprintf(
				/* translators: 1: enrolled administrators, 2: total administrators. */
				__( 'Switched off. %1$d of %2$d administrator(s) are enrolled.', 'ab-security-shield' ),
				$counts['enrolled'],
				$counts['total']
			);
		} else {
			$lines[] = sprintf(
				/* translators: 1: enrolled administrators, 2: total administrators. */
				__( '%1$d of %2$d administrator(s) have two-factor authentication enabled.', 'ab-security-shield' ),
				$counts['enrolled'],
				$counts['total']
			);

			if ( $counts['total'] > 0 && $counts['enrolled'] < $counts['total'] ) {
				$actions[] = __( 'Ask the remaining administrator(s) to enrol in two-factor authentication from their profile screen.', 'ab-security-shield' );
			}
		}

		$lines[] = '';

		return $lines;
	}

	/**
	 * Activity highlights section.
	 *
	 * @return string[]
	 */
	/**
	 * License section: only when a license expires within
	 * 14 days, is in grace, or has expired/been revoked.
	 * Free sites get no license nagging in the report.
	 *
	 * @param string[] $actions Action items (by reference).
	 * @return string[]
	 */
	private function license_lines( array &$actions ) {
		$status = ( new License( $this->clock ) )->status();
		$soon   = 'active' === $status['state'] && $status['expiry'] > 0 && $status['days_left'] <= 14;
		if ( ! $soon && ! in_array( $status['state'], array( 'grace', 'expired', 'revoked' ), true ) ) {
			return array();
		}
		if ( 'grace' === $status['state'] ) {
			$actions[] = sprintf(
				/* translators: 1: grace days left, 2: support email. */
				__( 'License expired and is in its grace period (%1$d days left). Renew via %2$s; security features and paired hub sites keep working either way.', 'ab-security-shield' ),
				$status['grace_days_left'],
				License::contact_email()
			);
		} elseif ( $soon ) {
			$actions[] = sprintf(
				/* translators: 1: days left, 2: support email. */
				__( 'License expires in %1$d days. Renew via %2$s to keep the higher hub-site limit.', 'ab-security-shield' ),
				$status['days_left'],
				License::contact_email()
			);
		} else {
			$actions[] = sprintf(
				/* translators: %s: support email. */
				__( 'License is no longer active; Free hub-site limits apply. Security features and paired hub sites keep working. To renew, contact %s.', 'ab-security-shield' ),
				License::contact_email()
			);
		}
		return array();
	}

	/**
	 * Activity highlights section.
	 *
	 * @return string[]
	 */
	private function highlight_lines() {
		$lines  = array( __( 'Activity highlights (last 7 days)', 'ab-security-shield' ) );
		$counts = $this->event_counts();

		if ( null === $counts ) {
			$lines[] = __( 'Unavailable: the activity log is switched off.', 'ab-security-shield' );
		} else {
			$updates = $counts['plugin_updated'] + $counts['theme_updated'] + $counts['core_updated']
				+ $counts['plugin_installed'] + $counts['theme_installed'];
			$lines[] = sprintf(
				/* translators: 1: update/install count, 2: users created, 3: role changes, 4: settings changes. */
				__( 'Plugin/theme/core installs and updates: %1$d. Users created: %2$d. Role changes: %3$d. Security Shield settings changes: %4$d.', 'ab-security-shield' ),
				$updates,
				$counts['user_created'],
				$counts['user_role_changed'],
				$counts['settings_changed']
			);
		}

		$lines[] = '';

		return $lines;
	}

	/**
	 * Activity-log counts for the last 7 days, or null when
	 * the log is switched off (unavailable, not zero).
	 *
	 * @return array<string,int>|null
	 */
	private function event_counts() {
		if ( ! Settings::get( 'activity_log_enabled', true ) ) {
			return null;
		}

		return ( new ActivityLog( $this->clock ) )->count_by_type_since(
			self::COUNTED_TYPES,
			$this->now() - ( 7 * DAY_IN_SECONDS )
		);
	}

	/**
	 * Administrator two-factor enrolment counts.
	 *
	 * @return array{enrolled:int,total:int}
	 */
	private function admin_two_factor_counts() {
		$admins = get_users(
			array(
				'role'   => 'administrator',
				'fields' => array( 'ID' ),
			)
		);

		$two_factor = new TwoFactor( $this->clock );
		// With both factors switched off, count stored TOTP
		// enrolments for the "switched off" line; with either
		// on, count usable factors (passkey counts too).
		$any_on   = $two_factor->any_factor_enabled();
		$enrolled = 0;
		$total    = 0;

		foreach ( (array) $admins as $admin ) {
			$id = is_object( $admin ) && isset( $admin->ID ) ? (int) $admin->ID : (int) $admin;
			if ( $id <= 0 ) {
				continue;
			}
			++$total;
			if ( $any_on ? $two_factor->has_second_factor( $id ) : $two_factor->user_enrolled( $id ) ) {
				++$enrolled;
			}
		}

		return array(
			'enrolled' => $enrolled,
			'total'    => $total,
		);
	}

	/**
	 * Whether a timestamp falls on the chosen day at 09:00
	 * site time (within the scheduled minute).
	 *
	 * @param int $timestamp Unix timestamp.
	 * @return bool
	 */
	private function matches_schedule( $timestamp ) {
		$when = ( new DateTimeImmutable( '@' . (int) $timestamp ) )->setTimezone( $this->site_timezone() );

		return (int) $when->format( 'N' ) === self::day_numbers()[ $this->report_day() ]
			&& '09:00' === $when->format( 'H:i' );
	}

	/**
	 * Site timezone.
	 *
	 * @return DateTimeZone
	 */
	private function site_timezone() {
		if ( function_exists( 'wp_timezone' ) ) {
			$timezone = wp_timezone();
			if ( $timezone instanceof DateTimeZone ) {
				return $timezone;
			}
		}

		return new DateTimeZone( 'UTC' );
	}

	/**
	 * Admin page URL by menu slug.
	 *
	 * @param string $page Menu slug.
	 * @return string
	 */
	private function admin_page_url( $page ) {
		return add_query_arg( array( 'page' => $page ), admin_url( 'admin.php' ) );
	}

	/**
	 * Record a send failure. The weekly_report_failed type is
	 * not alertable, so this cannot trigger an alert email.
	 *
	 * @return void
	 */
	private function log_failure() {
		$this->log_event(
			'weekly_report_failed',
			__( 'Weekly security report email could not be sent. Check the recipient address and site mail delivery.', 'ab-security-shield' )
		);
	}

	/**
	 * Write one activity-log event. Never throws.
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
	 * Site name for subjects and bodies.
	 *
	 * @return string
	 */
	private function site_name() {
		$name = trim( (string) get_bloginfo( 'name' ) );

		return '' !== $name ? $name : __( 'WordPress site', 'ab-security-shield' );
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
