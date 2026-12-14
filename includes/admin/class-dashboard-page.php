<?php
/**
 * Dashboard page: honest protection checklist.
 *
 * Login protection, hardening, activity log and file integrity
 * are active;
 * every other module shows
 * its real configured state from Settings plus the phase it
 * arrives in. Nothing claims protection is active before it is
 * built, and there is deliberately no invented "security score".
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\ActivityLog;
use ABSecurityShield\FileIntegrity;
use ABSecurityShield\MalwareScan;
use ABSecurityShield\EmailAlerts;
use ABSecurityShield\VulnerabilityCheck;
use ABSecurityShield\LoginProtection;
use ABSecurityShield\Settings;
use ABSecurityShield\DatabaseCheck;
use ABSecurityShield\WeeklyReport;
use ABSecurityShield\Waf;
use ABSecurityShield\CentralManagement;

defined( 'ABSPATH' ) || exit;

/**
 * Renders the dashboard checklist.
 */
class DashboardPage {

	/**
	 * Render the dashboard.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		$settings = Settings::all();
		$items    = $this->checklist_items( $settings );

		?>
		<div class="wrap abss-wrap">
			<h1><?php echo esc_html__( 'AB Security Shield', 'ab-security-shield' ); ?></h1>

			<div class="notice notice-info">
				<p>
					<strong><?php echo esc_html__( 'All modules: web application firewall, login protection, IP/country blocking, hardening, activity log, file integrity, malware scan, vulnerability check, email alerts, weekly security report, two-factor authentication, bot protection/CAPTCHA, central management and database check/cleanup.', 'ab-security-shield' ); ?></strong>
					<?php echo esc_html__( 'This dashboard shows how the plugin is configured, module by module. As with any security plugin, test changes on staging first and keep a current backup.', 'ab-security-shield' ); ?>
				</p>
			</div>

			<?php if ( ! empty( $settings['bot_protection_enabled'] ) && 'monitor' === ( $settings['bot_mode'] ?? 'monitor' ) ) : ?>
				<div class="notice notice-warning">
					<p>
						<strong><?php echo esc_html__( 'Bot protection is in monitor mode.', 'ab-security-shield' ); ?></strong>
						<?php echo esc_html__( 'Submissions are logged and counted but nothing is blocked yet — this is the safe fresh-install default so checkout cannot reject real customers. After a few days, review the bot counters and activity log for false positives, then switch to block mode.', 'ab-security-shield' ); ?>
						<a href="<?php echo esc_url( $this->settings_url( 'bot' ) ); ?>"><?php echo esc_html__( 'Review bot protection settings', 'ab-security-shield' ); ?></a>
					</p>
				</div>
			<?php endif; ?>

			<div class="abss-card abss-suggested-steps">
				<h2><?php echo esc_html__( 'Suggested next steps', 'ab-security-shield' ); ?></h2>
				<p><?php echo esc_html__( 'Guided suggestions based on how this site is configured right now. Each item links straight to where to click; dismiss any suggestion you do not want.', 'ab-security-shield' ); ?></p>
				<?php SetupWizardPage::render_checklist( get_current_user_id() ); ?>
				<p>
					<a class="button button-primary" href="<?php echo esc_url( SetupWizardPage::url() ); ?>">
						<?php echo esc_html__( 'Run setup wizard', 'ab-security-shield' ); ?>
					</a>
					<span class="description"><?php echo esc_html__( 'Nine guided steps (site type, login/2FA, firewall, bot protection, scans, backup, email, central management) — every step can be skipped.', 'ab-security-shield' ); ?></span>
				</p>
			</div>

			<div class="abss-grid">
				<?php foreach ( $items as $item ) : ?>
					<div class="abss-card">
						<h2><?php echo esc_html( $item['label'] ); ?></h2>
						<p class="abss-status">
							<span class="abss-pill <?php echo ! empty( $item['warning'] ) ? 'abss-pill-off' : ( $item['configured'] ? 'abss-pill-on' : 'abss-pill-off' ); ?>">
								<?php echo esc_html( ! empty( $item['status_label'] ) ? $item['status_label'] : ( $item['configured'] ? __( 'Configured on', 'ab-security-shield' ) : __( 'Configured off', 'ab-security-shield' ) ) ); ?>
							</span>
							<?php if ( ! empty( $item['active'] ) ) : ?>
								<span class="abss-pill abss-pill-on">
									<?php echo esc_html( $item['configured'] ? __( 'Active', 'ab-security-shield' ) : __( 'Switched off', 'ab-security-shield' ) ); ?>
								</span>
							<?php else : ?>
								<span class="abss-pill abss-pill-phase">
									<?php
									/* translators: %d: build phase number. */
									echo esc_html( sprintf( __( 'Coming in Phase %d', 'ab-security-shield' ), $item['phase'] ) );
									?>
								</span>
							<?php endif; ?>
						</p>
						<p><?php echo esc_html( $item['description'] ); ?></p>
						<p class="abss-detail"><?php echo esc_html( $item['detail'] ); ?></p>
						<p>
							<a href="<?php echo esc_url( ! empty( $item['url'] ) ? $item['url'] : $this->settings_url( $item['section'] ) ); ?>">
								<?php echo esc_html__( 'Configure', 'ab-security-shield' ); ?>
							</a>
						</p>
					</div>
				<?php endforeach; ?>
			</div>

			<?php
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag after a nonce-verified test-email redirect; value only compared, never output.
			$test_alert = isset( $_GET['abss-test-alert'] ) ? sanitize_text_field( wp_unslash( $_GET['abss-test-alert'] ) ) : '';
			?>
			<?php if ( 'sent' === $test_alert ) : ?>
				<div class="notice notice-success is-dismissible">
					<p><?php echo esc_html__( 'Test alert sent. Check the inbox (and spam folder) for the configured recipient.', 'ab-security-shield' ); ?></p>
				</div>
			<?php elseif ( 'failed' === $test_alert ) : ?>
				<div class="notice notice-error is-dismissible">
					<p><?php echo esc_html__( 'Test alert could not be sent. Check the recipient address and site mail delivery (an SMTP plugin is often needed).', 'ab-security-shield' ); ?></p>
				</div>
			<?php endif; ?>

			<?php
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag after a nonce-verified report redirect; value only compared, never output.
			$weekly_report = isset( $_GET['abss-weekly-report'] ) ? sanitize_text_field( wp_unslash( $_GET['abss-weekly-report'] ) ) : '';
			?>
			<?php if ( 'sent' === $weekly_report ) : ?>
				<div class="notice notice-success is-dismissible">
					<p><?php echo esc_html__( 'Weekly security report sent. Check the inbox (and spam folder) for the configured recipient.', 'ab-security-shield' ); ?></p>
				</div>
			<?php elseif ( 'failed' === $weekly_report ) : ?>
				<div class="notice notice-error is-dismissible">
					<p><?php echo esc_html__( 'Weekly security report could not be sent. Check the recipient address and site mail delivery (an SMTP plugin is often needed).', 'ab-security-shield' ); ?></p>
				</div>
			<?php endif; ?>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_send_test_alert" />
				<?php wp_nonce_field( 'abss_send_test_alert' ); ?>
				<?php submit_button( __( 'Send test alert email', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_send_weekly_report" />
				<?php wp_nonce_field( 'abss_send_weekly_report' ); ?>
				<?php submit_button( __( 'Send weekly report now', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>

			<p class="abss-meta">
				<?php
				/* translators: 1: plugin version, 2: PHP version. */
				echo esc_html( sprintf( __( 'Plugin version %1$s · PHP %2$s', 'ab-security-shield' ), ABSS_VERSION, PHP_VERSION ) );
				?>
			</p>
		</div>
		<?php
	}

	/**
	 * Build the checklist from real settings values.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return array<int,array<string,mixed>>
	 */
	private function checklist_items( array $settings ) {
		$hardening_keys = array(
			'hardening_hide_wp_version',
			'hardening_block_author_enumeration',
			'hardening_restrict_rest_users',
			'hardening_strong_admin_passwords',
			'hardening_security_headers',
			'hardening_disable_xmlrpc',
			'hardening_disable_file_editor',
			'hardening_disable_app_passwords',
		);

		$hardening_selected = 0;
		foreach ( $hardening_keys as $key ) {
			if ( ! empty( $settings[ $key ] ) ) {
				++$hardening_selected;
			}
		}
		// Enumerated header options count as selected when
		// they send a header / policy.
		$hardening_total = count( $hardening_keys ) + 3;
		if ( isset( $settings['hardening_permissions_policy'] ) && 'off' !== $settings['hardening_permissions_policy'] ) {
			++$hardening_selected;
		}
		if ( isset( $settings['hardening_coop'] ) && 'off' !== $settings['hardening_coop'] ) {
			++$hardening_selected;
		}
		if ( isset( $settings['hardening_csp_mode'] ) && 'off' !== $settings['hardening_csp_mode'] ) {
			++$hardening_selected;
		}

		$alerts_email = '' !== $settings['alerts_email']
			? $settings['alerts_email']
			: (string) get_option( 'admin_email', '' );

		return array(
			array(
				'label'       => __( 'Login protection', 'ab-security-shield' ),
				'configured'  => (bool) $settings['login_protection_enabled'] && ! LoginProtection::is_bypassed(),
				'active'      => true,
				'phase'       => 2,
				'section'     => 'login',
				'description' => __( 'Limits failed logins and locks out attackers, with an IP allowlist for trusted admins.', 'ab-security-shield' ),
				'detail'      => LoginProtection::is_bypassed()
					? __( 'Bypassed by the ABSS_DISABLE_LOGIN_PROTECTION constant in wp-config.php.', 'ab-security-shield' )
					: sprintf(
						/* translators: 1: maximum failed attempts, 2: lockout minutes, 3: current lockouts. */
						__( 'Lockout after %1$d failed attempts for %2$d minutes. Current lockouts: %3$d.', 'ab-security-shield' ),
						$settings['login_max_attempts'],
						$settings['login_lockout_minutes'],
						( new LoginProtection() )->count_current_lockouts()
					),
			),
			array(
				'label'       => __( 'Login IP & country blocking', 'ab-security-shield' ),
				'configured'  => ! LoginProtection::is_bypassed()
					&& ( ! empty( $settings['ip_blocklist'] )
						|| ( (bool) $settings['country_block_enabled'] && ! empty( $settings['blocked_countries'] ) ) ),
				'active'      => true,
				'phase'       => 10,
				'section'     => 'ip_blocking',
				'description' => __( 'Rejects login attempts from blocklisted IPs/CIDR ranges or blocked countries. Browsing and WooCommerce checkout are never blocked.', 'ab-security-shield' ),
				'detail'      => $this->ip_blocking_detail( $settings ),
			),
			array(
				'label'       => __( 'Web application firewall (WAF)', 'ab-security-shield' ),
				'configured'  => (bool) $settings['waf_enabled'] && ! Waf::is_bypassed(),
				'active'      => true,
				'phase'       => 16,
				'section'     => 'waf',
				'description' => __( 'Inspects requests for known attack patterns. Monitor mode counts and logs only; block mode rejects matches. Not a server-level firewall.', 'ab-security-shield' ),
				'detail'      => $this->waf_detail( $settings ),
			),
			array(
				'label'       => __( 'Hardening', 'ab-security-shield' ),
				'configured'  => $hardening_selected > 0,
				'active'      => true,
				'phase'       => 3,
				'section'     => 'hardening',
				'description' => __( 'Safe, reversible site hardening. Risky options stay off until you turn them on.', 'ab-security-shield' ),
				'detail'      => sprintf(
					/* translators: 1: selected options, 2: total options. */
					__( '%1$d of %2$d hardening options selected.', 'ab-security-shield' ),
					$hardening_selected,
					$hardening_total
				),
			),
			array(
				'label'       => __( 'File integrity', 'ab-security-shield' ),
				'configured'  => (bool) $settings['file_integrity_enabled'],
				'active'      => true,
				'phase'       => 5,
				'section'     => 'scans',
				'description' => __( 'Checks WordPress core files against official checksums and reports changed files.', 'ab-security-shield' ),
				'detail'      => $this->file_integrity_detail( $settings ),
			),
			array(
				'label'        => __( 'Malware scan', 'ab-security-shield' ),
				'configured'   => 'off' !== $settings['malware_scan_schedule'],
				'warning'      => 'cancelled' === ( new MalwareScan() )->get_state()['status'],
				'status_label' => 'cancelled' === ( new MalwareScan() )->get_state()['status'] ? __( 'Scan cancelled — partial', 'ab-security-shield' ) : '',
				'active'       => true,
				'phase'        => 19,
				'section'      => 'scans',
				'url'          => add_query_arg( array( 'page' => MalwareScanPage::SLUG ), admin_url( 'admin.php' ) ),
				'description'  => __( 'Plugin files checked against official WordPress.org checksums, plus signature scanning of PHP files for webshell patterns. Report only — nothing is deleted automatically.', 'ab-security-shield' ),
				'detail'       => $this->malware_detail( $settings ),
			),
			array(
				'label'       => __( 'Vulnerability check', 'ab-security-shield' ),
				'configured'  => (bool) $settings['vulnerability_check_enabled'] && '' !== $settings['vulnerability_api_key'],
				'active'      => true,
				'phase'       => 6,
				'section'     => 'scans',
				'description' => __( 'Warns about known vulnerable plugins and themes. Needs your own API key.', 'ab-security-shield' ),
				'detail'      => $this->vulnerability_detail( $settings ),
			),
			array(
				'label'       => __( 'Activity log', 'ab-security-shield' ),
				'configured'  => (bool) $settings['activity_log_enabled'],
				'active'      => true,
				'phase'       => 4,
				'section'     => 'log',
				'description' => __( 'Records logins, user changes, plugin changes and other security events, and correlates suspicious combinations into alerts.', 'ab-security-shield' ),
				'detail'      => sprintf(
					/* translators: 1: days log entries are kept, 2: total recorded events. */
					__( 'Entries kept for %1$d days. Events recorded: %2$d.', 'ab-security-shield' ),
					$settings['activity_log_retention_days'],
					( new ActivityLog() )->count_events()
				),
			),
			array(
				'label'       => __( 'Email alerts', 'ab-security-shield' ),
				'configured'  => (bool) $settings['alerts_enabled'],
				'active'      => true,
				'phase'       => 7,
				'section'     => 'alerts',
				'description' => __( 'Emails you about serious events only, throttled so an attack cannot flood your inbox.', 'ab-security-shield' ),
				'detail'      => sprintf(
					/* translators: 1: alert recipient, 2: throttle minutes. */
					__( 'Alerts go to %1$s, at most one per type every %2$d minutes, capped daily.', 'ab-security-shield' ),
					$alerts_email,
					(int) $settings['alerts_throttle_minutes']
				),
			),
			array(
				'label'       => __( 'Weekly security report', 'ab-security-shield' ),
				'configured'  => (bool) $settings['weekly_report_enabled'],
				'active'      => true,
				'phase'       => 13,
				'section'     => 'alerts',
				'description' => __( 'A plain-text summary of the last 7 days, built from data already stored on this site. No scans are triggered and no external service is contacted.', 'ab-security-shield' ),
				'detail'      => $this->weekly_report_detail( $settings ),
			),
			array(
				'label'       => __( 'Two-factor authentication', 'ab-security-shield' ),
				'configured'  => (bool) $settings['two_factor_enabled'] || ! empty( $settings['passkeys_enabled'] ),
				'active'      => true,
				'phase'       => 9,
				'section'     => 'two_factor',
				'description' => __( 'Authenticator-app codes and passkeys for enrolled users, used with the password on the login form. Enrol from your profile screen.', 'ab-security-shield' ),
				'detail'      => ( $settings['two_factor_enabled'] || ! empty( $settings['passkeys_enabled'] ) )
					? ( $settings['two_factor_require_admins']
						? __( 'Required for administrators (authenticator app or passkey).', 'ab-security-shield' )
						: __( 'Optional per user.', 'ab-security-shield' ) )
					: __( 'Switched off. Enable it in settings, then enrol from your profile.', 'ab-security-shield' ),
			),
			array(
				'label'       => __( 'Central management', 'ab-security-shield' ),
				'configured'  => 'standalone' !== $settings['central_role'] && ! CentralManagement::is_bypassed(),
				'active'      => true,
				'phase'       => 25,
				'section'     => 'central',
				'url'         => add_query_arg( array( 'page' => CentralPage::SLUG ), admin_url( 'admin.php' ) ),
				'description' => __( 'Manage many client sites from one hub dashboard: health/counts, settings profiles, scan triggers and alerts. Standalone by default.', 'ab-security-shield' ),
				'detail'      => $this->central_detail( $settings ),
			),
			array(
				'label'       => __( 'Database check & cleanup', 'ab-security-shield' ),
				'configured'  => true,
				'active'      => true,
				'phase'       => 11,
				'section'     => 'database',
				'url'         => add_query_arg( array( 'page' => DatabasePage::SLUG ), admin_url( 'admin.php' ) ),
				'description' => __( 'Read-only database health checks (including duplicate user emails, administrators, serialized-object options, unknown cron hooks and tables without a primary key), conservative manual cleanup, and settings export/import for recovery. Cleanup never automatic.', 'ab-security-shield' ),
				'detail'      => $this->database_detail(),
			),
		);
	}

	/**
	 * Central management card detail: role and pairing/site count.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return string
	 */
	private function central_detail( array $settings ) {
		if ( CentralManagement::is_bypassed() ) {
			return __( 'Bypassed by the ABSS_DISABLE_CENTRAL constant in wp-config.php.', 'ab-security-shield' );
		}
		$central = new CentralManagement();
		if ( 'agent' === $settings['central_role'] ) {
			return $central->agent_is_paired()
				? __( 'Agent role: paired with a hub. Manage or revoke under Security Shield > Central.', 'ab-security-shield' )
				: __( 'Agent role: no hub paired yet. Generate a pairing code under Security Shield > Central.', 'ab-security-shield' );
		}
		if ( 'hub' === $settings['central_role'] ) {
			return sprintf(
				/* translators: %d: paired client site count. */
				__( 'Hub role: %d client site(s) paired. Open Security Shield > Central for the dashboard.', 'ab-security-shield' ),
				count( $central->list_sites() )
			);
		}
		return __( 'Standalone. Choose hub or agent under Security Shield > Central to manage client sites centrally.', 'ab-security-shield' );
	}

	/**
	 * WAF card detail: mode plus today's counters.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return string
	 */
	private function waf_detail( array $settings ) {
		if ( Waf::is_bypassed() ) {
			return __( 'Bypassed by the ABSS_DISABLE_WAF constant in wp-config.php.', 'ab-security-shield' );
		}

		if ( ! $settings['waf_enabled'] ) {
			return __( 'Switched off. Turn it on under Settings > Web application firewall (WAF); it starts in monitor mode.', 'ab-security-shield' );
		}

		$today = ( new Waf() )->today_counts();

		return sprintf(
			/* translators: 1: mode (monitor/block), 2: monitored today, 3: blocked today, 4: inspected today, 5: partially inspected today, 6: skipped today, 7: oversized today. */
			__( 'Mode: %1$s. Today: %2$d monitored, %3$d blocked. Coverage today: %4$d inspected, %5$d partial, %6$d skipped, %7$d oversized. See the activity log for rule details.', 'ab-security-shield' ),
			'block' === $settings['waf_mode'] ? __( 'block', 'ab-security-shield' ) : ( 'learning' === $settings['waf_mode'] ? __( 'learning (nothing blocked)', 'ab-security-shield' ) : __( 'monitor (nothing blocked)', 'ab-security-shield' ) ),
			$today['monitored'],
			$today['blocked'],
			isset( $today['inspected'] ) ? (int) $today['inspected'] : 0,
			isset( $today['partial'] ) ? (int) $today['partial'] : 0,
			isset( $today['skipped'] ) ? (int) $today['skipped'] : 0,
			isset( $today['oversized'] ) ? (int) $today['oversized'] : 0
		);
	}

	/**
	 * Weekly report card detail: schedule and last sent.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return string
	 */
	private function weekly_report_detail( array $settings ) {
		if ( ! $settings['weekly_report_enabled'] ) {
			return __( 'Switched off. Turn it on under Settings > Email alerts, or send one now with the button below.', 'ab-security-shield' );
		}

		$report    = new WeeklyReport();
		$next      = $report->next_scheduled();
		$last_sent = $report->last_sent();
		$format    = get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' );

		return sprintf(
			/* translators: 1: next scheduled date/time, 2: last sent date/time or never. */
			__( 'On. Next report: %1$s (site timezone). Last sent: %2$s.', 'ab-security-shield' ),
			$next > 0 ? wp_date( $format, $next ) : __( 'not scheduled yet', 'ab-security-shield' ),
			$last_sent > 0 ? wp_date( $format, $last_sent ) : __( 'never', 'ab-security-shield' )
		);
	}

	/**
	 * Database card detail from the last stored check summary.
	 *
	 * @return string
	 */
	private function database_detail() {
		$summary = DatabaseCheck::last_summary();
		if ( null === $summary ) {
			return __( 'No check has run yet. Open the Database page to run one.', 'ab-security-shield' );
		}
		return sprintf(
			/* translators: %d: number of warnings in the last check. */
			_n( 'Last check found %d warning.', 'Last check found %d warnings.', $summary['warnings'], 'ab-security-shield' ),
			$summary['warnings']
		);
	}

	/**
	 * IP/country blocking card detail.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return string
	 */
	private function ip_blocking_detail( array $settings ) {
		if ( LoginProtection::is_bypassed() ) {
			return __( 'Bypassed by the ABSS_DISABLE_LOGIN_PROTECTION constant in wp-config.php.', 'ab-security-shield' );
		}

		$ip_rules  = count( (array) $settings['ip_blocklist'] );
		$countries = count( (array) $settings['blocked_countries'] );

		if ( 0 === $ip_rules && ! $settings['country_block_enabled'] ) {
			return __( 'Off: no IP rules and country blocking is disabled.', 'ab-security-shield' );
		}

		return sprintf(
			/* translators: 1: IP rule count, 2: country blocking on/off, 3: blocked country count. */
			__( '%1$d IP/CIDR rule(s). Country blocking %2$s (%3$d countr(ies) listed). Allowlisted IPs are exempt.', 'ab-security-shield' ),
			$ip_rules,
			$settings['country_block_enabled'] ? __( 'on', 'ab-security-shield' ) : __( 'off', 'ab-security-shield' ),
			$countries
		);
	}

	/**
	 * File integrity card detail: schedule plus last result.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return string
	 */
	private function file_integrity_detail( array $settings ) {
		$state = ( new FileIntegrity() )->get_state();

		if ( 'complete' === $state['status'] ) {
			$issues = (int) $state['counts']['modified'] + (int) $state['counts']['missing'] + (int) $state['counts']['unexpected'];
			$detail = sprintf(
				/* translators: 1: scan schedule, 2: issue count, 3: files checked. */
				__( 'Scheduled: %1$s. Last scan: %2$d issues in %3$d files.', 'ab-security-shield' ),
				$settings['file_integrity_schedule'],
				$issues,
				(int) $state['checked']
			);
			if ( isset( $state['baseline'] ) && is_array( $state['baseline'] ) ) {
				$baseline_changed = (int) $state['baseline']['counts']['changed'] + (int) $state['baseline']['counts']['new'] + (int) $state['baseline']['counts']['missing'] + ( isset( $state['baseline']['counts']['permission_changed'] ) ? (int) $state['baseline']['counts']['permission_changed'] : 0 );
				if ( $baseline_changed > 0 ) {
					$detail .= ' ' . sprintf(
						/* translators: %d: plugin/theme files changed since baseline. */
						__( 'Baseline: %d plugin/theme file(s) changed since your snapshot.', 'ab-security-shield' ),
						$baseline_changed
					);
				}
			}
			return $detail . ' ' . __( 'See File Integrity page.', 'ab-security-shield' );
		}

		if ( 'error' === $state['status'] ) {
			return __( 'Last scan could not verify: official checksums could not be downloaded.', 'ab-security-shield' );
		}

		if ( 'running' === $state['status'] ) {
			return __( 'Scan in progress. See File Integrity page.', 'ab-security-shield' );
		}

		return sprintf(
			/* translators: %s: scan schedule, e.g. daily. */
			__( 'Scheduled: %s. No scan has run yet.', 'ab-security-shield' ),
			$settings['file_integrity_schedule']
		);
	}

	/**
	 * Malware scan card detail: schedule plus last result.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return string
	 */
	private function malware_detail( array $settings ) {
		$state = ( new MalwareScan() )->get_state();

		if ( 'complete' === $state['status'] ) {
			$counts = MalwareScan::effective_counts( (array) $state['counts'] );
			return sprintf(
				/* translators: 1: scan schedule, 2: critical count, 3: high count, 4: could-not-verify count. */
				__( 'Scheduled: %1$s. Last scan: %2$d critical, %3$d high findings; %4$d components could not be checksum-verified. See Malware Scan page.', 'ab-security-shield' ),
				$settings['malware_scan_schedule'],
				(int) $counts['critical'],
				(int) $counts['high'],
				(int) $counts['unverifiable']
			);
		}

		if ( 'running' === $state['status'] ) {
			return __( 'Scan in progress. See Malware Scan page.', 'ab-security-shield' );
		}

		if ( 'cancelled' === $state['status'] ) {
			return __( 'Last scan was cancelled — partial findings only, site not fully checked. Run it again from the Malware Scan page.', 'ab-security-shield' );
		}

		if ( 'error' === $state['status'] ) {
			return __( 'Last scan could not verify. See Malware Scan page.', 'ab-security-shield' );
		}

		return sprintf(
			/* translators: %s: scan schedule, e.g. weekly. */
			__( 'Scheduled: %s. No scan has run yet. See Malware Scan page.', 'ab-security-shield' ),
			$settings['malware_scan_schedule']
		);
	}

	/**
	 * Vulnerability card detail from the last check state.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return string
	 */
	private function vulnerability_detail( array $settings ) {
		if ( '' === $settings['vulnerability_api_key'] ) {
			return __( 'No WPScan API token saved yet.', 'ab-security-shield' );
		}

		if ( ! $settings['vulnerability_check_enabled'] ) {
			return __( 'API token saved (never shown), but the check is switched off.', 'ab-security-shield' );
		}

		$state = ( new VulnerabilityCheck() )->get_state();

		if ( 'never' === $state['status'] || 0 === (int) $state['last_run'] ) {
			return __( 'No check has run yet. See Vulnerabilities page.', 'ab-security-shield' );
		}

		return sprintf(
			/* translators: 1: vulnerable count, 2: not-checked count. */
			__( 'Last check: %1$d vulnerable, %2$d not checked. See Vulnerabilities page.', 'ab-security-shield' ),
			(int) $state['counts']['vulnerable'],
			(int) $state['counts']['unknown'] + (int) $state['counts']['deferred']
		);
	}

	/**
	 * URL of a settings section.
	 *
	 * @param string $section Section key.
	 * @return string
	 */
	private function settings_url( $section ) {
		return add_query_arg(
			array( 'page' => AdminMenu::SETTINGS_SLUG ),
			admin_url( 'admin.php' )
		) . '#abss-section-' . $section;
	}
}
