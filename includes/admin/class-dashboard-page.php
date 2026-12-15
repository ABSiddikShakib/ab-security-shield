<?php
/**
 * Dashboard page: honest protection overview.
 *
 * Emergency-bypass banner (only when a bypass constant is
 * actually defined), a KPI strip and module posture grid built
 * from real settings/counters/scan state, and an action-needed
 * panel listing real issues only. There is deliberately no
 * invented "security score": a module that has not run says
 * "Not yet run", and stale data says so.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\ActivityLog;
use ABSecurityShield\BotProtection;
use ABSecurityShield\CentralManagement;
use ABSecurityShield\DatabaseCheck;
use ABSecurityShield\FileIntegrity;
use ABSecurityShield\Hardening;
use ABSecurityShield\License;
use ABSecurityShield\LoginProtection;
use ABSecurityShield\MalwareScan;
use ABSecurityShield\Settings;
use ABSecurityShield\VulnerabilityCheck;
use ABSecurityShield\Waf;
use ABSecurityShield\WeeklyReport;

defined( 'ABSPATH' ) || exit;

/**
 * Renders the dashboard overview.
 */
class DashboardPage {

	/**
	 * Emergency bypass constants currently defined, if any.
	 *
	 * @return array<int,array{constant:string,label:string}>
	 */
	public static function bypassed_modules() {
		$checks = array(
			array(
				'constant' => 'ABSS_DISABLE_WAF',
				'label'    => __( 'Web application firewall', 'ab-security-shield' ),
				'active'   => Waf::is_bypassed(),
			),
			array(
				'constant' => 'ABSS_DISABLE_LOGIN_PROTECTION',
				'label'    => __( 'Login protection and IP/country blocking', 'ab-security-shield' ),
				'active'   => LoginProtection::is_bypassed(),
			),
			array(
				'constant' => 'ABSS_DISABLE_BOT_PROTECTION',
				'label'    => __( 'Bot protection / CAPTCHA', 'ab-security-shield' ),
				'active'   => BotProtection::is_bypassed(),
			),
			array(
				'constant' => 'ABSS_DISABLE_CSP',
				'label'    => __( 'Content Security Policy header', 'ab-security-shield' ),
				'active'   => Hardening::csp_is_bypassed(),
			),
			array(
				'constant' => 'ABSS_DISABLE_CENTRAL',
				'label'    => __( 'Central management', 'ab-security-shield' ),
				'active'   => CentralManagement::is_bypassed(),
			),
		);

		$bypassed = array();
		foreach ( $checks as $check ) {
			if ( $check['active'] ) {
				$bypassed[] = array(
					'constant' => $check['constant'],
					'label'    => $check['label'],
				);
			}
		}
		return $bypassed;
	}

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
		$bypassed = self::bypassed_modules();
		$actions  = $this->action_items( $settings, $bypassed );
		$posture  = $this->posture_items( $settings );

		?>
		<div class="wrap abss-wrap">
			<h1><?php echo esc_html__( 'AB Security Shield', 'ab-security-shield' ); ?></h1>
			<p class="abss-detail"><?php echo esc_html__( 'How this site is configured right now, module by module, from real counters and last scan results. Test changes on staging first and keep a current backup.', 'ab-security-shield' ); ?></p>

			<?php if ( ! empty( $bypassed ) ) : ?>
				<div class="abss-bypass-banner" role="alert">
					<p><strong><?php echo esc_html__( 'Emergency bypass active — protection is switched off in wp-config.php.', 'ab-security-shield' ); ?></strong></p>
					<?php foreach ( $bypassed as $module ) : ?>
						<p>
							<?php
							// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
							echo Ui::pill( __( 'Bypassed', 'ab-security-shield' ), 'danger' );
							echo esc_html(
								sprintf(
									/* translators: 1: module name, 2: wp-config.php constant name. */
									__( '%1$s is bypassed by the %2$s constant. Remove that constant from wp-config.php to switch it back on.', 'ab-security-shield' ),
									$module['label'],
									$module['constant']
								)
							);
							?>
						</p>
					<?php endforeach; ?>
				</div>
			<?php endif; ?>

			<div class="abss-kpi-grid">
				<?php foreach ( $this->kpi_items( $settings ) as $kpi ) : ?>
					<div class="abss-card abss-kpi">
						<p class="abss-kpi-label"><?php echo esc_html( $kpi['label'] ); ?></p>
						<p class="abss-kpi-value"><?php echo esc_html( $kpi['value'] ); ?></p>
						<p>
							<?php
							// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
							echo Ui::pill( $kpi['pill'], $kpi['tone'] );
							?>
						</p>
						<p class="abss-kpi-detail"><?php echo esc_html( $kpi['detail'] ); ?></p>
						<p><a href="<?php echo esc_url( $kpi['url'] ); ?>"><?php echo esc_html( $kpi['link'] ); ?></a></p>
					</div>
				<?php endforeach; ?>
			</div>

			<div class="abss-card abss-action-needed">
				<h2><?php echo esc_html__( 'Action needed', 'ab-security-shield' ); ?></h2>
				<?php if ( empty( $actions ) ) : ?>
					<p class="abss-calm">
						<?php
						// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
						echo Ui::pill( __( 'Nothing pending', 'ab-security-shield' ), 'ok' );
						echo esc_html__( 'No issues found in your current configuration or last scan results. That is not a guarantee the site is secure — keep WordPress, plugins and themes updated and keep a current backup.', 'ab-security-shield' );
						?>
					</p>
				<?php else : ?>
					<ul class="abss-action-list">
						<?php foreach ( $actions as $action ) : ?>
							<li>
								<?php
								// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
								echo Ui::pill( $action['pill'], $action['tone'] );
								?>
								<span><?php echo esc_html( $action['text'] ); ?></span>
								<a href="<?php echo esc_url( $action['url'] ); ?>"><?php echo esc_html( $action['link'] ); ?></a>
							</li>
						<?php endforeach; ?>
					</ul>
				<?php endif; ?>
			</div>

			<h2><?php echo esc_html__( 'Module posture', 'ab-security-shield' ); ?></h2>
			<div class="abss-posture-grid">
				<?php foreach ( $posture as $item ) : ?>
					<div class="abss-card">
						<div class="abss-posture-head">
							<h3><?php echo esc_html( $item['label'] ); ?></h3>
							<?php
							// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
							echo Ui::pill( $item['pill'], $item['tone'] );
							?>
						</div>
						<p class="abss-detail"><?php echo esc_html( $item['detail'] ); ?></p>
						<p><a href="<?php echo esc_url( $item['url'] ); ?>"><?php echo esc_html( $item['link'] ); ?></a></p>
					</div>
				<?php endforeach; ?>
			</div>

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
	 * KPI strip: four cards from real counters and scan state.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return array<int,array<string,string>>
	 */
	private function kpi_items( array $settings ) {
		$waf_counts = ( new Waf() )->counts_last_days( 7 );
		$waf_mode   = isset( $settings['waf_mode'] ) ? (string) $settings['waf_mode'] : 'monitor';
		if ( Waf::is_bypassed() ) {
			$waf_pill = __( 'Bypassed', 'ab-security-shield' );
			$waf_tone = 'danger';
		} elseif ( empty( $settings['waf_enabled'] ) ) {
			$waf_pill = __( 'Off', 'ab-security-shield' );
			$waf_tone = 'neutral';
		} else {
			$waf_pill = 'block' === $waf_mode ? __( 'Block mode', 'ab-security-shield' ) : ( 'learning' === $waf_mode ? __( 'Learning mode', 'ab-security-shield' ) : __( 'Monitor mode', 'ab-security-shield' ) );
			$waf_tone = 'block' === $waf_mode ? 'ok' : 'warn';
		}

		$lockouts_7d = ( new ActivityLog() )->count_by_type_since(
			array( 'lockout_created' ),
			time() - ( 7 * DAY_IN_SECONDS )
		);
		$bot_stats   = ( new BotProtection() )->stats_last_7_days();

		$malware       = ( new MalwareScan() )->get_state();
		$malware_value = __( 'Not yet run', 'ab-security-shield' );
		$malware_pill  = __( 'Not yet run', 'ab-security-shield' );
		$malware_tone  = 'warn';
		$malware_note  = __( 'No malware scan has run yet, so there are no findings to report.', 'ab-security-shield' );
		if ( 'complete' === $malware['status'] ) {
			$counts        = MalwareScan::effective_counts( (array) $malware['counts'] );
			$malware_value = $this->format_datetime( (int) $malware['finished_at'] );
			$malware_pill  = (int) $counts['critical'] > 0
				? __( 'Critical findings', 'ab-security-shield' )
				: ( (int) $counts['high'] > 0 ? __( 'High findings', 'ab-security-shield' ) : __( 'No critical/high', 'ab-security-shield' ) );
			$malware_tone  = (int) $counts['critical'] > 0 ? 'danger' : ( (int) $counts['high'] > 0 ? 'warn' : 'ok' );
			$malware_note  = sprintf(
				/* translators: 1: critical finding count, 2: high finding count. */
				__( 'Last completed scan: %1$d critical, %2$d high findings.', 'ab-security-shield' ),
				(int) $counts['critical'],
				(int) $counts['high']
			);
		} elseif ( 'running' === $malware['status'] ) {
			$malware_value = __( 'Running', 'ab-security-shield' );
			$malware_pill  = __( 'In progress', 'ab-security-shield' );
			$malware_tone  = 'info';
			$malware_note  = __( 'A malware scan is in progress; findings appear when it finishes.', 'ab-security-shield' );
		} elseif ( 'cancelled' === $malware['status'] ) {
			$malware_value = __( 'Cancelled', 'ab-security-shield' );
			$malware_pill  = __( 'Partial only', 'ab-security-shield' );
			$malware_note  = __( 'The last scan was cancelled — partial findings only, site not fully checked.', 'ab-security-shield' );
		} elseif ( 'error' === $malware['status'] ) {
			$malware_value = __( 'Could not verify', 'ab-security-shield' );
			$malware_pill  = __( 'Error', 'ab-security-shield' );
			$malware_note  = __( 'The last scan could not verify the site. See the malware scan tab.', 'ab-security-shield' );
		}

		$vuln       = ( new VulnerabilityCheck() )->get_state();
		$vuln_value = __( 'Not yet run', 'ab-security-shield' );
		$vuln_pill  = __( 'Not yet run', 'ab-security-shield' );
		$vuln_tone  = 'warn';
		$vuln_note  = '' === ( $settings['vulnerability_api_key'] ?? '' )
			? __( 'No WPScan API token saved yet, so nothing has been checked.', 'ab-security-shield' )
			: __( 'No vulnerability check has run yet.', 'ab-security-shield' );
		if ( (int) $vuln['last_run'] > 0 ) {
			$fresh      = ( time() - (int) $vuln['last_run'] ) <= VulnerabilityCheck::CACHE_TTL;
			$vuln_value = sprintf(
				/* translators: %d: vulnerable component count. */
				_n( '%d vulnerable', '%d vulnerable', (int) $vuln['counts']['vulnerable'], 'ab-security-shield' ),
				(int) $vuln['counts']['vulnerable']
			);
			$vuln_pill = $fresh ? __( 'Fresh', 'ab-security-shield' ) : __( 'Expired', 'ab-security-shield' );
			$vuln_tone = $fresh ? ( (int) $vuln['counts']['vulnerable'] > 0 ? 'danger' : 'ok' ) : 'warn';
			$vuln_note = sprintf(
				/* translators: 1: last check date/time, 2: not-checked count. */
				__( 'Last check %1$s; %2$d component(s) not checked. Details expire after 24 hours.', 'ab-security-shield' ),
				$this->format_datetime( (int) $vuln['last_run'] ),
				(int) $vuln['counts']['unknown'] + (int) $vuln['counts']['deferred']
			);
		}

		return array(
			array(
				'label'  => __( 'Firewall (7 days)', 'ab-security-shield' ),
				'value'  => sprintf(
					/* translators: 1: matched requests, 2: blocked requests. */
					__( '%1$d matched · %2$d blocked', 'ab-security-shield' ),
					(int) $waf_counts['monitored'] + (int) $waf_counts['blocked'],
					(int) $waf_counts['blocked']
				),
				'pill'   => $waf_pill,
				'tone'   => $waf_tone,
				'detail' => __( 'Matched requests in the last 7 days. Monitor and learning modes block nothing.', 'ab-security-shield' ),
				'url'    => AdminMenu::tab_url( 'firewall', 'waf' ),
				'link'   => __( 'Firewall & Bots', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Lockouts & bots (7 days)', 'ab-security-shield' ),
				'value'  => sprintf(
					/* translators: 1: lockouts created, 2: bot submissions blocked. */
					__( '%1$d lockouts · %2$d bots blocked', 'ab-security-shield' ),
					(int) ( $lockouts_7d['lockout_created'] ?? 0 ),
					(int) $bot_stats['blocked']
				),
				'pill'   => LoginProtection::is_bypassed()
					? __( 'Login bypassed', 'ab-security-shield' )
					: sprintf(
						/* translators: %d: currently locked out count. */
						__( '%d currently locked out', 'ab-security-shield' ),
						( new LoginProtection() )->count_current_lockouts()
					),
				'tone'   => LoginProtection::is_bypassed() ? 'danger' : 'info',
				'detail' => empty( $settings['activity_log_enabled'] )
					? __( 'Activity log is off, so lockouts are not recorded; the bot counter still runs.', 'ab-security-shield' )
					: __( 'Lockouts created and bot submissions blocked in the last 7 days.', 'ab-security-shield' ),
				'url'    => AdminMenu::tab_url( 'access', 'lockouts' ),
				'link'   => __( 'Access & Auth', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Malware scan', 'ab-security-shield' ),
				'value'  => $malware_value,
				'pill'   => $malware_pill,
				'tone'   => $malware_tone,
				'detail' => $malware_note,
				'url'    => AdminMenu::tab_url( 'scans', 'malware' ),
				'link'   => __( 'Scans & Integrity', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Vulnerabilities', 'ab-security-shield' ),
				'value'  => $vuln_value,
				'pill'   => $vuln_pill,
				'tone'   => $vuln_tone,
				'detail' => $vuln_note,
				'url'    => AdminMenu::tab_url( 'scans', 'vulnerabilities' ),
				'link'   => __( 'Scans & Integrity', 'ab-security-shield' ),
			),
		);
	}

	/**
	 * Real issues only, from configuration and last results.
	 * An empty array renders the calm empty state.
	 *
	 * @param array<string,mixed>                            $settings Current settings.
	 * @param array<int,array{constant:string,label:string}> $bypassed Bypassed modules.
	 * @return array<int,array<string,string>>
	 */
	private function action_items( array $settings, array $bypassed ) {
		$items = array();

		foreach ( $bypassed as $module ) {
			$items[] = array(
				'pill' => __( 'Bypassed', 'ab-security-shield' ),
				'tone' => 'danger',
				'text' => sprintf(
					/* translators: 1: module name, 2: wp-config.php constant name. */
					__( '%1$s is off via %2$s in wp-config.php.', 'ab-security-shield' ),
					$module['label'],
					$module['constant']
				),
				'url'  => AdminMenu::tab_url( 'firewall', 'waf' ),
				'link' => __( 'Review', 'ab-security-shield' ),
			);
		}

		if ( ! Waf::is_bypassed() && empty( $settings['waf_enabled'] ) ) {
			$items[] = array(
				'pill' => __( 'Off', 'ab-security-shield' ),
				'tone' => 'warn',
				'text' => __( 'The web application firewall is switched off.', 'ab-security-shield' ),
				'url'  => AdminMenu::tab_url( 'firewall', 'waf' ),
				'link' => __( 'Review firewall', 'ab-security-shield' ),
			);
		} elseif ( ! Waf::is_bypassed() && 'block' !== ( $settings['waf_mode'] ?? 'monitor' ) ) {
			$items[] = array(
				'pill' => __( 'Not blocking', 'ab-security-shield' ),
				'tone' => 'info',
				'text' => __( 'The firewall is in monitor/learning mode: matches are logged, nothing is blocked. Review the activity log for false positives, then switch to block mode.', 'ab-security-shield' ),
				'url'  => AdminMenu::tab_url( 'firewall', 'waf' ),
				'link' => __( 'Review firewall', 'ab-security-shield' ),
			);
		}

		if ( ! LoginProtection::is_bypassed() && empty( $settings['login_protection_enabled'] ) ) {
			$items[] = array(
				'pill' => __( 'Off', 'ab-security-shield' ),
				'tone' => 'warn',
				'text' => __( 'Login protection is switched off, so failed logins are not limited.', 'ab-security-shield' ),
				'url'  => $this->settings_url( 'login' ),
				'link' => __( 'Review login settings', 'ab-security-shield' ),
			);
		}

		if ( ! BotProtection::is_bypassed() && empty( $settings['bot_protection_enabled'] ) ) {
			$items[] = array(
				'pill' => __( 'Off', 'ab-security-shield' ),
				'tone' => 'warn',
				'text' => __( 'Bot protection is switched off, so covered forms get no honeypot, timing or CAPTCHA checks.', 'ab-security-shield' ),
				'url'  => AdminMenu::tab_url( 'firewall', 'bots' ),
				'link' => __( 'Review bot protection', 'ab-security-shield' ),
			);
		} elseif ( ! BotProtection::is_bypassed() && 'monitor' === ( $settings['bot_mode'] ?? 'monitor' ) ) {
			$items[] = array(
				'pill' => __( 'Not blocking', 'ab-security-shield' ),
				'tone' => 'info',
				'text' => __( 'Bot protection is in monitor mode: submissions are logged and counted but nothing is blocked yet. After a few days, review the counters for false positives, then switch to block mode.', 'ab-security-shield' ),
				'url'  => AdminMenu::tab_url( 'firewall', 'bots' ),
				'link' => __( 'Review bot protection', 'ab-security-shield' ),
			);
		}

		$malware = ( new MalwareScan() )->get_state();
		if ( 'complete' === $malware['status'] ) {
			$counts = MalwareScan::effective_counts( (array) $malware['counts'] );
			if ( (int) $counts['critical'] > 0 || (int) $counts['high'] > 0 ) {
				$items[] = array(
					'pill' => (int) $counts['critical'] > 0 ? __( 'Critical', 'ab-security-shield' ) : __( 'High', 'ab-security-shield' ),
					'tone' => (int) $counts['critical'] > 0 ? 'danger' : 'warn',
					'text' => sprintf(
						/* translators: 1: critical finding count, 2: high finding count. */
						__( 'Last malware scan found %1$d critical and %2$d high findings.', 'ab-security-shield' ),
						(int) $counts['critical'],
						(int) $counts['high']
					),
					'url'  => AdminMenu::tab_url( 'scans', 'malware' ),
					'link' => __( 'Review findings', 'ab-security-shield' ),
				);
			}
		} elseif ( 'cancelled' === $malware['status'] || 'error' === $malware['status'] ) {
			$items[] = array(
				'pill' => __( 'Incomplete', 'ab-security-shield' ),
				'tone' => 'warn',
				'text' => __( 'The last malware scan did not complete, so the site was not fully checked.', 'ab-security-shield' ),
				'url'  => AdminMenu::tab_url( 'scans', 'malware' ),
				'link' => __( 'Run it again', 'ab-security-shield' ),
			);
		} elseif ( 'running' !== $malware['status'] ) {
			$items[] = array(
				'pill' => __( 'Not yet run', 'ab-security-shield' ),
				'tone' => 'info',
				'text' => __( 'No malware scan has run yet.', 'ab-security-shield' ),
				'url'  => AdminMenu::tab_url( 'scans', 'malware' ),
				'link' => __( 'Run a scan', 'ab-security-shield' ),
			);
		}

		$integrity = ( new FileIntegrity() )->get_state();
		if ( 'complete' === $integrity['status'] ) {
			$issues = (int) $integrity['counts']['modified'] + (int) $integrity['counts']['missing'] + (int) $integrity['counts']['unexpected'];
			if ( $issues > 0 ) {
				$items[] = array(
					'pill' => __( 'Changed files', 'ab-security-shield' ),
					'tone' => 'warn',
					'text' => sprintf(
						/* translators: %d: changed/missing/unexpected core file count. */
						_n( 'File integrity found %d changed, missing or unexpected core file.', 'File integrity found %d changed, missing or unexpected core files.', $issues, 'ab-security-shield' ),
						$issues
					),
					'url'  => AdminMenu::tab_url( 'scans', 'file-integrity' ),
					'link' => __( 'Review files', 'ab-security-shield' ),
				);
			}
		} elseif ( 'error' === $integrity['status'] ) {
			$items[] = array(
				'pill' => __( 'Could not verify', 'ab-security-shield' ),
				'tone' => 'warn',
				'text' => __( 'The last file-integrity scan could not download official checksums, so core files were not verified.', 'ab-security-shield' ),
				'url'  => AdminMenu::tab_url( 'scans', 'file-integrity' ),
				'link' => __( 'Review file integrity', 'ab-security-shield' ),
			);
		}

		$vuln = ( new VulnerabilityCheck() )->get_state();
		if ( (int) $vuln['last_run'] > 0 && (int) $vuln['counts']['vulnerable'] > 0 ) {
			$items[] = array(
				'pill' => __( 'Vulnerable', 'ab-security-shield' ),
				'tone' => 'danger',
				'text' => sprintf(
					/* translators: %d: vulnerable component count. */
					_n( '%d component has a known vulnerability.', '%d components have known vulnerabilities.', (int) $vuln['counts']['vulnerable'], 'ab-security-shield' ),
					(int) $vuln['counts']['vulnerable']
				),
				'url'  => AdminMenu::tab_url( 'scans', 'vulnerabilities' ),
				'link' => __( 'Review vulnerabilities', 'ab-security-shield' ),
			);
		} elseif ( (int) $vuln['last_run'] > 0 && ( time() - (int) $vuln['last_run'] ) > VulnerabilityCheck::CACHE_TTL ) {
			$items[] = array(
				'pill' => __( 'Expired', 'ab-security-shield' ),
				'tone' => 'warn',
				'text' => __( 'Vulnerability results are older than 24 hours and have expired; components are not currently verified.', 'ab-security-shield' ),
				'url'  => AdminMenu::tab_url( 'scans', 'vulnerabilities' ),
				'link' => __( 'Run a new check', 'ab-security-shield' ),
			);
		} elseif ( '' === ( $settings['vulnerability_api_key'] ?? '' ) ) {
			$items[] = array(
				'pill' => __( 'Not checked', 'ab-security-shield' ),
				'tone' => 'info',
				'text' => __( 'No WPScan API token is saved, so known vulnerabilities are not being checked.', 'ab-security-shield' ),
				'url'  => AdminMenu::tab_url( 'scans', 'vulnerabilities' ),
				'link' => __( 'Set up the check', 'ab-security-shield' ),
			);
		}

		if ( empty( $settings['two_factor_enabled'] ) && empty( $settings['passkeys_enabled'] ) ) {
			$items[] = array(
				'pill' => __( 'Off', 'ab-security-shield' ),
				'tone' => 'info',
				'text' => __( 'Two-factor authentication and passkeys are both off, so a stolen admin password is enough to sign in.', 'ab-security-shield' ),
				'url'  => AdminMenu::tab_url( 'access', 'two-factor' ),
				'link' => __( 'Review two-factor', 'ab-security-shield' ),
			);
		}

		if ( empty( $settings['activity_log_enabled'] ) ) {
			$items[] = array(
				'pill' => __( 'Off', 'ab-security-shield' ),
				'tone' => 'warn',
				'text' => __( 'The activity log is off, so logins, lockouts and changes are not being recorded.', 'ab-security-shield' ),
				'url'  => $this->settings_url( 'log' ),
				'link' => __( 'Review log settings', 'ab-security-shield' ),
			);
		}

		$summary = DatabaseCheck::last_summary();
		if ( null !== $summary && (int) $summary['warnings'] > 0 ) {
			$items[] = array(
				'pill' => __( 'Warnings', 'ab-security-shield' ),
				'tone' => 'warn',
				'text' => sprintf(
					/* translators: %d: database warning count. */
					_n( 'The last database check found %d warning.', 'The last database check found %d warnings.', (int) $summary['warnings'], 'ab-security-shield' ),
					(int) $summary['warnings']
				),
				'url'  => AdminMenu::tab_url( 'database', 'database' ),
				'link' => __( 'Review database', 'ab-security-shield' ),
			);
		}

		if ( 'agent' === ( $settings['central_role'] ?? 'standalone' )
			&& ! CentralManagement::is_bypassed()
			&& ! ( new CentralManagement() )->agent_is_paired() ) {
			$items[] = array(
				'pill' => __( 'Not paired', 'ab-security-shield' ),
				'tone' => 'warn',
				'text' => __( 'This site is a central-management agent but no hub is paired yet.', 'ab-security-shield' ),
				'url'  => add_query_arg( array( 'page' => CentralPage::SLUG ), admin_url( 'admin.php' ) ),
				'link' => __( 'Open Central', 'ab-security-shield' ),
			);
		}

		$license_status = ( new License() )->status();
		if ( in_array( $license_status['state'], array( 'grace', 'expired', 'revoked', 'invalid' ), true ) ) {
			$items[] = array(
				'pill' => 'grace' === $license_status['state'] ? __( 'License grace period', 'ab-security-shield' ) : __( 'License expired', 'ab-security-shield' ),
				'tone' => 'warn',
				'text' => sprintf(
					/* translators: %s: support email address. */
					__( 'Your license needs attention. Security features keep working and paired hub sites stay connected; only adding hub sites beyond the Free limit is affected. To renew, contact %s.', 'ab-security-shield' ),
					License::contact_email()
				),
				'url'  => SettingsPage::tab_url( 'license' ),
				'link' => __( 'Review license', 'ab-security-shield' ),
			);
		}

		return $items;
	}

	/**
	 * Module posture: pill plus one honest state line each.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return array<int,array<string,string>>
	 */
	private function posture_items( array $settings ) {
		$hardening_keys     = array(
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

		$alerts_email = '' !== ( $settings['alerts_email'] ?? '' )
			? (string) $settings['alerts_email']
			: (string) get_option( 'admin_email', '' );

		$waf_mode = isset( $settings['waf_mode'] ) ? (string) $settings['waf_mode'] : 'monitor';
		$bot_mode = isset( $settings['bot_mode'] ) ? (string) $settings['bot_mode'] : 'monitor';

		return array(
			array(
				'label'  => __( 'Web application firewall (WAF)', 'ab-security-shield' ),
				'pill'   => Waf::is_bypassed() ? __( 'Bypassed', 'ab-security-shield' ) : ( empty( $settings['waf_enabled'] ) ? __( 'Off', 'ab-security-shield' ) : ( 'block' === $waf_mode ? __( 'Block mode', 'ab-security-shield' ) : __( 'Not blocking', 'ab-security-shield' ) ) ),
				'tone'   => Waf::is_bypassed() ? 'danger' : ( empty( $settings['waf_enabled'] ) ? 'neutral' : ( 'block' === $waf_mode ? 'ok' : 'warn' ) ),
				'detail' => $this->waf_detail( $settings ),
				'url'    => AdminMenu::tab_url( 'firewall', 'waf' ),
				'link'   => __( 'Firewall settings', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Login protection', 'ab-security-shield' ),
				'pill'   => LoginProtection::is_bypassed() ? __( 'Bypassed', 'ab-security-shield' ) : ( empty( $settings['login_protection_enabled'] ) ? __( 'Off', 'ab-security-shield' ) : __( 'On', 'ab-security-shield' ) ),
				'tone'   => LoginProtection::is_bypassed() ? 'danger' : ( empty( $settings['login_protection_enabled'] ) ? 'neutral' : 'ok' ),
				'detail' => LoginProtection::is_bypassed()
					? __( 'Bypassed by the ABSS_DISABLE_LOGIN_PROTECTION constant in wp-config.php.', 'ab-security-shield' )
					: sprintf(
						/* translators: 1: maximum failed attempts, 2: lockout minutes, 3: current lockouts. */
						__( 'Lockout after %1$d failed attempts for %2$d minutes. Current lockouts: %3$d.', 'ab-security-shield' ),
						(int) $settings['login_max_attempts'],
						(int) $settings['login_lockout_minutes'],
						( new LoginProtection() )->count_current_lockouts()
					),
				'url'    => $this->settings_url( 'login' ),
				'link'   => __( 'Login settings', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Bot protection / CAPTCHA', 'ab-security-shield' ),
				'pill'   => BotProtection::is_bypassed() ? __( 'Bypassed', 'ab-security-shield' ) : ( empty( $settings['bot_protection_enabled'] ) ? __( 'Off', 'ab-security-shield' ) : ( 'block' === $bot_mode ? __( 'Block mode', 'ab-security-shield' ) : __( 'Not blocking', 'ab-security-shield' ) ) ),
				'tone'   => BotProtection::is_bypassed() ? 'danger' : ( empty( $settings['bot_protection_enabled'] ) ? 'neutral' : ( 'block' === $bot_mode ? 'ok' : 'warn' ) ),
				'detail' => $this->bot_detail( $settings ),
				'url'    => AdminMenu::tab_url( 'firewall', 'bots' ),
				'link'   => __( 'Bot protection', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Hardening', 'ab-security-shield' ),
				'pill'   => $hardening_selected > 0 ? __( 'On', 'ab-security-shield' ) : __( 'Off', 'ab-security-shield' ),
				'tone'   => $hardening_selected > 0 ? 'ok' : 'neutral',
				'detail' => sprintf(
					/* translators: 1: selected options, 2: total options. */
					__( '%1$d of %2$d hardening options selected. Risky options stay off until you turn them on.', 'ab-security-shield' ),
					$hardening_selected,
					$hardening_total
				),
				'url'    => $this->settings_url( 'hardening' ),
				'link'   => __( 'Hardening settings', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Two-factor & passkeys', 'ab-security-shield' ),
				'pill'   => ( ! empty( $settings['two_factor_enabled'] ) || ! empty( $settings['passkeys_enabled'] ) ) ? __( 'On', 'ab-security-shield' ) : __( 'Off', 'ab-security-shield' ),
				'tone'   => ( ! empty( $settings['two_factor_enabled'] ) || ! empty( $settings['passkeys_enabled'] ) ) ? 'ok' : 'neutral',
				'detail' => ( ! empty( $settings['two_factor_enabled'] ) || ! empty( $settings['passkeys_enabled'] ) )
					? ( ! empty( $settings['two_factor_require_admins'] )
						? __( 'Required for administrators (authenticator app or passkey). Enrol from your profile screen.', 'ab-security-shield' )
						: __( 'Optional per user. Enrol from your profile screen.', 'ab-security-shield' ) )
					: __( 'Switched off. Enable it, then enrol from your profile screen.', 'ab-security-shield' ),
				'url'    => AdminMenu::tab_url( 'access', 'two-factor' ),
				'link'   => __( 'Two-factor', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'File integrity', 'ab-security-shield' ),
				'pill'   => empty( $settings['file_integrity_enabled'] ) ? __( 'Off', 'ab-security-shield' ) : __( 'On', 'ab-security-shield' ),
				'tone'   => empty( $settings['file_integrity_enabled'] ) ? 'neutral' : 'ok',
				'detail' => $this->file_integrity_detail( $settings ),
				'url'    => AdminMenu::tab_url( 'scans', 'file-integrity' ),
				'link'   => __( 'File integrity', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Malware scan', 'ab-security-shield' ),
				'pill'   => 'cancelled' === ( new MalwareScan() )->get_state()['status']
					? __( 'Scan cancelled — partial', 'ab-security-shield' )
					: ( 'off' === ( $settings['malware_scan_schedule'] ?? 'weekly' ) ? __( 'Manual only', 'ab-security-shield' ) : __( 'Scheduled', 'ab-security-shield' ) ),
				'tone'   => 'cancelled' === ( new MalwareScan() )->get_state()['status'] ? 'warn' : ( 'off' === ( $settings['malware_scan_schedule'] ?? 'weekly' ) ? 'neutral' : 'ok' ),
				'detail' => $this->malware_detail( $settings ),
				'url'    => AdminMenu::tab_url( 'scans', 'malware' ),
				'link'   => __( 'Malware scan', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Vulnerability check', 'ab-security-shield' ),
				'pill'   => ( ! empty( $settings['vulnerability_check_enabled'] ) && '' !== ( $settings['vulnerability_api_key'] ?? '' ) ) ? __( 'On', 'ab-security-shield' ) : __( 'Not checking', 'ab-security-shield' ),
				'tone'   => ( ! empty( $settings['vulnerability_check_enabled'] ) && '' !== ( $settings['vulnerability_api_key'] ?? '' ) ) ? 'ok' : 'neutral',
				'detail' => $this->vulnerability_detail( $settings ),
				'url'    => AdminMenu::tab_url( 'scans', 'vulnerabilities' ),
				'link'   => __( 'Vulnerabilities', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Activity log', 'ab-security-shield' ),
				'pill'   => empty( $settings['activity_log_enabled'] ) ? __( 'Off', 'ab-security-shield' ) : __( 'On', 'ab-security-shield' ),
				'tone'   => empty( $settings['activity_log_enabled'] ) ? 'neutral' : 'ok',
				'detail' => sprintf(
					/* translators: 1: days log entries are kept, 2: total recorded events. */
					__( 'Entries kept for %1$d days. Events recorded: %2$d.', 'ab-security-shield' ),
					(int) $settings['activity_log_retention_days'],
					( new ActivityLog() )->count_events()
				),
				'url'    => add_query_arg( array( 'page' => ActivityLogPage::SLUG ), admin_url( 'admin.php' ) ),
				'link'   => __( 'Activity log', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Weekly security report', 'ab-security-shield' ),
				'pill'   => empty( $settings['weekly_report_enabled'] ) ? __( 'Off', 'ab-security-shield' ) : __( 'On', 'ab-security-shield' ),
				'tone'   => empty( $settings['weekly_report_enabled'] ) ? 'neutral' : 'ok',
				'detail' => $this->weekly_report_detail( $settings ) . ' ' . sprintf(
					/* translators: %s: alert/report recipient email. */
					__( 'Alerts go to %s.', 'ab-security-shield' ),
					$alerts_email
				),
				'url'    => $this->settings_url( 'alerts' ),
				'link'   => __( 'Alert settings', 'ab-security-shield' ),
			),
			$this->license_posture_item(),
		);
	}

	/**
	 * License posture card: tier pill plus honest state.
	 *
	 * @return array<string,string>
	 */
	private function license_posture_item() {
		$status = ( new License() )->status();
		$tiers  = array(
			'free'   => __( 'Free', 'ab-security-shield' ),
			'pro'    => __( 'Pro', 'ab-security-shield' ),
			'agency' => __( 'Agency', 'ab-security-shield' ),
		);
		$limit  = 0 === $status['sites_limit']
			? __( 'unlimited hub sites', 'ab-security-shield' )
			: sprintf(
				/* translators: %d: hub site limit. */
				_n( 'up to %d hub site', 'up to %d hub sites', $status['sites_limit'], 'ab-security-shield' ),
				$status['sites_limit']
			);
		if ( 'active' === $status['state'] ) {
			$detail = 0 === $status['expiry']
				? sprintf(
					/* translators: %s: hub site limit description. */
					__( 'Lifetime license, %s. Every security feature is included at every tier.', 'ab-security-shield' ),
					$limit
				)
				: sprintf(
					/* translators: 1: hub site limit description, 2: expiry date, 3: support email. */
					__( '%1$s. Expires %2$s. Renew via %3$s.', 'ab-security-shield' ),
					$limit,
					wp_date( get_option( 'date_format', 'Y-m-d' ), $status['expiry'] ),
					License::contact_email()
				);
			$tone = 'ok';
		} elseif ( 'grace' === $status['state'] ) {
			$detail = sprintf(
				/* translators: 1: grace days left, 2: support email. */
				__( 'Expired, in grace period (%1$d days left). Renew via %2$s — security features and paired sites keep working either way.', 'ab-security-shield' ),
				$status['grace_days_left'],
				License::contact_email()
			);
			$tone = 'warn';
		} elseif ( 'free' === $status['state'] ) {
			$detail = sprintf(
				/* translators: 1: hub site limit description, 2: support email. */
				__( 'Free tier: every security feature included, %1$s. For more hub sites, contact %2$s.', 'ab-security-shield' ),
				$limit,
				License::contact_email()
			);
			$tone = 'neutral';
		} else {
			$detail = sprintf(
				/* translators: %s: support email. */
				__( 'Free limits apply. Security features and paired sites keep working. For help, contact %s.', 'ab-security-shield' ),
				License::contact_email()
			);
			$tone = 'warn';
		}
		return array(
			'label'  => __( 'License', 'ab-security-shield' ),
			'pill'   => $tiers[ $status['tier'] ],
			'tone'   => $tone,
			'detail' => $detail,
			'url'    => SettingsPage::tab_url( 'license' ),
			'link'   => __( 'License settings', 'ab-security-shield' ),
		);
	}

	/**
	 * Bot posture detail: mode plus 7-day counters.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return string
	 */
	private function bot_detail( array $settings ) {
		if ( BotProtection::is_bypassed() ) {
			return __( 'Bypassed by the ABSS_DISABLE_BOT_PROTECTION constant in wp-config.php.', 'ab-security-shield' );
		}
		if ( empty( $settings['bot_protection_enabled'] ) ) {
			return __( 'Switched off. Covered forms get no honeypot, timing or CAPTCHA checks.', 'ab-security-shield' );
		}
		$stats = ( new BotProtection() )->stats_last_7_days();
		return sprintf(
			/* translators: 1: mode, 2: blocked in 7 days, 3: monitored in 7 days. */
			__( 'Mode: %1$s. Last 7 days: %2$d blocked, %3$d monitored.', 'ab-security-shield' ),
			'block' === ( $settings['bot_mode'] ?? 'monitor' ) ? __( 'block', 'ab-security-shield' ) : __( 'monitor (nothing blocked)', 'ab-security-shield' ),
			(int) $stats['blocked'],
			(int) $stats['monitored']
		);
	}

	/**
	 * Format a timestamp in the site date/time format.
	 *
	 * @param int $timestamp Unix timestamp.
	 * @return string Formatted date/time, or empty for 0.
	 */
	private function format_datetime( $timestamp ) {
		if ( (int) $timestamp <= 0 ) {
			return '';
		}
		$format = get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' );
		return (string) wp_date( $format, (int) $timestamp );
	}

	/**
	 * WAF posture detail: mode plus today's counters.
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
			__( 'Mode: %1$s. Today: %2$d monitored, %3$d blocked. Coverage today (aggregated, approximate): %4$d inspected, %5$d partial, %6$d skipped, %7$d oversized. See the activity log for rule details.', 'ab-security-shield' ),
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
	 * Weekly report posture detail: schedule and last sent.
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
	 * File integrity posture detail: schedule plus last result.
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
			return $detail . ' ' . __( 'See the file integrity tab.', 'ab-security-shield' );
		}

		if ( 'error' === $state['status'] ) {
			return __( 'Last scan could not verify: official checksums could not be downloaded.', 'ab-security-shield' );
		}

		if ( 'running' === $state['status'] ) {
			return __( 'Scan in progress. See the file integrity tab.', 'ab-security-shield' );
		}

		return sprintf(
			/* translators: %s: scan schedule, e.g. daily. */
			__( 'Scheduled: %s. No scan has run yet.', 'ab-security-shield' ),
			$settings['file_integrity_schedule']
		);
	}

	/**
	 * Malware scan posture detail: schedule plus last result.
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
				__( 'Scheduled: %1$s. Last scan: %2$d critical, %3$d high findings; %4$d components could not be checksum-verified. See the malware scan tab.', 'ab-security-shield' ),
				$settings['malware_scan_schedule'],
				(int) $counts['critical'],
				(int) $counts['high'],
				(int) $counts['unverifiable']
			);
		}

		if ( 'running' === $state['status'] ) {
			return __( 'Scan in progress. See the malware scan tab.', 'ab-security-shield' );
		}

		if ( 'cancelled' === $state['status'] ) {
			return __( 'Last scan was cancelled — partial findings only, site not fully checked. Run it again from the malware scan tab.', 'ab-security-shield' );
		}

		if ( 'error' === $state['status'] ) {
			return __( 'Last scan could not verify. See the malware scan tab.', 'ab-security-shield' );
		}

		return sprintf(
			/* translators: %s: scan schedule, e.g. weekly. */
			__( 'Scheduled: %s. No scan has run yet. See the malware scan tab.', 'ab-security-shield' ),
			$settings['malware_scan_schedule']
		);
	}

	/**
	 * Vulnerability posture detail from the last check state.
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
			return __( 'No check has run yet. See the vulnerabilities tab.', 'ab-security-shield' );
		}

		return sprintf(
			/* translators: 1: vulnerable count, 2: not-checked count. */
			__( 'Last check: %1$d vulnerable, %2$d not checked. See the vulnerabilities tab.', 'ab-security-shield' ),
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
		return SettingsPage::url_for_section( $section );
	}
}
