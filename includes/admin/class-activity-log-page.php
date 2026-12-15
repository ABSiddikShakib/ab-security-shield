<?php
/**
 * Activity log admin page: Timeline, Incidents and Chain
 * Verification tabs over the hash-chained event table.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\ActivityCorrelation;
use ABSecurityShield\ActivityLog;

defined( 'ABSPATH' ) || exit;

/**
 * Renders the activity log screen.
 */
class ActivityLogPage {

	/**
	 * Page slug.
	 */
	const SLUG = 'ab-security-shield-activity-log';

	/**
	 * Rows per page.
	 */
	const PER_PAGE = 20;

	/**
	 * Event types shown as incidents.
	 *
	 * @var string[]
	 */
	const INCIDENT_TYPES = array( 'suspicious_activity', 'credential_stuffing', 'suspicious_login' );

	/**
	 * Render the activity log.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		$log = new ActivityLog();

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only tab/filter/pagination parameters on an admin screen; values are whitelist-validated or cast and never change state.
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : '';
		if ( ! in_array( $tab, array( 'timeline', 'incidents', 'chain' ), true ) ) {
			$tab = isset( $_GET['abss-chain'] ) ? 'chain' : 'timeline';
		}
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		$tabs = array(
			'timeline'  => array(
				'label' => __( 'Timeline', 'ab-security-shield' ),
				'url'   => add_query_arg(
					array(
						'page' => self::SLUG,
						'tab'  => 'timeline',
					),
					admin_url( 'admin.php' )
				),
			),
			'incidents' => array(
				'label' => __( 'Incidents', 'ab-security-shield' ),
				'url'   => add_query_arg(
					array(
						'page' => self::SLUG,
						'tab'  => 'incidents',
					),
					admin_url( 'admin.php' )
				),
			),
			'chain'     => array(
				'label' => __( 'Chain Verification', 'ab-security-shield' ),
				'url'   => add_query_arg(
					array(
						'page' => self::SLUG,
						'tab'  => 'chain',
					),
					admin_url( 'admin.php' )
				),
			),
		);

		?>
		<div class="wrap abss-wrap">
			<h1><?php echo esc_html__( 'Activity Log', 'ab-security-shield' ); ?></h1>
			<p><?php echo esc_html__( 'Security events recorded by this plugin. Passwords, tokens and API keys are never logged. Entries are deleted automatically after the retention period in settings.', 'ab-security-shield' ); ?></p>
			<?php
			$tabs_html = Ui::tabs( $tabs, $tab, __( 'Activity log sections', 'ab-security-shield' ) );
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::tabs() escapes labels and URLs.
			echo $tabs_html;
			?>
			<?php
			if ( 'incidents' === $tab ) {
				$this->render_incidents( $log );
			} elseif ( 'chain' === $tab ) {
				$this->render_chain( $log );
			} else {
				$this->render_timeline( $log );
			}
			?>
		</div>
		<?php
	}

	/**
	 * Timeline tab: filters plus the paginated event table.
	 *
	 * @param ActivityLog $log Log reader.
	 * @return void
	 */
	private function render_timeline( ActivityLog $log ) {
		$event_types = ActivityLog::event_types();
		$categories  = $this->categories();
		$severities  = $this->severities();

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only filters; whitelist-validated/sanitised below and never change state.
		$filter   = isset( $_GET['abss_event'] ) ? sanitize_key( wp_unslash( $_GET['abss_event'] ) ) : '';
		$category = isset( $_GET['abss_category'] ) ? sanitize_key( wp_unslash( $_GET['abss_category'] ) ) : '';
		$severity = isset( $_GET['abss_severity'] ) ? sanitize_key( wp_unslash( $_GET['abss_severity'] ) ) : '';
		$ip       = isset( $_GET['abss_ip'] ) ? sanitize_text_field( wp_unslash( $_GET['abss_ip'] ) ) : '';
		$user     = isset( $_GET['abss_user'] ) ? sanitize_text_field( wp_unslash( $_GET['abss_user'] ) ) : '';
		$from     = isset( $_GET['abss_from'] ) ? sanitize_text_field( wp_unslash( $_GET['abss_from'] ) ) : '';
		$to       = isset( $_GET['abss_to'] ) ? sanitize_text_field( wp_unslash( $_GET['abss_to'] ) ) : '';
		$page     = isset( $_GET['paged'] ) ? max( 1, (int) $_GET['paged'] ) : 1;
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		if ( '' !== $filter && ! isset( $event_types[ $filter ] ) ) {
			$filter = '';
		}
		if ( '' !== $category && ! isset( $categories[ $category ] ) ) {
			$category = '';
		}
		if ( '' !== $severity && ! isset( $severities[ $severity ] ) ) {
			$severity = '';
		}
		if ( '' !== $ip && false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			$ip = '';
		}
		foreach ( array( 'from', 'to' ) as $bound ) {
			if ( '' !== $$bound && ! preg_match( '/^\d{4}-\d{2}-\d{2}$/', $$bound ) ) {
				$$bound = '';
			}
		}

		// Intersect the type sets chosen by event/category/severity.
		$type_set = null;
		if ( '' !== $filter ) {
			$type_set = array( $filter );
		}
		if ( '' !== $category ) {
			$type_set = null === $type_set
				? $categories[ $category ]['types']
				: array_values( array_intersect( $type_set, $categories[ $category ]['types'] ) );
		}
		if ( '' !== $severity ) {
			$type_set = null === $type_set
				? $severities[ $severity ]['types']
				: array_values( array_intersect( $type_set, $severities[ $severity ]['types'] ) );
		}

		$filters = array(
			'ip'        => $ip,
			'user'      => $user,
			'date_from' => $from,
			'date_to'   => $to,
		);
		if ( null !== $type_set ) {
			$filters['event_types'] = $type_set;
		}

		$result      = $log->query_events( $filters, $page, self::PER_PAGE );
		$total       = $result['total'];
		$total_pages = max( 1, (int) ceil( $total / self::PER_PAGE ) );
		if ( $page > $total_pages ) {
			$page   = $total_pages;
			$result = $log->query_events( $filters, $page, self::PER_PAGE );
		}
		$events = $result['rows'];

		$clear_url = add_query_arg(
			array(
				'page' => self::SLUG,
				'tab'  => 'timeline',
			),
			admin_url( 'admin.php' )
		);
		$current   = array_filter(
			array(
				'abss_event'    => $filter,
				'abss_category' => $category,
				'abss_severity' => $severity,
				'abss_ip'       => $ip,
				'abss_user'     => $user,
				'abss_from'     => $from,
				'abss_to'       => $to,
			)
		);
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Filter events', 'ab-security-shield' ) ); ?>
		<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" class="abss-filter-form">
			<input type="hidden" name="page" value="<?php echo esc_attr( self::SLUG ); ?>" />
			<input type="hidden" name="tab" value="timeline" />
			<p>
				<label for="abss-event-filter"><?php echo esc_html__( 'Event type', 'ab-security-shield' ); ?></label>
				<select id="abss-event-filter" name="abss_event">
					<option value=""><?php echo esc_html__( 'All events', 'ab-security-shield' ); ?></option>
					<?php foreach ( $event_types as $type => $label ) : ?>
						<option value="<?php echo esc_attr( $type ); ?>" <?php selected( $filter, $type ); ?>>
							<?php echo esc_html( $label ); ?>
						</option>
					<?php endforeach; ?>
				</select>
				<label for="abss-category-filter"><?php echo esc_html__( 'Category', 'ab-security-shield' ); ?></label>
				<select id="abss-category-filter" name="abss_category">
					<option value=""><?php echo esc_html__( 'All categories', 'ab-security-shield' ); ?></option>
					<?php foreach ( $categories as $key => $cat ) : ?>
						<option value="<?php echo esc_attr( $key ); ?>" <?php selected( $category, $key ); ?>>
							<?php echo esc_html( $cat['label'] ); ?>
						</option>
					<?php endforeach; ?>
				</select>
				<label for="abss-severity-filter"><?php echo esc_html__( 'Severity', 'ab-security-shield' ); ?></label>
				<select id="abss-severity-filter" name="abss_severity">
					<option value=""><?php echo esc_html__( 'All severities', 'ab-security-shield' ); ?></option>
					<?php foreach ( $severities as $key => $sev ) : ?>
						<option value="<?php echo esc_attr( $key ); ?>" <?php selected( $severity, $key ); ?>>
							<?php echo esc_html( $sev['label'] ); ?>
						</option>
					<?php endforeach; ?>
				</select>
			</p>
			<p>
				<label for="abss-ip-filter"><?php echo esc_html__( 'IP address', 'ab-security-shield' ); ?></label>
				<input type="text" id="abss-ip-filter" name="abss_ip" value="<?php echo esc_attr( $ip ); ?>" placeholder="203.0.113.10" />
				<label for="abss-user-filter"><?php echo esc_html__( 'User', 'ab-security-shield' ); ?></label>
				<input type="text" id="abss-user-filter" name="abss_user" value="<?php echo esc_attr( $user ); ?>" />
				<label for="abss-from-filter"><?php echo esc_html__( 'From', 'ab-security-shield' ); ?></label>
				<input type="date" id="abss-from-filter" name="abss_from" value="<?php echo esc_attr( $from ); ?>" />
				<label for="abss-to-filter"><?php echo esc_html__( 'To', 'ab-security-shield' ); ?></label>
				<input type="date" id="abss-to-filter" name="abss_to" value="<?php echo esc_attr( $to ); ?>" />
				<?php submit_button( __( 'Filter', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
				<?php if ( ! empty( $current ) ) : ?>
					<a class="button" href="<?php echo esc_url( $clear_url ); ?>"><?php echo esc_html__( 'Clear filters', 'ab-security-shield' ); ?></a>
				<?php endif; ?>
			</p>
			<p class="description"><?php echo esc_html__( 'Dates are UTC (the log storage timezone). Severity and category are groupings of event types, shown as a pill on each row.', 'ab-security-shield' ); ?></p>
		</form>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>

		<?php if ( empty( $events ) ) : ?>
			<p><strong><?php echo esc_html__( 'No events match these filters.', 'ab-security-shield' ); ?></strong></p>
		<?php else : ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_open(); ?>
				<thead>
					<tr>
						<th scope="col"><?php echo esc_html__( 'Time', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Severity', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Event', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'User', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'IP address', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Description', 'ab-security-shield' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $events as $event ) : ?>
						<tr>
							<td><?php echo esc_html( $this->format_time( $event->created_at ) ); ?></td>
							<td><?php $this->render_severity_pill( (string) $event->event_type ); ?></td>
							<td><?php echo esc_html( isset( $event_types[ $event->event_type ] ) ? $event_types[ $event->event_type ] : $event->event_type ); ?></td>
							<td>
								<?php
								echo esc_html(
									'' !== $event->user_login
										? $event->user_login . ( (int) $event->user_id > 0 ? ' (#' . (int) $event->user_id . ')' : '' )
										: '—'
								);
								?>
							</td>
							<td>
								<?php if ( '' !== $event->ip_address ) : ?>
									<code><?php echo esc_html( $event->ip_address ); ?></code>
								<?php else : ?>
									—
								<?php endif; ?>
							</td>
							<td><?php echo esc_html( $event->description ); ?></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_close(); ?>

			<p class="abss-pagination">
				<?php
				/* translators: 1: current page, 2: total pages, 3: total events. */
				echo esc_html( sprintf( __( 'Page %1$d of %2$d (%3$d events)', 'ab-security-shield' ), $page, $total_pages, $total ) );
				?>
				<?php if ( $page > 1 ) : ?>
					<a href="<?php echo esc_url( $this->page_url( $page - 1, $current ) ); ?>"><?php echo esc_html__( 'Previous', 'ab-security-shield' ); ?></a>
				<?php endif; ?>
				<?php if ( $page < $total_pages ) : ?>
					<a href="<?php echo esc_url( $this->page_url( $page + 1, $current ) ); ?>"><?php echo esc_html__( 'Next', 'ab-security-shield' ); ?></a>
				<?php endif; ?>
			</p>
		<?php endif; ?>
		<?php
	}

	/**
	 * Incidents tab: correlated suspicious activity cards.
	 *
	 * @param ActivityLog $log Log reader.
	 * @return void
	 */
	private function render_incidents( ActivityLog $log ) {
		$event_types = ActivityLog::event_types();
		$enabled     = ( new ActivityCorrelation() )->is_enabled();
		$result      = $log->query_events(
			array( 'event_types' => self::INCIDENT_TYPES ),
			1,
			50
		);
		?>
		<p>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
			<?php echo Ui::pill( $enabled ? __( 'Correlation on', 'ab-security-shield' ) : __( 'Correlation off', 'ab-security-shield' ), $enabled ? 'ok' : 'warn' ); ?>
			<?php echo esc_html__( 'Incidents are correlated events (suspicious activity, credential stuffing, suspicious logins) recorded by the correlation engine. They are evidence to investigate, not proof of compromise on their own.', 'ab-security-shield' ); ?>
		</p>
		<?php if ( empty( $result['rows'] ) ) : ?>
			<p><strong><?php echo esc_html__( 'No incidents recorded.', 'ab-security-shield' ); ?></strong></p>
		<?php else : ?>
			<div class="abss-grid abss-incidents">
				<?php foreach ( $result['rows'] as $event ) : ?>
					<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
					<?php echo Ui::card_open( isset( $event_types[ $event->event_type ] ) ? $event_types[ $event->event_type ] : (string) $event->event_type, 'abss-incident-card', 3 ); ?>
					<p>
						<?php $this->render_severity_pill( (string) $event->event_type ); ?>
						<?php echo esc_html( $this->format_time( $event->created_at ) ); ?>
					</p>
					<p><?php echo esc_html( $event->description ); ?></p>
					<p class="description">
						<?php
						echo esc_html(
							sprintf(
								/* translators: 1: username or dash, 2: IP address or dash. */
								__( 'User: %1$s · IP: %2$s', 'ab-security-shield' ),
								'' !== $event->user_login ? $event->user_login : '—',
								'' !== $event->ip_address ? $event->ip_address : '—'
							)
						);
						?>
					</p>
					<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
					<?php echo Ui::card_close(); ?>
				<?php endforeach; ?>
			</div>
			<?php if ( $result['total'] > count( $result['rows'] ) ) : ?>
				<p class="description"><?php echo esc_html__( 'Showing the 50 most recent incidents; use the Timeline filters for older ones.', 'ab-security-shield' ); ?></p>
			<?php endif; ?>
		<?php endif; ?>
		<?php
	}

	/**
	 * Chain Verification tab: verify form, last result and
	 * what verification does and does not prove.
	 *
	 * @param ActivityLog $log Log reader.
	 * @return void
	 */
	private function render_chain( ActivityLog $log ) {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only status flags after a nonce-verified verify redirect; values cast/compared only.
		$chain         = isset( $_GET['abss-chain'] ) ? sanitize_key( wp_unslash( $_GET['abss-chain'] ) ) : '';
		$chain_checked = isset( $_GET['abss-chain-checked'] ) ? absint( wp_unslash( $_GET['abss-chain-checked'] ) ) : 0;
		$chain_prefix  = isset( $_GET['abss-chain-prefix'] ) ? absint( wp_unslash( $_GET['abss-chain-prefix'] ) ) : 0;
		$chain_broken  = isset( $_GET['abss-chain-broken'] ) ? absint( wp_unslash( $_GET['abss-chain-broken'] ) ) : 0;
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		$chain_state = $log->chain_state();
		?>
		<?php if ( 'ok' === $chain ) : ?>
			<div class="notice notice-success is-dismissible"><p>
				<?php
				/* translators: 1: verified row count, 2: unverifiable older row count. */
				echo esc_html( sprintf( __( 'Hash chain verified for %1$d row(s). %2$d older row(s) predate the chain (or were pruned) and cannot be verified — they are not claimed as verified.', 'ab-security-shield' ), $chain_checked, $chain_prefix ) );
				?>
			</p></div>
		<?php elseif ( 'broken' === $chain ) : ?>
			<div class="notice notice-error is-dismissible"><p>
				<?php
				/* translators: %d: log row ID where verification failed. */
				echo esc_html( sprintf( __( 'Hash chain verification FAILED at row #%d: a row was edited, deleted or reordered, or its hash was stripped. Treat this as possible tampering and investigate. (An attacker with the site salts and database write access could re-chain, so a passing check is evidence integrity, not proof against full compromise.)', 'ab-security-shield' ), $chain_broken ) );
				?>
			</p></div>
		<?php endif; ?>

		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Verify the hash chain', 'ab-security-shield' ) ); ?>
		<p>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
			<?php echo Ui::pill( $chain_state['last_verified_at'] > 0 ? ( $chain_state['ok'] ? __( 'Chain intact at last check', 'ab-security-shield' ) : __( 'CHAIN BROKEN at last check', 'ab-security-shield' ) ) : __( 'Not verified yet', 'ab-security-shield' ), $chain_state['last_verified_at'] > 0 ? ( $chain_state['ok'] ? 'ok' : 'danger' ) : 'warn' ); ?>
		</p>
		<p class="description">
			<?php
			if ( $chain_state['last_verified_at'] > 0 ) {
				echo esc_html(
					sprintf(
						/* translators: 1: date/time, 2: result, 3: checked rows, 4: unverifiable rows. */
						__( 'Last verification: %1$s — %2$s (%3$d row(s) checked, %4$d unverifiable older row(s)).', 'ab-security-shield' ),
						wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), $chain_state['last_verified_at'] ),
						$chain_state['ok'] ? __( 'chain intact', 'ab-security-shield' ) : __( 'CHAIN BROKEN', 'ab-security-shield' ),
						$chain_state['checked'],
						$chain_state['unverifiable_prefix']
					)
				);
			} else {
				echo esc_html__( 'The hash chain has not been verified yet; the first daily verification runs within a day, or verify now below.', 'ab-security-shield' );
			}
			?>
		</p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="abss_verify_log_chain" />
			<?php wp_nonce_field( 'abss_verify_log_chain' ); ?>
			<?php submit_button( __( 'Verify hash chain', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			<span class="description"><?php echo esc_html__( 'Checks that stored rows have not been edited, deleted or reordered since they were written. Verification also runs daily automatically (Settings > Activity log) and alerts on a break.', 'ab-security-shield' ); ?></span>
		</form>
		<p class="description"><?php echo esc_html__( 'Honest limit: an attacker with the site salts and database write access could re-chain edited rows, so a passing check is evidence of integrity, not proof against full compromise. Older rows that predate the chain are reported as unverifiable, never as verified.', 'ab-security-shield' ); ?></p>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>
		<?php
	}

	/**
	 * Category groupings of event types (presentation only).
	 *
	 * @return array<string,array{label:string,types:string[]}>
	 */
	private function categories() {
		return array(
			'login'    => array(
				'label' => __( 'Login & access', 'ab-security-shield' ),
				'types' => array( 'admin_login', 'failed_login', 'lockout_created', 'lockout_unlocked', 'ip_blocked', 'suspicious_login', 'credential_stuffing', 'sessions_revoked', 'two_factor_enabled', 'two_factor_disabled', 'two_factor_step_up_failed', 'passkey_registered', 'passkey_removed', 'passkey_clone_suspected' ),
			),
			'firewall' => array(
				'label' => __( 'Firewall & bots', 'ab-security-shield' ),
				'types' => array( 'waf_monitored', 'waf_blocked', 'waf_oversized', 'waf_rate_limited', 'waf_learning', 'waf_upload_blocked', 'waf_param_pollution', 'waf_svg_sanitized', 'waf_rule_feed_updated', 'waf_rule_feed_failed', 'bot_blocked', 'bot_monitored', 'bot_captcha_error', 'threat_feed_updated', 'threat_feed_failed', 'threat_report_sent', 'threat_report_failed' ),
			),
			'scans'    => array(
				'label' => __( 'Scans & integrity', 'ab-security-shield' ),
				'types' => array( 'file_integrity_completed', 'file_integrity_issues', 'file_integrity_error', 'vulnerability_found', 'vulnerability_check_completed', 'vulnerability_check_error', 'malware_scan_completed', 'malware_found', 'malware_scan_error', 'malware_scan_cancelled', 'malware_allowlist_changed', 'quarantine_file', 'quarantine_restored', 'quarantine_deleted', 'quarantine_reconcile_issue', 'baseline_created', 'baseline_deleted', 'baseline_changes', 'baseline_tampered', 'baseline_unsigned', 'integrity_watchdog_change', 'suspicious_cron', 'plugin_auto_updated', 'plugin_auto_update_failed', 'plugin_auto_update_skipped', 'theme_auto_updated', 'theme_auto_update_failed', 'theme_auto_update_skipped' ),
			),
			'users'    => array(
				'label' => __( 'Users & site changes', 'ab-security-shield' ),
				'types' => array( 'user_created', 'user_deleted', 'user_role_changed', 'plugin_installed', 'plugin_activated', 'plugin_deactivated', 'plugin_deleted', 'plugin_updated', 'theme_installed', 'theme_activated', 'theme_deleted', 'theme_updated', 'core_updated' ),
			),
			'settings' => array(
				'label' => __( 'Settings & setup', 'ab-security-shield' ),
				'types' => array( 'settings_changed', 'settings_reset', 'settings_imported', 'setup_wizard_step', 'setup_wizard_completed', 'setup_wizard_skipped', 'activity_log_chain_broken', 'activity_log_chain_verified', 'alert_failed', 'weekly_report_sent', 'weekly_report_failed', 'suspicious_activity' ),
			),
			'central'  => array(
				'label' => __( 'Central management', 'ab-security-shield' ),
				'types' => array( 'central_paired', 'central_revoked', 'central_auth_failed', 'central_settings_pushed', 'central_scan_triggered', 'central_site_added', 'central_site_removed', 'central_site_alert', 'central_hub_action' ),
			),
			'backup'   => array(
				'label' => __( 'Database & backup', 'ab-security-shield' ),
				'types' => array( 'database_cleanup', 'backup_created', 'backup_failed', 'backup_restored', 'backup_restore_failed', 'backup_deleted', 'backup_imported', 'backup_downloaded' ),
			),
		);
	}

	/**
	 * Severity groupings of event types (presentation only).
	 * Every known type not listed is Info.
	 *
	 * @return array<string,array{label:string,types:string[]}>
	 */
	private function severities() {
		$critical = array( 'malware_found', 'vulnerability_found', 'activity_log_chain_broken', 'baseline_tampered', 'suspicious_activity', 'credential_stuffing', 'passkey_clone_suspected', 'central_auth_failed' );
		$high     = array( 'lockout_created', 'ip_blocked', 'waf_blocked', 'waf_upload_blocked', 'bot_blocked', 'file_integrity_issues', 'baseline_changes', 'integrity_watchdog_change', 'suspicious_login', 'suspicious_cron', 'quarantine_file', 'quarantine_reconcile_issue', 'two_factor_disabled', 'two_factor_step_up_failed', 'user_deleted', 'user_role_changed', 'central_site_alert', 'backup_restore_failed', 'plugin_auto_update_failed', 'theme_auto_update_failed' );
		$medium   = array( 'failed_login', 'waf_monitored', 'waf_rate_limited', 'waf_oversized', 'waf_param_pollution', 'bot_monitored', 'bot_captcha_error', 'settings_changed', 'settings_imported', 'settings_reset', 'file_integrity_error', 'vulnerability_check_error', 'malware_scan_error', 'baseline_unsigned', 'baseline_deleted', 'quarantine_deleted', 'alert_failed', 'waf_rule_feed_failed', 'threat_feed_failed', 'sessions_revoked', 'central_settings_pushed', 'central_revoked', 'backup_failed' );
		$info     = array_values( array_diff( array_keys( ActivityLog::event_types() ), $critical, $high, $medium ) );
		return array(
			'critical' => array(
				'label' => __( 'Critical', 'ab-security-shield' ),
				'types' => $critical,
			),
			'high'     => array(
				'label' => __( 'High', 'ab-security-shield' ),
				'types' => $high,
			),
			'medium'   => array(
				'label' => __( 'Medium', 'ab-security-shield' ),
				'types' => $medium,
			),
			'info'     => array(
				'label' => __( 'Info', 'ab-security-shield' ),
				'types' => $info,
			),
		);
	}

	/**
	 * Severity pill for one event type.
	 *
	 * @param string $event_type Event type key.
	 * @return void
	 */
	private function render_severity_pill( $event_type ) {
		$tones = array(
			'critical' => 'danger',
			'high'     => 'warn',
			'medium'   => 'info',
			'info'     => 'neutral',
		);
		foreach ( $this->severities() as $key => $severity ) {
			if ( in_array( $event_type, $severity['types'], true ) ) {
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
				echo Ui::pill( $severity['label'], $tones[ $key ] );
				return;
			}
		}
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
		echo Ui::pill( __( 'Info', 'ab-security-shield' ), 'neutral' );
	}

	/**
	 * Verify the hash chain: capability, nonce, verify, redirect.
	 *
	 * @return void
	 */
	public function handle_verify_chain() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}
		check_admin_referer( 'abss_verify_log_chain' );

		$result = ( new ActivityLog() )->verify_chain_scheduled();

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'               => self::SLUG,
					'tab'                => 'chain',
					'abss-chain'         => ! empty( $result['ok'] ) ? 'ok' : 'broken',
					'abss-chain-checked' => (int) $result['checked'],
					'abss-chain-prefix'  => (int) $result['unverifiable_prefix'],
					'abss-chain-broken'  => (int) $result['broken_at_id'],
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * URL for a timeline page with the current filters.
	 *
	 * @param int                  $page    Page number.
	 * @param array<string,string> $current Active filter params.
	 * @return string
	 */
	private function page_url( $page, array $current ) {
		return add_query_arg(
			array_merge(
				array(
					'page'  => self::SLUG,
					'tab'   => 'timeline',
					'paged' => $page,
				),
				$current
			),
			admin_url( 'admin.php' )
		);
	}

	/**
	 * Format a stored UTC datetime in the site timezone.
	 *
	 * @param string $utc_datetime Stored UTC datetime.
	 * @return string
	 */
	private function format_time( $utc_datetime ) {
		$timestamp = strtotime( $utc_datetime . ' UTC' );

		if ( false === $timestamp ) {
			return (string) $utc_datetime;
		}

		$format = get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' );

		return wp_date( $format, $timestamp );
	}
}
