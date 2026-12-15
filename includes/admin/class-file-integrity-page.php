<?php
/**
 * File integrity admin page: scan status, findings, manual run.
 *
 * Report only — this plugin never repairs or deletes core files.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\FileIntegrity;
use ABSecurityShield\IntegrityWatchdog;

defined( 'ABSPATH' ) || exit;

/**
 * Renders file integrity results and handles manual scans.
 */
class FileIntegrityPage {

	/**
	 * Page slug.
	 */
	const SLUG = 'ab-security-shield-file-integrity';

	/**
	 * Render the page.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		$integrity = new FileIntegrity();
		$state     = $integrity->get_state();
		$counts    = $state['counts'];
		$issues    = (int) $counts['modified'] + (int) $counts['missing'] + (int) $counts['unexpected'];

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag after a nonce-verified scan redirect; value only compared, never output.
		$just_ran = isset( $_GET['abss-scanned'] ) && '1' === sanitize_text_field( wp_unslash( $_GET['abss-scanned'] ) );

		?>

			<p><?php echo esc_html__( 'Compares WordPress core files against the official checksums published by WordPress.org for your exact version and locale. Only your WordPress version and locale are sent to WordPress.org. wp-content is not checked. This plugin reports findings only — it never repairs or deletes core files automatically. For a changed core file, reinstall WordPress from Dashboard > Updates or restore from a known-clean backup; quarantine (Malware Scan page) is for non-core files and refuses core-critical files and wp-config.php.', 'ab-security-shield' ); ?></p>

			<?php if ( $just_ran ) : ?>
				<div class="notice notice-info is-dismissible">
					<p><?php echo esc_html__( 'Scan run finished or paused for continuation. Current status is shown below.', 'ab-security-shield' ); ?></p>
				</div>
			<?php endif; ?>

			<?php if ( 'error' === $state['status'] ) : ?>
				<div class="notice notice-error">
					<p><strong><?php echo esc_html__( 'Could not verify.', 'ab-security-shield' ); ?></strong> <?php echo esc_html( $state['error'] ); ?></p>
				</div>
			<?php elseif ( 'running' === $state['status'] ) : ?>
				<div class="notice notice-info">
					<p>
						<?php
						/* translators: 1: files checked so far, 2: total files. */
						echo esc_html( sprintf( __( 'Scan in progress: %1$d of %2$d files checked. It continues automatically in the background.', 'ab-security-shield' ), $state['checked'], $state['total'] ) );
						?>
					</p>
				</div>
			<?php elseif ( 'complete' === $state['status'] && $issues > 0 ) : ?>
				<div class="notice notice-warning">
					<p>
						<strong><?php echo esc_html__( 'Issues found.', 'ab-security-shield' ); ?></strong>
						<?php echo esc_html__( 'Modified or unexpected core files can mean a hack, but also a manual edit, a host patch or an incomplete update. Compare against a fresh WordPress download, check the activity log around the change, and reinstall core from Dashboard > Updates if you cannot explain a change. Do not delete files until you know what they are.', 'ab-security-shield' ); ?>
					</p>
				</div>
			<?php elseif ( 'complete' === $state['status'] ) : ?>
				<div class="notice notice-success">
					<p><?php echo esc_html__( 'No modified, missing or unexpected core files found in the last completed scan.', 'ab-security-shield' ); ?></p>
				</div>
			<?php else : ?>
				<div class="notice notice-info">
					<p><?php echo esc_html__( 'No scan has run yet.', 'ab-security-shield' ); ?></p>
				</div>
			<?php endif; ?>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Core checksums', 'ab-security-shield' ) ); ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_open(); ?>
				<tbody>
					<tr>
						<th scope="row"><?php echo esc_html__( 'Status', 'ab-security-shield' ); ?></th>
						<td>
							<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
							<?php echo Ui::pill( $this->status_label( $state['status'] ), 'complete' === $state['status'] && 0 === $issues ? 'ok' : ( 'error' === $state['status'] || $issues > 0 ? 'danger' : 'warn' ) ); ?>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php echo esc_html__( 'Scan state', 'ab-security-shield' ); ?></th>
						<td><?php echo esc_html( $this->status_label( $state['status'] ) ); ?></td>
					</tr>
					<tr>
						<th scope="row"><?php echo esc_html__( 'Last completed scan', 'ab-security-shield' ); ?></th>
						<td><?php echo esc_html( $state['finished_at'] ? $this->format_time( (int) $state['finished_at'] ) : __( 'Never', 'ab-security-shield' ) ); ?></td>
					</tr>
					<tr>
						<th scope="row"><?php echo esc_html__( 'WordPress version / locale', 'ab-security-shield' ); ?></th>
						<td><?php echo esc_html( '' !== $state['version'] ? $state['version'] . ' / ' . $state['locale'] : '—' ); ?></td>
					</tr>
					<tr>
						<th scope="row"><?php echo esc_html__( 'Files checked', 'ab-security-shield' ); ?></th>
						<td><?php echo esc_html( (string) (int) $state['checked'] ); ?></td>
					</tr>
					<tr>
						<th scope="row"><?php echo esc_html__( 'Modified / missing / unexpected', 'ab-security-shield' ); ?></th>
						<td><?php echo esc_html( (int) $counts['modified'] . ' / ' . (int) $counts['missing'] . ' / ' . (int) $counts['unexpected'] ); ?></td>
					</tr>
					<tr>
						<th scope="row"><?php echo esc_html__( 'Could not verify', 'ab-security-shield' ); ?></th>
						<td><?php echo esc_html( (string) (int) $counts['unverifiable'] ); ?></td>
					</tr>
				</tbody>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_close(); ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:16px;">
				<input type="hidden" name="action" value="abss_run_file_scan" />
				<?php wp_nonce_field( 'abss_run_file_scan' ); ?>
				<?php submit_button( __( 'Run scan now', 'ab-security-shield' ), 'primary', 'submit', false ); ?>
			</form>

			<?php
			$this->render_findings(
				__( 'Modified files', 'ab-security-shield' ),
				$state['findings']['modified'],
				(int) $counts['modified']
			);
			$this->render_findings(
				__( 'Missing files', 'ab-security-shield' ),
				$state['findings']['missing'],
				(int) $counts['missing']
			);
			$this->render_findings(
				__( 'Unexpected PHP files', 'ab-security-shield' ),
				$state['findings']['unexpected'],
				(int) $counts['unexpected']
			);
			$this->render_findings(
				__( 'Could not verify', 'ab-security-shield' ),
				$state['findings']['unverifiable'],
				(int) $counts['unverifiable']
			);
			?>

			<p class="description"><?php echo esc_html__( 'WordPress.org publishes MD5 checksums. They reliably detect changed files, but MD5 is not cryptographic proof against a targeted attacker who can also replace the reference. Treat a clean scan as one signal, not a guarantee.', 'ab-security-shield' ); ?></p>

			<?php $this->render_watchdog(); ?>
			<?php $this->render_baseline( $integrity, $state ); ?>
		<?php
	}

	/**
	 * Near-real-time watchdog status: enabled/scheduled, last
	 * check, monitored/truncated, world-writable count and the
	 * last change list, with trusted-restoration guidance.
	 *
	 * @return void
	 */
	private function render_watchdog() {
		$summary = ( new IntegrityWatchdog() )->summary();
		$counts  = isset( $summary['counts'] ) && is_array( $summary['counts'] ) ? $summary['counts'] : array();
		$changes = isset( $summary['changes'] ) && is_array( $summary['changes'] ) ? $summary['changes'] : array();
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Near-real-time integrity watchdog', 'ab-security-shield' ) ); ?>
		<?php if ( ! empty( $summary['partial'] ) || ! empty( $summary['truncated'] ) ) : ?>
			<p>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
				<?php echo Ui::pill( __( 'Partial coverage', 'ab-security-shield' ), 'warn' ); ?>
				<?php echo esc_html__( 'The monitored set was truncated or the last run stopped at its budget, so not every file is watched.', 'ab-security-shield' ); ?>
			</p>
		<?php endif; ?>
		<p><?php echo esc_html__( 'Optional 5-minute check (enable in Settings > Scans) over core critical files, wp-config.php (mtime/size/permissions only — its hash is never stored), .htaccess/.user.ini/web.config, PHP files in uploads and baseline files. Files are stat-checked first and hashed only when changed. The first run seeds silently; later changes alert once and stay listed here. WordPress cron runs when the site gets visits, so low-traffic sites may check less often. The watchdog never repairs, deletes or downloads anything.', 'ab-security-shield' ); ?></p>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
		<?php echo Ui::table_open(); ?>
			<tbody>
				<tr>
					<th scope="row"><?php echo esc_html__( 'Status', 'ab-security-shield' ); ?></th>
					<td><?php echo esc_html( ! empty( $summary['enabled'] ) ? sprintf( /* translators: %s: next scheduled check date/time, or a dash. */ __( 'Enabled; next check %s', 'ab-security-shield' ), ! empty( $summary['scheduled'] ) ? $this->format_time( (int) $summary['scheduled'] ) : '—' ) : __( 'Disabled (enable in Settings)', 'ab-security-shield' ) ); ?></td>
				</tr>
				<tr>
					<th scope="row"><?php echo esc_html__( 'Last check / seeded', 'ab-security-shield' ); ?></th>
					<td><?php echo esc_html( ( ! empty( $summary['last_check'] ) ? $this->format_time( (int) $summary['last_check'] ) : __( 'Never', 'ab-security-shield' ) ) . ' / ' . ( ! empty( $summary['seeded_at'] ) ? $this->format_time( (int) $summary['seeded_at'] ) : __( 'not seeded yet', 'ab-security-shield' ) ) ); ?></td>
				</tr>
				<tr>
					<th scope="row"><?php echo esc_html__( 'Files monitored / checked / hashed (last run)', 'ab-security-shield' ); ?></th>
					<td><?php echo esc_html( (int) ( $summary['monitored'] ?? 0 ) . ' / ' . (int) ( $counts['checked'] ?? 0 ) . ' / ' . (int) ( $counts['hashed'] ?? 0 ) ); ?><?php echo esc_html( ! empty( $summary['truncated'] ) ? __( ' — monitored set truncated at the cap; not every baseline file is watched', 'ab-security-shield' ) : '' ); ?><?php echo esc_html( ! empty( $summary['partial'] ) ? __( ' — last run stopped at its budget (partial)', 'ab-security-shield' ) : '' ); ?></td>
				</tr>
				<tr>
					<th scope="row"><?php echo esc_html__( 'World-writable monitored files', 'ab-security-shield' ); ?></th>
					<td><?php echo esc_html( (string) (int) ( $counts['world_writable'] ?? 0 ) ); ?></td>
				</tr>
				<tr>
					<th scope="row"><?php echo esc_html__( 'Baseline coverage', 'ab-security-shield' ); ?></th>
					<td><?php echo esc_html( 'invalid' === ( $summary['baseline_hmac'] ?? '' ) ? __( 'Baseline signature INVALID — baseline files are not watched until it is recreated.', 'ab-security-shield' ) : ( 'none' === ( $summary['baseline_hmac'] ?? 'none' ) ? __( 'No baseline; create one below to extend watchdog coverage to plugin/theme files.', 'ab-security-shield' ) : __( 'Baseline files included.', 'ab-security-shield' ) ) ); ?></td>
				</tr>
			</tbody>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
		<?php echo Ui::table_close(); ?>
		<?php if ( ! empty( $summary['last_change_at'] ) ) : ?>
			<p><?php echo esc_html( sprintf( /* translators: %s: last change date/time. */ __( 'Last detected change: %s. Updates legitimately change files; review anything you cannot explain.', 'ab-security-shield' ), $this->format_time( (int) $summary['last_change_at'] ) ) ); ?></p>
			<?php
			foreach ( array(
				'changed'            => __( 'Changed', 'ab-security-shield' ),
				'new'                => __( 'New', 'ab-security-shield' ),
				'missing'            => __( 'Missing', 'ab-security-shield' ),
				'permission_changed' => __( 'Permission-changed', 'ab-security-shield' ),
			) as $key => $label ) :
				if ( empty( $changes[ $key ] ) || ! is_array( $changes[ $key ] ) ) {
					continue;
				}
				?>
				<h3><?php echo esc_html( $label ); ?></h3>
				<ul>
				<?php foreach ( array_slice( $changes[ $key ], 0, 50 ) as $item ) : ?>
					<li><code><?php echo esc_html( (string) $item ); ?></code></li>
				<?php endforeach; ?>
				</ul>
			<?php endforeach; ?>
		<?php endif; ?>
		<p class="description"><?php echo esc_html__( 'Trusted restoration only: restore a changed file from quarantine (hash-verified), an official WordPress/plugin/theme release, or a known-good backup — never from an unofficial source, and never let a tool auto-download a replacement. wp-config.php is watched by mtime/size/permissions only, so an attacker preserving those exactly could evade that one file; the malware signature scan still pattern-scans it.', 'ab-security-shield' ); ?></p>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>
		<?php
	}

	/**
	 * Render the plugin/theme integrity baseline section.
	 *
	 * @param FileIntegrity       $integrity Integrity instance.
	 * @param array<string,mixed> $state     Scan state.
	 * @return void
	 */
	private function render_baseline( FileIntegrity $integrity, array $state ) {
		$summary = $integrity->baseline()->summary();
		$result  = isset( $state['baseline'] ) && is_array( $state['baseline'] ) ? $state['baseline'] : null;
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Plugin/theme integrity baseline', 'ab-security-shield' ) ); ?>
		<?php if ( null !== $summary ) : ?>
			<p>
				<?php
				$hmac_badge = isset( $summary['hmac_status'] ) ? (string) $summary['hmac_status'] : 'unsigned-legacy';
				$badge_html = Ui::pill(
					'valid' === $hmac_badge ? __( 'Signed baseline — signature valid', 'ab-security-shield' ) : ( 'invalid' === $hmac_badge ? __( 'Baseline signature INVALID', 'ab-security-shield' ) : __( 'Unsigned baseline (legacy)', 'ab-security-shield' ) ),
					'valid' === $hmac_badge ? 'ok' : ( 'invalid' === $hmac_badge ? 'danger' : 'warn' )
				);
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
				echo $badge_html;
				?>
			</p>
		<?php endif; ?>
		<p><?php echo esc_html__( 'A baseline is a hash snapshot of your plugin and theme files that you create yourself. Later comparisons report which files changed, appeared or disappeared since that snapshot — including after updates, which legitimately change files. A baseline is change detection only, NOT proof of cleanliness: if the site was already infected when you created it, the baseline simply records the infected files as normal. Create or replace it only when you believe the site is clean, ideally right after a verified-clean update or restore.', 'ab-security-shield' ); ?></p>

		<?php if ( null === $summary ) : ?>
			<div class="notice notice-info"><p><?php echo esc_html__( 'No baseline exists yet. Scheduled integrity scans will include a baseline comparison once you create one.', 'ab-security-shield' ); ?></p></div>
		<?php else : ?>
			<?php echo Ui::table_open(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
				<tbody>
					<tr>
						<th scope="row"><?php echo esc_html__( 'Baseline created', 'ab-security-shield' ); ?></th>
						<td><?php echo esc_html( $this->format_time( (int) $summary['created_at'] ) . ( '' !== $summary['created_by_login'] ? ' — ' . $summary['created_by_login'] : '' ) ); ?></td>
					</tr>
					<tr>
						<th scope="row"><?php echo esc_html__( 'Files snapshotted', 'ab-security-shield' ); ?></th>
						<td>
							<?php echo esc_html( (string) (int) $summary['total_files'] ); ?>
							<?php if ( $summary['truncated'] ) : ?>
								<?php echo esc_html__( '(truncated at the 20,000-file cap — later components were not recorded)', 'ab-security-shield' ); ?>
							<?php endif; ?>
							<?php if ( $summary['skipped_large'] > 0 ) : ?>
								<?php
								/* translators: %d: skipped large file count. */
								echo esc_html( sprintf( __( '(%d file(s) over 10 MB were skipped)', 'ab-security-shield' ), (int) $summary['skipped_large'] ) );
								?>
							<?php endif; ?>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php echo esc_html__( 'Baseline age', 'ab-security-shield' ); ?></th>
						<td>
							<?php echo esc_html( sprintf( /* translators: %d: baseline age in days. */ __( '%d day(s) old', 'ab-security-shield' ), (int) ( $summary['age_days'] ?? 0 ) ) ); ?>
							<?php if ( (int) ( $summary['age_days'] ?? 0 ) > 90 ) : ?>
								<strong><?php echo esc_html__( 'This baseline is stale. After a verified-clean update/restore, replace it so legitimate changes stop looking like findings.', 'ab-security-shield' ); ?></strong>
							<?php endif; ?>
						</td>
					</tr>
				</tbody>
			<?php echo Ui::table_close(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_open(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
				<thead><tr>
					<th scope="col"><?php echo esc_html__( 'Component', 'ab-security-shield' ); ?></th>
					<th scope="col"><?php echo esc_html__( 'Type', 'ab-security-shield' ); ?></th>
					<th scope="col"><?php echo esc_html__( 'Version', 'ab-security-shield' ); ?></th>
					<th scope="col"><?php echo esc_html__( 'Files', 'ab-security-shield' ); ?></th>
					<th scope="col"><?php echo esc_html__( 'Verification available', 'ab-security-shield' ); ?></th>
				</tr></thead>
				<tbody>
				<?php foreach ( $summary['components'] as $component ) : ?>
					<tr>
						<td><?php echo esc_html( (string) $component['slug'] ); ?></td>
						<td><?php echo esc_html( (string) $component['type'] ); ?></td>
						<td><?php echo esc_html( '' !== $component['version'] ? (string) $component['version'] : '—' ); ?></td>
						<td><?php echo esc_html( (string) (int) $component['files'] ); ?></td>
						<td><?php echo esc_html( (string) ( $component['verification'] ?? '' ) ); ?></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			<?php echo Ui::table_close(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_open(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
				<tbody>
					<tr>
						<th scope="row"><?php echo esc_html__( 'Baseline signature (HMAC)', 'ab-security-shield' ); ?></th>
						<td>
							<?php
							$hmac_status = isset( $summary['hmac_status'] ) ? (string) $summary['hmac_status'] : 'unsigned-legacy';
							echo esc_html(
								'valid' === $hmac_status
									? __( 'Valid — manifest matches its signature.', 'ab-security-shield' )
									: ( 'invalid' === $hmac_status
										? __( 'INVALID — the stored baseline was modified outside this plugin, or site salts were rotated. Comparison is refused. If you rotated salts, recreate the baseline; otherwise treat this as a possible compromise.', 'ab-security-shield' )
										: __( 'Unsigned (created before baseline signing). Please recreate the baseline so tampering can be detected.', 'ab-security-shield' ) )
							);
							?>
						</td>
					</tr>
					<?php if ( ! empty( $summary['custom_rejected'] ) ) : ?>
						<tr>
							<th scope="row"><?php echo esc_html__( 'Rejected custom paths', 'ab-security-shield' ); ?></th>
							<td>
								<?php foreach ( (array) $summary['custom_rejected'] as $rejected ) : ?>
									<code><?php echo esc_html( (string) $rejected['path'] ); ?></code> — <?php echo esc_html( (string) $rejected['reason'] ); ?><br />
								<?php endforeach; ?>
							</td>
						</tr>
					<?php endif; ?>
					<?php if ( null !== $result ) : ?>
						<tr>
							<th scope="row"><?php echo esc_html__( 'Last comparison', 'ab-security-shield' ); ?></th>
							<td>
								<?php
								/* translators: 1: comparison time, 2: changed count, 3: new count, 4: missing count, 5: permission-changed count. */
								echo esc_html( sprintf( __( '%1$s — %2$d changed, %3$d new, %4$d missing, %5$d permission-changed since the baseline.', 'ab-security-shield' ), $this->format_time( (int) $result['checked_at'] ), (int) $result['counts']['changed'], (int) $result['counts']['new'], (int) $result['counts']['missing'], isset( $result['counts']['permission_changed'] ) ? (int) $result['counts']['permission_changed'] : 0 ) );
								if ( ! empty( $result['error'] ) ) {
									echo ' ' . esc_html( (string) $result['error'] );
								}
								?>
							</td>
						</tr>
					<?php endif; ?>
				</tbody>
			<?php echo Ui::table_close(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>

			<?php if ( null !== $result && ! empty( $result['custom_rejected'] ) ) : ?>
				<div class="notice notice-warning"><p>
					<?php echo esc_html__( 'Some custom monitored paths were rejected:', 'ab-security-shield' ); ?>
					<?php foreach ( (array) $result['custom_rejected'] as $rejected ) : ?>
						<code><?php echo esc_html( (string) $rejected['path'] ); ?></code> (<?php echo esc_html( (string) $rejected['reason'] ); ?>)
					<?php endforeach; ?>
				</p></div>
			<?php endif; ?>
			<?php if ( null !== $result && ( $result['counts']['changed'] + $result['counts']['new'] + $result['counts']['missing'] + ( isset( $result['counts']['permission_changed'] ) ? $result['counts']['permission_changed'] : 0 ) ) > 0 ) : ?>
				<?php echo Ui::table_open(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
					<thead>
						<tr>
							<th scope="col"><?php echo esc_html__( 'Component', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Version (baseline → now)', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Changed / new / missing / permission-changed', 'ab-security-shield' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $result['components'] as $component ) : ?>
							<?php if ( 0 === $component['changed'] + $component['new'] + $component['missing'] + ( isset( $component['permission_changed'] ) ? $component['permission_changed'] : 0 ) && $component['version_before'] === $component['version_after'] ) : ?>
								<?php continue; ?>
							<?php endif; ?>
							<tr>
								<td><?php echo esc_html( $component['type'] . ': ' . $component['slug'] ); ?></td>
								<td><?php echo esc_html( ( '' !== $component['version_before'] ? $component['version_before'] : '—' ) . ' → ' . ( '' !== $component['version_after'] ? $component['version_after'] : '—' ) ); ?></td>
								<td><?php echo esc_html( (int) $component['changed'] . ' / ' . (int) $component['new'] . ' / ' . (int) $component['missing'] . ' / ' . ( isset( $component['permission_changed'] ) ? (int) $component['permission_changed'] : 0 ) ); ?></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				<?php echo Ui::table_close(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
				<?php
				$this->render_findings( __( 'Changed since baseline', 'ab-security-shield' ), $result['findings']['changed'], (int) $result['counts']['changed'] );
				$this->render_findings( __( 'New since baseline', 'ab-security-shield' ), $result['findings']['new'], (int) $result['counts']['new'] );
				$this->render_findings( __( 'Missing since baseline', 'ab-security-shield' ), $result['findings']['missing'], (int) $result['counts']['missing'] );
				if ( isset( $result['findings']['permission_changed'], $result['counts']['permission_changed'] ) ) {
					$this->render_findings( __( 'Permission-changed since baseline', 'ab-security-shield' ), $result['findings']['permission_changed'], (int) $result['counts']['permission_changed'] );
				}
				?>
				<p class="description"><?php echo esc_html__( 'Guidance: updates legitimately change plugin/theme files — compare version changes first. For a file you cannot explain, restore that plugin/theme from its official source or a known-clean backup, or quarantine the single file from the Malware Scan page. Permission changes (e.g. a file becoming writable/executable) deserve the same scrutiny. Never restore wp-config.php or core files from an unofficial source.', 'ab-security-shield' ); ?></p>
			<?php elseif ( null !== $result ) : ?>
				<div class="notice notice-success"><p><?php echo esc_html__( 'No plugin/theme files have changed since the baseline. That means unchanged since the snapshot — not proof the snapshot itself was clean.', 'ab-security-shield' ); ?></p></div>
			<?php endif; ?>
		<?php endif; ?>

		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:16px;display:inline-block;" onsubmit="return confirm('<?php echo esc_js( __( 'Create a new baseline snapshot of current plugin/theme files? Any existing baseline is replaced. Only do this when you believe the site is clean.', 'ab-security-shield' ) ); ?>');">
			<input type="hidden" name="action" value="abss_baseline_create" />
			<?php wp_nonce_field( 'abss_baseline_create' ); ?>
			<?php submit_button( null === $summary ? __( 'Create baseline', 'ab-security-shield' ) : __( 'Replace baseline', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
		</form>
		<?php if ( null !== $summary ) : ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:16px;display:inline-block;">
				<input type="hidden" name="action" value="abss_baseline_compare" />
				<?php wp_nonce_field( 'abss_baseline_compare' ); ?>
				<?php submit_button( __( 'Compare against baseline now', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:16px;display:inline-block;" onsubmit="return confirm('<?php echo esc_js( __( 'Delete the integrity baseline? Change detection against this snapshot will stop.', 'ab-security-shield' ) ); ?>');">
				<input type="hidden" name="action" value="abss_baseline_delete" />
				<?php wp_nonce_field( 'abss_baseline_delete' ); ?>
				<?php submit_button( __( 'Delete baseline', 'ab-security-shield' ), 'delete', 'submit', false ); ?>
			</form>
		<?php endif; ?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>
		<?php
	}

	/**
	 * Handle baseline creation: capability, nonce, create, redirect.
	 *
	 * @return void
	 */
	public function handle_baseline_create() {
		$this->guard_baseline_action( 'abss_baseline_create' );
		( new FileIntegrity() )->baseline()->create();
		$this->redirect_to_page();
	}

	/**
	 * Handle baseline deletion: capability, nonce, delete, redirect.
	 *
	 * @return void
	 */
	public function handle_baseline_delete() {
		$this->guard_baseline_action( 'abss_baseline_delete' );
		( new FileIntegrity() )->baseline()->delete();
		$this->redirect_to_page();
	}

	/**
	 * Handle a manual baseline comparison.
	 *
	 * @return void
	 */
	public function handle_baseline_compare() {
		$this->guard_baseline_action( 'abss_baseline_compare' );
		( new FileIntegrity() )->record_baseline_compare();
		$this->redirect_to_page();
	}

	/**
	 * Capability + nonce guard for baseline actions.
	 *
	 * @param string $action Nonce action.
	 * @return void
	 */
	private function guard_baseline_action( $action ) {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}
		check_admin_referer( $action );
	}

	/**
	 * Redirect back to this page after an action.
	 *
	 * @return void
	 */
	private function redirect_to_page() {
		wp_safe_redirect(
			add_query_arg(
				array(
					'page'         => self::SLUG,
					'abss-scanned' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle a manual scan request: capability, nonce, scan, redirect.
	 *
	 * @return void
	 */
	public function handle_run_scan() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_run_file_scan' );

		( new FileIntegrity() )->scan();

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'         => self::SLUG,
					'abss-scanned' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Render one findings list as a table, capped with an
	 * exact total.
	 *
	 * @param string   $title Section title.
	 * @param string[] $paths Stored finding paths.
	 * @param int      $total Exact total count.
	 * @return void
	 */
	private function render_findings( $title, array $paths, $total ) {
		if ( 0 === $total ) {
			return;
		}
		?>
		<h3><?php echo esc_html( $title ); ?> (<?php echo esc_html( (string) $total ); ?>)</h3>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
		<?php echo Ui::table_open(); ?>
		<thead><tr>
			<th scope="col"><?php echo esc_html__( 'Path', 'ab-security-shield' ); ?></th>
			<th scope="col"><?php echo esc_html__( 'Result', 'ab-security-shield' ); ?></th>
		</tr></thead>
		<tbody>
		<?php foreach ( array_slice( $paths, 0, 100 ) as $path ) : ?>
			<tr>
				<td><code><?php echo esc_html( $path ); ?></code></td>
				<td>
					<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
					<?php echo Ui::pill( $title, 'warn' ); ?>
				</td>
			</tr>
		<?php endforeach; ?>
		</tbody>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
		<?php echo Ui::table_close(); ?>
		<?php if ( $total > 100 ) : ?>
			<p class="description">
				<?php
				/* translators: %d: total findings in this category. */
				echo esc_html( sprintf( __( 'Showing the first 100 of %d findings.', 'ab-security-shield' ), $total ) );
				?>
			</p>
		<?php endif; ?>
		<?php
	}

	/**
	 * Human label for a scan status.
	 *
	 * @param string $status Stored status.
	 * @return string
	 */
	private function status_label( $status ) {
		$labels = array(
			'never'    => __( 'Never run', 'ab-security-shield' ),
			'running'  => __( 'Running', 'ab-security-shield' ),
			'complete' => __( 'Complete', 'ab-security-shield' ),
			'error'    => __( 'Could not verify', 'ab-security-shield' ),
		);

		return isset( $labels[ $status ] ) ? $labels[ $status ] : $status;
	}

	/**
	 * Format a Unix timestamp in the site timezone.
	 *
	 * @param int $timestamp Unix timestamp.
	 * @return string
	 */
	private function format_time( $timestamp ) {
		$format = get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' );

		return wp_date( $format, $timestamp );
	}
}
