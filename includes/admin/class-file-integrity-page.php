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
		<div class="wrap abss-wrap">
			<h1><?php echo esc_html__( 'File Integrity', 'ab-security-shield' ); ?></h1>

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

			<table class="widefat striped" style="max-width:720px;">
				<tbody>
					<tr>
						<th scope="row"><?php echo esc_html__( 'Status', 'ab-security-shield' ); ?></th>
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
			</table>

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

			<?php $this->render_baseline( $integrity, $state ); ?>
		</div>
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
		<h2><?php echo esc_html__( 'Plugin/theme integrity baseline', 'ab-security-shield' ); ?></h2>
		<p><?php echo esc_html__( 'A baseline is a hash snapshot of your plugin and theme files that you create yourself. Later comparisons report which files changed, appeared or disappeared since that snapshot — including after updates, which legitimately change files. A baseline is change detection only, NOT proof of cleanliness: if the site was already infected when you created it, the baseline simply records the infected files as normal. Create or replace it only when you believe the site is clean, ideally right after a verified-clean update or restore.', 'ab-security-shield' ); ?></p>

		<?php if ( null === $summary ) : ?>
			<div class="notice notice-info"><p><?php echo esc_html__( 'No baseline exists yet. Scheduled integrity scans will include a baseline comparison once you create one.', 'ab-security-shield' ); ?></p></div>
		<?php else : ?>
			<table class="widefat striped" style="max-width:720px;">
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
						<th scope="row"><?php echo esc_html__( 'Components', 'ab-security-shield' ); ?></th>
						<td>
							<?php
							$parts = array();
							foreach ( $summary['components'] as $component ) {
								$parts[] = $component['type'] . ': ' . $component['slug'] . ' ' . $component['version'] . ' (' . $component['files'] . ')';
							}
							echo esc_html( implode( '; ', $parts ) );
							?>
						</td>
					</tr>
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
			</table>

			<?php if ( null !== $result && ! empty( $result['custom_rejected'] ) ) : ?>
				<div class="notice notice-warning"><p>
					<?php echo esc_html__( 'Some custom monitored paths were rejected:', 'ab-security-shield' ); ?>
					<?php foreach ( (array) $result['custom_rejected'] as $rejected ) : ?>
						<code><?php echo esc_html( (string) $rejected['path'] ); ?></code> (<?php echo esc_html( (string) $rejected['reason'] ); ?>)
					<?php endforeach; ?>
				</p></div>
			<?php endif; ?>
			<?php if ( null !== $result && ( $result['counts']['changed'] + $result['counts']['new'] + $result['counts']['missing'] + ( isset( $result['counts']['permission_changed'] ) ? $result['counts']['permission_changed'] : 0 ) ) > 0 ) : ?>
				<table class="widefat striped" style="max-width:900px;margin-top:12px;">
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
				</table>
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
	 * Render one findings list, capped with an exact total.
	 *
	 * @param string   $title    Section title.
	 * @param string[] $paths    Stored finding paths.
	 * @param int      $total    Exact total count.
	 * @return void
	 */
	private function render_findings( $title, array $paths, $total ) {
		if ( 0 === $total ) {
			return;
		}

		?>
		<h2><?php echo esc_html( $title ); ?> (<?php echo esc_html( (string) $total ); ?>)</h2>
		<ul class="abss-findings">
			<?php foreach ( array_slice( $paths, 0, 100 ) as $path ) : ?>
				<li><code><?php echo esc_html( $path ); ?></code></li>
			<?php endforeach; ?>
		</ul>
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
