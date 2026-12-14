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

			<p><?php echo esc_html__( 'Compares WordPress core files against the official checksums published by WordPress.org for your exact version and locale. Only your WordPress version and locale are sent to WordPress.org. wp-content is not checked. This plugin reports findings only — it never repairs or deletes files.', 'ab-security-shield' ); ?></p>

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
		</div>
		<?php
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
