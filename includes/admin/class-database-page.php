<?php
/**
 * Database check + cleanup admin page.
 *
 * Cleanup is manual only: one category per click, capability and
 * nonce verified, JavaScript confirmation, batched deletions with
 * a hard limit, and a prominent backup warning. Nothing here runs
 * automatically or on a schedule.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\DatabaseCheck;

defined( 'ABSPATH' ) || exit;

/**
 * Renders database checks and handles manual cleanup actions.
 */
class DatabasePage {

	/**
	 * Page slug.
	 */
	const SLUG = 'ab-security-shield-database';

	/**
	 * Render the page.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		$database = new DatabaseCheck();
		$checks   = $database->run_checks();
		$summary  = DatabaseCheck::last_summary();

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flags after a nonce-verified cleanup redirect; values are whitelisted/compared, never output raw.
		$cleaned_category = isset( $_GET['abss-cleaned'] ) ? sanitize_key( wp_unslash( $_GET['abss-cleaned'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag after a nonce-verified cleanup redirect; cast to int before output.
		$deleted = isset( $_GET['abss-deleted'] ) ? (int) $_GET['abss-deleted'] : 0;
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag after a nonce-verified cleanup redirect; cast to int before output.
		$remaining = isset( $_GET['abss-remaining'] ) ? (int) $_GET['abss-remaining'] : 0;

		$categories = DatabaseCheck::cleanup_categories();

		?>
		<div class="wrap abss-wrap">
			<h1><?php echo esc_html__( 'Database', 'ab-security-shield' ); ?></h1>

			<p><?php echo esc_html__( 'Read-only health checks plus conservative, manual cleanup of well-defined junk: expired transients, revisions, old auto-drafts, spam/trashed comments, orphaned meta rows and oEmbed cache. Cleanup never runs automatically.', 'ab-security-shield' ); ?></p>

			<div class="notice notice-warning">
				<p>
					<strong><?php echo esc_html__( 'Back up your database before any cleanup.', 'ab-security-shield' ); ?></strong>
					<?php echo esc_html__( 'Deletions cannot be undone. Each cleanup deletes at most 1,000 rows per click (100 for revisions, auto-drafts and comments, which go through WordPress core), so you can stop at any point and check the site.', 'ab-security-shield' ); ?>
				</p>
			</div>

			<?php if ( isset( $categories[ $cleaned_category ] ) ) : ?>
				<div class="notice notice-success is-dismissible">
					<p>
						<?php
						/* translators: 1: cleanup category, 2: rows deleted, 3: rows remaining. */
						echo esc_html( sprintf( __( '%1$s: deleted %2$d, %3$d remaining.', 'ab-security-shield' ), $categories[ $cleaned_category ], $deleted, $remaining ) );
						?>
						<?php if ( $remaining > 0 ) : ?>
							<?php echo esc_html__( 'Run the same cleanup again to delete the next batch.', 'ab-security-shield' ); ?>
						<?php endif; ?>
					</p>
				</div>
			<?php endif; ?>

			<?php if ( null !== $summary ) : ?>
				<p class="description">
					<?php
					/* translators: %s: date/time of the check. */
					echo esc_html( sprintf( __( 'Last check: %s (checks run when this page loads).', 'ab-security-shield' ), $this->format_time( $summary['checked_at'] ) ) );
					?>
				</p>
			<?php endif; ?>

			<table class="widefat striped">
				<thead>
					<tr>
						<th scope="col"><?php echo esc_html__( 'Check', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Status', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Count / size', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'What it means', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Cleanup', 'ab-security-shield' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $checks as $check ) : ?>
						<tr>
							<th scope="row"><?php echo esc_html( $check['label'] ); ?></th>
							<td><?php echo esc_html( $this->status_label( $check['status'] ) ); ?></td>
							<td><?php echo esc_html( $check['display'] ); ?></td>
							<td><?php echo esc_html( $check['explanation'] ); ?></td>
							<td>
								<?php if ( '' !== $check['cleanup'] && null !== $check['count'] && $check['count'] > 0 ) : ?>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
										<input type="hidden" name="action" value="abss_database_cleanup" />
										<input type="hidden" name="abss_category" value="<?php echo esc_attr( $check['cleanup'] ); ?>" />
										<?php wp_nonce_field( 'abss_database_cleanup' ); ?>
										<button
											type="submit"
											class="button abss-confirm"
											data-confirm="<?php echo esc_attr__( 'Back up first. Delete this batch now? This cannot be undone.', 'ab-security-shield' ); ?>"
										>
											<?php echo esc_html__( 'Clean up', 'ab-security-shield' ); ?>
										</button>
									</form>
								<?php else : ?>
									—
								<?php endif; ?>
							</td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>

			<p class="description"><?php echo esc_html__( 'Never offered here: changing the table prefix, deleting users, deleting options other than expired transients, truncating tables, or table optimize/repair (which can lock tables on shared hosting).', 'ab-security-shield' ); ?></p>
		</div>
		<?php
	}

	/**
	 * Handle a manual cleanup request: capability, nonce, whitelist,
	 * batched delete, redirect with counts.
	 *
	 * @return void
	 */
	public function handle_cleanup() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_database_cleanup' );

		$category = isset( $_POST['abss_category'] ) ? sanitize_key( wp_unslash( $_POST['abss_category'] ) ) : '';
		$result   = ( new DatabaseCheck() )->cleanup( $category );

		if ( null === $result ) {
			wp_die( esc_html__( 'Unknown cleanup category.', 'ab-security-shield' ) );
		}

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'           => self::SLUG,
					'abss-cleaned'   => $result['category'],
					'abss-deleted'   => $result['deleted'],
					'abss-remaining' => $result['remaining'],
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Human label for a check status.
	 *
	 * @param string $status Check status key.
	 * @return string
	 */
	private function status_label( $status ) {
		$labels = array(
			'ok'      => __( 'OK', 'ab-security-shield' ),
			'info'    => __( 'Info', 'ab-security-shield' ),
			'warning' => __( 'Warning', 'ab-security-shield' ),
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
