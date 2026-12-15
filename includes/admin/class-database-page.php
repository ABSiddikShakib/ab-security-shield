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
use ABSecurityShield\SettingsTransfer;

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

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flags after a nonce-verified import redirect; cast/compared before output.
		$just_imported = isset( $_GET['abss-imported'] ) && '1' === sanitize_text_field( wp_unslash( $_GET['abss-imported'] ) );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag after a nonce-verified import redirect; cast to int before output.
		$import_changed = isset( $_GET['abss-changed'] ) ? (int) $_GET['abss-changed'] : 0;

		?>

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

			<div class="abss-grid abss-health-grid">
				<?php foreach ( $checks as $check ) : ?>
					<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
					<?php echo Ui::card_open( $check['label'], 'abss-health-card', 3 ); ?>
					<p>
						<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
						<?php echo Ui::pill( $this->status_label( $check['status'] ), 'ok' === $check['status'] ? 'ok' : ( 'warning' === $check['status'] ? 'warn' : 'info' ) ); ?>
						<strong><?php echo esc_html( $check['display'] ); ?></strong>
					</p>
					<p class="description"><?php echo esc_html( $check['explanation'] ); ?></p>
					<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
					<?php echo Ui::card_close(); ?>
				<?php endforeach; ?>
			</div>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Manual cleanup', 'ab-security-shield' ) ); ?>
			<p class="description"><?php echo esc_html__( 'One category per click, in capped batches. Back up first — deletions cannot be undone, and cleanup never runs automatically.', 'ab-security-shield' ); ?></p>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_open(); ?>
				<thead>
					<tr>
						<th scope="col"><?php echo esc_html__( 'Category', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Count', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Batch cap per click', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Cleanup', 'ab-security-shield' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $checks as $check ) : ?>
						<?php if ( '' === $check['cleanup'] ) : ?>
							<?php continue; ?>
						<?php endif; ?>
						<tr>
							<th scope="row"><?php echo esc_html( $check['label'] ); ?></th>
							<td><?php echo esc_html( $check['display'] ); ?></td>
							<td>
								<?php
								$core_api = in_array( $check['cleanup'], array( 'revisions', 'auto_drafts', 'spam_comments', 'trashed_comments' ), true );
								echo esc_html(
									sprintf(
										/* translators: %d: maximum rows deleted per click. */
										__( 'Up to %d rows', 'ab-security-shield' ),
										$core_api ? DatabaseCheck::CORE_API_BATCH_LIMIT : DatabaseCheck::BATCH_LIMIT
									)
								);
								?>
							</td>
							<td>
								<?php if ( null !== $check['count'] && $check['count'] > 0 ) : ?>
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
									<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
									<?php echo Ui::pill( __( 'Nothing to clean', 'ab-security-shield' ), 'ok' ); ?>
								<?php endif; ?>
							</td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_close(); ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>

			<?php if ( $just_imported ) : ?>
				<div class="notice notice-success is-dismissible">
					<p>
						<?php
						/* translators: %d: number of settings changed by the import. */
						echo esc_html( sprintf( __( 'Settings imported. %d setting(s) changed. Your saved vulnerability API key was kept (secrets are never imported).', 'ab-security-shield' ), $import_changed ) );
						?>
					</p>
				</div>
			<?php endif; ?>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Settings export / import (recovery)', 'ab-security-shield' ) ); ?>
			<p><?php echo esc_html__( 'Export downloads every Security Shield setting plus a summary of scan state (status, counts, baseline metadata) as JSON, for backup or moving to another site. Secrets are never exported: the vulnerability API key, two-factor secrets and recovery codes stay on this site. Import applies settings only — scan state in the file is ignored so a clean scan can never be faked — after strict validation and a preview/confirm step. Unknown settings or an API key in the file reject the whole import.', 'ab-security-shield' ); ?></p>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_export_settings" />
				<?php wp_nonce_field( 'abss_export_settings' ); ?>
				<?php submit_button( __( 'Download settings export (JSON)', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>

			<form method="post" enctype="multipart/form-data" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_import_settings" />
				<?php wp_nonce_field( 'abss_import_settings' ); ?>
				<p>
					<label for="abss-import-file"><?php echo esc_html__( 'Import from an export file:', 'ab-security-shield' ); ?></label><br />
					<input type="file" id="abss-import-file" name="abss_import_file" accept=".json,application/json" />
				</p>
				<p>
					<label for="abss-import-json"><?php echo esc_html__( '…or paste the export JSON:', 'ab-security-shield' ); ?></label><br />
					<textarea id="abss-import-json" name="abss_import_json" rows="6" class="large-text code"></textarea>
				</p>
				<?php submit_button( __( 'Preview import', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>

			<p class="description"><?php echo esc_html__( 'Never offered here: changing the table prefix, deleting users, deleting options other than expired transients, truncating tables, or table optimize/repair (which can lock tables on shared hosting).', 'ab-security-shield' ); ?></p>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>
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
	 * Download the settings export JSON.
	 * Capability and nonce verified; payload contains no secrets.
	 *
	 * @return void
	 */
	public function handle_export() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_export_settings' );

		$json     = ( new SettingsTransfer() )->export_json();
		$filename = 'ab-security-shield-settings-' . gmdate( 'Ymd-His' ) . '.json';

		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
		header( 'Content-Length: ' . strlen( $json ) );
		header( 'X-Content-Type-Options: nosniff' );

		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON download body, encoded by wp_json_encode(); escaping would corrupt the file.
		echo $json;
		exit;
	}

	/**
	 * Import settings in two steps: preview (validate and
	 * show exactly what would change) then confirm
	 * (re-validate from scratch and apply). Capability and
	 * nonce verified on both steps.
	 *
	 * @return void
	 */
	public function handle_import() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_import_settings' );

		$json = $this->import_json_from_request();
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by check_admin_referer() above.
		$step = isset( $_POST['abss_import_step'] ) ? sanitize_key( wp_unslash( $_POST['abss_import_step'] ) ) : 'preview';

		if ( 'confirm' === $step ) {
			$result = ( new SettingsTransfer() )->apply_import( $json );

			if ( ! $result['ok'] ) {
				$this->render_import_preview(
					$json,
					array(
						'ok'      => false,
						'errors'  => $result['errors'],
						'changes' => array(),
					)
				);
				return;
			}

			wp_safe_redirect(
				add_query_arg(
					array(
						'page'          => self::SLUG,
						'abss-imported' => '1',
						'abss-changed'  => count( $result['changes'] ),
					),
					admin_url( 'admin.php' )
				)
			);
			exit;
		}

		$this->render_import_preview( $json, ( new SettingsTransfer() )->validate_import( $json ) );
	}

	/**
	 * Import JSON from the uploaded file when present,
	 * otherwise from the paste textarea.
	 *
	 * @return string
	 */
	private function import_json_from_request() {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified by check_admin_referer() in handle_import() before this is called.
		if ( isset( $_FILES['abss_import_file'] ) && is_array( $_FILES['abss_import_file'] )
			&& isset( $_FILES['abss_import_file']['error'], $_FILES['abss_import_file']['tmp_name'], $_FILES['abss_import_file']['size'] )
			&& UPLOAD_ERR_OK === (int) $_FILES['abss_import_file']['error']
			&& (int) $_FILES['abss_import_file']['size'] <= SettingsTransfer::MAX_IMPORT_BYTES
			&& is_uploaded_file( sanitize_text_field( wp_unslash( $_FILES['abss_import_file']['tmp_name'] ) ) ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading the just-uploaded import file after upload checks; size-capped and JSON-validated next.
			$contents = file_get_contents( sanitize_text_field( wp_unslash( $_FILES['abss_import_file']['tmp_name'] ) ) );
			return is_string( $contents ) ? $contents : '';
		}

		return isset( $_POST['abss_import_json'] ) && is_string( $_POST['abss_import_json'] )
			? (string) wp_unslash( $_POST['abss_import_json'] ) // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Raw JSON; strictly validated by SettingsTransfer before any use, never output unescaped.
			: '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
	}

	/**
	 * Render the import preview / error screen.
	 *
	 * @param string              $json      Raw import JSON (re-submitted on confirm, re-validated then).
	 * @param array<string,mixed> $validated SettingsTransfer::validate_import() result.
	 * @return void
	 */
	public function render_import_preview( $json, array $validated ) {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		?>
		<div class="wrap abss-wrap">
			<h1><?php echo esc_html__( 'Import Security Shield settings', 'ab-security-shield' ); ?></h1>

			<?php if ( empty( $validated['ok'] ) ) : ?>
				<div class="notice notice-error">
					<p><strong><?php echo esc_html__( 'The import was rejected. Nothing was changed.', 'ab-security-shield' ); ?></strong></p>
					<ul>
						<?php foreach ( (array) $validated['errors'] as $error ) : ?>
							<li><?php echo esc_html( $error ); ?></li>
						<?php endforeach; ?>
					</ul>
				</div>
				<p><a href="<?php echo esc_url( add_query_arg( array( 'page' => self::SLUG ), admin_url( 'admin.php' ) ) ); ?>"><?php echo esc_html__( 'Back to Database', 'ab-security-shield' ); ?></a></p>
			<?php else : ?>
				<p><?php echo esc_html__( 'Review exactly what will change. Your saved vulnerability API key is kept, and scan state from the file is ignored. Nothing changes until you confirm.', 'ab-security-shield' ); ?></p>

				<?php if ( empty( $validated['changes'] ) ) : ?>
					<p><?php echo esc_html__( 'The imported settings are already identical to the current settings. Confirming will change nothing.', 'ab-security-shield' ); ?></p>
				<?php else : ?>
					<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
					<?php echo Ui::card_open( __( 'What will change', 'ab-security-shield' ) ); ?>
					<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
					<?php echo Ui::table_open(); ?>
						<thead>
							<tr>
								<th scope="col"><?php echo esc_html__( 'Setting', 'ab-security-shield' ); ?></th>
								<th scope="col"><?php echo esc_html__( 'Current', 'ab-security-shield' ); ?></th>
								<th scope="col"><?php echo esc_html__( 'Incoming', 'ab-security-shield' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php foreach ( $validated['changes'] as $key => $change ) : ?>
								<tr>
									<th scope="row"><?php echo esc_html( $key ); ?></th>
									<td><?php echo esc_html( $this->format_setting_value( $change['from'] ) ); ?></td>
									<td><?php echo esc_html( $this->format_setting_value( $change['to'] ) ); ?></td>
								</tr>
							<?php endforeach; ?>
						</tbody>
					<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
					<?php echo Ui::table_close(); ?>
					<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
					<?php echo Ui::card_close(); ?>
				<?php endif; ?>

				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="abss_import_settings" />
					<input type="hidden" name="abss_import_step" value="confirm" />
					<?php wp_nonce_field( 'abss_import_settings' ); ?>
					<textarea name="abss_import_json" rows="1" class="hidden" aria-hidden="true"><?php echo esc_textarea( $json ); ?></textarea>
					<?php
					submit_button(
						__( 'Confirm import', 'ab-security-shield' ),
						'primary abss-confirm',
						'submit',
						true,
						array(
							'data-confirm' => __( 'Apply the imported settings shown above? Current settings will be replaced (your API key is kept).', 'ab-security-shield' ),
						)
					);
					?>
				</form>
				<p><a href="<?php echo esc_url( add_query_arg( array( 'page' => self::SLUG ), admin_url( 'admin.php' ) ) ); ?>"><?php echo esc_html__( 'Cancel and go back', 'ab-security-shield' ); ?></a></p>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Human-readable setting value for the import preview.
	 *
	 * @param mixed $value Setting value.
	 * @return string
	 */
	private function format_setting_value( $value ) {
		if ( is_bool( $value ) ) {
			return $value ? __( 'On', 'ab-security-shield' ) : __( 'Off', 'ab-security-shield' );
		}
		if ( is_array( $value ) ) {
			return array() === $value ? __( '(empty list)', 'ab-security-shield' ) : implode( ', ', $value );
		}
		if ( null === $value || '' === $value ) {
			return __( '(empty)', 'ab-security-shield' );
		}
		return (string) $value;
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
