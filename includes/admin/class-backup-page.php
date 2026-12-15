<?php
/**
 * Backup / restore admin page.
 *
 * Every action requires manage_options + nonce. Restore
 * additionally requires typing RESTORE, and the manager
 * re-checks that confirmation itself.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\ActivityLog;
use ABSecurityShield\BackupManager;
use ABSecurityShield\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Renders the Backup screen and handles its actions.
 */
class BackupPage {

	/**
	 * Page slug.
	 */
	const SLUG = 'ab-security-shield-backup';

	/**
	 * Backup service.
	 *
	 * @var BackupManager
	 */
	private $backups;

	/**
	 * Constructor.
	 */
	public function __construct() {
		$this->backups = new BackupManager();
	}

	/**
	 * Capability + nonce gate for every handler.
	 *
	 * @param string $nonce_action Nonce action name.
	 * @return void
	 */
	private function authorize( $nonce_action ) {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}
		check_admin_referer( $nonce_action );
	}

	/**
	 * Store a one-time flash message and redirect back.
	 *
	 * @param string $type    success|error.
	 * @param string $message Message text.
	 * @return void
	 */
	private function flash_redirect( $type, $message ) {
		if ( function_exists( 'set_transient' ) ) {
			set_transient(
				'abss_backup_flash_' . (int) get_current_user_id(),
				array(
					'type'    => $type,
					'message' => $message,
				),
				5 * MINUTE_IN_SECONDS
			);
		}
		wp_safe_redirect(
			add_query_arg(
				array( 'page' => self::SLUG ),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Read and delete the flash message, if any.
	 *
	 * @return array{type:string,message:string}|null
	 */
	private function take_flash() {
		if ( ! function_exists( 'get_transient' ) ) {
			return null;
		}
		$key   = 'abss_backup_flash_' . (int) get_current_user_id();
		$flash = get_transient( $key );
		if ( function_exists( 'delete_transient' ) ) {
			delete_transient( $key );
		}
		if ( ! is_array( $flash ) || ! isset( $flash['message'] ) ) {
			return null;
		}
		return array(
			'type'    => isset( $flash['type'] ) && 'error' === $flash['type'] ? 'error' : 'success',
			'message' => (string) $flash['message'],
		);
	}

	/**
	 * POST field as sanitised text.
	 *
	 * @param string $key Field name.
	 * @return string
	 */
	private function post_text( $key ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in authorize() before any handler reads fields.
		return isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] )
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- See above.
			? sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) : '';
	}

	/**
	 * POST passphrase field. Not sanitised beyond unslashing:
	 * passphrases may contain spaces/symbols, and the value
	 * is only fed to key derivation, never stored or shown.
	 *
	 * @param string $key Field name.
	 * @return string
	 */
	private function post_passphrase( $key ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Nonce verified in authorize(); passphrase is used only for key derivation and must not be altered.
		return isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ? wp_unslash( $_POST[ $key ] ) : '';
	}

	/**
	 * Handle "create backup now".
	 *
	 * @return void
	 */
	public function handle_create() {
		$this->authorize( 'abss_backup_create' );
		$type       = $this->post_text( 'backup_type' );
		$passphrase = $this->post_passphrase( 'backup_passphrase' );
		$confirm    = $this->post_passphrase( 'backup_passphrase_confirm' );
		if ( '' !== $passphrase && $passphrase !== $confirm ) {
			$this->flash_redirect( 'error', __( 'The encryption passphrases do not match. Nothing was backed up.', 'ab-security-shield' ) );
		}
		$result = $this->backups->create_backup(
			array(
				'type'       => in_array( $type, array( 'full', 'database', 'files' ), true ) ? $type : 'full',
				'trigger'    => 'manual',
				'passphrase' => $passphrase,
			)
		);
		if ( $result['ok'] ) {
			$this->flash_redirect(
				'success',
				sprintf(
					/* translators: 1: backup type, 2: archive size. */
					__( 'Backup created (%1$s, %2$s). Download a copy and keep it off-site — a server failure can take the site and its on-server backups together.', 'ab-security-shield' ),
					$result['manifest']['type'],
					size_format( (int) $result['manifest']['archive_bytes'] )
				)
			);
		}
		$this->flash_redirect( 'error', $result['error'] );
	}

	/**
	 * Handle restore (typed RESTORE confirmation).
	 *
	 * @return void
	 */
	public function handle_restore() {
		$this->authorize( 'abss_backup_restore' );
		$result = $this->backups->restore_backup(
			$this->post_text( 'backup_id' ),
			$this->post_text( 'confirm_restore' ),
			$this->post_passphrase( 'restore_passphrase' )
		);
		if ( $result['ok'] ) {
			$this->flash_redirect(
				'success',
				sprintf(
					/* translators: 1: table count, 2: file count. */
					__( 'Backup restored (%1$d tables, %2$d files). The pre-restore safety backup is in the list below if you need to go back. Check the site, then log in again if your session was replaced.', 'ab-security-shield' ),
					(int) $result['tables'],
					(int) $result['files']
				)
			);
		}
		$this->flash_redirect( 'error', $result['error'] );
	}

	/**
	 * Handle permanent backup deletion.
	 *
	 * @return void
	 */
	public function handle_delete() {
		$this->authorize( 'abss_backup_delete' );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in authorize().
		$confirm = ! empty( $_POST['confirm_delete'] );
		$result  = $this->backups->delete_backup( $this->post_text( 'backup_id' ), $confirm );
		$this->flash_redirect(
			$result['ok'] ? 'success' : 'error',
			$result['ok'] ? __( 'Backup deleted permanently.', 'ab-security-shield' ) : $result['error']
		);
	}

	/**
	 * Handle backup download (hash-verified, streamed).
	 *
	 * @return void
	 */
	public function handle_download() {
		$this->authorize( 'abss_backup_download' );
		$info = $this->backups->download_info( $this->post_text( 'backup_id' ) );
		if ( null === $info ) {
			wp_die( esc_html__( 'That backup is missing or failed its hash check, so it was not downloaded. Create a fresh backup.', 'ab-security-shield' ) );
		}
		try {
			( new ActivityLog() )->log(
				'backup_downloaded',
				__( 'A backup archive was downloaded by an administrator. Backups contain the full database: store the download somewhere private.', 'ab-security-shield' )
			);
		} catch ( \Throwable $e ) {
			// Logging must never block the download.
			unset( $e );
		}
		nocache_headers();
		header( 'Content-Type: application/octet-stream' );
		header( 'Content-Disposition: attachment; filename="' . $info['filename'] . '"' );
		header( 'Content-Length: ' . $info['bytes'] );
		header( 'X-Content-Type-Options: nosniff' );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- Streaming a hash-verified backup archive to the admin.
		$handle = @fopen( $info['path'], 'rb' );
		if ( false === $handle ) {
			wp_die( esc_html__( 'The backup archive could not be read.', 'ab-security-shield' ) );
		}
		while ( ! feof( $handle ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming a hash-verified backup download.
			$chunk = fread( $handle, 1048576 );
			if ( false === $chunk ) {
				break;
			}
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Binary archive download, not HTML output.
			echo $chunk;
			flush();
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming a hash-verified backup download.
		fclose( $handle );
		exit;
	}

	/**
	 * Handle uploaded-backup import.
	 *
	 * @return void
	 */
	public function handle_import() {
		$this->authorize( 'abss_backup_import' );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Nonce verified in authorize(); only tmp_name is used, validated with is_uploaded_file() and never output.
		$file = isset( $_FILES['backup_file'] ) && is_array( $_FILES['backup_file'] ) ? $_FILES['backup_file'] : array();
		$tmp  = isset( $file['tmp_name'] ) && is_string( $file['tmp_name'] ) ? $file['tmp_name'] : '';
		if ( '' === $tmp || ! is_uploaded_file( $tmp ) ) {
			$this->flash_redirect( 'error', __( 'No backup file was uploaded (it may exceed the server upload limit). For very large backups, restore with host tools instead.', 'ab-security-shield' ) );
		}
		$result = $this->backups->import_backup( $tmp, $this->post_passphrase( 'import_passphrase' ) );
		$this->flash_redirect(
			$result['ok'] ? 'success' : 'error',
			$result['ok']
				? __( 'Backup imported and verified. It is in the list below; importing did not restore it.', 'ab-security-shield' )
				: $result['error']
		);
	}

	/**
	 * Render the Backup screen.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}
		$flash    = $this->take_flash();
		$backups  = $this->backups->list_backups();
		$state    = $this->backups->get_state();
		$schedule = (string) Settings::get( 'backup_schedule', 'off' );
		$next     = $this->backups->next_scheduled();
		?>
			<?php if ( null !== $flash ) : ?>
				<div class="notice notice-<?php echo esc_attr( $flash['type'] ); ?> is-dismissible">
					<p><?php echo esc_html( $flash['message'] ); ?></p>
				</div>
			<?php endif; ?>

			<div class="notice notice-warning inline">
				<p>
					<strong><?php esc_html_e( 'Backups contain your full database, including password hashes and secret keys.', 'ab-security-shield' ); ?></strong>
					<?php esc_html_e( 'They are stored in protected storage on this server, but always download a copy and keep it off-site (private storage, not a public link): a server failure or compromise can take the site and its on-server backups together. This is not a replacement for host-level backups, and very large sites can exceed PHP time/memory/disk limits — failures are reported honestly rather than kept as partial backups.', 'ab-security-shield' ); ?>
				</p>
			</div>

			<?php if ( ! BackupManager::zip_available() ) : ?>
				<div class="notice notice-error inline">
					<p><?php esc_html_e( 'The PHP zip extension (ZipArchive) is not available on this server, so backups cannot be created or restored here. Ask your host to enable php-zip.', 'ab-security-shield' ); ?></p>
				</div>
			<?php endif; ?>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Create a backup now', 'ab-security-shield' ) ); ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_backup_create" />
				<?php wp_nonce_field( 'abss_backup_create' ); ?>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><label for="abss-backup-type"><?php esc_html_e( 'Backup type', 'ab-security-shield' ); ?></label></th>
						<td>
							<select id="abss-backup-type" name="backup_type">
								<option value="full" <?php selected( Settings::get( 'backup_default_type', 'full' ), 'full' ); ?>><?php esc_html_e( 'Full (database + wp-content files)', 'ab-security-shield' ); ?></option>
								<option value="database" <?php selected( Settings::get( 'backup_default_type', 'full' ), 'database' ); ?>><?php esc_html_e( 'Database only', 'ab-security-shield' ); ?></option>
								<option value="files" <?php selected( Settings::get( 'backup_default_type', 'full' ), 'files' ); ?>><?php esc_html_e( 'Files only (plugins, themes, uploads, mu-plugins)', 'ab-security-shield' ); ?></option>
							</select>
							<p class="description"><?php esc_html_e( 'File backups cover wp-content/plugins, themes, uploads and mu-plugins (caches, symlinks and files over the per-file cap in Settings are skipped and reported in the backup manifest). wp-config.php and WordPress core files are not included — core can always be re-downloaded from WordPress.org, and wp-config holds secrets that belong in your password manager.', 'ab-security-shield' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="abss-backup-passphrase"><?php esc_html_e( 'Encryption passphrase (optional)', 'ab-security-shield' ); ?></label></th>
						<td>
							<input type="password" id="abss-backup-passphrase" name="backup_passphrase" class="regular-text" autocomplete="new-password" />
							<input type="password" name="backup_passphrase_confirm" class="regular-text" autocomplete="new-password" aria-label="<?php esc_attr_e( 'Confirm passphrase', 'ab-security-shield' ); ?>" />
							<p class="description">
								<strong><?php esc_html_e( 'If you set a passphrase, the backup is encrypted (AES-256-GCM) and the passphrase is never stored: lose it and the backup can never be restored.', 'ab-security-shield' ); ?></strong>
								<?php esc_html_e( 'Minimum 12 characters. Scheduled backups cannot be encrypted, because no passphrase can be supplied unattended without storing it.', 'ab-security-shield' ); ?>
							</p>
						</td>
					</tr>
				</table>
				<?php submit_button( __( 'Create backup', 'ab-security-shield' ) ); ?>
			</form>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Schedule', 'ab-security-shield' ) ); ?>
			<p>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
				<?php echo Ui::pill( 'off' === $schedule ? __( 'Schedule off', 'ab-security-shield' ) : $schedule, 'off' === $schedule ? 'neutral' : 'ok' ); ?>
			</p>
			<p>
				<?php
				if ( 'off' === $schedule ) {
					esc_html_e( 'Scheduled backups are off. Enable daily or weekly backups under Security Shield > Settings > Backup.', 'ab-security-shield' );
				} else {
					printf(
						/* translators: 1: daily or weekly, 2: next run date/time or not scheduled. */
						esc_html__( 'Scheduled backups: %1$s. Next run: %2$s. Retention keeps the newest %3$d manual/scheduled/pre-update backups (pre-restore safety backups are kept separately, newest 3).', 'ab-security-shield' ),
						esc_html( $schedule ),
						esc_html( $next > 0 ? wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), $next ) : __( 'not scheduled', 'ab-security-shield' ) ),
						(int) Settings::get( 'backup_retention', 5 )
					);
				}
				if ( ! empty( $state['last_error'] ) ) {
					echo '<br /><strong>' . esc_html__( 'Last backup error:', 'ab-security-shield' ) . '</strong> ' . esc_html( (string) $state['last_error'] );
				}
				?>
			</p>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Stored backups', 'ab-security-shield' ) ); ?>
			<?php if ( array() === $backups ) : ?>
				<p><?php esc_html_e( 'No backups yet. Create one above.', 'ab-security-shield' ); ?></p>
			<?php else : ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
				<?php echo Ui::table_open(); ?>
					<thead>
						<tr>
							<th><?php esc_html_e( 'Created', 'ab-security-shield' ); ?></th>
							<th><?php esc_html_e( 'Type', 'ab-security-shield' ); ?></th>
							<th><?php esc_html_e( 'Size', 'ab-security-shield' ); ?></th>
							<th><?php esc_html_e( 'Contents', 'ab-security-shield' ); ?></th>
							<th><?php esc_html_e( 'Actions', 'ab-security-shield' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $backups as $backup ) : ?>
							<tr>
								<td>
									<?php echo esc_html( wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), (int) $backup['created_at'] ) ); ?>
									<br /><code><?php echo esc_html( substr( (string) $backup['id'], 0, 8 ) ); ?></code>
									<?php if ( ! empty( $backup['label'] ) ) : ?>
										<br /><?php echo esc_html( (string) $backup['label'] ); ?>
									<?php endif; ?>
								</td>
								<td>
									<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
									<?php echo Ui::pill( (string) $backup['type'], 'info' ); ?>
									<?php if ( isset( $backup['trigger'] ) && '' !== (string) $backup['trigger'] ) : ?>
										<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
										<?php echo Ui::pill( (string) $backup['trigger'], 'neutral' ); ?>
									<?php endif; ?>
									<?php if ( ! empty( $backup['encrypted'] ) ) : ?>
										<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
										<?php echo Ui::pill( __( 'Encrypted', 'ab-security-shield' ), 'ok' ); ?>
									<?php endif; ?>
								</td>
								<td><?php echo esc_html( size_format( (int) ( isset( $backup['archive_bytes'] ) ? $backup['archive_bytes'] : 0 ) ) ); ?></td>
								<td>
									<?php
									printf(
										/* translators: 1: table count, 2: file count. */
										esc_html__( '%1$d tables, %2$d files', 'ab-security-shield' ),
										isset( $backup['tables'] ) && is_array( $backup['tables'] ) ? count( $backup['tables'] ) : 0,
										isset( $backup['files_count'] ) ? (int) $backup['files_count'] : 0
									);
									?>
								</td>
								<td>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline">
										<input type="hidden" name="action" value="abss_backup_download" />
										<input type="hidden" name="backup_id" value="<?php echo esc_attr( (string) $backup['id'] ); ?>" />
										<?php wp_nonce_field( 'abss_backup_download' ); ?>
										<button type="submit" class="button"><?php esc_html_e( 'Download', 'ab-security-shield' ); ?></button>
									</form>
									<details>
										<summary><?php esc_html_e( 'Restore…', 'ab-security-shield' ); ?></summary>
										<p class="description"><?php esc_html_e( 'Restoring overwrites the database tables and/or files in this backup. A safety backup of the current state is created first, maintenance mode is enabled during the restore, and the archive is fully hash-verified before anything changes. Files added since the backup are not deleted. You may be logged out if the restored database has different sessions/passwords.', 'ab-security-shield' ); ?></p>
										<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
											<input type="hidden" name="action" value="abss_backup_restore" />
											<input type="hidden" name="backup_id" value="<?php echo esc_attr( (string) $backup['id'] ); ?>" />
											<?php wp_nonce_field( 'abss_backup_restore' ); ?>
											<?php if ( ! empty( $backup['encrypted'] ) ) : ?>
												<p><label><?php esc_html_e( 'Passphrase', 'ab-security-shield' ); ?> <input type="password" name="restore_passphrase" autocomplete="current-password" /></label></p>
											<?php endif; ?>
											<p><label><?php esc_html_e( 'Type RESTORE to confirm', 'ab-security-shield' ); ?> <input type="text" name="confirm_restore" autocomplete="off" /></label></p>
											<button type="submit" class="button button-primary"><?php esc_html_e( 'Restore this backup', 'ab-security-shield' ); ?></button>
										</form>
									</details>
									<details>
										<summary><?php esc_html_e( 'Delete…', 'ab-security-shield' ); ?></summary>
										<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
											<input type="hidden" name="action" value="abss_backup_delete" />
											<input type="hidden" name="backup_id" value="<?php echo esc_attr( (string) $backup['id'] ); ?>" />
											<?php wp_nonce_field( 'abss_backup_delete' ); ?>
											<p><label><input type="checkbox" name="confirm_delete" value="1" /> <?php esc_html_e( 'Permanently delete this backup', 'ab-security-shield' ); ?></label></p>
											<button type="submit" class="button"><?php esc_html_e( 'Delete', 'ab-security-shield' ); ?></button>
										</form>
									</details>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
				<?php echo Ui::table_close(); ?>
			<?php endif; ?>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Import a backup', 'ab-security-shield' ) ); ?>
			<p class="description"><?php esc_html_e( 'Upload a backup archive created by AB Security Shield (for example downloaded from another site). It is fully verified — manifest, hashes and database statements — before it is stored, and importing never restores it. Database restore only accepts the current site&rsquo;s own (current-blog) tables.', 'ab-security-shield' ); ?></p>
			<form method="post" enctype="multipart/form-data" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_backup_import" />
				<?php wp_nonce_field( 'abss_backup_import' ); ?>
				<p><input type="file" name="backup_file" accept=".zip,.enc" required /></p>
				<p><label><?php esc_html_e( 'Passphrase (encrypted backups only)', 'ab-security-shield' ); ?> <input type="password" name="import_passphrase" autocomplete="current-password" /></label></p>
				<?php submit_button( __( 'Import and verify', 'ab-security-shield' ), 'secondary' ); ?>
			</form>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Storage protection', 'ab-security-shield' ) ); ?>
			<p class="description">
				<?php esc_html_e( 'Archives live in wp-content/abss-backups/ with deny-all rules for Apache/IIS and random directory names. On nginx those rules do not apply: add this to your server block (the plugin never edits server configuration):', 'ab-security-shield' ); ?>
			</p>
			<pre><?php echo esc_html( BackupManager::nginx_snippet() ); ?></pre>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>
		<?php
	}
}
