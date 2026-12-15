<?php
/**
 * Two-factor enrolment UI on the user profile screen.
 *
 * Own profile: start enrolment (shows setup key + otpauth URI),
 * confirm with a code (recovery codes shown once), disable with
 * a code, regenerate recovery codes with a code. An administrator
 * editing another user can reset that user's two-factor without a
 * code — the recovery path for a lost authenticator.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\ActivityLog;
use ABSecurityShield\QrCode;
use ABSecurityShield\TwoFactor;
use ABSecurityShield\WebAuthn;
use WP_User;

defined( 'ABSPATH' ) || exit;

/**
 * Profile-screen two-factor controls.
 */
class TwoFactorProfile {

	/**
	 * Register hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'show_user_profile', array( $this, 'render' ) );
		add_action( 'edit_user_profile', array( $this, 'render' ) );
		add_action( 'admin_post_abss_2fa_start', array( $this, 'handle_start' ) );
		add_action( 'admin_post_abss_2fa_confirm', array( $this, 'handle_confirm' ) );
		add_action( 'admin_post_abss_2fa_disable', array( $this, 'handle_disable' ) );
		add_action( 'admin_post_abss_2fa_recovery', array( $this, 'handle_recovery' ) );
		add_action( 'admin_post_abss_passkey_delete', array( $this, 'handle_passkey_delete' ) );
	}

	/**
	 * Render the profile section.
	 *
	 * @param WP_User $user Profile being viewed.
	 * @return void
	 */
	public function render( $user ) {
		$two_factor = new TwoFactor();

		if ( ! $two_factor->any_factor_enabled() ) {
			return;
		}

		$is_self          = get_current_user_id() === $user->ID;
		$enrolled         = $two_factor->user_enrolled( $user->ID );
		$has_factor       = $two_factor->has_second_factor( $user->ID );
		$pending          = $is_self ? $two_factor->pending_secret( $user->ID ) : '';
		$passkeys_enabled = $two_factor->passkeys_enabled();
		$credentials      = $passkeys_enabled ? ( new WebAuthn() )->credentials_for_user( $user->ID ) : array();
		?>
		<div class="abss-wrap abss-profile">
		<h2><?php echo esc_html__( 'Two-Factor Authentication', 'ab-security-shield' ); ?></h2>

		<?php
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flags; values only compared, never output.
		$flag = isset( $_GET['abss_2fa'] ) ? sanitize_key( wp_unslash( $_GET['abss_2fa'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag.
		$required = isset( $_GET['abss_2fa_required'] );
		?>
		<?php if ( $required && ! $has_factor ) : ?>
			<div class="notice notice-warning inline">
				<p><?php echo esc_html__( 'Your site requires administrators to enable two-factor authentication. Please enrol below to continue.', 'ab-security-shield' ); ?></p>
			</div>
		<?php endif; ?>
		<?php if ( 'disabled' === $flag ) : ?>
			<div class="notice notice-success inline"><p><?php echo esc_html__( 'Two-factor authentication disabled.', 'ab-security-shield' ); ?></p></div>
		<?php elseif ( 'passkey_removed' === $flag ) : ?>
			<div class="notice notice-success inline"><p><?php echo esc_html__( 'Passkey removed. Other sessions for this account were signed out.', 'ab-security-shield' ); ?></p></div>
		<?php elseif ( 'passkey_error' === $flag ) : ?>
			<div class="notice notice-error inline"><p><?php echo esc_html__( 'That passkey could not be removed. Check your current password and try again.', 'ab-security-shield' ); ?></p></div>
		<?php elseif ( 'step_up_error' === $flag ) : ?>
			<div class="notice notice-error inline"><p><?php echo esc_html__( 'For your security, enter your current password (and a code from your existing authenticator, if you already have one) and try again. Too many failed attempts will pause this for a while.', 'ab-security-shield' ); ?></p></div>
		<?php elseif ( 'error' === $flag ) : ?>
			<div class="notice notice-error inline"><p><?php echo esc_html__( 'That code was not accepted. Check the time on your authenticator device and try again.', 'ab-security-shield' ); ?></p></div>
		<?php endif; ?>

		<?php if ( $two_factor->is_enabled() ) : ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Authenticator app (TOTP)', 'ab-security-shield' ), '', 3 ); ?>
			<?php if ( $is_self ) : ?>
				<?php $this->render_totp_wizard( $enrolled, $pending ); ?>
			<?php endif; ?>
		<table class="form-table" role="presentation">
			<tr>
				<th><?php echo esc_html__( 'Status', 'ab-security-shield' ); ?></th>
				<td>
					<?php if ( $enrolled ) : ?>
						<p>
							<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
							<?php echo Ui::pill( __( 'Enabled', 'ab-security-shield' ), 'ok' ); ?>
							<?php
							echo esc_html(
								sprintf(
									/* translators: %d: remaining recovery codes. */
									__( 'Recovery codes remaining: %d.', 'ab-security-shield' ),
									$two_factor->recovery_remaining( $user->ID )
								)
							);
							?>
						</p>
						<?php if ( $is_self ) : ?>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
								<input type="hidden" name="action" value="abss_2fa_disable" />
								<?php wp_nonce_field( 'abss_2fa_disable' ); ?>
								<label>
									<?php echo esc_html__( 'Enter a code to disable:', 'ab-security-shield' ); ?>
									<input type="text" name="abss_2fa_code" autocomplete="one-time-code" />
								</label>
								<?php submit_button( __( 'Disable two-factor', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
								<?php if ( ! empty( $credentials ) ) : ?>
									<p class="description"><?php echo esc_html__( 'Your passkey(s) below will still be required at sign-in, and your recovery codes will be kept as their fallback.', 'ab-security-shield' ); ?></p>
								<?php endif; ?>
							</form>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
								<input type="hidden" name="action" value="abss_2fa_recovery" />
								<?php wp_nonce_field( 'abss_2fa_recovery' ); ?>
								<label>
									<?php echo esc_html__( 'Current password:', 'ab-security-shield' ); ?>
									<input type="password" name="abss_current_password" autocomplete="current-password" required />
								</label>
								<label>
									<?php echo esc_html__( 'Enter a code to regenerate recovery codes (old codes stop working):', 'ab-security-shield' ); ?>
									<input type="text" name="abss_2fa_code" autocomplete="one-time-code" />
								</label>
								<?php submit_button( __( 'Regenerate recovery codes', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
							</form>
						<?php elseif ( current_user_can( 'manage_options' ) ) : ?>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
								<input type="hidden" name="action" value="abss_2fa_disable" />
								<input type="hidden" name="abss_2fa_user" value="<?php echo esc_attr( $user->ID ); ?>" />
								<?php wp_nonce_field( 'abss_2fa_disable' ); ?>
								<?php submit_button( __( 'Reset this user\'s two-factor', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
								<p class="description"><?php echo esc_html__( 'Use when the user has lost their authenticator and recovery codes.', 'ab-security-shield' ); ?></p>
							</form>
						<?php endif; ?>
					<?php elseif ( ! $is_self ) : ?>
						<p><?php echo esc_html__( 'Not enabled for this user.', 'ab-security-shield' ); ?></p>
					<?php elseif ( '' !== $pending ) : ?>
						<p><?php echo esc_html__( 'Scan this QR code with your authenticator app (Google Authenticator, Authy, 1Password, etc.), or add the setup key manually, then confirm with the 6-digit code it shows. The key expires in 15 minutes.', 'ab-security-shield' ); ?></p>
						<p>
							<?php
							// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- SVG generated locally by QrCode from the otpauth URI; contains only rect/path markup.
							echo QrCode::svg( $two_factor->otpauth_uri( $user, $pending ) );
							?>
						</p>
						<p><code><?php echo esc_html( implode( ' ', str_split( $pending, 4 ) ) ); ?></code></p>
						<p>
							<?php echo esc_html__( 'Or use this otpauth URI:', 'ab-security-shield' ); ?><br />
							<code><?php echo esc_html( $two_factor->otpauth_uri( $user, $pending ) ); ?></code>
						</p>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
							<input type="hidden" name="action" value="abss_2fa_confirm" />
							<?php wp_nonce_field( 'abss_2fa_confirm' ); ?>
							<label>
								<?php echo esc_html__( 'Current password:', 'ab-security-shield' ); ?>
								<input type="password" name="abss_current_password" autocomplete="current-password" required />
							</label>
							<label>
								<?php echo esc_html__( 'Confirmation code:', 'ab-security-shield' ); ?>
								<input type="text" name="abss_2fa_code" autocomplete="one-time-code" inputmode="numeric" required />
							</label>
							<?php submit_button( __( 'Confirm and enable', 'ab-security-shield' ), 'primary', 'submit', false ); ?>
						</form>
					<?php else : ?>
						<p><?php echo esc_html__( 'Not enabled. Protect this account with a code from an authenticator app in addition to your password.', 'ab-security-shield' ); ?></p>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
							<input type="hidden" name="action" value="abss_2fa_start" />
							<?php wp_nonce_field( 'abss_2fa_start' ); ?>
							<label>
								<?php echo esc_html__( 'Current password:', 'ab-security-shield' ); ?>
								<input type="password" name="abss_current_password" autocomplete="current-password" required />
							</label>
							<?php submit_button( __( 'Set up two-factor authentication', 'ab-security-shield' ), 'primary', 'submit', false ); ?>
						</form>
					<?php endif; ?>
				</td>
			</tr>
		</table>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>
		<?php endif; ?>
		<?php
		if ( $passkeys_enabled ) {
			$this->render_passkey_section( $user, $is_self, $credentials );
		}
		?>
		</div>
		<?php
	}

	/**
	 * TOTP enrolment wizard steps (presentation only; the
	 * forms below keep their handlers and nonces).
	 *
	 * @param bool   $enrolled Already enrolled.
	 * @param string $pending  Pending setup secret, if any.
	 * @return void
	 */
	private function render_totp_wizard( $enrolled, $pending ) {
		$steps = array(
			array(
				'label'  => __( 'Start with your current password', 'ab-security-shield' ),
				'state'  => $enrolled || '' !== $pending ? 'done' : 'current',
				'detail' => __( 'Step 1 of 3', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Scan the QR code or enter the setup key', 'ab-security-shield' ),
				'state'  => $enrolled ? 'done' : ( '' !== $pending ? 'current' : 'pending' ),
				'detail' => __( 'Step 2 of 3', 'ab-security-shield' ),
			),
			array(
				'label'  => __( 'Confirm the code and save recovery codes', 'ab-security-shield' ),
				'state'  => $enrolled ? 'done' : 'pending',
				'detail' => $enrolled ? __( 'Enrolled', 'ab-security-shield' ) : __( 'Step 3 of 3', 'ab-security-shield' ),
			),
		);
		$html  = Ui::steps( $steps, __( 'Two-factor setup progress', 'ab-security-shield' ) );
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::steps() escapes labels and details.
		echo $html;
	}

	/**
	 * Start enrolment for the current user.
	 *
	 * @return void
	 */
	public function handle_start() {
		$this->require_login();
		check_admin_referer( 'abss_2fa_start' );
		if ( ! $this->verify_step_up( 'start' ) ) {
			$this->redirect_profile( 'step_up_error' );
		}

		$secret = ( new TwoFactor() )->start_enrolment( get_current_user_id() );

		$this->redirect_profile( '' !== $secret ? 'pending' : 'error' );
	}

	/**
	 * Confirm enrolment and show recovery codes once.
	 *
	 * @return void
	 */
	public function handle_confirm() {
		$this->require_login();
		check_admin_referer( 'abss_2fa_confirm' );
		if ( ! $this->verify_step_up( 'confirm' ) ) {
			$this->redirect_profile( 'step_up_error' );
		}

		$codes = ( new TwoFactor() )->confirm_enrolment( get_current_user_id(), $this->posted_code() );

		if ( false === $codes ) {
			$this->redirect_profile( 'error' );
		}

		$this->render_recovery_codes( $codes );
	}

	/**
	 * Regenerate recovery codes after code verification.
	 *
	 * @return void
	 */
	public function handle_recovery() {
		$this->require_login();
		check_admin_referer( 'abss_2fa_recovery' );

		$two_factor = new TwoFactor();
		$user_id    = get_current_user_id();

		// Password step-up first, so a wrong password never
		// consumes a recovery code; the existing-factor code
		// is verified right after (that check is the factor
		// proof for regeneration).
		if ( ! $this->verify_step_up( 'recovery', false ) ) {
			$this->redirect_profile( 'step_up_error' );
		}

		if ( ! $two_factor->verify_code( $user_id, $this->posted_code() ) ) {
			$this->redirect_profile( 'error' );
		}

		$codes = $two_factor->issue_recovery_codes( $user_id );

		if ( false === $codes ) {
			// Secure randomness unavailable: old codes are
			// untouched; tell the user honestly via the error
			// redirect instead of showing weak codes.
			$this->redirect_profile( 'error' );
		}

		$this->render_recovery_codes( $codes );
	}

	/**
	 * Disable own two-factor (code required) or, for admins,
	 * reset another user's (no code; the lost-device path).
	 *
	 * @return void
	 */
	public function handle_disable() {
		$this->require_login();
		check_admin_referer( 'abss_2fa_disable' );

		$two_factor = new TwoFactor();
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above.
		$target = isset( $_POST['abss_2fa_user'] ) ? (int) $_POST['abss_2fa_user'] : get_current_user_id();

		if ( get_current_user_id() !== $target ) {
			if ( ! current_user_can( 'manage_options' ) ) {
				wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
			}
		} elseif ( ! $two_factor->verify_code( $target, $this->posted_code() ) ) {
			$this->redirect_profile( 'error' );
		}

		$two_factor->disable( $target );

		if ( get_current_user_id() !== $target ) {
			// Administrator reset is the lost-device path: it
			// removes passkeys too, or the user would still
			// be challenged by a credential they cannot use.
			( new WebAuthn() )->delete_all_credentials( $target );
		}

		$this->redirect_profile( 'disabled', $target );
	}

	/**
	 * Passkey section: list credentials, add (own profile,
	 * current password required), delete (own: password
	 * required; administrator: no password, it is the
	 * lost-device path), and recovery-code regeneration
	 * for passkey-only accounts.
	 *
	 * @param WP_User $user        Profile being viewed.
	 * @param bool    $is_self     Whether this is the viewer's profile.
	 * @param array   $credentials Credential rows.
	 * @return void
	 */
	private function render_passkey_section( $user, $is_self, array $credentials ) {
		$webauthn = new WebAuthn();
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Passkeys', 'ab-security-shield' ), '', 3 ); ?>
		<p>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
			<?php echo Ui::pill( sprintf( /* translators: %d: registered passkey count. */ __( '%d registered', 'ab-security-shield' ), count( $credentials ) ), empty( $credentials ) ? 'neutral' : 'ok' ); ?>
		</p>
		<p><?php echo esc_html__( 'A passkey satisfies the two-factor check after your password; it does not replace your password. Registering or removing a passkey signs out your other sessions.', 'ab-security-shield' ); ?></p>

		<?php if ( ! $webauthn->is_secure_context() ) : ?>
			<div class="notice notice-warning inline">
				<p><?php echo esc_html__( 'Passkeys require HTTPS (or localhost). This site URL is not a secure context, so browsers will not offer passkeys here.', 'ab-security-shield' ); ?></p>
			</div>
		<?php endif; ?>

		<?php if ( empty( $credentials ) ) : ?>
			<p><?php echo esc_html__( 'No passkeys registered for this account.', 'ab-security-shield' ); ?></p>
		<?php else : ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_open(); ?>
				<thead>
					<tr>
						<th scope="col"><?php echo esc_html__( 'Label', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Added', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Last used', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Actions', 'ab-security-shield' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $credentials as $credential ) : ?>
						<tr>
							<td>
								<?php echo esc_html( (string) $credential->label ); ?>
								<?php if ( '' !== (string) $credential->transports ) : ?>
									<br /><span class="description"><?php echo esc_html( (string) $credential->transports ); ?></span>
								<?php endif; ?>
							</td>
							<td><?php echo esc_html( $credential->created_at ? $this->format_time( (int) $credential->created_at ) : '—' ); ?></td>
							<td><?php echo esc_html( $credential->last_used_at ? $this->format_time( (int) $credential->last_used_at ) : __( 'Never', 'ab-security-shield' ) ); ?></td>
							<td>
								<?php if ( $is_self || current_user_can( 'manage_options' ) ) : ?>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
										<input type="hidden" name="action" value="abss_passkey_delete" />
										<input type="hidden" name="abss_passkey_id" value="<?php echo esc_attr( (string) (int) $credential->id ); ?>" />
										<?php if ( ! $is_self ) : ?>
											<input type="hidden" name="abss_2fa_user" value="<?php echo esc_attr( (string) (int) $user->ID ); ?>" />
										<?php endif; ?>
										<?php wp_nonce_field( 'abss_passkey_delete' ); ?>
										<?php if ( $is_self ) : ?>
											<label>
												<?php echo esc_html__( 'Current password:', 'ab-security-shield' ); ?>
												<input type="password" name="abss_current_password" autocomplete="current-password" required />
											</label>
										<?php endif; ?>
										<?php submit_button( __( 'Remove passkey', 'ab-security-shield' ), 'secondary small', 'submit', false ); ?>
									</form>
								<?php endif; ?>
							</td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_close(); ?>
		<?php endif; ?>

		<?php if ( $is_self && $webauthn->is_secure_context() ) : ?>
			<div class="abss-passkey-register">
				<p>
					<label>
						<?php echo esc_html__( 'Label (for example "Phone" or "Security key"):', 'ab-security-shield' ); ?>
						<input type="text" class="abss-passkey-label" maxlength="100" />
					</label>
				</p>
				<p>
					<label>
						<?php echo esc_html__( 'Current password:', 'ab-security-shield' ); ?>
						<input type="password" class="abss-passkey-password" autocomplete="current-password" />
					</label>
				</p>
				<p>
					<button type="button" class="button button-primary abss-passkey-register-button">
						<?php echo esc_html__( 'Add a passkey', 'ab-security-shield' ); ?>
					</button>
					<span class="abss-passkey-status" role="status" aria-live="polite"></span>
				</p>
			</div>
		<?php elseif ( ! $is_self && current_user_can( 'manage_options' ) && ! empty( $credentials ) ) : ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_2fa_disable" />
				<input type="hidden" name="abss_2fa_user" value="<?php echo esc_attr( (string) (int) $user->ID ); ?>" />
				<?php wp_nonce_field( 'abss_2fa_disable' ); ?>
				<?php submit_button( __( 'Reset this user\'s two-factor and passkeys', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
				<p class="description"><?php echo esc_html__( 'Use when the user has lost their authenticator, passkey and recovery codes. This removes all of them.', 'ab-security-shield' ); ?></p>
			</form>
		<?php endif; ?>

		<?php
		$two_factor = new TwoFactor();
		if ( $is_self && ! $two_factor->user_enrolled( $user->ID )
			&& $two_factor->recovery_remaining( $user->ID ) > 0 ) :
			?>
			<p>
				<?php
				echo esc_html(
					sprintf(
						/* translators: %d: remaining recovery codes. */
						__( 'Recovery codes remaining: %d. They work at sign-in if you lose your passkey.', 'ab-security-shield' ),
						$two_factor->recovery_remaining( $user->ID )
					)
				);
				?>
			</p>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_2fa_recovery" />
				<?php wp_nonce_field( 'abss_2fa_recovery' ); ?>
				<label>
					<?php echo esc_html__( 'Current password:', 'ab-security-shield' ); ?>
					<input type="password" name="abss_current_password" autocomplete="current-password" required />
				</label>
				<label>
					<?php echo esc_html__( 'Enter a recovery code to regenerate recovery codes (old codes stop working):', 'ab-security-shield' ); ?>
					<input type="text" name="abss_2fa_code" autocomplete="one-time-code" />
				</label>
				<?php submit_button( __( 'Regenerate recovery codes', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>
		<?php endif; ?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>
		<?php
	}

	/**
	 * Remove one passkey. Own account: current password
	 * required (step-up). Administrator removing another
	 * user's: manage_options, no password.
	 *
	 * @return void
	 */
	public function handle_passkey_delete() {
		$this->require_login();
		check_admin_referer( 'abss_passkey_delete' );

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above.
		$target = isset( $_POST['abss_2fa_user'] ) ? (int) $_POST['abss_2fa_user'] : get_current_user_id();
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above.
		$credential_id = isset( $_POST['abss_passkey_id'] ) ? (int) $_POST['abss_passkey_id'] : 0;

		if ( get_current_user_id() !== $target ) {
			if ( ! current_user_can( 'manage_options' ) ) {
				wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
			}
		} else {
			$user = get_userdata( $target );
			// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Nonce verified above; passwords must not be sanitised.
			$password = isset( $_POST['abss_current_password'] ) ? (string) wp_unslash( $_POST['abss_current_password'] ) : '';

			if ( ! $user || '' === $password
				|| ! wp_check_password( $password, $user->user_pass, $user->ID ) ) {
				$this->redirect_profile( 'passkey_error', $target );
			}
		}

		$deleted = $credential_id > 0
			&& ( new WebAuthn() )->delete_credential( $target, $credential_id );

		$this->redirect_profile( $deleted ? 'passkey_removed' : 'passkey_error', $target );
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

	/**
	 * Show recovery codes exactly once.
	 *
	 * @param string[] $codes Plain recovery codes.
	 * @return void
	 */
	private function render_recovery_codes( array $codes ) {
		?>
		<div class="wrap">
			<h1><?php echo esc_html__( 'Two-factor authentication enabled', 'ab-security-shield' ); ?></h1>
			<div class="notice notice-warning">
				<p><strong><?php echo esc_html__( 'Save these recovery codes now. Each works once, they will not be shown again, and they are your way back in if you lose your authenticator.', 'ab-security-shield' ); ?></strong></p>
			</div>
			<p>
				<?php foreach ( $codes as $code ) : ?>
					<code><?php echo esc_html( $code ); ?></code><br />
				<?php endforeach; ?>
			</p>
			<p><a href="<?php echo esc_url( admin_url( 'profile.php' ) ); ?>"><?php echo esc_html__( 'Back to your profile', 'ab-security-shield' ); ?></a></p>
		</div>
		<?php
		exit;
	}

	/**
	 * Step-up authentication for enrolment changes.
	 *
	 * A stolen session alone must not be able to enrol an
	 * attacker's authenticator (which would survive a
	 * password reset): starting/confirming enrolment and
	 * regenerating recovery codes require the current
	 * password, matching passkey registration. When TOTP
	 * is already enrolled, start/confirm additionally
	 * require a code from the existing authenticator
	 * (field abss_2fa_existing_code; recovery codes are
	 * not accepted there, so nothing is consumed).
	 * Failures are rate-limited per user (5 per 15
	 * minutes) and logged. Returns false on failure;
	 * callers redirect.
	 *
	 * @param string $context                start|confirm|recovery (for the log).
	 * @param bool   $require_existing_factor Whether an enrolled user must also prove the existing TOTP.
	 * @return bool
	 */
	private function verify_step_up( $context, $require_existing_factor = true ) {
		$user_id    = get_current_user_id();
		$two_factor = new TwoFactor();
		$user       = get_userdata( $user_id );

		if ( $this->step_up_locked( $user_id ) ) {
			$this->log_step_up_failure( $user_id, $context, 'rate_limited' );
			return false;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Nonce verified by caller; passwords must not be sanitised.
		$password = isset( $_POST['abss_current_password'] ) ? (string) wp_unslash( $_POST['abss_current_password'] ) : '';

		if ( ! $user || '' === $password
			|| ! wp_check_password( $password, $user->user_pass, $user->ID ) ) {
			$this->record_step_up_failure( $user_id );
			$this->log_step_up_failure( $user_id, $context, 'password' );
			return false;
		}

		if ( $require_existing_factor && $two_factor->user_enrolled( $user_id ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by caller.
			$existing = isset( $_POST['abss_2fa_existing_code'] ) ? sanitize_text_field( wp_unslash( $_POST['abss_2fa_existing_code'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by caller.
			if ( ! $two_factor->verify_existing_totp( $user_id, $existing ) ) {
				$this->record_step_up_failure( $user_id );
				$this->log_step_up_failure( $user_id, $context, 'existing_factor' );
				return false;
			}
		}

		delete_transient( 'abss_2fa_stepup_' . $user_id );
		return true;
	}

	/**
	 * Whether step-up attempts are paused for this user.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	private function step_up_locked( $user_id ) {
		$state = get_transient( 'abss_2fa_stepup_' . $user_id );
		return is_array( $state ) && isset( $state['count'] ) && (int) $state['count'] >= 5;
	}

	/**
	 * Count a failed step-up attempt (15-minute window).
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	private function record_step_up_failure( $user_id ) {
		$key   = 'abss_2fa_stepup_' . $user_id;
		$state = get_transient( $key );
		$count = is_array( $state ) && isset( $state['count'] ) ? (int) $state['count'] : 0;
		set_transient( $key, array( 'count' => $count + 1 ), 15 * MINUTE_IN_SECONDS );
	}

	/**
	 * Log a failed step-up attempt (never the password).
	 *
	 * @param int    $user_id User ID.
	 * @param string $context start|confirm|recovery.
	 * @param string $reason  password|existing_factor|rate_limited.
	 * @return void
	 */
	private function log_step_up_failure( $user_id, $context, $reason ) {
		try {
			$user  = get_userdata( $user_id );
			$login = $user ? $user->user_login : (string) $user_id;
			( new ActivityLog() )->log(
				'two_factor_step_up_failed',
				sprintf(
					/* translators: 1: username, 2: action (start/confirm/recovery), 3: failure reason. */
					__( 'Two-factor step-up authentication failed for user %1$s during %2$s (%3$s).', 'ab-security-shield' ),
					$login,
					$context,
					$reason
				),
				array(
					'user_id'    => $user_id,
					'user_login' => $login,
				)
			);
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Require a logged-in user.
	 *
	 * @return void
	 */
	private function require_login() {
		if ( ! is_user_logged_in() ) {
			wp_die( esc_html__( 'You must be logged in.', 'ab-security-shield' ) );
		}
	}

	/**
	 * Submitted code from POST.
	 *
	 * @return string
	 */
	private function posted_code() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Callers verify the nonce first.
		return isset( $_POST['abss_2fa_code'] ) ? sanitize_text_field( wp_unslash( $_POST['abss_2fa_code'] ) ) : '';
	}

	/**
	 * Redirect back to a profile screen with a status flag.
	 *
	 * @param string $flag    Status flag.
	 * @param int    $user_id Target user; own profile when 0/self.
	 * @return void
	 */
	private function redirect_profile( $flag, $user_id = 0 ) {
		$url = admin_url( 'profile.php' );

		if ( $user_id > 0 && get_current_user_id() !== $user_id ) {
			$url = add_query_arg( 'user_id', $user_id, admin_url( 'user-edit.php' ) );
		}

		wp_safe_redirect( add_query_arg( 'abss_2fa', $flag, $url ) );
		exit;
	}
}
