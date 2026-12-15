<?php
/**
 * Two-factor enrolment UI on the user profile screen.
 *
 * Own profile: start enrolment (shows setup key + otpauth URI),
 * confirm with a code (recovery codes shown once), disable with
 * a code, regenerate recovery codes with a code. An administrator
 * editing another user can reset that user's two-factor without
 * the other user's code — the recovery path for a lost
 * authenticator — but only with manage_options, their own
 * current password (step-up) and an explicit confirmation, and
 * never while forced enrolment still applies to them.
 *
 * Placement: show_user_profile/edit_user_profile fire inside
 * core's #your-profile form, so rendering this section's own
 * <form> elements there would nest forms — browsers ignore the
 * inner form tags and every button submits the wrong form. The
 * profile hooks therefore only queue the section; it is rendered
 * on admin_footer, after core has closed its form, as ordinary
 * sibling forms that work with no JavaScript. A small inline
 * script then moves the rendered section to just after the
 * #your-profile form for placement; without JavaScript the
 * section stays below the admin footer and still works.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\ActivityLog;
use ABSecurityShield\Settings;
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
	 * Profile queued for footer rendering, if any.
	 *
	 * @var WP_User|null
	 */
	private $queued_user = null;

	/**
	 * Register hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'show_user_profile', array( $this, 'queue_render' ) );
		add_action( 'edit_user_profile', array( $this, 'queue_render' ) );
		add_action( 'admin_post_abss_2fa_start', array( $this, 'handle_start' ) );
		add_action( 'admin_post_abss_2fa_confirm', array( $this, 'handle_confirm' ) );
		add_action( 'admin_post_abss_2fa_disable', array( $this, 'handle_disable' ) );
		add_action( 'admin_post_abss_2fa_recovery', array( $this, 'handle_recovery' ) );
		add_action( 'admin_post_abss_passkey_delete', array( $this, 'handle_passkey_delete' ) );
		add_action( 'admin_post_abss_2fa_cancel_pending', array( $this, 'handle_cancel_pending' ) );
		add_action( 'admin_post_abss_2fa_turn_off_requirement', array( $this, 'handle_turn_off_requirement' ) );
	}

	/**
	 * Queue the section for rendering outside core's profile
	 * form. show_user_profile/edit_user_profile fire inside
	 * #your-profile; admin_footer fires after core has closed
	 * that form (and after #wpfooter), so the section's own
	 * forms are never nested inside it.
	 *
	 * @param WP_User $user Profile being viewed.
	 * @return void
	 */
	public function queue_render( $user ) {
		if ( null !== $this->queued_user ) {
			return;
		}

		$this->queued_user = $user;
		add_action( 'admin_footer', array( $this, 'render_queued' ) );
	}

	/**
	 * Render the queued section in the admin footer, then
	 * move it to just after the #your-profile form. The move
	 * is placement only: the forms are complete and correct
	 * where they are rendered, so enrolment still works with
	 * JavaScript disabled (the section then sits below the
	 * admin footer). Moving the node as a sibling of the core
	 * form — never inside it — keeps every form un-nested in
	 * the DOM as well as in the served HTML, and leaves core's
	 * Update Profile button untouched. The inline script runs
	 * before enqueued footer scripts, so passkey registration
	 * binding still finds the moved controls.
	 *
	 * @return void
	 */
	public function render_queued() {
		$user              = $this->queued_user;
		$this->queued_user = null;

		if ( null === $user || ! $this->render( $user ) ) {
			return;
		}
		?>
		<script>
		(function () {
			var section = document.getElementById('abss-two-factor-section');
			var profileForm = document.getElementById('your-profile');
			if (section && profileForm && profileForm.parentNode) {
				profileForm.parentNode.insertBefore(section, profileForm.nextSibling);
			}
		})();
		</script>
		<?php
	}

	/**
	 * Render the profile section. Callers must invoke this
	 * outside core's #your-profile form (see queue_render());
	 * the section contains its own forms.
	 *
	 * @param WP_User $user Profile being viewed.
	 * @return bool Whether the section was rendered.
	 */
	public function render( $user ) {
		$two_factor = new TwoFactor();

		if ( ! $two_factor->any_factor_enabled() ) {
			return false;
		}

		$is_self          = get_current_user_id() === $user->ID;
		$enrolled         = $two_factor->user_enrolled( $user->ID );
		$has_factor       = $two_factor->has_second_factor( $user->ID );
		$pending          = $is_self ? $two_factor->pending_secret( $user->ID ) : '';
		$passkeys_enabled = $two_factor->passkeys_enabled();
		$credentials      = $passkeys_enabled ? ( new WebAuthn() )->credentials_for_user( $user->ID ) : array();
		?>
		<div class="abss-wrap abss-profile" id="abss-two-factor-section">
		<h2><?php echo esc_html__( 'Two-Factor Authentication', 'ab-security-shield' ); ?></h2>

		<?php
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flags; values only compared, never output.
		$flag = isset( $_GET['abss_2fa'] ) ? sanitize_key( wp_unslash( $_GET['abss_2fa'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag.
		$required = isset( $_GET['abss_2fa_required'] )
			|| ( ! empty( Settings::get( 'two_factor_require_admins' ) ) && ! $has_factor
				&& isset( $user->roles ) && is_array( $user->roles ) && in_array( 'administrator', $user->roles, true ) );
		?>
		<?php if ( $required && ! $has_factor ) : ?>
			<div class="notice notice-warning inline">
				<p><?php echo esc_html__( 'Your site requires administrators to enable two-factor authentication. Please enrol below to continue.', 'ab-security-shield' ); ?></p>
				<p><?php echo esc_html__( 'Turned this on by mistake, or not ready to enrol? You are not trapped: turn the requirement back off below (your current password and the confirmation box are required), then re-enable it later under Security Shield > Settings > Two-Factor & Sessions.', 'ab-security-shield' ); ?></p>
				<?php if ( $is_self && current_user_can( 'manage_options' ) ) : ?>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
						<input type="hidden" name="action" value="abss_2fa_turn_off_requirement" />
						<?php wp_nonce_field( 'abss_2fa_turn_off_requirement' ); ?>
						<label>
							<?php echo esc_html__( 'Current password:', 'ab-security-shield' ); ?>
							<input type="password" name="abss_current_password" autocomplete="current-password" required />
						</label>
						<label>
							<input type="checkbox" name="abss_confirm_turn_off" value="1" required />
							<?php echo esc_html__( 'I understand administrators will no longer be required to enrol in two-factor authentication.', 'ab-security-shield' ); ?>
						</label>
						<?php submit_button( __( 'Turn off the administrator requirement (go back)', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
					</form>
				<?php endif; ?>
			</div>
		<?php endif; ?>
		<?php if ( 'pending_cancelled' === $flag ) : ?>
			<div class="notice notice-success inline"><p><?php echo esc_html__( 'Two-factor setup cancelled. Nothing was enabled; you can start again any time.', 'ab-security-shield' ); ?></p></div>
		<?php elseif ( 'requirement_off' === $flag ) : ?>
			<div class="notice notice-success inline"><p><?php echo esc_html__( 'The administrator two-factor requirement is now off. You can use wp-admin again and re-enable it under Security Shield > Settings > Two-Factor & Sessions.', 'ab-security-shield' ); ?></p></div>
		<?php elseif ( 'disabled' === $flag ) : ?>
			<div class="notice notice-success inline"><p><?php echo esc_html__( 'Two-factor authentication disabled.', 'ab-security-shield' ); ?></p></div>
		<?php elseif ( 'passkey_removed' === $flag ) : ?>
			<div class="notice notice-success inline"><p><?php echo esc_html__( 'Passkey removed. Other sessions for this account were signed out.', 'ab-security-shield' ); ?></p></div>
		<?php elseif ( 'passkey_error' === $flag ) : ?>
			<div class="notice notice-error inline"><p><?php echo esc_html__( 'That passkey could not be removed. Check your current password and try again.', 'ab-security-shield' ); ?></p></div>
		<?php elseif ( 'cross_user_error' === $flag ) : ?>
			<div class="notice notice-error inline"><p><?php echo esc_html__( 'That change was not made. Enter your own current password, tick the confirmation box, and try again.', 'ab-security-shield' ); ?></p></div>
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
								<?php
								submit_button(
									__( 'Disable two-factor', 'ab-security-shield' ),
									'secondary abss-confirm',
									'submit',
									false,
									array( 'data-confirm' => __( 'Disable authenticator-app two-factor for this account? Your password alone will sign you in until you enrol again.', 'ab-security-shield' ) )
								);
								?>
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
								<?php $this->render_cross_user_fields( __( 'I confirm I want to reset this user\'s two-factor authentication and passkeys.', 'ab-security-shield' ) ); ?>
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
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
							<input type="hidden" name="action" value="abss_2fa_cancel_pending" />
							<?php wp_nonce_field( 'abss_2fa_cancel_pending' ); ?>
							<?php submit_button( __( 'Cancel setup / go back (nothing is enabled)', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
							<p class="description"><?php echo esc_html__( 'Cancelling deletes this setup key, so the QR code above can never be used later. You can start again any time.', 'ab-security-shield' ); ?></p>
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
		return true;
	}

	/**
	 * Step-up + confirmation fields for an administrator
	 * acting on another user's factors. The handler requires
	 * both: the administrator's own current password and the
	 * ticked confirmation box.
	 *
	 * @param string $confirmation Confirmation label text.
	 * @return void
	 */
	private function render_cross_user_fields( $confirmation ) {
		?>
		<label>
			<?php echo esc_html__( 'Your current password:', 'ab-security-shield' ); ?>
			<input type="password" name="abss_current_password" autocomplete="current-password" required />
		</label>
		<label>
			<input type="checkbox" name="abss_confirm_cross_user" value="1" required />
			<?php echo esc_html( $confirmation ); ?>
		</label>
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
	 * Cancel a pending (unconfirmed) enrolment — the
	 * "go back" path from the scan-the-QR step. Deletes
	 * the pending secret; enrolled factors untouched.
	 *
	 * @return void
	 */
	public function handle_cancel_pending() {
		$this->require_login();
		check_admin_referer( 'abss_2fa_cancel_pending' );
		( new TwoFactor() )->cancel_pending_enrolment( get_current_user_id() );
		$this->redirect_profile( 'pending_cancelled' );
	}

	/**
	 * Escape hatch from forced enrolment: an administrator
	 * who turned on "require two-factor for administrators"
	 * before enrolling can turn the requirement back off
	 * from the profile screen they are redirected to,
	 * instead of being trapped outside Settings. Requires
	 * manage_options, the current password (step-up,
	 * rate-limited and failure-logged) and the explicit
	 * confirmation box. Only the requirement is switched
	 * off; TOTP/passkey features and enrolments stay.
	 *
	 * @return void
	 */
	public function handle_turn_off_requirement() {
		$this->require_login();
		check_admin_referer( 'abss_2fa_turn_off_requirement' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above.
		$confirmed = isset( $_POST['abss_confirm_turn_off'] ) ? sanitize_key( wp_unslash( $_POST['abss_confirm_turn_off'] ) ) : '';
		if ( '1' !== $confirmed || ! $this->verify_step_up( 'turn_off_requirement', false ) ) {
			$this->redirect_profile( 'step_up_error' );
		}
		Settings::update( array( 'two_factor_require_admins' => false ) );
		try {
			$user  = get_userdata( get_current_user_id() );
			$login = $user ? $user->user_login : (string) get_current_user_id();
			( new ActivityLog() )->log(
				'settings_changed',
				sprintf(
					/* translators: %s: administrator username. */
					__( 'Administrator %s turned off the two-factor requirement for administrators from the profile screen.', 'ab-security-shield' ),
					$login
				),
				array(
					'user_id'    => get_current_user_id(),
					'user_login' => $login,
				)
			);
		} catch ( \Throwable $e ) {
			// Logging must never block the escape hatch.
			unset( $e );
		}
		$this->redirect_profile( 'requirement_off' );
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
	 * reset another user's (the lost-device path: no code
	 * from the other user, but manage_options, the admin's
	 * own current password and an explicit confirmation;
	 * see guard_cross_user()).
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
			if ( ! $this->guard_cross_user( 'admin_reset' ) ) {
				$this->redirect_profile( 'cross_user_error', $target );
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
			$this->log_cross_user_action( 'two_factor_disabled', $target, 'reset' );
		}

		$this->redirect_profile( 'disabled', $target );
	}

	/**
	 * Authorise an administrator acting on another user's
	 * factors. All of these must hold:
	 *
	 * - manage_options;
	 * - forced enrolment does not currently apply to the
	 *   administrator (the enrolment whitelist must never
	 *   let a constrained admin strip another account's
	 *   factors before enrolling themselves);
	 * - the explicit confirmation field was ticked;
	 * - step-up: the administrator's own current password
	 *   (rate-limited and failure-logged like enrolment
	 *   step-up; a stolen session alone is not enough).
	 *
	 * Dies on the first two (permission failures); returns
	 * false on the last two so the caller can redirect with
	 * a try-again notice. Self actions never come here and
	 * keep their existing rules.
	 *
	 * @param string $context admin_reset|admin_passkey_delete (for the log).
	 * @return bool Whether the cross-user action may proceed.
	 */
	private function guard_cross_user( $context ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		if ( ( new TwoFactor() )->enrolment_required_for_current_user() ) {
			$this->log_step_up_failure( get_current_user_id(), $context, 'enrolment_required' );
			wp_die( esc_html__( 'Enrol in two-factor authentication on your own profile before changing another user\'s two-factor settings.', 'ab-security-shield' ) );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by caller.
		$confirmation = isset( $_POST['abss_confirm_cross_user'] ) ? sanitize_key( wp_unslash( $_POST['abss_confirm_cross_user'] ) ) : '';

		if ( '1' !== $confirmation ) {
			return false;
		}

		return $this->verify_step_up( $context, false );
	}

	/**
	 * Audit-log a cross-user factor change with the acting
	 * administrator attributed. TwoFactor::disable() and
	 * WebAuthn credential deletion already log the change
	 * against the target account; this entry records who
	 * did it to whom.
	 *
	 * @param string $event_type Known activity-log event type.
	 * @param int    $target_id  User whose factors changed.
	 * @param string $action     reset|passkey_delete.
	 * @return void
	 */
	private function log_cross_user_action( $event_type, $target_id, $action ) {
		try {
			$actor       = get_userdata( get_current_user_id() );
			$target      = get_userdata( $target_id );
			$actor_name  = $actor ? $actor->user_login : (string) get_current_user_id();
			$target_name = $target ? $target->user_login : (string) $target_id;

			if ( 'passkey_delete' === $action ) {
				$description = sprintf(
					/* translators: 1: administrator username, 2: target username. */
					__( 'Administrator %1$s removed a passkey for user %2$s.', 'ab-security-shield' ),
					$actor_name,
					$target_name
				);
			} else {
				$description = sprintf(
					/* translators: 1: administrator username, 2: target username. */
					__( 'Administrator %1$s reset two-factor authentication and passkeys for user %2$s.', 'ab-security-shield' ),
					$actor_name,
					$target_name
				);
			}

			( new ActivityLog() )->log(
				$event_type,
				$description,
				array(
					'user_id'    => get_current_user_id(),
					'user_login' => $actor_name,
				)
			);
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Passkey section: list credentials, add (own profile,
	 * current password required), delete (own: password
	 * required; administrator removing another user's:
	 * own password step-up plus explicit confirmation),
	 * and recovery-code regeneration for passkey-only
	 * accounts.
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
										<?php else : ?>
											<?php $this->render_cross_user_fields( __( 'I confirm I want to remove this user\'s passkey.', 'ab-security-shield' ) ); ?>
										<?php endif; ?>
										<?php
										submit_button(
											__( 'Remove passkey', 'ab-security-shield' ),
											'secondary small abss-confirm',
											'submit',
											false,
											array( 'data-confirm' => __( 'Remove this passkey? It will no longer work at sign-in.', 'ab-security-shield' ) )
										);
										?>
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
				<?php $this->render_cross_user_fields( __( 'I confirm I want to reset this user\'s two-factor authentication and passkeys.', 'ab-security-shield' ) ); ?>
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
	 * user's: manage_options, own-password step-up and
	 * explicit confirmation (see guard_cross_user()).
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
			if ( ! $this->guard_cross_user( 'admin_passkey_delete' ) ) {
				$this->redirect_profile( 'cross_user_error', $target );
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

		if ( $deleted && get_current_user_id() !== $target ) {
			$this->log_cross_user_action( 'passkey_removed', $target, 'passkey_delete' );
		}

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
	 * @param string $context                start|confirm|recovery|admin_reset|admin_passkey_delete (for the log).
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
	 * @param string $context Step-up context (see verify_step_up()).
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
					/* translators: 1: username, 2: action (step-up context), 3: failure reason. */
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
