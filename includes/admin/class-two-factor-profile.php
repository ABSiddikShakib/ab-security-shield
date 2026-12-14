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

use ABSecurityShield\QrCode;
use ABSecurityShield\TwoFactor;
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
	}

	/**
	 * Render the profile section.
	 *
	 * @param WP_User $user Profile being viewed.
	 * @return void
	 */
	public function render( $user ) {
		$two_factor = new TwoFactor();

		if ( ! $two_factor->is_enabled() ) {
			return;
		}

		$is_self  = get_current_user_id() === $user->ID;
		$enrolled = $two_factor->user_enrolled( $user->ID );
		$pending  = $is_self ? $two_factor->pending_secret( $user->ID ) : '';
		?>
		<h2><?php echo esc_html__( 'Two-Factor Authentication', 'ab-security-shield' ); ?></h2>

		<?php
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flags; values only compared, never output.
		$flag = isset( $_GET['abss_2fa'] ) ? sanitize_key( wp_unslash( $_GET['abss_2fa'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag.
		$required = isset( $_GET['abss_2fa_required'] );
		?>
		<?php if ( $required && ! $enrolled ) : ?>
			<div class="notice notice-warning inline">
				<p><?php echo esc_html__( 'Your site requires administrators to enable two-factor authentication. Please enrol below to continue.', 'ab-security-shield' ); ?></p>
			</div>
		<?php endif; ?>
		<?php if ( 'disabled' === $flag ) : ?>
			<div class="notice notice-success inline"><p><?php echo esc_html__( 'Two-factor authentication disabled.', 'ab-security-shield' ); ?></p></div>
		<?php elseif ( 'error' === $flag ) : ?>
			<div class="notice notice-error inline"><p><?php echo esc_html__( 'That code was not accepted. Check the time on your authenticator device and try again.', 'ab-security-shield' ); ?></p></div>
		<?php endif; ?>

		<table class="form-table" role="presentation">
			<tr>
				<th><?php echo esc_html__( 'Status', 'ab-security-shield' ); ?></th>
				<td>
					<?php if ( $enrolled ) : ?>
						<p>
							<strong><?php echo esc_html__( 'Enabled.', 'ab-security-shield' ); ?></strong>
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
							</form>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
								<input type="hidden" name="action" value="abss_2fa_recovery" />
								<?php wp_nonce_field( 'abss_2fa_recovery' ); ?>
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
							<?php submit_button( __( 'Set up two-factor authentication', 'ab-security-shield' ), 'primary', 'submit', false ); ?>
						</form>
					<?php endif; ?>
				</td>
			</tr>
		</table>
		<?php
	}

	/**
	 * Start enrolment for the current user.
	 *
	 * @return void
	 */
	public function handle_start() {
		$this->require_login();
		check_admin_referer( 'abss_2fa_start' );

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

		$this->redirect_profile( 'disabled', $target );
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
