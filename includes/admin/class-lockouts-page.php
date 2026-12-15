<?php
/**
 * Lockouts admin page: current login lockouts with unlock action.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\LoginProtection;

defined( 'ABSPATH' ) || exit;

/**
 * Lists and unlocks current login lockouts.
 */
class LockoutsPage {

	/**
	 * Page slug.
	 */
	const SLUG = 'ab-security-shield-lockouts';

	/**
	 * Render the lockouts page.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		$protection = new LoginProtection();
		$lockouts   = $protection->current_lockouts( 100 );

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag after a nonce-verified unlock redirect; value is only compared, never output.
		$just_unlocked = isset( $_GET['abss-unlocked'] ) && '1' === sanitize_text_field( wp_unslash( $_GET['abss-unlocked'] ) );

		?>

			<?php if ( $just_unlocked ) : ?>
				<div class="notice notice-success is-dismissible">
					<p><?php echo esc_html__( 'Lockout removed. That IP and username can try to log in again.', 'ab-security-shield' ); ?></p>
				</div>
			<?php endif; ?>

			<?php if ( LoginProtection::is_bypassed() ) : ?>
				<div class="notice notice-warning">
					<p><?php echo esc_html__( 'Login protection is bypassed by the ABSS_DISABLE_LOGIN_PROTECTION constant in wp-config.php. Remove that constant to switch protection back on.', 'ab-security-shield' ); ?></p>
				</div>
			<?php endif; ?>

			<p><?php echo esc_html__( 'Most lockouts apply to one IP address plus one username, so an attacker cannot lock you out from a different IP. A row labelled "(all usernames from this IP)" is the per-IP limit: too many failures from that address across all usernames, so every login from it is locked. Unlocking removes the failure count for that row.', 'ab-security-shield' ); ?></p>

			<?php if ( empty( $lockouts ) ) : ?>
				<p><strong><?php echo esc_html__( 'No active lockouts.', 'ab-security-shield' ); ?></strong></p>
			<?php else : ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
				<?php echo Ui::card_open( __( 'Currently locked out', 'ab-security-shield' ) ); ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
				<?php echo Ui::table_open(); ?>
					<thead>
						<tr>
							<th scope="col"><?php echo esc_html__( 'IP address', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Username', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Failures', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Locked until', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Time left (TTL)', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Action', 'ab-security-shield' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $lockouts as $lockout ) : ?>
							<tr>
								<td><code><?php echo esc_html( $lockout->ip_address ); ?></code></td>
								<td><?php echo esc_html( LoginProtection::IP_LIMIT_USERNAME === $lockout->username ? __( '(all usernames from this IP)', 'ab-security-shield' ) : $lockout->username ); ?></td>
								<td>
									<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
									<?php echo Ui::pill( (string) (int) $lockout->attempts, (int) $lockout->attempts >= 10 ? 'danger' : 'warn' ); ?>
								</td>
								<td><?php echo esc_html( $this->format_time( $lockout->locked_until ) ); ?></td>
								<td><?php echo esc_html( $this->ttl_label( (string) $lockout->locked_until ) ); ?></td>
								<td>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
										<input type="hidden" name="action" value="abss_unlock_login" />
										<input type="hidden" name="abss_ip" value="<?php echo esc_attr( $lockout->ip_address ); ?>" />
										<input type="hidden" name="abss_username" value="<?php echo esc_attr( $lockout->username ); ?>" />
										<?php wp_nonce_field( 'abss_unlock_login' ); ?>
										<?php submit_button( __( 'Unlock', 'ab-security-shield' ), 'secondary small', 'submit', false ); ?>
									</form>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
				<?php echo Ui::table_close(); ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
				<?php echo Ui::card_close(); ?>
			<?php endif; ?>
		<?php
	}

	/**
	 * Human time left on a lockout (TTL).
	 *
	 * @param string $locked_until Stored lock expiry (UTC).
	 * @return string
	 */
	private function ttl_label( $locked_until ) {
		$expiry = strtotime( $locked_until . ' UTC' );
		if ( false === $expiry ) {
			return '—';
		}
		$remaining = $expiry - time();
		if ( $remaining <= 0 ) {
			return __( 'Expired', 'ab-security-shield' );
		}
		/* translators: %s: human-readable duration. */
		return sprintf( __( '%s left', 'ab-security-shield' ), human_time_diff( 0, $remaining ) );
	}

	/**
	 * Handle an unlock request: capability, nonce, delete, redirect.
	 *
	 * @return void
	 */
	public function handle_unlock() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_unlock_login' );

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified immediately above with check_admin_referer().
		$ip       = isset( $_POST['abss_ip'] ) ? sanitize_text_field( wp_unslash( $_POST['abss_ip'] ) ) : '';
		$username = isset( $_POST['abss_username'] ) ? sanitize_text_field( wp_unslash( $_POST['abss_username'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		if ( '' !== $ip && false !== filter_var( $ip, FILTER_VALIDATE_IP ) && '' !== $username ) {
			if ( ( new LoginProtection() )->unlock( $ip, $username ) ) {
				/** Fires when an admin unlocks a login lockout. */
				do_action( 'abss_lockout_unlocked', $ip, $username );
			}
		}

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'          => self::SLUG,
					'abss-unlocked' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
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
