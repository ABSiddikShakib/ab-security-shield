<?php
/**
 * Sessions admin page: list sessions, force logout,
 * trusted devices (alert suppression only).
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\SessionManager;

defined( 'ABSPATH' ) || exit;

/**
 * Renders the sessions screen. All actions post to the
 * SessionManager admin-post handlers (capability + nonce).
 */
class SessionsPage {

	/**
	 * Page slug.
	 */
	const SLUG = 'ab-security-shield-sessions';

	/**
	 * Render the page.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		$manager    = new SessionManager();
		$visible    = $manager->list_visible_sessions( 100 );
		$current    = (int) get_current_user_id();
		$trusted    = $manager->trusted_devices( $current );
		$is_trusted = $manager->is_trusted_device( $current );

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flags after nonce-verified redirects; only compared, never output.
		$status = isset( $_GET['abss-sessions-revoked'] ) ? 'revoked' : ( isset( $_GET['abss-device-trusted'] ) ? 'trusted' : ( isset( $_GET['abss-trusted-devices-revoked'] ) ? 'untrusted' : '' ) );

		?>
			<p><?php echo esc_html__( 'Active login sessions (first 100 users with sessions). Force-logging out a user destroys all of their sessions on every device. Password resets, password changes and role changes already revoke other sessions automatically. Trusted devices only suppress suspicious-login alerts — they never bypass password or two-factor checks. Passkeys are managed from the profile screen of each user.', 'ab-security-shield' ); ?></p>

			<?php if ( '' !== $status ) : ?>
				<div class="notice notice-success is-dismissible"><p>
					<?php
					echo esc_html(
						'revoked' === $status
							? __( 'Sessions revoked.', 'ab-security-shield' )
							: ( 'trusted' === $status
								? __( 'This browser is now a trusted device for suspicious-login alerts (30 days).', 'ab-security-shield' )
								: __( 'Trusted devices revoked. Suspicious-login alerts resume immediately.', 'ab-security-shield' ) )
					);
					?>
				</p></div>
			<?php endif; ?>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Your trusted devices', 'ab-security-shield' ) ); ?>
			<p>
				<?php
				/* translators: 1: trusted device count, 2: whether this browser is trusted. */
				echo esc_html( sprintf( __( '%1$d trusted device(s). This browser: %2$s.', 'ab-security-shield' ), count( $trusted ), $is_trusted ? __( 'trusted', 'ab-security-shield' ) : __( 'not trusted', 'ab-security-shield' ) ) );
				?>
			</p>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;">
				<input type="hidden" name="action" value="abss_trust_device" />
				<?php wp_nonce_field( 'abss_trust_device' ); ?>
				<?php submit_button( __( 'Trust this browser', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;" onsubmit="return confirm('<?php echo esc_js( __( 'Revoke your trusted devices? Those browsers will trigger suspicious-login alerts again.', 'ab-security-shield' ) ); ?>');">
				<input type="hidden" name="action" value="abss_revoke_trusted_devices" />
				<input type="hidden" name="abss_user_id" value="<?php echo esc_attr( (string) $current ); ?>" />
				<?php wp_nonce_field( 'abss_revoke_trusted_devices' ); ?>
				<?php submit_button( __( 'Revoke my trusted devices', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;" onsubmit="return confirm('<?php echo esc_js( __( 'Log out your other devices? They will need to sign in again; this browser stays signed in.', 'ab-security-shield' ) ); ?>');">
				<input type="hidden" name="action" value="abss_force_logout_own" />
				<?php wp_nonce_field( 'abss_force_logout_own' ); ?>
				<?php submit_button( __( 'Log out my other devices', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'All sessions', 'ab-security-shield' ) ); ?>
			<?php if ( empty( $visible ) ) : ?>
				<p><?php echo esc_html__( 'No active sessions found.', 'ab-security-shield' ); ?></p>
			<?php else : ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
				<?php echo Ui::table_open(); ?>
					<thead><tr>
						<th scope="col"><?php echo esc_html__( 'User', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Session', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Logged in', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Expires', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'IP address', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Browser', 'ab-security-shield' ); ?></th>
						<th scope="col"><?php echo esc_html__( 'Actions', 'ab-security-shield' ); ?></th>
					</tr></thead>
					<tbody>
					<?php foreach ( $visible as $user_id => $sessions ) : ?>
						<?php
						$user  = get_userdata( (int) $user_id );
						$login = $user ? $user->user_login : (string) $user_id;
						?>
						<?php foreach ( $sessions as $session ) : ?>
							<tr>
								<td>
									<?php echo esc_html( $login . ' (#' . (int) $user_id . ')' ); ?>
									<?php if ( (int) $user_id === $current ) : ?>
										<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
										<?php echo Ui::pill( __( 'You', 'ab-security-shield' ), 'info' ); ?>
									<?php endif; ?>
								</td>
								<td><code><?php echo esc_html( (string) $session['fingerprint'] ); ?></code></td>
								<td><?php echo esc_html( $session['login'] ? $this->format_time( (int) $session['login'] ) : '—' ); ?></td>
								<td><?php echo esc_html( $session['expiration'] ? $this->format_time( (int) $session['expiration'] ) : '—' ); ?></td>
								<td><code><?php echo esc_html( (string) $session['ip'] ); ?></code></td>
								<td><?php echo esc_html( substr( (string) $session['user_agent'], 0, 120 ) ); ?></td>
								<td>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return confirm('<?php echo esc_js( __( 'Force-logout this user on all devices?', 'ab-security-shield' ) ); ?>');">
										<input type="hidden" name="action" value="abss_force_logout_user" />
										<input type="hidden" name="abss_user_id" value="<?php echo esc_attr( (string) (int) $user_id ); ?>" />
										<?php wp_nonce_field( 'abss_force_logout_user' ); ?>
										<?php submit_button( __( 'Force logout', 'ab-security-shield' ), 'secondary small', 'submit', false ); ?>
									</form>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return confirm('<?php echo esc_js( __( 'Revoke this user’s trusted devices? Suspicious-login alerts resume immediately.', 'ab-security-shield' ) ); ?>');">
										<input type="hidden" name="action" value="abss_revoke_trusted_devices" />
										<input type="hidden" name="abss_user_id" value="<?php echo esc_attr( (string) (int) $user_id ); ?>" />
										<?php wp_nonce_field( 'abss_revoke_trusted_devices' ); ?>
										<?php submit_button( __( 'Revoke trusted devices', 'ab-security-shield' ), 'secondary small', 'submit', false ); ?>
									</form>
								</td>
							</tr>
						<?php endforeach; ?>
					<?php endforeach; ?>
					</tbody>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
				<?php echo Ui::table_close(); ?>
			<?php endif; ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Incident response', 'ab-security-shield' ) ); ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return confirm('<?php echo esc_js( __( 'Force-logout EVERY user except your current session? Everyone else will need to sign in again.', 'ab-security-shield' ) ); ?>');">
				<input type="hidden" name="action" value="abss_force_logout_all" />
				<?php wp_nonce_field( 'abss_force_logout_all' ); ?>
				<?php submit_button( __( 'Force-logout all users (keep my session)', 'ab-security-shield' ), 'delete', 'submit', false ); ?>
			</form>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>
		<?php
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
