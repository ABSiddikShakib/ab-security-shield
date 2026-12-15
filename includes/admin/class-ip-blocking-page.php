<?php
/**
 * IP & country blocking tab (Access & Auth).
 *
 * Presentation only. Allow/block/country and trusted-proxy
 * controls post through the existing Settings API save path
 * (options.php, same field names and nonce) via SettingsForm;
 * the Cloudflare-range refresh reuses its existing
 * admin-post handler. Blocking applies to login attempts
 * only, exactly as before.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\ClientIp;
use ABSecurityShield\IpBlocking;
use ABSecurityShield\LoginProtection;
use ABSecurityShield\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Renders the IP & country blocking screen.
 */
class IpBlockingPage {

	/**
	 * Render the tab.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}
		$settings     = Settings::all();
		$allowlist    = isset( $settings['login_allowlist'] ) && is_array( $settings['login_allowlist'] ) ? $settings['login_allowlist'] : array();
		$blocklist    = isset( $settings['ip_blocklist'] ) && is_array( $settings['ip_blocklist'] ) ? $settings['ip_blocklist'] : array();
		$countries    = isset( $settings['blocked_countries'] ) && is_array( $settings['blocked_countries'] ) ? $settings['blocked_countries'] : array();
		$current_ip   = ClientIp::current_ip();
		$self_blocked = '' !== $current_ip && ( new IpBlocking() )->ip_is_blocklisted( $current_ip );
		$cf_country   = IpBlocking::cloudflare_country();
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Status', 'ab-security-shield' ) ); ?>
		<p>
			<?php if ( LoginProtection::is_bypassed() ) : ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
				<?php echo Ui::pill( __( 'Bypassed', 'ab-security-shield' ), 'danger' ); ?>
				<?php echo esc_html__( 'ABSS_DISABLE_LOGIN_PROTECTION is defined in wp-config.php, which also disables this blocking. Remove that constant to switch it back on.', 'ab-security-shield' ); ?>
			<?php elseif ( empty( $blocklist ) && empty( $settings['country_block_enabled'] ) ) : ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
				<?php echo Ui::pill( __( 'Off', 'ab-security-shield' ), 'neutral' ); ?>
				<?php echo esc_html__( 'No IP rules and country blocking is disabled.', 'ab-security-shield' ); ?>
			<?php else : ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
				<?php echo Ui::pill( __( 'On', 'ab-security-shield' ), 'ok' ); ?>
				<?php
				echo esc_html(
					sprintf(
						/* translators: 1: IP/CIDR rule count, 2: blocked country count. */
						__( '%1$d IP/CIDR rule(s), %2$d blocked countr(ies).', 'ab-security-shield' ),
						count( $blocklist ),
						count( $countries )
					)
				);
				?>
			<?php endif; ?>
			<?php echo esc_html__( 'Blocking applies to login attempts only — browsing and checkout are never blocked, and allowlisted IPs are always exempt.', 'ab-security-shield' ); ?>
		</p>
		<?php if ( '' !== $current_ip ) : ?>
			<p>
				<?php
				echo esc_html(
					sprintf(
						/* translators: %s: current IP address. */
						__( 'Your current IP address is %s.', 'ab-security-shield' ),
						$current_ip
					)
				);
				?>
				<?php if ( $self_blocked ) : ?>
					<strong><?php echo esc_html__( 'It matches a blocklist rule. If you are not allowlisted, your next login will be blocked — add it to the allowlist or remove the rule before logging out.', 'ab-security-shield' ); ?></strong>
				<?php endif; ?>
			</p>
		<?php endif; ?>
		<?php if ( null !== $cf_country && ! empty( $settings['country_block_enabled'] ) && in_array( $cf_country, $countries, true ) ) : ?>
			<div class="notice notice-warning inline"><p>
				<?php
				echo esc_html(
					sprintf(
						/* translators: %s: detected country code. */
						__( 'Cloudflare reports your country as %s, which is on the blocked list. Allowlist your IP address before logging out or your next login will be blocked.', 'ab-security-shield' ),
						$cf_country
					)
				);
				?>
			</p></div>
		<?php endif; ?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>

		<?php SettingsForm::open( array( 'login_allowlist', 'ip_blocklist', 'country_block_enabled', 'blocked_countries', 'trusted_proxy_mode', 'trusted_proxy_cidrs' ) ); ?>
		<div class="abss-grid">
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Allowlist (never blocked or locked out)', 'ab-security-shield' ) ); ?>
			<p>
				<label>
					<?php echo esc_html__( 'Allowlisted IP addresses, one per line', 'ab-security-shield' ); ?>
					<textarea rows="5" class="large-text code" name="<?php echo esc_attr( SettingsForm::field_name( 'login_allowlist' ) ); ?>"><?php echo esc_textarea( implode( "\n", $allowlist ) ); ?></textarea>
				</label>
			</p>
			<p class="description"><?php echo esc_html__( 'Allowlisted addresses skip lockouts, IP/country blocking and WAF inspection. Only list addresses you control; a shared/NAT address allowlists everyone behind it.', 'ab-security-shield' ); ?></p>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Blocklist (login attempts refused)', 'ab-security-shield' ) ); ?>
			<p>
				<label>
					<?php echo esc_html__( 'Blocked IP addresses or CIDR ranges, one per line', 'ab-security-shield' ); ?>
					<textarea rows="5" class="large-text code" name="<?php echo esc_attr( SettingsForm::field_name( 'ip_blocklist' ) ); ?>"><?php echo esc_textarea( implode( "\n", $blocklist ) ); ?></textarea>
				</label>
			</p>
			<p class="description"><?php echo esc_html__( 'Example: 203.0.113.5 or 203.0.113.0/24. Invalid entries are removed on save. Login attempts only; the site stays browsable.', 'ab-security-shield' ); ?></p>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Country blocking', 'ab-security-shield' ) ); ?>
			<p>
				<label>
					<input type="checkbox" name="<?php echo esc_attr( SettingsForm::field_name( 'country_block_enabled' ) ); ?>" value="1" <?php checked( ! empty( $settings['country_block_enabled'] ) ); ?> />
					<?php echo esc_html__( 'Block login attempts from the countries below', 'ab-security-shield' ); ?>
				</label>
			</p>
			<p>
				<label>
					<?php echo esc_html__( 'Blocked country codes (ISO 3166-1 alpha-2, comma separated)', 'ab-security-shield' ); ?>
					<input type="text" class="regular-text code" autocomplete="off" name="<?php echo esc_attr( SettingsForm::field_name( 'blocked_countries' ) ); ?>" value="<?php echo esc_attr( implode( ', ', $countries ) ); ?>" />
				</label>
			</p>
			<p class="description"><?php echo esc_html__( 'Off by default. Without a Cloudflare country header, the login IP address is sent to ipapi.co to detect its country (cached 24 hours); unknown countries are never blocked.', 'ab-security-shield' ); ?></p>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>
		</div>

		<?php $this->render_proxy_card( $settings ); ?>
		<p><?php submit_button( __( 'Save IP & country settings', 'ab-security-shield' ), 'primary', 'submit', false ); ?></p>
		<?php SettingsForm::close(); ?>
		<?php $this->render_cf_refresh(); ?>
		<?php
	}

	/**
	 * Trusted-proxy controls plus the diagnostics card:
	 * REMOTE_ADDR, mode, resolved IP, trust decision,
	 * Cloudflare range cache age and the refresh action.
	 * The refresh form is separate from the settings form
	 * (existing admin-post handler), so it renders after the
	 * diagnostics table, outside the settings form fields.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return void
	 */
	private function render_proxy_card( array $settings ) {
		$diagnostics = ClientIp::diagnostics();
		$mode        = isset( $settings['trusted_proxy_mode'] ) ? (string) $settings['trusted_proxy_mode'] : 'off';
		$cidrs       = isset( $settings['trusted_proxy_cidrs'] ) && is_array( $settings['trusted_proxy_cidrs'] ) ? $settings['trusted_proxy_cidrs'] : array();
		$updated_at  = (int) $diagnostics['cloudflare_ranges_updated_at'];
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Trusted proxy diagnostics', 'ab-security-shield' ) ); ?>
		<p>
			<label>
				<?php echo esc_html__( 'Trusted proxy / real visitor IP', 'ab-security-shield' ); ?>
				<select name="<?php echo esc_attr( SettingsForm::field_name( 'trusted_proxy_mode' ) ); ?>">
					<option value="off" <?php selected( $mode, 'off' ); ?>><?php echo esc_html__( 'Off — direct connection IP only (recommended default)', 'ab-security-shield' ); ?></option>
					<option value="cloudflare" <?php selected( $mode, 'cloudflare' ); ?>><?php echo esc_html__( 'Cloudflare (CF-Connecting-IP from Cloudflare addresses only)', 'ab-security-shield' ); ?></option>
					<option value="custom" <?php selected( $mode, 'custom' ); ?>><?php echo esc_html__( 'Custom proxy (X-Forwarded-For via listed proxies only)', 'ab-security-shield' ); ?></option>
				</select>
			</label>
		</p>
		<p class="description abss-warning"><strong><?php echo esc_html__( 'Careful:', 'ab-security-shield' ); ?></strong> <?php echo esc_html__( 'Only enable a mode that matches your real setup. If visitors can reach this server directly while a proxy mode is on, they may be able to spoof their IP address to evade lockouts and blocking, or frame another address. When in doubt, leave this off.', 'ab-security-shield' ); ?></p>
		<p>
			<label>
				<?php echo esc_html__( 'Trusted proxy addresses (custom mode), one IP or CIDR per line', 'ab-security-shield' ); ?>
				<textarea rows="3" class="large-text code" name="<?php echo esc_attr( SettingsForm::field_name( 'trusted_proxy_cidrs' ) ); ?>"><?php echo esc_textarea( implode( "\n", $cidrs ) ); ?></textarea>
			</label>
		</p>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
		<?php echo Ui::table_open(); ?>
		<tbody>
			<tr>
				<th scope="row"><?php echo esc_html__( 'Mode', 'ab-security-shield' ); ?></th>
				<td><?php echo esc_html( (string) $diagnostics['mode'] ); ?></td>
			</tr>
			<tr>
				<th scope="row"><?php echo esc_html__( 'Direct connection IP (REMOTE_ADDR)', 'ab-security-shield' ); ?></th>
				<td><code><?php echo esc_html( '' !== (string) $diagnostics['remote_addr'] ? (string) $diagnostics['remote_addr'] : '—' ); ?></code></td>
			</tr>
			<tr>
				<th scope="row"><?php echo esc_html__( 'Resolved visitor IP', 'ab-security-shield' ); ?></th>
				<td><code><?php echo esc_html( '' !== (string) $diagnostics['detected_ip'] ? (string) $diagnostics['detected_ip'] : '—' ); ?></code></td>
			</tr>
			<tr>
				<th scope="row"><?php echo esc_html__( 'Trust decision', 'ab-security-shield' ); ?></th>
				<td><code><?php echo esc_html( (string) $diagnostics['trust_decision'] ); ?></code></td>
			</tr>
			<tr>
				<th scope="row"><?php echo esc_html__( 'Cloudflare ranges', 'ab-security-shield' ); ?></th>
				<td>
					<?php
					if ( 'fetched' === $diagnostics['cloudflare_ranges_source'] && $updated_at > 0 ) {
						echo esc_html(
							sprintf(
								/* translators: 1: date/time ranges were fetched, 2: cache age in days. */
								__( 'Fetched from Cloudflare, updated %1$s (cache age: %2$d day(s)). Refreshed weekly while Cloudflare mode is on.', 'ab-security-shield' ),
								$this->format_time( $updated_at ),
								max( 0, (int) floor( ( time() - $updated_at ) / DAY_IN_SECONDS ) )
							)
						);
					} else {
						echo esc_html__( 'Bundled ranges (weekly refresh has not stored fetched ranges yet). Ranges change rarely, but a stale list can misidentify new Cloudflare edges.', 'ab-security-shield' );
					}
					?>
				</td>
			</tr>
		</tbody>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
		<?php echo Ui::table_close(); ?>
		<?php foreach ( (array) $diagnostics['warnings'] as $warning ) : ?>
			<div class="notice notice-warning inline"><p><?php echo esc_html( (string) $warning ); ?></p></div>
		<?php endforeach; ?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>
		<?php
	}

	/**
	 * Cloudflare-range refresh form. Rendered after the
	 * settings form closes, because nested forms are
	 * invalid HTML; reuses the existing handler/nonce.
	 *
	 * @return void
	 */
	private function render_cf_refresh() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			return;
		}
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="abss_cf_refresh" />
			<?php wp_nonce_field( 'abss_cf_refresh' ); ?>
			<?php submit_button( __( 'Refresh Cloudflare ranges now', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			<p class="description"><?php echo esc_html__( 'Fetches the Cloudflare ips-v4 and ips-v6 lists over HTTPS and validates every range before trusting it; on any failure the previous/bundled ranges stay in force.', 'ab-security-shield' ); ?></p>
		</form>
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
