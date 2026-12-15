<?php
/**
 * Central management admin page: role selection, agent
 * pairing, hub dashboard for paired client sites.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\ActivityLog;
use ABSecurityShield\CentralManagement;
use ABSecurityShield\License;
use ABSecurityShield\Settings;
use ABSecurityShield\SettingsTransfer;

defined( 'ABSPATH' ) || exit;

/**
 * Renders the Central screen and handles its actions.
 * Every action requires manage_options + nonce.
 */
class CentralPage {

	/**
	 * Page slug.
	 */
	const SLUG = 'ab-security-shield-central';

	/**
	 * Core central-management service.
	 *
	 * @var CentralManagement
	 */
	private $central;

	/**
	 * Constructor.
	 */
	public function __construct() {
		$this->central = new CentralManagement();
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
	 * Store a one-time flash message (and optionally a
	 * pairing code, shown once then deleted) and redirect
	 * back to the Central page.
	 *
	 * @param string $type    success|error.
	 * @param string $message Message text.
	 * @param string $code    Pairing code to show once.
	 * @return void
	 */
	private function flash_redirect( $type, $message, $code = '' ) {
		if ( function_exists( 'set_transient' ) ) {
			set_transient(
				'abss_central_flash_' . (int) get_current_user_id(),
				array(
					'type'    => $type,
					'message' => $message,
					'code'    => $code,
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
	 * @return array{type:string,message:string,code:string}|null
	 */
	private function take_flash() {
		if ( ! function_exists( 'get_transient' ) ) {
			return null;
		}
		$key   = 'abss_central_flash_' . (int) get_current_user_id();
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
			'code'    => isset( $flash['code'] ) ? (string) $flash['code'] : '',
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
	 * Selected site IDs from the bulk form.
	 *
	 * @return int[]
	 */
	private function post_site_ids() {
		// Nonce verified in authorize() before any handler reads fields.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- See above; values are intval-sanitised here.
		$raw = isset( $_POST['abss_site_ids'] ) && is_array( $_POST['abss_site_ids'] ) ? array_map( 'intval', wp_unslash( $_POST['abss_site_ids'] ) ) : array();
		$ids = array();
		foreach ( (array) $raw as $value ) {
			$id = (int) $value;
			if ( $id > 0 && ! in_array( $id, $ids, true ) ) {
				$ids[] = $id;
			}
		}
		return array_slice( $ids, 0, CentralManagement::MAX_SITES );
	}

	// ------------------------------------------------------------------
	// Handlers.
	// ------------------------------------------------------------------

	/**
	 * Save role + hub toggles.
	 *
	 * @return void
	 */
	public function handle_role() {
		$this->authorize( 'abss_central_role' );
		$role = $this->post_text( 'central_role' );
		if ( ! in_array( $role, array( 'standalone', 'agent', 'hub' ), true ) ) {
			$role = 'standalone';
		}
		Settings::update(
			array(
				'central_role'                => $role,
				'central_allow_private_sites' => '1' === $this->post_text( 'central_allow_private_sites' ),
				'central_alerts_enabled'      => '1' === $this->post_text( 'central_alerts_enabled' ),
			)
		);
		if ( 'standalone' !== $role ) {
			CentralManagement::ensure_tables_if_needed();
		}
		$this->central->sync_cron_schedule();
		$this->flash_redirect(
			'success',
			sprintf(
				/* translators: %s: central role. */
				__( 'Central management role saved: %s.', 'ab-security-shield' ),
				$role
			)
		);
	}

	/**
	 * Generate a one-time pairing code (agent).
	 *
	 * @return void
	 */
	public function handle_pairing_code() {
		$this->authorize( 'abss_central_pairing_code' );
		$result = $this->central->generate_pairing_code();
		if ( ! $result['ok'] ) {
			$this->flash_redirect( 'error', $result['error'] );
		}
		$this->flash_redirect(
			'success',
			__( 'Pairing code created. It is shown once below, expires in 15 minutes, and works once. Enter it on the hub site now.', 'ab-security-shield' ),
			$result['code']
		);
	}

	/**
	 * Revoke the paired hub (agent, confirmation required).
	 *
	 * @return void
	 */
	public function handle_revoke() {
		$this->authorize( 'abss_central_revoke' );
		if ( '1' !== $this->post_text( 'abss_confirm_revoke' ) ) {
			$this->flash_redirect( 'error', __( 'Tick the confirmation box to revoke the hub.', 'ab-security-shield' ) );
		}
		$this->central->revoke_agent();
		$this->flash_redirect( 'success', __( 'Hub revoked. Its shared secret no longer works; pair again to reconnect.', 'ab-security-shield' ) );
	}

	/**
	 * Add a client site (hub).
	 *
	 * @return void
	 */
	public function handle_add_site() {
		$this->authorize( 'abss_central_add_site' );
		$result = $this->central->add_site(
			$this->post_text( 'abss_site_name' ),
			$this->post_text( 'abss_site_url' ),
			$this->post_text( 'abss_pairing_code' )
		);
		if ( ! $result['ok'] ) {
			$this->flash_redirect( 'error', $result['error'] );
		}
		$this->flash_redirect( 'success', __( 'Site paired and added. Its first status check has run.', 'ab-security-shield' ) );
	}

	/**
	 * Bulk + per-site actions (hub): refresh, push, scan,
	 * remove. One form, button value decides.
	 *
	 * @return void
	 */
	public function handle_bulk() {
		$this->authorize( 'abss_central_bulk' );
		$action = $this->post_text( 'abss_bulk_action' );

		// Per-site buttons: refresh:ID / remove:ID / scan:ID.
		if ( 1 === preg_match( '/^(refresh|remove|scan):(\d+)$/', $action, $matches ) ) {
			$site = $this->central->get_site( (int) $matches[2] );
			if ( null === $site ) {
				$this->flash_redirect( 'error', __( 'That site no longer exists.', 'ab-security-shield' ) );
			}
			if ( 'refresh' === $matches[1] ) {
				$result = $this->central->refresh_site( $site );
				$this->flash_redirect(
					$result['ok'] ? 'success' : 'error',
					$result['ok']
						? sprintf(
							/* translators: 1: site name, 2: health. */
							__( '%1$s refreshed: %2$s.', 'ab-security-shield' ),
							$site['name'],
							$result['health']
						)
						: sprintf(
							/* translators: 1: site name, 2: error code. */
							__( '%1$s could not be reached (%2$s). It is marked offline.', 'ab-security-shield' ),
							$site['name'],
							$result['error']
						)
				);
			}
			if ( 'scan' === $matches[1] ) {
				$result = $this->central->trigger_scan_on_site( $site, $this->post_text( 'abss_scan_type' ) );
				$this->flash_redirect(
					$result['ok'] ? 'success' : 'error',
					$result['ok']
						? sprintf(
							/* translators: %s: site name. */
							__( 'Scan queued on %s. Refresh in a few minutes to see results.', 'ab-security-shield' ),
							$site['name']
						)
						: sprintf(
							/* translators: 1: site name, 2: error code. */
							__( 'Scan trigger failed for %1$s (%2$s).', 'ab-security-shield' ),
							$site['name'],
							$result['error']
						)
				);
			}
			// Remove.
			if ( '1' !== $this->post_text( 'abss_confirm_remove' ) ) {
				$this->flash_redirect( 'error', __( 'Tick "Confirm removal" before removing a site.', 'ab-security-shield' ) );
			}
			$this->central->remove_site( (int) $site['id'] );
			$this->flash_redirect(
				'success',
				sprintf(
					/* translators: %s: site name. */
					__( '%s removed from the hub. Revoke the hub on the client site too, or it will still accept this hub\'s secret.', 'ab-security-shield' ),
					$site['name']
				)
			);
		}

		if ( 'refresh_all' === $action ) {
			$summary = $this->central->refresh_sites();
			$this->flash_redirect(
				'success',
				sprintf(
					/* translators: 1: checked count, 2: reachable count, 3: offline count. */
					__( 'Refreshed %1$d site(s): %2$d reachable, %3$d offline.', 'ab-security-shield' ),
					$summary['checked'],
					$summary['ok'],
					$summary['offline']
				)
			);
		}

		$ids = $this->post_site_ids();
		if ( empty( $ids ) ) {
			$this->flash_redirect( 'error', __( 'Select at least one site first.', 'ab-security-shield' ) );
		}

		if ( 'push' === $action ) {
			$source   = $this->post_text( 'abss_push_source' );
			$settings = null;
			$label    = '';
			if ( 'hub' === $source ) {
				$settings = SettingsTransfer::exportable_settings();
				$label    = __( 'hub settings', 'ab-security-shield' );
			} elseif ( 0 === strpos( $source, 'profile:' ) ) {
				$profile_name = substr( $source, 8 );
				$profiles     = $this->central->list_profiles();
				if ( isset( $profiles[ $profile_name ] ) ) {
					$settings = $profiles[ $profile_name ]['settings'];
					$label    = sprintf(
						/* translators: %s: profile name. */
						__( 'profile %s', 'ab-security-shield' ),
						$profile_name
					);
				}
			}
			if ( null === $settings ) {
				$this->flash_redirect( 'error', __( 'Choose a valid settings source.', 'ab-security-shield' ) );
			}
			$ok     = 0;
			$failed = 0;
			foreach ( $ids as $id ) {
				$site = $this->central->get_site( $id );
				if ( null === $site ) {
					continue;
				}
				$result = $this->central->push_settings_to_site( $site, $settings, $label );
				if ( $result['ok'] ) {
					++$ok;
				} else {
					++$failed;
				}
			}
			$this->flash_redirect(
				0 === $failed ? 'success' : 'error',
				sprintf(
					/* translators: 1: applied count, 2: failed count. */
					__( 'Settings pushed: %1$d site(s) applied, %2$d failed. Secrets and central settings are never pushed.', 'ab-security-shield' ),
					$ok,
					$failed
				)
			);
		}

		if ( 'scan' === $action ) {
			$type   = $this->post_text( 'abss_scan_type' );
			$ok     = 0;
			$failed = 0;
			foreach ( $ids as $id ) {
				$site = $this->central->get_site( $id );
				if ( null === $site ) {
					continue;
				}
				$result = $this->central->trigger_scan_on_site( $site, $type );
				if ( $result['ok'] ) {
					++$ok;
				} else {
					++$failed;
				}
			}
			$this->flash_redirect(
				0 === $failed ? 'success' : 'error',
				sprintf(
					/* translators: 1: queued count, 2: failed count. */
					__( 'Scan queued on %1$d site(s), %2$d failed.', 'ab-security-shield' ),
					$ok,
					$failed
				)
			);
		}

		$this->flash_redirect( 'error', __( 'Unknown action.', 'ab-security-shield' ) );
	}

	/**
	 * Save current hub settings as a profile.
	 *
	 * @return void
	 */
	public function handle_profile_save() {
		$this->authorize( 'abss_central_profile_save' );
		$result = $this->central->save_profile( $this->post_text( 'abss_profile_name' ) );
		$this->flash_redirect(
			$result['ok'] ? 'success' : 'error',
			$result['ok'] ? __( 'Profile saved from the hub\'s current settings (secrets excluded).', 'ab-security-shield' ) : $result['error']
		);
	}

	/**
	 * Delete a profile.
	 *
	 * @return void
	 */
	public function handle_profile_delete() {
		$this->authorize( 'abss_central_profile_delete' );
		$deleted = $this->central->delete_profile( $this->post_text( 'abss_profile_name' ) );
		$this->flash_redirect(
			$deleted ? 'success' : 'error',
			$deleted ? __( 'Profile deleted.', 'ab-security-shield' ) : __( 'That profile no longer exists.', 'ab-security-shield' )
		);
	}

	// ------------------------------------------------------------------
	// Rendering.
	// ------------------------------------------------------------------

	/**
	 * Human label for a health state.
	 *
	 * @param string $health Health key.
	 * @return string
	 */
	private function health_label( $health ) {
		$labels = array(
			'ok'       => __( 'OK', 'ab-security-shield' ),
			'warning'  => __( 'Warning', 'ab-security-shield' ),
			'critical' => __( 'Critical', 'ab-security-shield' ),
			'offline'  => __( 'Offline', 'ab-security-shield' ),
			'unknown'  => __( 'Unknown', 'ab-security-shield' ),
		);
		return isset( $labels[ $health ] ) ? $labels[ $health ] : $labels['unknown'];
	}

	/**
	 * Format a timestamp for display (UTC), or an em dash.
	 *
	 * @param int $timestamp Unix timestamp.
	 * @return string
	 */
	private function format_time( $timestamp ) {
		return $timestamp > 0 ? gmdate( 'Y-m-d H:i', $timestamp ) . ' UTC' : '—';
	}

	/**
	 * Render the Central page.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		$role  = CentralManagement::role();
		$flash = $this->take_flash();
		?>
		<div class="wrap abss-wrap">
			<h1><?php echo esc_html__( 'Central Management', 'ab-security-shield' ); ?></h1>
			<p><?php echo esc_html__( 'Manage many client sites from one dashboard. Choose "Hub" on your dashboard site and "Agent" on each client site, then pair them with a one-time code. The hub can read status counts, push settings (never secrets) and trigger scans. Standalone is the default and changes nothing.', 'ab-security-shield' ); ?></p>

			<?php if ( CentralManagement::is_bypassed() ) : ?>
				<div class="notice notice-warning"><p><?php echo esc_html__( 'ABSS_DISABLE_CENTRAL is defined in wp-config.php: central management is inert in both roles until that constant is removed.', 'ab-security-shield' ); ?></p></div>
			<?php endif; ?>

			<?php if ( null !== $flash ) : ?>
				<div class="notice notice-<?php echo esc_attr( $flash['type'] ); ?> is-dismissible">
					<p><?php echo esc_html( $flash['message'] ); ?></p>
					<?php if ( '' !== $flash['code'] ) : ?>
						<p><strong><?php echo esc_html__( 'Pairing code:', 'ab-security-shield' ); ?></strong>
						<code style="font-size:16px;"><?php echo esc_html( $flash['code'] ); ?></code></p>
					<?php endif; ?>
				</div>
			<?php endif; ?>

			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
			<?php echo Ui::card_open( __( 'Role on this site', 'ab-security-shield' ) ); ?>
			<div class="notice notice-warning inline abss-boundary-callout">
				<p>
					<strong><?php echo esc_html__( 'Trust boundary:', 'ab-security-shield' ); ?></strong>
					<?php echo esc_html__( 'a paired hub is highly privileged — it can read status counts, push settings and trigger scans on agent sites. Secrets (API keys, CAPTCHA/feed secrets) and central-management settings are never pushed. Protect the hub site accordingly, use HTTPS everywhere, and revoke pairing on the agent if a hub is retired or compromised.', 'ab-security-shield' ); ?>
				</p>
			</div>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_central_role" />
				<?php wp_nonce_field( 'abss_central_role' ); ?>
				<?php
				$role_cards = Ui::radio_cards(
					'central_role',
					array(
						'standalone' => array(
							'label'       => __( 'Standalone (default)', 'ab-security-shield' ),
							'description' => __( 'No central management. This site manages itself; nothing is shared.', 'ab-security-shield' ),
						),
						'agent'      => array(
							'label'       => __( 'Agent', 'ab-security-shield' ),
							'description' => __( 'Client site managed by a hub. Pair with a one-time code; revoke any time.', 'ab-security-shield' ),
						),
						'hub'        => array(
							'label'       => __( 'Hub', 'ab-security-shield' ),
							'description' => __( 'Dashboard for client sites. Highly privileged — protect this site.', 'ab-security-shield' ),
						),
					),
					$role,
					__( 'Central role', 'ab-security-shield' )
				);
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::radio_cards() escapes labels and values.
				echo $role_cards;
				?>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><?php echo esc_html__( 'Hub options', 'ab-security-shield' ); ?></th>
						<td>
							<label>
								<input type="checkbox" name="central_alerts_enabled" value="1" <?php checked( (bool) Settings::get( 'central_alerts_enabled', true ) ); ?> />
								<?php echo esc_html__( 'Email me when a client site turns critical/offline or reports new critical findings', 'ab-security-shield' ); ?>
							</label><br />
							<label>
								<input type="checkbox" name="central_allow_private_sites" value="1" <?php checked( (bool) Settings::get( 'central_allow_private_sites', false ) ); ?> />
								<?php echo esc_html__( 'Allow private/local client sites (staging only: permits private addresses and plain HTTP; weakens SSRF protection)', 'ab-security-shield' ); ?>
							</label>
						</td>
					</tr>
				</table>
				<?php submit_button( __( 'Save role', 'ab-security-shield' ) ); ?>
			</form>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
			<?php echo Ui::card_close(); ?>

			<?php
			if ( 'agent' === $role ) {
				$this->render_agent();
			} elseif ( 'hub' === $role ) {
				$this->render_hub();
			}
			?>
		</div>
		<?php
	}

	/**
	 * Agent panel: pairing code, paired hub, revoke.
	 *
	 * @return void
	 */
	private function render_agent() {
		$state  = $this->central->agent_state();
		$paired = $this->central->agent_is_paired();
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Agent (this client site)', 'ab-security-shield' ) ); ?>
		<p>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
			<?php echo Ui::pill( $paired ? __( 'Paired', 'ab-security-shield' ) : __( 'Not paired', 'ab-security-shield' ), $paired ? 'ok' : 'warn' ); ?>
		</p>
		<?php if ( isset( $state['pairing_expires_at'] ) && (int) $state['pairing_expires_at'] > time() ) : ?>
			<p class="abss-countdown" data-abss-countdown data-expires="<?php echo esc_attr( (string) (int) $state['pairing_expires_at'] ); ?>">
				<?php
				echo esc_html(
					sprintf(
						/* translators: %s: human-readable duration. */
						__( 'A pairing code is active and expires in %s. Add this site on the hub before it expires; the code itself is shown only once, when generated.', 'ab-security-shield' ),
						human_time_diff( time(), (int) $state['pairing_expires_at'] )
					)
				);
				?>
			</p>
		<?php endif; ?>
		<?php if ( $paired ) : ?>
			<p>
				<?php
				echo esc_html(
					sprintf(
						/* translators: 1: hub name, 2: hub URL, 3: paired date, 4: last contact date. */
						__( 'Paired with hub %1$s (%2$s) since %3$s. Last hub contact: %4$s.', 'ab-security-shield' ),
						'' !== (string) $state['hub_name'] ? (string) $state['hub_name'] : __( 'unnamed', 'ab-security-shield' ),
						'' !== (string) $state['hub_url'] ? (string) $state['hub_url'] : '—',
						$this->format_time( (int) $state['paired_at'] ),
						$this->format_time( (int) $state['last_contact_at'] )
					)
				);
				?>
			</p>
			<p><?php echo esc_html__( 'The hub can read status counts, pull/push settings (secrets and central settings are never shared) and trigger scans. Generating a new pairing code and pairing again rotates the shared secret.', 'ab-security-shield' ); ?></p>
		<?php else : ?>
			<p><?php echo esc_html__( 'No hub is paired yet. Generate a pairing code, then add this site on the hub (Security Shield > Central > Add site) within 15 minutes.', 'ab-security-shield' ); ?></p>
		<?php endif; ?>

		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;">
			<input type="hidden" name="action" value="abss_central_pairing_code" />
			<?php wp_nonce_field( 'abss_central_pairing_code' ); ?>
			<?php submit_button( __( 'Generate pairing code', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
		</form>

		<?php if ( $paired ) : ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block; margin-left:12px;">
				<input type="hidden" name="action" value="abss_central_revoke" />
				<?php wp_nonce_field( 'abss_central_revoke' ); ?>
				<label>
					<input type="checkbox" name="abss_confirm_revoke" value="1" />
					<?php echo esc_html__( 'Confirm revoke', 'ab-security-shield' ); ?>
				</label>
				<?php submit_button( __( 'Revoke hub', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>
		<?php endif; ?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>
		<?php
	}

	/**
	 * Hub panel: add site, sites table + bulk actions,
	 * profiles, detail, recent hub actions.
	 *
	 * @return void
	 */
	private function render_hub() {
		$sites    = $this->central->list_sites();
		$profiles = $this->central->list_profiles();
		$hub_ver  = defined( 'ABSS_VERSION' ) ? ABSS_VERSION : '';

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only detail selector; capability checked in render().
		$detail_id = isset( $_GET['site'] ) ? (int) $_GET['site'] : 0;
		$detail    = $detail_id > 0 ? $this->central->get_site( $detail_id ) : null;
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Add a client site', 'ab-security-shield' ) ); ?>
		<p><?php echo esc_html__( 'On the client site set the role to Agent and generate a pairing code, then enter its URL and the code here. Remote sites must be public HTTPS.', 'ab-security-shield' ); ?></p>
		<?php $license_status = ( new License() )->status(); ?>
		<p class="description">
			<?php
			echo esc_html(
				0 === $license_status['sites_limit']
					? sprintf(
						/* translators: 1: paired site count, 2: tier name. */
						__( '%1$d site(s) paired. Your %2$s license allows unlimited hub sites.', 'ab-security-shield' ),
						count( $sites ),
						$license_status['tier']
					)
					: sprintf(
						/* translators: 1: paired site count, 2: hub site limit, 3: tier name, 4: support email. */
						__( '%1$d of %2$d hub sites used (%3$s tier). Sites already paired keep working above the limit; a license only raises how many you may add. Get a license / contact %4$s.', 'ab-security-shield' ),
						count( $sites ),
						$license_status['sites_limit'],
						$license_status['tier'],
						License::contact_email()
					)
			);
			?>
			<a href="<?php echo esc_url( SettingsPage::tab_url( 'license' ) ); ?>"><?php echo esc_html__( 'License settings', 'ab-security-shield' ); ?></a>
		</p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="abss_central_add_site" />
			<?php wp_nonce_field( 'abss_central_add_site' ); ?>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="abss-site-url"><?php echo esc_html__( 'Site URL', 'ab-security-shield' ); ?></label></th>
					<td><input type="url" id="abss-site-url" name="abss_site_url" class="regular-text" placeholder="https://client.example.com" required /></td>
				</tr>
				<tr>
					<th scope="row"><label for="abss-pairing-code"><?php echo esc_html__( 'Pairing code', 'ab-security-shield' ); ?></label></th>
					<td><input type="text" id="abss-pairing-code" name="abss_pairing_code" class="regular-text" autocomplete="off" required /></td>
				</tr>
				<tr>
					<th scope="row"><label for="abss-site-name"><?php echo esc_html__( 'Display name (optional)', 'ab-security-shield' ); ?></label></th>
					<td><input type="text" id="abss-site-name" name="abss_site_name" class="regular-text" /></td>
				</tr>
			</table>
			<?php submit_button( __( 'Pair and add site', 'ab-security-shield' ) ); ?>
		</form>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>

		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Client sites', 'ab-security-shield' ) ); ?>
		<?php if ( empty( $sites ) ) : ?>
			<p><?php echo esc_html__( 'No client sites yet.', 'ab-security-shield' ); ?></p>
		<?php else : ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_central_bulk" />
				<?php wp_nonce_field( 'abss_central_bulk' ); ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
				<?php echo Ui::table_open(); ?>
					<thead>
						<tr>
							<th scope="col"><?php echo esc_html__( 'Select', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Site', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Health', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Plugin', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Malware (crit/high)', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Vulnerable', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Lockouts 24h', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Last malware scan', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Last sync (seen)', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Actions', 'ab-security-shield' ); ?></th>
						</tr>
					</thead>
					<tbody>
					<?php foreach ( $sites as $site ) : ?>
						<?php
						$status     = $site['last_status'];
						$counts     = isset( $status['malware_scan']['counts'] ) && is_array( $status['malware_scan']['counts'] )
							? $status['malware_scan']['counts'] : array();
						$vuln       = isset( $status['vulnerabilities']['counts']['vulnerable'] )
							? (int) $status['vulnerabilities']['counts']['vulnerable'] : 0;
						$scan_at    = isset( $status['malware_scan']['finished_at'] )
							? (int) $status['malware_scan']['finished_at'] : 0;
						$outdated   = '' !== $site['plugin_version'] && '' !== $hub_ver
							&& version_compare( $site['plugin_version'], $hub_ver, '<' );
						$detail_url = add_query_arg(
							array(
								'page' => self::SLUG,
								'site' => $site['id'],
							),
							admin_url( 'admin.php' )
						);
						?>
						<tr>
							<td><input type="checkbox" name="abss_site_ids[]" value="<?php echo esc_attr( (string) $site['id'] ); ?>" aria-label="<?php echo esc_attr( sprintf( /* translators: %s: site name. */ __( 'Select %s', 'ab-security-shield' ), $site['name'] ) ); ?>" /></td>
							<td>
								<strong><?php echo esc_html( $site['name'] ); ?></strong><br />
								<a href="<?php echo esc_url( $site['site_url'] ); ?>"><?php echo esc_html( $site['site_url'] ); ?></a><br />
								<a href="<?php echo esc_url( $detail_url ); ?>"><?php echo esc_html__( 'Details', 'ab-security-shield' ); ?></a>
								<?php if ( '' !== $site['last_error'] ) : ?>
									<br /><span class="description"><?php echo esc_html( sprintf( /* translators: %s: error code. */ __( 'Last error: %s', 'ab-security-shield' ), $site['last_error'] ) ); ?></span>
								<?php endif; ?>
							</td>
							<td>
								<?php
								$health_tones = array(
									'ok'       => 'ok',
									'warning'  => 'warn',
									'critical' => 'danger',
									'offline'  => 'danger',
									'unknown'  => 'neutral',
								);
								// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
								echo Ui::pill( $this->health_label( $site['health'] ), isset( $health_tones[ $site['health'] ] ) ? $health_tones[ $site['health'] ] : 'neutral' );
								?>
							</td>
							<td>
								<?php echo esc_html( '' !== $site['plugin_version'] ? $site['plugin_version'] : '—' ); ?>
								<?php if ( $outdated ) : ?>
									<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
									<?php echo Ui::pill( __( 'Outdated', 'ab-security-shield' ), 'warn' ); ?>
								<?php endif; ?>
							</td>
							<td>
								<?php
								$crit = isset( $counts['critical'] ) ? (int) $counts['critical'] : 0;
								$high = isset( $counts['high'] ) ? (int) $counts['high'] : 0;
								// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
								echo Ui::pill( $crit . ' / ' . $high, $crit > 0 ? 'danger' : ( $high > 0 ? 'warn' : 'ok' ) );
								?>
							</td>
							<td>
								<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
								<?php echo Ui::pill( (string) $vuln, $vuln > 0 ? 'danger' : 'ok' ); ?>
							</td>
							<td><?php echo esc_html( (string) ( isset( $status['lockouts_24h'] ) ? (int) $status['lockouts_24h'] : 0 ) ); ?></td>
							<td><?php echo esc_html( $this->format_time( $scan_at ) ); ?></td>
							<td><?php echo esc_html( $this->format_time( $site['last_seen_at'] ) ); ?></td>
							<td>
								<button type="submit" class="button button-small" name="abss_bulk_action" value="refresh:<?php echo esc_attr( (string) $site['id'] ); ?>"><?php echo esc_html__( 'Refresh', 'ab-security-shield' ); ?></button>
								<button type="submit" class="button button-small" name="abss_bulk_action" value="scan:<?php echo esc_attr( (string) $site['id'] ); ?>"><?php echo esc_html__( 'Scan', 'ab-security-shield' ); ?></button>
								<button type="submit" class="button button-small abss-confirm" name="abss_bulk_action" value="remove:<?php echo esc_attr( (string) $site['id'] ); ?>" data-confirm="<?php echo esc_attr__( 'Remove this site from the hub? Tick Confirm removal below as well. The client site itself is not changed.', 'ab-security-shield' ); ?>"><?php echo esc_html__( 'Remove', 'ab-security-shield' ); ?></button>
							</td>
						</tr>
					<?php endforeach; ?>
					</tbody>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
				<?php echo Ui::table_close(); ?>

				<p>
					<label for="abss-push-source"><?php echo esc_html__( 'Push settings from:', 'ab-security-shield' ); ?></label>
					<select id="abss-push-source" name="abss_push_source">
						<option value="hub"><?php echo esc_html__( 'This hub site\'s settings', 'ab-security-shield' ); ?></option>
						<?php foreach ( array_keys( $profiles ) as $profile_name ) : ?>
							<option value="profile:<?php echo esc_attr( $profile_name ); ?>">
								<?php echo esc_html( sprintf( /* translators: %s: profile name. */ __( 'Profile: %s', 'ab-security-shield' ), $profile_name ) ); ?>
							</option>
						<?php endforeach; ?>
					</select>
					<button type="submit" class="button abss-confirm" name="abss_bulk_action" value="push" data-confirm="<?php echo esc_attr__( 'Push these settings to every selected site? Their current settings will be replaced (secrets and central settings are never pushed).', 'ab-security-shield' ); ?>"><?php echo esc_html__( 'Push to selected', 'ab-security-shield' ); ?></button>
				</p>
				<p>
					<label for="abss-scan-type"><?php echo esc_html__( 'Scan type:', 'ab-security-shield' ); ?></label>
					<select id="abss-scan-type" name="abss_scan_type">
						<option value="malware"><?php echo esc_html__( 'Malware scan', 'ab-security-shield' ); ?></option>
						<option value="integrity"><?php echo esc_html__( 'File integrity scan', 'ab-security-shield' ); ?></option>
					</select>
					<button type="submit" class="button abss-confirm" name="abss_bulk_action" value="scan" data-confirm="<?php echo esc_attr__( 'Trigger this scan on every selected site now?', 'ab-security-shield' ); ?>"><?php echo esc_html__( 'Trigger scan on selected', 'ab-security-shield' ); ?></button>
					<button type="submit" class="button" name="abss_bulk_action" value="refresh_all"><?php echo esc_html__( 'Refresh all', 'ab-security-shield' ); ?></button>
					<label style="margin-left:12px;">
						<input type="checkbox" name="abss_confirm_remove" value="1" />
						<?php echo esc_html__( 'Confirm removal', 'ab-security-shield' ); ?>
					</label>
				</p>
				<p class="description"><?php echo esc_html__( 'Status refreshes hourly in the background. Pushing settings never sends secrets (API keys, CAPTCHA/feed secrets) or central-management settings; client sites keep their own.', 'ab-security-shield' ); ?></p>
			</form>
		<?php endif; ?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>

		<?php if ( null !== $detail ) : ?>
			<h3>
				<?php
				echo esc_html(
					sprintf(
						/* translators: %s: site name. */
						__( 'Site details: %s', 'ab-security-shield' ),
						$detail['name']
					)
				);
				?>
			</h3>
			<?php $this->render_site_detail( $detail ); ?>
		<?php endif; ?>

		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Settings profiles', 'ab-security-shield' ) ); ?>
		<?php if ( empty( $profiles ) ) : ?>
			<p><?php echo esc_html__( 'No profiles yet. Save the hub\'s current settings as a profile, then push it to selected sites above.', 'ab-security-shield' ); ?></p>
		<?php else : ?>
			<ul>
				<?php foreach ( $profiles as $profile_name => $profile ) : ?>
					<li>
						<strong><?php echo esc_html( $profile_name ); ?></strong>
						<?php echo esc_html( sprintf( /* translators: %s: updated date. */ __( '(updated %s)', 'ab-security-shield' ), $this->format_time( $profile['updated_at'] ) ) ); ?>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;">
							<input type="hidden" name="action" value="abss_central_profile_delete" />
							<input type="hidden" name="abss_profile_name" value="<?php echo esc_attr( $profile_name ); ?>" />
							<?php wp_nonce_field( 'abss_central_profile_delete' ); ?>
							<?php submit_button( __( 'Delete', 'ab-security-shield' ), 'small', 'submit', false ); ?>
						</form>
					</li>
				<?php endforeach; ?>
			</ul>
		<?php endif; ?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="abss_central_profile_save" />
			<?php wp_nonce_field( 'abss_central_profile_save' ); ?>
			<label for="abss-profile-name"><?php echo esc_html__( 'Profile name:', 'ab-security-shield' ); ?></label>
			<input type="text" id="abss-profile-name" name="abss_profile_name" class="regular-text" required />
			<?php submit_button( __( 'Save current settings as profile', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
		</form>

		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Recent hub actions', 'ab-security-shield' ) ); ?>
		<?php
		$events = ( new ActivityLog() )->get_events( 1, 10, 'central_hub_action' );
		if ( empty( $events ) ) {
			echo '<p>' . esc_html__( 'No hub actions recorded yet. Full history is in the Activity Log.', 'ab-security-shield' ) . '</p>';
		} else {
			echo '<ul>';
			foreach ( $events as $event ) {
				$description = is_object( $event ) && isset( $event->description )
					? (string) $event->description
					: ( is_array( $event ) && isset( $event['description'] ) ? (string) $event['description'] : '' );
				$created     = is_object( $event ) && isset( $event->created_at )
					? (string) $event->created_at
					: ( is_array( $event ) && isset( $event['created_at'] ) ? (string) $event['created_at'] : '' );
				echo '<li>' . esc_html( $created . ' — ' . $description ) . '</li>';
			}
			echo '</ul>';
		}
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup.
		echo Ui::card_close();
	}

	/**
	 * Per-site detail summary (counts only, as received).
	 *
	 * @param array<string,mixed> $site Site row as array.
	 * @return void
	 */
	private function render_site_detail( array $site ) {
		$status = $site['last_status'];
		$rows   = array(
			__( 'URL', 'ab-security-shield' )              => $site['site_url'],
			__( 'Health', 'ab-security-shield' )           => $this->health_label( $site['health'] ),
			__( 'Health reasons', 'ab-security-shield' )   => isset( $status['health_reasons'] ) && is_array( $status['health_reasons'] )
				? implode( ', ', array_filter( $status['health_reasons'], 'is_string' ) ) : '',
			__( 'Plugin version', 'ab-security-shield' )   => $site['plugin_version'],
			__( 'WordPress / PHP', 'ab-security-shield' )  => trim(
				( isset( $status['wordpress_version'] ) ? (string) $status['wordpress_version'] : '' )
				. ' / ' . ( isset( $status['php_version'] ) ? (string) $status['php_version'] : '' ),
				' /'
			),
			__( 'WAF', 'ab-security-shield' )              => isset( $status['waf_mode'] )
				? (string) $status['waf_mode'] . ( ! empty( $status['waf_enabled'] ) ? '' : ' (disabled)' ) : '',
			__( 'Malware counts', 'ab-security-shield' )   => isset( $status['malware_scan']['counts'] )
				? (string) wp_json_encode( $status['malware_scan']['counts'] ) : '',
			__( 'Integrity counts', 'ab-security-shield' ) => isset( $status['file_integrity']['counts'] )
				? (string) wp_json_encode( $status['file_integrity']['counts'] ) : '',
			__( 'Vulnerability counts', 'ab-security-shield' ) => isset( $status['vulnerabilities']['counts'] )
				? (string) wp_json_encode( $status['vulnerabilities']['counts'] ) : '',
			__( 'Lockouts (24h / current)', 'ab-security-shield' ) => ( isset( $status['lockouts_24h'] ) ? (int) $status['lockouts_24h'] : 0 )
				. ' / ' . ( isset( $status['lockouts_current'] ) ? (int) $status['lockouts_current'] : 0 ),
			__( 'Added', 'ab-security-shield' )            => $this->format_time( $site['added_at'] ),
			__( 'Last seen', 'ab-security-shield' )        => $this->format_time( $site['last_seen_at'] ),
			__( 'Last checked', 'ab-security-shield' )     => $this->format_time( $site['last_checked_at'] ),
			__( 'Last error', 'ab-security-shield' )       => $site['last_error'],
		);
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup.
		echo Ui::table_open() . '<tbody>';
		foreach ( $rows as $label => $value ) {
			echo '<tr><th scope="row">' . esc_html( $label ) . '</th><td>'
				. esc_html( '' !== (string) $value ? (string) $value : '—' ) . '</td></tr>';
		}
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup.
		echo '</tbody>' . Ui::table_close();
		echo '<p class="description">'
			. esc_html__( 'Counts only: finding details, file paths and visitor IPs never leave the client site. Review findings on the client site itself.', 'ab-security-shield' )
			. '</p>';
	}
}
