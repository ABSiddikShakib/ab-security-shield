<?php
/**
 * Settings page, built on the WordPress Settings API.
 *
 * Saving goes through options.php, which verifies the nonce and
 * capability, then calls sanitize_settings() below. That wrapper
 * handles form-specific behaviour (unchecked checkboxes, masked
 * API key) before Settings::sanitize() validates every value.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\IpBlocking;
use ABSecurityShield\Settings;
use ABSecurityShield\WeeklyReport;

defined( 'ABSPATH' ) || exit;

/**
 * Registers and renders the settings screen.
 */
class SettingsPage {

	/**
	 * Settings API group name.
	 */
	const GROUP = 'abss_settings_group';

	/**
	 * Register the setting, sections and fields.
	 *
	 * @return void
	 */
	public function register_settings() {
		register_setting(
			self::GROUP,
			Settings::OPTION_NAME,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( $this, 'sanitize_settings' ),
				'default'           => Settings::defaults(),
				'show_in_rest'      => false,
			)
		);

		foreach ( $this->sections() as $section_key => $section ) {
			add_settings_section(
				'abss_' . $section_key,
				$section['title'],
				function () use ( $section_key, $section ) {
					echo '<div id="abss-section-' . esc_attr( $section_key ) . '" class="abss-section-anchor"></div>';
					echo '<p>' . esc_html( $section['intro'] ) . '</p>';
				},
				AdminMenu::SETTINGS_SLUG
			);
		}

		foreach ( $this->fields() as $field ) {
			add_settings_field(
				'abss_field_' . $field['key'],
				$field['label'],
				array( $this, 'render_field' ),
				AdminMenu::SETTINGS_SLUG,
				'abss_' . $field['section'],
				array(
					'field'     => $field,
					'label_for' => 'abss-field-' . $field['key'],
				)
			);
		}
	}

	/**
	 * Sanitise submitted settings.
	 *
	 * Form submissions carry a marker field. For those, unchecked
	 * checkboxes (absent from the submission) mean OFF, and a blank
	 * API key field means "keep the saved key" unless the clear
	 * checkbox is ticked. Non-form writes (reset, upgrades) go
	 * straight to Settings::sanitize(), so resetting really does
	 * clear the API key.
	 *
	 * @param mixed $input Submitted settings.
	 * @return array<string,mixed> Sanitised settings.
	 */
	public function sanitize_settings( $input ) {
		if ( ! is_array( $input ) ) {
			return Settings::all();
		}

		$is_form = ! empty( $input['_abss_form'] );
		unset( $input['_abss_form'] );

		if ( ! $is_form ) {
			return Settings::sanitize( $input );
		}

		foreach ( $this->boolean_keys() as $key ) {
			$input[ $key ] = ! empty( $input[ $key ] );
		}

		$clear_key = ! empty( $input['clear_vulnerability_api_key'] );
		unset( $input['clear_vulnerability_api_key'] );

		$submitted_key = isset( $input['vulnerability_api_key'] ) && is_string( $input['vulnerability_api_key'] )
			? trim( $input['vulnerability_api_key'] )
			: '';

		if ( $clear_key ) {
			$input['vulnerability_api_key'] = '';
		} elseif ( '' === $submitted_key ) {
			$input['vulnerability_api_key'] = (string) Settings::get( 'vulnerability_api_key', '' );
		}

		return Settings::sanitize( $input );
	}

	/**
	 * Render the settings page.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag after a nonce-verified reset redirect; value is only compared, never output.
		$just_reset = isset( $_GET['abss-reset'] ) && '1' === sanitize_text_field( wp_unslash( $_GET['abss-reset'] ) );

		?>
		<div class="wrap abss-wrap">
			<h1><?php echo esc_html__( 'Security Shield Settings', 'ab-security-shield' ); ?></h1>

			<?php settings_errors(); ?>

			<?php if ( $just_reset ) : ?>
				<div class="notice notice-success is-dismissible">
					<p><?php echo esc_html__( 'Settings reset to safe defaults. The saved API key was cleared.', 'ab-security-shield' ); ?></p>
				</div>
			<?php endif; ?>

			<nav class="abss-section-nav" aria-label="<?php echo esc_attr__( 'Settings sections', 'ab-security-shield' ); ?>">
				<?php foreach ( $this->sections() as $section_key => $section ) : ?>
					<a href="#abss-section-<?php echo esc_attr( $section_key ); ?>"><?php echo esc_html( $section['title'] ); ?></a>
				<?php endforeach; ?>
			</nav>

			<form method="post" action="options.php">
				<?php
				settings_fields( self::GROUP );
				?>
				<input type="hidden" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[_abss_form]" value="1" />
				<?php
				do_settings_sections( AdminMenu::SETTINGS_SLUG );
				submit_button( __( 'Save settings', 'ab-security-shield' ) );
				?>
			</form>

			<hr />

			<h2><?php echo esc_html__( 'Reset', 'ab-security-shield' ); ?></h2>
			<p><?php echo esc_html__( 'Restore every setting to the safe defaults. This also clears the saved vulnerability API key, the IP allowlist and the IP/country blocklists.', 'ab-security-shield' ); ?></p>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_reset_settings" />
				<?php wp_nonce_field( 'abss_reset_settings' ); ?>
				<?php
				submit_button(
					__( 'Reset to safe defaults', 'ab-security-shield' ),
					'secondary abss-confirm',
					'submit',
					true,
					array(
						'data-confirm' => __( 'Reset all Security Shield settings to safe defaults? The saved API key, IP allowlist and IP/country blocklists will be cleared.', 'ab-security-shield' ),
					)
				);
				?>
			</form>
		</div>
		<?php
	}

	/**
	 * Render one settings field.
	 *
	 * @param array<string,mixed> $args Field arguments from add_settings_field().
	 * @return void
	 */
	public function render_field( $args ) {
		$field    = $args['field'];
		$settings = Settings::all();
		$value    = isset( $settings[ $field['key'] ] ) ? $settings[ $field['key'] ] : null;
		$id       = 'abss-field-' . $field['key'];
		$name     = Settings::OPTION_NAME . '[' . $field['key'] . ']';

		switch ( $field['type'] ) {
			case 'checkbox':
				?>
				<label for="<?php echo esc_attr( $id ); ?>">
					<input
						type="checkbox"
						id="<?php echo esc_attr( $id ); ?>"
						name="<?php echo esc_attr( $name ); ?>"
						value="1"
						<?php checked( (bool) $value ); ?>
						<?php if ( ! empty( $field['warning'] ) && is_string( $field['warning'] ) ) : ?>
							class="abss-risky-toggle"
							data-confirm="<?php echo esc_attr( $field['warning'] ); ?>"
						<?php endif; ?>
					/>
					<?php echo esc_html( $field['checkbox_label'] ); ?>
				</label>
				<?php
				break;

			case 'number':
				?>
				<input
					type="number"
					id="<?php echo esc_attr( $id ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					value="<?php echo esc_attr( (string) $value ); ?>"
					min="<?php echo esc_attr( (string) $field['min'] ); ?>"
					max="<?php echo esc_attr( (string) $field['max'] ); ?>"
					step="1"
					class="small-text"
				/>
				<?php
				break;

			case 'select':
				?>
				<select id="<?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( $name ); ?>">
					<?php foreach ( $field['options'] as $option_value => $option_label ) : ?>
						<option value="<?php echo esc_attr( $option_value ); ?>" <?php selected( $value, $option_value ); ?>>
							<?php echo esc_html( $option_label ); ?>
						</option>
					<?php endforeach; ?>
				</select>
				<?php
				break;

			case 'textarea':
				?>
				<textarea
					id="<?php echo esc_attr( $id ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					rows="4"
					class="large-text code"
				><?php echo esc_textarea( implode( "\n", (array) $value ) ); ?></textarea>
				<?php
				break;

			case 'text':
				?>
				<input
					type="text"
					id="<?php echo esc_attr( $id ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					value="<?php echo esc_attr( implode( ', ', (array) $value ) ); ?>"
					class="regular-text code"
					autocomplete="off"
				/>
				<?php
				break;

			case 'email':
				?>
				<input
					type="email"
					id="<?php echo esc_attr( $id ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					value="<?php echo esc_attr( (string) $value ); ?>"
					class="regular-text"
					autocomplete="email"
				/>
				<?php
				break;

			case 'api_key':
				$key_saved = '' !== (string) $value;
				?>
				<input
					type="password"
					id="<?php echo esc_attr( $id ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					value=""
					class="regular-text"
					autocomplete="off"
					placeholder="<?php echo esc_attr( $key_saved ? __( 'Saved — leave blank to keep it', 'ab-security-shield' ) : __( 'Paste your API key', 'ab-security-shield' ) ); ?>"
				/>
				<?php if ( $key_saved ) : ?>
					<label for="abss-field-clear-api-key">
						<input
							type="checkbox"
							id="abss-field-clear-api-key"
							name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[clear_vulnerability_api_key]"
							value="1"
						/>
						<?php echo esc_html__( 'Remove the saved key', 'ab-security-shield' ); ?>
					</label>
				<?php endif; ?>
				<?php
				break;
		}

		if ( ! empty( $field['description'] ) ) {
			echo '<p class="description">' . esc_html( $field['description'] ) . '</p>';
		}

		if ( ! empty( $field['warning'] ) && is_string( $field['warning'] ) ) {
			echo '<p class="description abss-warning"><strong>' . esc_html__( 'Careful:', 'ab-security-shield' ) . '</strong> ' . esc_html( $field['warning'] ) . '</p>';
		}
	}

	/**
	 * Settings sections.
	 *
	 * @return array<string,array<string,string>>
	 */
	private function sections() {
		return array(
			'login'       => array(
				'title' => __( 'Login protection', 'ab-security-shield' ),
				'intro' => __( 'Active. Failed logins are counted per IP address plus username; allowlisted IPs are never locked out. Emergency bypass: define ABSS_DISABLE_LOGIN_PROTECTION as true in wp-config.php.', 'ab-security-shield' ),
			),
			'ip_blocking' => array(
				'title' => __( 'Login IP & country blocking', 'ab-security-shield' ),
				'intro' => __( 'Blocks login attempts only — visitors and WooCommerce customers can still browse and buy. Allowlisted IPs are always exempt. Country blocking is off by default: without a Cloudflare country header, the login IP address is sent to ipapi.co to detect its country (cached 24 hours); unknown countries are never blocked. Emergency bypass: ABSS_DISABLE_LOGIN_PROTECTION in wp-config.php also disables this blocking.', 'ab-security-shield' ),
			),
			'waf'         => array(
				'title' => __( 'Web application firewall (WAF)', 'ab-security-shield' ),
				'intro' => __( 'Inspects requests for known attack patterns (SQL injection, XSS, code/command execution, file inclusion, scanner user agents). It starts in monitor mode: matches are counted and logged, nothing is blocked. Review the activity log, then switch to block mode when you are confident there are no false positives. Honest limit: this in-plugin WAF inspects requests after WordPress loads — it is not a server-level firewall and cannot stop attacks that never reach WordPress. Administrators, allowlisted IPs, logged-in admin-ajax/admin-post (including Elementor editor saves), authenticated REST, and WooCommerce AJAX/Store API/checkout requests are never inspected. Emergency bypass: define ABSS_DISABLE_WAF as true in wp-config.php.', 'ab-security-shield' ),
			),
			'hardening'   => array(
				'title' => __( 'Hardening', 'ab-security-shield' ),
				'intro' => __( 'Active. Safe options are on by default; risky options are off and marked with a warning. Every toggle reverses on the next request after you switch it off.', 'ab-security-shield' ),
			),
			'scans'       => array(
				'title' => __( 'Scans', 'ab-security-shield' ),
				'intro' => __( 'File integrity, the malware scan and the vulnerability check are active. The malware scan is report-only: plugin files are compared with official WordPress.org checksums (slug and version only are sent; themes cannot be checksum-verified) and PHP files are signature-scanned locally. Nothing is deleted automatically. The vulnerability check uses your own WPScan API token: the free plan allows 25 requests per day for non-commercial use, so checks rotate through components. Business/client sites need a paid WPScan plan — check their terms.', 'ab-security-shield' ),
			),
			'alerts'      => array(
				'title' => __( 'Email alerts', 'ab-security-shield' ),
				'intro' => __( 'Active. Alerts cover login lockouts, file integrity issues, malware scan findings, known vulnerabilities and administrator logins from new IP addresses. Repeat alerts are throttled and capped daily; suppressed events are counted and summarised in the next alert. The weekly security report (on by default) summarises the last 7 days from data already stored on this site — it triggers no scans and contacts no external service. Send a test email or the report now from the dashboard.', 'ab-security-shield' ),
			),
			'two_factor'  => array(
				'title' => __( 'Two-factor authentication', 'ab-security-shield' ),
				'intro' => __( 'Authenticator-app (TOTP) codes entered on the login form. Users enrol from their profile screen; recovery codes are issued at enrolment. Application passwords are not challenged. Off by default.', 'ab-security-shield' ),
			),
			'log'         => array(
				'title' => __( 'Activity log', 'ab-security-shield' ),
				'intro' => __( 'Active. Passwords, tokens, cookies and API keys are never logged. Entries older than the retention period are deleted daily.', 'ab-security-shield' ),
			),
		);
	}

	/**
	 * All boolean setting keys shown as checkboxes on this page.
	 *
	 * @return string[]
	 */
	private function boolean_keys() {
		$keys = array();

		foreach ( $this->fields() as $field ) {
			if ( 'checkbox' === $field['type'] ) {
				$keys[] = $field['key'];
			}
		}

		return $keys;
	}

	/**
	 * Field definitions.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	private function fields() {
		$current_ip   = $this->current_ip();
		$self_blocked = '' !== $current_ip && ( new IpBlocking() )->ip_is_blocklisted( $current_ip );
		$cf_country   = IpBlocking::cloudflare_country();
		$report       = new WeeklyReport();
		$last_sent    = $report->last_sent();
		$next_report  = $report->next_scheduled();
		$country_warn = null !== $cf_country
			&& (bool) Settings::get( 'country_block_enabled', false )
			&& in_array( $cf_country, (array) Settings::get( 'blocked_countries', array() ), true );

		return array(
			// Login.
			array(
				'key'            => 'login_protection_enabled',
				'section'        => 'login',
				'type'           => 'checkbox',
				'label'          => __( 'Login protection', 'ab-security-shield' ),
				'checkbox_label' => __( 'Limit failed login attempts', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'         => 'login_max_attempts',
				'section'     => 'login',
				'type'        => 'number',
				'label'       => __( 'Maximum failed attempts', 'ab-security-shield' ),
				'description' => __( 'Failed logins allowed before lockout (3–20).', 'ab-security-shield' ),
				'min'         => 3,
				'max'         => 20,
			),
			array(
				'key'         => 'login_lockout_minutes',
				'section'     => 'login',
				'type'        => 'number',
				'label'       => __( 'Lockout duration (minutes)', 'ab-security-shield' ),
				'description' => __( 'How long a lockout lasts (1–1440 minutes).', 'ab-security-shield' ),
				'min'         => 1,
				'max'         => 1440,
			),
			array(
				'key'         => 'login_allowlist',
				'section'     => 'login',
				'type'        => 'textarea',
				'label'       => __( 'IP allowlist', 'ab-security-shield' ),
				'description' => '' !== $current_ip
					? sprintf(
						/* translators: %s: the admin's current IP address. */
						__( 'One IP address per line. Allowlisted IPs are never locked out. Your current IP appears to be %s — add it before relying on lockouts.', 'ab-security-shield' ),
						$current_ip
					)
					: __( 'One IP address per line. Allowlisted IPs are never locked out.', 'ab-security-shield' ),
			),

			// Login IP & country blocking.
			array(
				'key'         => 'ip_blocklist',
				'section'     => 'ip_blocking',
				'type'        => 'textarea',
				'label'       => __( 'IP blocklist', 'ab-security-shield' ),
				'description' => $self_blocked
					? sprintf(
						/* translators: %s: the admin's current IP address. */
						__( 'WARNING: your current IP %s matches the blocklist. You are only still signed in because allowlisted IPs are exempt or your session already exists — add your IP to the allowlist before saving, or you may lock yourself out. One IP address or CIDR range per line (e.g. 203.0.113.10 or 203.0.113.0/24). Invalid entries are removed on save.', 'ab-security-shield' ),
						$current_ip
					)
					: __( 'One IP address or CIDR range per line (e.g. 203.0.113.10, 203.0.113.0/24, 2001:db8::/32). Login attempts from these addresses are rejected; browsing is unaffected. Invalid entries are removed on save. Allowlisted IPs are always exempt.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'country_block_enabled',
				'section'        => 'ip_blocking',
				'type'           => 'checkbox',
				'label'          => __( 'Country blocking', 'ab-security-shield' ),
				'checkbox_label' => __( 'Block logins from the countries below', 'ab-security-shield' ),
				'description'    => __( 'Country is read from the Cloudflare CF-IPCountry header when present (only trustworthy behind Cloudflare); otherwise the login IP is sent to ipapi.co over HTTPS and the result cached for 24 hours. If the country cannot be detected, the login is allowed. Add your own IP to the allowlist first.', 'ab-security-shield' ),
				'warning'        => __( 'Country blocking can lock out real admins who travel or use a VPN, and IP-to-country data is approximate. Make sure your current IP is on the allowlist before enabling.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'blocked_countries',
				'section'     => 'ip_blocking',
				'type'        => 'text',
				'label'       => __( 'Blocked countries', 'ab-security-shield' ),
				'description' => $country_warn
					? sprintf(
						/* translators: %s: detected country code. */
						__( 'WARNING: your detected country (%s, from the Cloudflare header) is in the blocked list. Add your IP to the allowlist or remove the country before relying on this. Two-letter country codes, comma separated (e.g. RU, CN).', 'ab-security-shield' ),
						$cf_country
					)
					: __( 'Two-letter ISO country codes, comma separated (e.g. RU, CN). Only used when country blocking is on. Invalid codes are removed on save.', 'ab-security-shield' ),
			),

			// Web application firewall.
			array(
				'key'            => 'waf_enabled',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'WAF', 'ab-security-shield' ),
				'checkbox_label' => __( 'Inspect requests for known attack patterns', 'ab-security-shield' ),
				'description'    => __( 'On by default in monitor mode, which blocks nothing. Password, nonce and token fields are never inspected or logged.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'waf_mode',
				'section'     => 'waf',
				'type'        => 'select',
				'label'       => __( 'WAF mode', 'ab-security-shield' ),
				'description' => __( 'Monitor: count and log matches, allow every request. Block: reject matches with a generic 403.', 'ab-security-shield' ),
				'warning'     => __( 'Block mode can block real customers if a rule matches legitimate input. Run monitor mode first, review WAF entries in the activity log, and only then switch to block. If someone is wrongly blocked, add their IP to the allowlist, switch back to monitor, or define ABSS_DISABLE_WAF in wp-config.php.', 'ab-security-shield' ),
				'options'     => array(
					'monitor' => __( 'Monitor only (recommended first)', 'ab-security-shield' ),
					'block'   => __( 'Block matching requests', 'ab-security-shield' ),
				),
			),
			array(
				'key'            => 'waf_rule_sqli',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'SQL injection rules', 'ab-security-shield' ),
				'checkbox_label' => __( 'Detect SQL injection patterns (union select, tautologies, time-based, schema probing)', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'waf_rule_xss',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'XSS rules', 'ab-security-shield' ),
				'checkbox_label' => __( 'Detect cross-site scripting patterns (script tags, javascript: URIs, event handlers)', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'waf_rule_rce',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'Code/command execution rules', 'ab-security-shield' ),
				'checkbox_label' => __( 'Detect code and shell command patterns (eval, base64_decode, shell metacharacters)', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'waf_rule_lfi',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'File inclusion rules', 'ab-security-shield' ),
				'checkbox_label' => __( 'Detect path traversal and sensitive-file access (../, wp-config, /etc/passwd, stream wrappers)', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'waf_rule_scanner',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'Scanner user-agent rules', 'ab-security-shield' ),
				'checkbox_label' => __( 'Detect known scanner user agents (sqlmap, nikto, nmap, WPScan, etc.)', 'ab-security-shield' ),
				'description'    => __( 'User agents are easy to spoof; this catches lazy automated scans only. If you run your own vulnerability scans, expect them in the log — or allowlist your scanning IP.', 'ab-security-shield' ),
			),

			// Hardening — safe defaults.
			array(
				'key'            => 'hardening_hide_wp_version',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Hide WordPress version', 'ab-security-shield' ),
				'checkbox_label' => __( 'Remove version numbers where WordPress exposes them', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'hardening_block_author_enumeration',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Block author enumeration', 'ab-security-shield' ),
				'checkbox_label' => __( 'Stop visitors listing usernames via author URLs', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'hardening_restrict_rest_users',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Restrict REST user listing', 'ab-security-shield' ),
				'checkbox_label' => __( 'Hide the REST API user list from logged-out visitors', 'ab-security-shield' ),
				'description'    => __( 'Check WooCommerce and other plugins still work after enabling in Phase 3.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'hardening_strong_admin_passwords',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Strong admin passwords', 'ab-security-shield' ),
				'checkbox_label' => __( 'Require strong passwords for administrator accounts', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'hardening_security_headers',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Security headers', 'ab-security-shield' ),
				'checkbox_label' => __( 'Send safe security headers (nosniff, referrer policy, frame options)', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'         => 'hardening_frame_options',
				'section'     => 'hardening',
				'type'        => 'select',
				'label'       => __( 'Frame options', 'ab-security-shield' ),
				'description' => __( 'Applies when Security headers is on. Choose Off if other sites must embed your pages in a frame.', 'ab-security-shield' ),
				'options'     => array(
					'sameorigin' => __( 'Same origin only (recommended)', 'ab-security-shield' ),
					'deny'       => __( 'Deny all framing', 'ab-security-shield' ),
					'off'        => __( 'Off', 'ab-security-shield' ),
				),
			),

			// Hardening — risky, off by default.
			array(
				'key'            => 'hardening_disable_xmlrpc',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Disable XML-RPC', 'ab-security-shield' ),
				'checkbox_label' => __( 'Disable XML-RPC entirely', 'ab-security-shield' ),
				'description'    => '',
				'warning'        => __( 'This breaks Jetpack, the WordPress mobile apps and anything else that connects over XML-RPC. Only enable it if you use none of those.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'hardening_disable_file_editor',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Disable file editor', 'ab-security-shield' ),
				'checkbox_label' => __( 'Remove the theme/plugin file editor from wp-admin', 'ab-security-shield' ),
				'description'    => '',
				'warning'        => __( 'You will no longer be able to edit theme or plugin files from wp-admin (FTP/hosting file manager still works). If DISALLOW_FILE_EDIT is already defined as false in wp-config.php, that constant wins and the editor stays available — remove or change it there.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'hardening_disable_app_passwords',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Disable application passwords', 'ab-security-shield' ),
				'checkbox_label' => __( 'Disable WordPress application passwords', 'ab-security-shield' ),
				'description'    => '',
				'warning'        => __( 'This breaks apps and integrations that sign in with an application password. Existing application passwords stop working.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'hardening_csp_report_only',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Content Security Policy (report only)', 'ab-security-shield' ),
				'checkbox_label' => __( 'Send a report-only CSP header', 'ab-security-shield' ),
				'description'    => '',
				'warning'        => __( 'Report-only mode does not block anything, but a wrong policy creates console noise and can confuse debugging. Never switch to enforcing without testing Elementor and WooCommerce pages first.', 'ab-security-shield' ),
			),

			// Scans.
			array(
				'key'            => 'file_integrity_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'File integrity check', 'ab-security-shield' ),
				'checkbox_label' => __( 'Check core files against official WordPress.org checksums', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'         => 'file_integrity_schedule',
				'section'     => 'scans',
				'type'        => 'select',
				'label'       => __( 'Scan schedule', 'ab-security-shield' ),
				'description' => '',
				'options'     => array(
					'twicedaily' => __( 'Twice daily', 'ab-security-shield' ),
					'daily'      => __( 'Daily (recommended)', 'ab-security-shield' ),
					'weekly'     => __( 'Weekly', 'ab-security-shield' ),
				),
			),
			array(
				'key'         => 'malware_scan_schedule',
				'section'     => 'scans',
				'type'        => 'select',
				'label'       => __( 'Malware scan schedule', 'ab-security-shield' ),
				'description' => __( 'Report-only scan of plugin checksums and PHP signature patterns. Weekly by default; you can also run it now from Security Shield > Malware Scan.', 'ab-security-shield' ),
				'options'     => array(
					'off'    => __( 'Off (manual only)', 'ab-security-shield' ),
					'daily'  => __( 'Daily', 'ab-security-shield' ),
					'weekly' => __( 'Weekly (recommended)', 'ab-security-shield' ),
				),
			),
			array(
				'key'            => 'malware_checksums_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Plugin checksum verification', 'ab-security-shield' ),
				'checkbox_label' => __( 'Compare plugin files with official WordPress.org checksums', 'ab-security-shield' ),
				'description'    => __( 'Only each plugin slug and installed version are sent to downloads.wordpress.org. Themes and premium/custom plugins cannot be verified this way and are reported as could-not-verify, never as clean.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'malware_signatures_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Signature scanning', 'ab-security-shield' ),
				'checkbox_label' => __( 'Scan PHP files for webshell and decode-and-execute patterns', 'ab-security-shield' ),
				'description'    => __( 'Runs locally on PHP files in plugins, themes, mu-plugins and uploads. PHP files in uploads are always flagged critical. A clean result is not a guarantee.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'vulnerability_check_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Vulnerability check', 'ab-security-shield' ),
				'checkbox_label' => __( 'Check plugins and themes against a vulnerability database', 'ab-security-shield' ),
				'description'    => __( 'Stays inactive until you save your own API key below. Installed plugin/theme names and versions are sent to the provider you choose.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'vulnerability_api_key',
				'section'     => 'scans',
				'type'        => 'api_key',
				'label'       => __( 'Vulnerability API key', 'ab-security-shield' ),
				'description' => __( 'Your own WPScan API token from wpscan.com. It is stored in the WordPress database, sent only to wpscan.com over HTTPS, never shown back, never logged, and cleared when you reset settings.', 'ab-security-shield' ),
			),

			// Alerts.
			array(
				'key'            => 'alerts_enabled',
				'section'        => 'alerts',
				'type'           => 'checkbox',
				'label'          => __( 'Email alerts', 'ab-security-shield' ),
				'checkbox_label' => __( 'Email me about serious security events', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'         => 'alerts_email',
				'section'     => 'alerts',
				'type'        => 'email',
				'label'       => __( 'Alert email address', 'ab-security-shield' ),
				'description' => __( 'Leave blank to use the site admin email.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'alerts_throttle_minutes',
				'section'     => 'alerts',
				'type'        => 'number',
				'label'       => __( 'Alert throttle (minutes)', 'ab-security-shield' ),
				'description' => __( 'Minimum gap between repeat alerts of the same type (5–1440).', 'ab-security-shield' ),
				'min'         => 5,
				'max'         => 1440,
			),
			array(
				'key'            => 'weekly_report_enabled',
				'section'        => 'alerts',
				'type'           => 'checkbox',
				'label'          => __( 'Weekly security report', 'ab-security-shield' ),
				'checkbox_label' => __( 'Email me a weekly security summary', 'ab-security-shield' ),
				'description'    => sprintf(
					/* translators: 1: last sent date/time or never, 2: next scheduled date/time or not scheduled. */
					__( 'Sent to the alert email address above (site admin email if blank) at 09:00 site time on the chosen day. Built only from data already stored on this site. Last sent: %1$s. Next scheduled: %2$s. Note: WordPress cron runs when the site gets visits, so on a low-traffic site the report can arrive late.', 'ab-security-shield' ),
					$last_sent > 0
						? wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), $last_sent )
						: __( 'never', 'ab-security-shield' ),
					$next_report > 0
						? wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), $next_report )
						: __( 'not scheduled', 'ab-security-shield' )
				),
			),
			array(
				'key'         => 'weekly_report_day',
				'section'     => 'alerts',
				'type'        => 'select',
				'label'       => __( 'Report day', 'ab-security-shield' ),
				'description' => __( 'Day the weekly report is sent (09:00 site time).', 'ab-security-shield' ),
				'options'     => array(
					'mon' => __( 'Monday', 'ab-security-shield' ),
					'tue' => __( 'Tuesday', 'ab-security-shield' ),
					'wed' => __( 'Wednesday', 'ab-security-shield' ),
					'thu' => __( 'Thursday', 'ab-security-shield' ),
					'fri' => __( 'Friday', 'ab-security-shield' ),
					'sat' => __( 'Saturday', 'ab-security-shield' ),
					'sun' => __( 'Sunday', 'ab-security-shield' ),
				),
			),

			// Two-factor.
			array(
				'key'            => 'two_factor_enabled',
				'section'        => 'two_factor',
				'type'           => 'checkbox',
				'label'          => __( 'Two-factor authentication', 'ab-security-shield' ),
				'checkbox_label' => __( 'Allow users to enrol in authenticator-app two-factor', 'ab-security-shield' ),
				'description'    => __( 'Adds a code field to the login form. Enrolled users must enter a code; everyone else signs in as before.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'two_factor_require_admins',
				'section'        => 'two_factor',
				'type'           => 'checkbox',
				'label'          => __( 'Require for administrators', 'ab-security-shield' ),
				'checkbox_label' => __( 'Administrators must enrol before using wp-admin', 'ab-security-shield' ),
				'description'    => __( 'Unenrolled administrators are redirected to their profile to enrol (profile and logout stay reachable).', 'ab-security-shield' ),
				'warning'        => __( 'Only enable after at least one administrator has enrolled and saved recovery codes, or you may lock admins out of wp-admin.', 'ab-security-shield' ),
			),

			// Log.
			array(
				'key'            => 'activity_log_enabled',
				'section'        => 'log',
				'type'           => 'checkbox',
				'label'          => __( 'Activity log', 'ab-security-shield' ),
				'checkbox_label' => __( 'Record security events', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'         => 'activity_log_retention_days',
				'section'     => 'log',
				'type'        => 'number',
				'label'       => __( 'Keep log entries (days)', 'ab-security-shield' ),
				'description' => __( 'Older entries are deleted automatically (7–365 days).', 'ab-security-shield' ),
				'min'         => 7,
				'max'         => 365,
			),
		);
	}

	/**
	 * The admin's current IP address, for the allowlist hint.
	 *
	 * Uses REMOTE_ADDR only. Forwarded headers are not trusted
	 * because they can be spoofed.
	 *
	 * @return string Valid IP address, or empty string.
	 */
	private function current_ip() {
		if ( ! isset( $_SERVER['REMOTE_ADDR'] ) ) {
			return '';
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Value is validated as an IP address immediately below; anything else returns empty.
		$ip = wp_unslash( $_SERVER['REMOTE_ADDR'] );

		return is_string( $ip ) && false !== filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
	}
}
