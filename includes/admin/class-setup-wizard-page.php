<?php
/**
 * Setup wizard screen, first-run redirect, banner and
 * form handlers.
 *
 * Every step explains in plain language what it does,
 * pre-selects the recommended choice, says where the same
 * setting lives later ("where to click"), and offers
 * Apply / Skip this step / Back / Skip setup. The core
 * flow is plain HTML forms — no JavaScript required.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\Settings;
use ABSecurityShield\SetupWizard;

defined( 'ABSPATH' ) || exit;

/**
 * Renders and handles the setup wizard.
 */
class SetupWizardPage {

	/**
	 * Wizard page slug (hidden submenu).
	 */
	const SLUG = 'ab-security-shield-setup';

	/**
	 * Register banner + first-run redirect hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'admin_init', array( $this, 'maybe_redirect_fresh_install' ) );
		add_action( 'admin_init', array( $this, 'set_page_title' ) );
		add_action( 'admin_notices', array( $this, 'render_banner' ) );
	}

	/**
	 * Give the hidden wizard screen a real document title.
	 *
	 * The wizard is registered as a hidden submenu (null
	 * parent), so WordPress cannot resolve its page title
	 * from the menu: get_admin_page_title() returns null,
	 * the <title> is empty and admin-header.php passes
	 * null to strip_tags() (PHP 8.1+ deprecation on every
	 * wizard load). Core returns a non-empty global $title
	 * as-is, so set it here on admin_init — after the menu
	 * is built, before the header renders. Only the wizard
	 * screen is touched; every other page keeps the title
	 * core resolves from its menu entry.
	 *
	 * @return void
	 */
	public function set_page_title() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only page check; value only compared.
		$page = isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : '';
		if ( self::SLUG !== $page ) {
			return;
		}
		global $title;
		// phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Deliberate: core returns a non-empty $title as the page title, and the hidden wizard submenu gives it no other way to resolve one.
		$title = __( 'Setup Wizard', 'ab-security-shield' );
	}

	/**
	 * Wizard URL, optionally for one step.
	 *
	 * @param string $step Step key or '' for resume point.
	 * @return string
	 */
	public static function url( $step = '' ) {
		$args = array( 'page' => self::SLUG );
		if ( '' !== $step ) {
			$args['abss-step'] = $step;
		}
		return add_query_arg( $args, admin_url( 'admin.php' ) );
	}

	/**
	 * Fresh installs land on the wizard once. Never traps:
	 * the transient is consumed before redirecting and the
	 * wizard always shows Skip setup.
	 *
	 * @return void
	 */
	public function maybe_redirect_fresh_install() {
		if ( ! get_transient( SetupWizard::REDIRECT_TRANSIENT ) ) {
			return;
		}
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			return;
		}
		if ( ( defined( 'DOING_AJAX' ) && DOING_AJAX ) || ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only page check before a one-time redirect; value only compared.
		$page = isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : '';
		if ( self::SLUG === $page ) {
			delete_transient( SetupWizard::REDIRECT_TRANSIENT );
			return;
		}
		delete_transient( SetupWizard::REDIRECT_TRANSIENT );
		wp_safe_redirect( self::url() );
		exit;
	}

	/**
	 * Dismissible banner for installs that have not run the
	 * wizard (existing installs upgrading get this once,
	 * never a forced redirect).
	 *
	 * @return void
	 */
	public function render_banner() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) || ! SetupWizard::should_show_banner() ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only page check; value only compared.
		$page = isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : '';
		if ( self::SLUG === $page ) {
			return;
		}
		$state = SetupWizard::get_state();
		?>
		<div class="notice notice-info">
			<p>
				<strong><?php echo esc_html__( 'AB Security Shield setup wizard', 'ab-security-shield' ); ?></strong>
				<?php
				echo esc_html(
					'in_progress' === $state['status']
						? __( 'You started the guided setup but did not finish. Pick up where you left off — every step can be skipped.', 'ab-security-shield' )
						: __( 'Nine short guided steps with safe recommendations for login protection, firewall, bot protection, scans, backups and alerts. Every step can be skipped and nothing risky is switched on for you.', 'ab-security-shield' )
				);
				?>
			</p>
			<p>
				<a class="button button-primary" href="<?php echo esc_url( self::url() ); ?>">
					<?php echo esc_html( 'in_progress' === $state['status'] ? __( 'Continue setup', 'ab-security-shield' ) : __( 'Start setup', 'ab-security-shield' ) ); ?>
				</a>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;">
					<input type="hidden" name="action" value="abss_setup_wizard" />
					<input type="hidden" name="wizard_action" value="skip_all" />
					<?php wp_nonce_field( 'abss_setup_wizard' ); ?>
					<?php submit_button( __( 'Skip setup', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
				</form>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;">
					<input type="hidden" name="action" value="abss_setup_wizard_dismiss" />
					<input type="hidden" name="dismiss" value="banner" />
					<?php wp_nonce_field( 'abss_setup_wizard_dismiss' ); ?>
					<?php submit_button( __( 'Dismiss', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
				</form>
			</p>
		</div>
		<?php
	}

	/**
	 * Handle wizard form submissions.
	 *
	 * @return void
	 */
	public function handle() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}
		check_admin_referer( 'abss_setup_wizard' );

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above via check_admin_referer().
		$action = isset( $_POST['wizard_action'] ) ? sanitize_key( wp_unslash( $_POST['wizard_action'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above via check_admin_referer().
		$step = isset( $_POST['wizard_step'] ) ? sanitize_key( wp_unslash( $_POST['wizard_step'] ) ) : '';

		if ( 'skip_all' === $action ) {
			SetupWizard::skip_all();
			wp_safe_redirect( add_query_arg( array( 'page' => AdminMenu::DASHBOARD_SLUG ), admin_url( 'admin.php' ) ) );
			exit;
		}

		if ( 'restart' === $action ) {
			SetupWizard::start();
			wp_safe_redirect( self::url( 'preset' ) );
			exit;
		}

		if ( 'back' === $action ) {
			// Back / Change / Revisit: move the resume point
			// without changing settings. Applied steps keep
			// their undo snapshot.
			$target = SetupWizard::go_to_step( $step );
			wp_safe_redirect( self::url( '' === $target ? 'preset' : $target ) );
			exit;
		}

		if ( 'undo_step' === $action ) {
			$undone = SetupWizard::undo_step( $step );
			wp_safe_redirect(
				add_query_arg(
					array(
						'page'        => self::SLUG,
						'abss-step'   => $step,
						'abss-undone' => $undone ? '1' : '0',
					),
					admin_url( 'admin.php' )
				)
			);
			exit;
		}

		if ( 'skip_step' === $action ) {
			$next = SetupWizard::skip_step( $step );
			wp_safe_redirect( '' === $next ? self::url( 'finish' ) : self::url( $next ) );
			exit;
		}

		if ( 'apply' === $action ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above via check_admin_referer().
			$raw    = isset( $_POST['wizard'] ) && is_array( $_POST['wizard'] ) ? wp_unslash( $_POST['wizard'] ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Each value is sanitised/validated in SetupWizard::apply_step() and Settings::update().
			$result = SetupWizard::apply_step( $step, $raw );
			if ( ! $result['ok'] ) {
				wp_safe_redirect(
					add_query_arg(
						array(
							'page'       => self::SLUG,
							'abss-step'  => $step,
							'abss-error' => rawurlencode( $result['error'] ),
						),
						admin_url( 'admin.php' )
					)
				);
				exit;
			}
			wp_safe_redirect(
				add_query_arg(
					array(
						'page'         => self::SLUG,
						'abss-step'    => '' === $result['next'] ? 'finish' : $result['next'],
						'abss-applied' => $step,
					),
					admin_url( 'admin.php' )
				)
			);
			exit;
		}

		wp_safe_redirect( self::url() );
		exit;
	}

	/**
	 * Handle banner/checklist dismissals.
	 *
	 * @return void
	 */
	public function handle_dismiss() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}
		check_admin_referer( 'abss_setup_wizard_dismiss' );

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above via check_admin_referer().
		$dismiss = isset( $_POST['dismiss'] ) ? sanitize_key( wp_unslash( $_POST['dismiss'] ) ) : '';
		if ( 'banner' === $dismiss ) {
			SetupWizard::dismiss_banner();
		} elseif ( 'checklist' === $dismiss ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above via check_admin_referer().
			$item = isset( $_POST['item'] ) ? sanitize_key( wp_unslash( $_POST['item'] ) ) : '';
			if ( '' !== $item ) {
				SetupWizard::dismiss_checklist_item( $item );
			}
		}

		$referer = wp_get_referer();
		wp_safe_redirect( $referer ? $referer : add_query_arg( array( 'page' => AdminMenu::DASHBOARD_SLUG ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Render the wizard screen.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		$state = SetupWizard::get_state();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only navigation parameter; validated against known steps below.
		$requested = isset( $_GET['abss-step'] ) ? sanitize_key( wp_unslash( $_GET['abss-step'] ) ) : '';
		$step      = in_array( $requested, SetupWizard::step_keys(), true ) ? $requested : $state['current_step'];
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Error text from a nonce-verified redirect; escaped on output.
		$error = isset( $_GET['abss-error'] ) ? sanitize_text_field( wp_unslash( $_GET['abss-error'] ) ) : '';

		$steps = SetupWizard::steps();
		$keys  = SetupWizard::step_keys();
		$index = (int) array_search( $step, $keys, true );
		?>
		<div class="wrap abss-wrap abss-wizard">
			<h1><?php echo esc_html__( 'AB Security Shield — setup wizard', 'ab-security-shield' ); ?></h1>
			<p>
				<?php echo esc_html__( 'Guided suggestions with safe defaults. The recommended choice is pre-selected on every step. Apply it, change it, or skip the step — you can re-run this wizard any time from the dashboard, and every setting stays editable later under Security Shield > Settings.', 'ab-security-shield' ); ?>
			</p>

			<ol class="abss-wizard-progress" aria-label="<?php echo esc_attr__( 'Setup progress', 'ab-security-shield' ); ?>">
				<?php foreach ( $steps as $key => $title ) : ?>
					<li class="<?php echo esc_attr( $key === $step ? 'abss-wizard-current' : '' ); ?>" <?php echo $key === $step ? 'aria-current="step"' : ''; ?>>
						<a href="<?php echo esc_url( self::url( $key ) ); ?>">
							<?php echo esc_html( $title ); ?>
							<?php if ( 'applied' === $state['steps'][ $key ]['status'] ) : ?>
								<span class="abss-wizard-done" aria-label="<?php echo esc_attr__( 'applied', 'ab-security-shield' ); ?>">&#10003;</span>
							<?php elseif ( 'skipped' === $state['steps'][ $key ]['status'] ) : ?>
								<span class="abss-wizard-skipped"><?php echo esc_html__( '(skipped)', 'ab-security-shield' ); ?></span>
							<?php endif; ?>
						</a>
					</li>
				<?php endforeach; ?>
			</ol>
			<p class="abss-meta">
				<?php
				/* translators: 1: current step number, 2: total steps. */
				echo esc_html( sprintf( __( 'Step %1$d of %2$d', 'ab-security-shield' ), $index + 1, count( $keys ) ) );
				?>
			</p>

			<?php if ( '' !== $error ) : ?>
				<div class="notice notice-error"><p><?php echo esc_html( $error ); ?></p></div>
			<?php endif; ?>

			<?php
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flags after nonce-verified redirects; validated against known steps.
			$applied_step = isset( $_GET['abss-applied'] ) ? sanitize_key( wp_unslash( $_GET['abss-applied'] ) ) : '';
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag.
			$undone_flag = isset( $_GET['abss-undone'] ) ? sanitize_key( wp_unslash( $_GET['abss-undone'] ) ) : '';
			?>
			<?php if ( in_array( $applied_step, SetupWizard::step_keys(), true ) && 'finish' !== $applied_step ) : ?>
				<div class="notice notice-success">
					<p>
						<?php
						echo esc_html(
							sprintf(
								/* translators: %s: wizard step title. */
								__( '"%s" applied. Changed your mind? Undo restores the exact settings from before that step, or go back and choose differently.', 'ab-security-shield' ),
								$steps[ $applied_step ]
							)
						);
						?>
					</p>
					<p>
						<?php $this->render_undo_form( $applied_step, $state ); ?>
						<a class="button" href="<?php echo esc_url( self::url( $applied_step ) ); ?>"><?php echo esc_html__( 'Back to that step (change)', 'ab-security-shield' ); ?></a>
					</p>
				</div>
			<?php endif; ?>
			<?php if ( '1' === $undone_flag ) : ?>
				<div class="notice notice-success"><p><?php echo esc_html__( 'Undone. Settings are back to what they were before that step. Apply it differently, skip it, or leave it as it is.', 'ab-security-shield' ); ?></p></div>
			<?php elseif ( '0' === $undone_flag ) : ?>
				<div class="notice notice-warning"><p><?php echo esc_html__( 'That step could not be undone (its snapshot expired or was already used). You can still change every value below or under Security Shield > Settings.', 'ab-security-shield' ); ?></p></div>
			<?php endif; ?>

			<div class="abss-card abss-wizard-card">
				<h2><?php echo esc_html( $steps[ $step ] ); ?></h2>
				<?php $this->render_step( $step, $state ); ?>
			</div>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="abss-wizard-skipall">
				<input type="hidden" name="action" value="abss_setup_wizard" />
				<input type="hidden" name="wizard_action" value="skip_all" />
				<?php wp_nonce_field( 'abss_setup_wizard' ); ?>
				<?php submit_button( __( 'Skip setup entirely', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
				<span class="description"><?php echo esc_html__( 'Changes nothing. Re-run any time from Security Shield > Dashboard.', 'ab-security-shield' ); ?></span>
			</form>
		</div>
		<?php
	}

	/**
	 * Undo button for an applied step (only while its
	 * snapshot is usable). Renders nothing otherwise.
	 *
	 * @param string              $step  Step key.
	 * @param array<string,mixed> $state Wizard state.
	 * @return void
	 */
	private function render_undo_form( $step, array $state ) {
		if ( ! SetupWizard::can_undo_step( $step, $state ) ) {
			return;
		}
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;">
			<input type="hidden" name="action" value="abss_setup_wizard" />
			<input type="hidden" name="wizard_action" value="undo_step" />
			<input type="hidden" name="wizard_step" value="<?php echo esc_attr( $step ); ?>" />
			<?php wp_nonce_field( 'abss_setup_wizard' ); ?>
			<button type="submit" class="button abss-confirm" data-confirm="<?php echo esc_attr__( 'Undo this step? Settings go back to exactly what they were before it was applied.', 'ab-security-shield' ); ?>">
				<?php echo esc_html__( 'Undo this step', 'ab-security-shield' ); ?>
			</button>
		</form>
		<?php
	}

	/**
	 * Render one step's explanation + form.
	 *
	 * @param string              $step  Step key.
	 * @param array<string,mixed> $state Wizard state.
	 * @return void
	 */
	private function render_step( $step, array $state ) {
		$settings = Settings::all();
		if ( 'finish' !== $step && isset( $state['steps'][ $step ] )
			&& 'applied' === $state['steps'][ $step ]['status'] ) {
			?>
			<div class="notice notice-info inline">
				<p><?php echo esc_html__( 'This step was already applied — the choices below show your current settings. Change them and Apply again, Undo to go back to the settings from before this step, or Skip to keep them as they are.', 'ab-security-shield' ); ?></p>
				<p><?php $this->render_undo_form( $step, $state ); ?></p>
			</div>
			<?php
		}
		if ( 'finish' !== $step && isset( $state['steps'][ $step ] )
			&& 'undone' === $state['steps'][ $step ]['status'] ) {
			?>
			<div class="notice notice-info inline">
				<p><?php echo esc_html__( 'This step was undone — settings are back to what they were before. Apply it again with different choices, or Skip it.', 'ab-security-shield' ); ?></p>
			</div>
			<?php
		}
		switch ( $step ) {
			case 'preset':
				$this->render_preset_step( $settings );
				break;
			case 'login':
				$this->render_login_step( $settings );
				break;
			case 'waf':
				$this->render_waf_step( $settings );
				break;
			case 'bot':
				$this->render_bot_step( $settings );
				break;
			case 'malware':
				$this->render_malware_step( $settings );
				break;
			case 'backup':
				$this->render_backup_step( $settings );
				break;
			case 'email':
				$this->render_email_step( $settings );
				break;
			case 'central':
				$this->render_central_step( $settings );
				break;
			case 'finish':
				$this->render_finish_step( $state );
				break;
		}
	}

	/**
	 * Open a step form.
	 *
	 * @param string $step Step key.
	 * @return void
	 */
	private function form_open( $step ) {
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="abss_setup_wizard" />
			<input type="hidden" name="wizard_step" value="<?php echo esc_attr( $step ); ?>" />
			<?php wp_nonce_field( 'abss_setup_wizard' ); ?>
		<?php
	}

	/**
	 * Step navigation buttons: Back / Skip this step / Apply.
	 *
	 * @param string $step        Step key.
	 * @param string $apply_label Apply button label.
	 * @return void
	 */
	private function form_buttons( $step, $apply_label = '' ) {
		if ( '' === $apply_label ) {
			$apply_label = __( 'Apply and continue', 'ab-security-shield' );
		}
		$previous = SetupWizard::previous_step( $step );
		?>
			<p class="abss-wizard-actions">
				<?php if ( '' !== $previous ) : ?>
					<a class="button" href="<?php echo esc_url( self::url( $previous ) ); ?>"><?php echo esc_html__( 'Back', 'ab-security-shield' ); ?></a>
				<?php endif; ?>
				<button type="submit" name="wizard_action" value="skip_step" class="button">
					<?php echo esc_html__( 'Skip this step', 'ab-security-shield' ); ?>
				</button>
				<button type="submit" name="wizard_action" value="apply" class="button button-primary">
					<?php echo esc_html( $apply_label ); ?>
				</button>
			</p>
		</form>
		<?php
	}

	/**
	 * "Where to click later" guidance line.
	 *
	 * @param string $text Guidance text.
	 * @param string $url  Direct link.
	 * @return void
	 */
	private function where_to_click( $text, $url ) {
		?>
		<p class="description">
			<strong><?php echo esc_html__( 'Where to click later:', 'ab-security-shield' ); ?></strong>
			<a href="<?php echo esc_url( $url ); ?>"><?php echo esc_html( $text ); ?></a>
		</p>
		<?php
	}

	/**
	 * Settings section URL.
	 *
	 * @param string $section Section key.
	 * @return string
	 */
	private function settings_url( $section ) {
		return SettingsPage::url_for_section( $section );
	}

	/**
	 * Radio option row.
	 *
	 * @param string $name        Field name (wizard[...]).
	 * @param string $value       Option value.
	 * @param string $label       Label.
	 * @param string $description Description.
	 * @param bool   $checked     Whether pre-selected.
	 * @param bool   $recommended Whether to badge as recommended.
	 * @return void
	 */
	private function radio_option( $name, $value, $label, $description, $checked, $recommended = false ) {
		$id = 'abss-wizard-' . sanitize_key( $name . '-' . $value );
		?>
		<p class="abss-wizard-option">
			<label for="<?php echo esc_attr( $id ); ?>">
				<input type="radio" id="<?php echo esc_attr( $id ); ?>" name="wizard[<?php echo esc_attr( $name ); ?>]" value="<?php echo esc_attr( $value ); ?>" <?php checked( $checked ); ?> />
				<strong><?php echo esc_html( $label ); ?></strong>
				<?php if ( $recommended ) : ?>
					<span class="abss-pill abss-pill-on"><?php echo esc_html__( 'Recommended', 'ab-security-shield' ); ?></span>
				<?php endif; ?>
			</label>
			<br /><span class="description"><?php echo esc_html( $description ); ?></span>
		</p>
		<?php
	}

	/**
	 * Checkbox row.
	 *
	 * @param string $name        Field name (wizard[...]).
	 * @param string $label       Label.
	 * @param string $description Description.
	 * @param bool   $checked     Whether pre-selected.
	 * @param bool   $recommended Whether to badge as recommended.
	 * @return void
	 */
	private function checkbox_option( $name, $label, $description, $checked, $recommended = false ) {
		$id = 'abss-wizard-' . sanitize_key( $name );
		?>
		<p class="abss-wizard-option">
			<label for="<?php echo esc_attr( $id ); ?>">
				<input type="checkbox" id="<?php echo esc_attr( $id ); ?>" name="wizard[<?php echo esc_attr( $name ); ?>]" value="1" <?php checked( $checked ); ?> />
				<strong><?php echo esc_html( $label ); ?></strong>
				<?php if ( $recommended ) : ?>
					<span class="abss-pill abss-pill-on"><?php echo esc_html__( 'Recommended', 'ab-security-shield' ); ?></span>
				<?php endif; ?>
			</label>
			<br /><span class="description"><?php echo esc_html( $description ); ?></span>
		</p>
		<?php
	}

	/**
	 * Step 1: site-type preset with exact diff preview.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return void
	 */
	private function render_preset_step( array $settings ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.Found -- Signature kept uniform across step renderers.
		$recommended = SetupWizard::recommended_preset();
		?>
		<p><?php echo esc_html__( 'Pick the closest description of this site. A preset only applies the safe settings listed under it — monitor modes stay on, risky options stay off, and you review each area in the next steps. Nothing is applied until you click Apply, and every value can be changed later.', 'ab-security-shield' ); ?></p>
		<?php $this->form_open( 'preset' ); ?>
		<fieldset>
			<legend class="screen-reader-text"><?php echo esc_html__( 'Site type preset', 'ab-security-shield' ); ?></legend>
			<?php foreach ( SetupWizard::presets() as $key => $preset ) : ?>
				<?php $this->radio_option( 'preset', $key, $preset['label'], $preset['description'], $key === $recommended, $key === $recommended ); ?>
				<?php $diff = SetupWizard::diff_bundle( SetupWizard::preset_bundle( $key ) ); ?>
				<details class="abss-wizard-diff">
					<summary>
						<?php
						echo esc_html(
							sprintf(
								/* translators: 1: preset label, 2: number of settings that would change. */
								__( 'Exactly what "%1$s" changes (%2$d setting(s) differ from now)', 'ab-security-shield' ),
								$preset['label'],
								count( $diff )
							)
						);
						?>
					</summary>
					<?php if ( empty( $diff ) ) : ?>
						<p><?php echo esc_html__( 'Nothing — your current settings already match this preset.', 'ab-security-shield' ); ?></p>
					<?php else : ?>
						<table class="widefat striped">
							<thead><tr>
								<th scope="col"><?php echo esc_html__( 'Setting', 'ab-security-shield' ); ?></th>
								<th scope="col"><?php echo esc_html__( 'Now', 'ab-security-shield' ); ?></th>
								<th scope="col"><?php echo esc_html__( 'After preset', 'ab-security-shield' ); ?></th>
							</tr></thead>
							<tbody>
							<?php foreach ( $diff as $change ) : ?>
								<tr>
									<td><?php echo esc_html( $change['label'] ); ?></td>
									<td><?php echo esc_html( $change['from'] ); ?></td>
									<td><?php echo esc_html( $change['to'] ); ?></td>
								</tr>
							<?php endforeach; ?>
							</tbody>
						</table>
					<?php endif; ?>
				</details>
			<?php endforeach; ?>
		</fieldset>
		<?php $this->where_to_click( __( 'Security Shield > Settings (every preset value lives there)', 'ab-security-shield' ), $this->settings_url( 'login' ) ); ?>
		<?php $this->form_buttons( 'preset' ); ?>
		<?php
	}

	/**
	 * Step 2: login protection + 2FA/passkeys.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return void
	 */
	private function render_login_step( array $settings ) {
		?>
		<p><?php echo esc_html__( 'Login protection locks out repeated failed logins (per username and per IP). Two-factor adds a second check after the password: an authenticator-app code and/or a passkey. Enabling two-factor here only switches the feature on — each person enrols on their own profile screen, so nobody is locked out by this step.', 'ab-security-shield' ); ?></p>
		<?php $this->form_open( 'login' ); ?>
		<fieldset>
			<legend class="screen-reader-text"><?php echo esc_html__( 'Login protection and two-factor', 'ab-security-shield' ); ?></legend>
			<?php $this->checkbox_option( 'login_protection_enabled', __( 'Login protection', 'ab-security-shield' ), __( 'Lock out after repeated failed logins, with progressive delay and a CAPTCHA after failures.', 'ab-security-shield' ), ! empty( $settings['login_protection_enabled'] ), true ); ?>
			<?php $this->checkbox_option( 'two_factor_enabled', __( 'Authenticator-app two-factor (TOTP)', 'ab-security-shield' ), __( 'Users enrol from Users > Profile with an authenticator app and receive recovery codes.', 'ab-security-shield' ), ! empty( $settings['two_factor_enabled'] ), true ); ?>
			<?php $this->checkbox_option( 'passkeys_enabled', __( 'Passkeys', 'ab-security-shield' ), __( 'WebAuthn passkey as a second factor after the password. Needs HTTPS (or localhost). Users register passkeys on their profile.', 'ab-security-shield' ), ! empty( $settings['passkeys_enabled'] ) ); ?>
			<?php $this->checkbox_option( 'two_factor_require_admins', __( 'Require two-factor for administrators', 'ab-security-shield' ), __( 'Administrators without a second factor are asked to enrol. Only turn this on after you have enrolled yourself.', 'ab-security-shield' ), ! empty( $settings['two_factor_require_admins'] ) ); ?>
		</fieldset>
		<p>
			<a class="button" href="<?php echo esc_url( admin_url( 'profile.php' ) ); ?>"><?php echo esc_html__( 'Open my profile to enrol', 'ab-security-shield' ); ?></a>
		</p>
		<?php $this->where_to_click( __( 'Security Shield > Settings > Two-factor authentication; enrolment under Users > Profile', 'ab-security-shield' ), $this->settings_url( 'two_factor' ) ); ?>
		<?php $this->form_buttons( 'login' ); ?>
		<?php
	}

	/**
	 * Step 3: WAF mode.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return void
	 */
	private function render_waf_step( array $settings ) {
		$mode = isset( $settings['waf_mode'] ) ? (string) $settings['waf_mode'] : 'monitor';
		?>
		<p><?php echo esc_html__( 'The firewall inspects requests for attack patterns (SQL injection, XSS, code execution, file inclusion). Start in monitor mode: matches are counted and logged, nothing is blocked, so you can spot false positives safely. Switch to block mode later from the dashboard suggestion once the activity log looks clean. Learning mode records would-block contexts and suggests one-click exclusions.', 'ab-security-shield' ); ?></p>
		<?php $this->form_open( 'waf' ); ?>
		<fieldset>
			<legend class="screen-reader-text"><?php echo esc_html__( 'Firewall mode', 'ab-security-shield' ); ?></legend>
			<?php $this->checkbox_option( 'waf_enabled', __( 'Web application firewall on', 'ab-security-shield' ), __( 'Inspect requests on this site. Nothing leaves the site.', 'ab-security-shield' ), ! empty( $settings['waf_enabled'] ), true ); ?>
			<?php $this->radio_option( 'waf_mode', 'monitor', __( 'Monitor first', 'ab-security-shield' ), __( 'Log and count matches, block nothing. Review for a few days, then switch to block.', 'ab-security-shield' ), 'monitor' === $mode, true ); ?>
			<?php $this->radio_option( 'waf_mode', 'learning', __( 'Learning mode', 'ab-security-shield' ), __( 'Like monitor, plus one-click false-positive exclusion suggestions from would-block requests.', 'ab-security-shield' ), 'learning' === $mode ); ?>
			<?php $this->radio_option( 'waf_mode', 'block', __( 'Block now', 'ab-security-shield' ), __( 'Reject matching requests immediately. Only choose this if you have already reviewed monitor results on this site.', 'ab-security-shield' ), 'block' === $mode ); ?>
		</fieldset>
		<?php $this->where_to_click( __( 'Security Shield > Settings > Web application firewall (WAF)', 'ab-security-shield' ), $this->settings_url( 'waf' ) ); ?>
		<?php $this->form_buttons( 'waf' ); ?>
		<?php
	}

	/**
	 * Step 4: bot protection / CAPTCHA.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return void
	 */
	private function render_bot_step( array $settings ) {
		$provider = isset( $settings['bot_captcha_provider'] ) ? (string) $settings['bot_captcha_provider'] : 'builtin';
		$mode     = isset( $settings['bot_mode'] ) ? (string) $settings['bot_mode'] : 'monitor';
		?>
		<p><?php echo esc_html__( 'Bot protection scores form submissions (honeypot, timing, proof-of-JavaScript, scanner user agents) and asks for a CAPTCHA only when the risk is high. The built-in arithmetic question needs no account and sends nothing anywhere. Turnstile, hCaptcha and reCAPTCHA need your own site/secret keys and contact that provider only on covered forms. Monitor mode first, like the firewall.', 'ab-security-shield' ); ?></p>
		<?php $this->form_open( 'bot' ); ?>
		<fieldset>
			<legend class="screen-reader-text"><?php echo esc_html__( 'Bot protection', 'ab-security-shield' ); ?></legend>
			<?php $this->checkbox_option( 'bot_protection_enabled', __( 'Bot protection on', 'ab-security-shield' ), __( 'Covers login, registration, lost-password, comments and classic WooCommerce checkout/my-account forms.', 'ab-security-shield' ), ! empty( $settings['bot_protection_enabled'] ), true ); ?>
			<?php $this->radio_option( 'bot_mode', 'monitor', __( 'Monitor first', 'ab-security-shield' ), __( 'Log and count bot signals, block nothing — checkout cannot reject a real customer yet.', 'ab-security-shield' ), 'monitor' === $mode, true ); ?>
			<?php $this->radio_option( 'bot_mode', 'block', __( 'Block now', 'ab-security-shield' ), __( 'Block high-risk submissions immediately. Only after reviewing monitor counters.', 'ab-security-shield' ), 'block' === $mode ); ?>
		</fieldset>
		<fieldset>
			<legend><?php echo esc_html__( 'CAPTCHA provider', 'ab-security-shield' ); ?></legend>
			<?php $this->radio_option( 'bot_captcha_provider', 'builtin', __( 'Built-in arithmetic question', 'ab-security-shield' ), __( 'No account, no external service, accessible text question.', 'ab-security-shield' ), 'builtin' === $provider, true ); ?>
			<?php $this->radio_option( 'bot_captcha_provider', 'turnstile', __( 'Cloudflare Turnstile', 'ab-security-shield' ), __( 'Needs your Turnstile site key and secret key below.', 'ab-security-shield' ), 'turnstile' === $provider ); ?>
			<?php $this->radio_option( 'bot_captcha_provider', 'hcaptcha', __( 'hCaptcha', 'ab-security-shield' ), __( 'Needs your hCaptcha site key and secret key below.', 'ab-security-shield' ), 'hcaptcha' === $provider ); ?>
			<?php $this->radio_option( 'bot_captcha_provider', 'recaptcha_v2', __( 'Google reCAPTCHA v2 (checkbox)', 'ab-security-shield' ), __( 'Needs your reCAPTCHA site key and secret key below.', 'ab-security-shield' ), 'recaptcha_v2' === $provider ); ?>
			<?php $this->radio_option( 'bot_captcha_provider', 'recaptcha_v3', __( 'Google reCAPTCHA v3 (score)', 'ab-security-shield' ), __( 'Invisible score-based check. Needs your reCAPTCHA site key and secret key below.', 'ab-security-shield' ), 'recaptcha_v3' === $provider ); ?>
			<p>
				<label for="abss-wizard-captcha-site-key"><?php echo esc_html__( 'Site key (external providers only; leave blank to keep the saved key)', 'ab-security-shield' ); ?></label><br />
				<input type="text" id="abss-wizard-captcha-site-key" name="wizard[bot_captcha_site_key]" class="regular-text" autocomplete="off" value="" />
			</p>
			<p>
				<label for="abss-wizard-captcha-secret-key"><?php echo esc_html__( 'Secret key (never shown again; leave blank to keep the saved key)', 'ab-security-shield' ); ?></label><br />
				<input type="password" id="abss-wizard-captcha-secret-key" name="wizard[bot_captcha_secret_key]" class="regular-text" autocomplete="new-password" value="" />
			</p>
		</fieldset>
		<?php $this->where_to_click( __( 'Security Shield > Settings > Bot protection / CAPTCHA (includes a test-keys button)', 'ab-security-shield' ), $this->settings_url( 'bot' ) ); ?>
		<?php $this->form_buttons( 'bot' ); ?>
		<?php
	}

	/**
	 * Step 5: malware scan schedule + first scan.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return void
	 */
	private function render_malware_step( array $settings ) {
		$schedule = isset( $settings['malware_scan_schedule'] ) ? (string) $settings['malware_scan_schedule'] : 'weekly';
		?>
		<p><?php echo esc_html__( 'The malware scan compares plugin files with official WordPress.org checksums and signature-scans PHP/JavaScript locally. It is report-only: nothing is deleted or quarantined automatically. Themes and premium plugins cannot be checksum-verified and are reported as could-not-verify, never as clean.', 'ab-security-shield' ); ?></p>
		<?php $this->form_open( 'malware' ); ?>
		<fieldset>
			<legend class="screen-reader-text"><?php echo esc_html__( 'Malware scan schedule', 'ab-security-shield' ); ?></legend>
			<?php $this->radio_option( 'malware_scan_schedule', 'weekly', __( 'Weekly scan', 'ab-security-shield' ), __( 'Good default for most sites; runs in the background.', 'ab-security-shield' ), 'weekly' === $schedule, true ); ?>
			<?php $this->radio_option( 'malware_scan_schedule', 'daily', __( 'Daily scan', 'ab-security-shield' ), __( 'For stores and client sites that change often.', 'ab-security-shield' ), 'daily' === $schedule ); ?>
			<?php $this->radio_option( 'malware_scan_schedule', 'off', __( 'No scheduled scan', 'ab-security-shield' ), __( 'Manual scans only, from the Malware Scan page.', 'ab-security-shield' ), 'off' === $schedule ); ?>
			<?php $this->checkbox_option( 'run_scan_now', __( 'Run the first scan now', 'ab-security-shield' ), __( 'Queues one background scan. Results appear under Security Shield > Malware Scan; critical/high findings also email you.', 'ab-security-shield' ), true, true ); ?>
		</fieldset>
		<?php $this->where_to_click( __( 'Security Shield > Malware Scan (results) and Settings > Scans (schedule)', 'ab-security-shield' ), add_query_arg( array( 'page' => MalwareScanPage::SLUG ), admin_url( 'admin.php' ) ) ); ?>
		<?php $this->form_buttons( 'malware' ); ?>
		<?php
	}

	/**
	 * Step 6: backup schedule + retention.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return void
	 */
	private function render_backup_step( array $settings ) {
		$schedule  = isset( $settings['backup_schedule'] ) ? (string) $settings['backup_schedule'] : 'off';
		$type      = isset( $settings['backup_default_type'] ) ? (string) $settings['backup_default_type'] : 'full';
		$retention = isset( $settings['backup_retention'] ) ? (int) $settings['backup_retention'] : 5;
		// Recommend weekly when nothing is scheduled yet.
		$selected = 'off' === $schedule ? 'weekly' : $schedule;
		?>
		<p><?php echo esc_html__( 'Backups store the database and wp-content in protected storage on this server, with hash-verified restore. They contain password hashes and secret keys: download copies off-site and keep them private. This does not replace host-level backups, and very large sites can exceed PHP time/memory/disk limits.', 'ab-security-shield' ); ?></p>
		<?php $this->form_open( 'backup' ); ?>
		<fieldset>
			<legend class="screen-reader-text"><?php echo esc_html__( 'Backup schedule', 'ab-security-shield' ); ?></legend>
			<?php $this->radio_option( 'backup_schedule', 'weekly', __( 'Weekly backup', 'ab-security-shield' ), __( 'Good default for blogs and brochure sites.', 'ab-security-shield' ), 'weekly' === $selected, true ); ?>
			<?php $this->radio_option( 'backup_schedule', 'daily', __( 'Daily backup', 'ab-security-shield' ), __( 'Recommended for stores and sites that change daily.', 'ab-security-shield' ), 'daily' === $selected ); ?>
			<?php $this->radio_option( 'backup_schedule', 'off', __( 'No scheduled backup', 'ab-security-shield' ), __( 'Manual backups only, from the Backup page.', 'ab-security-shield' ), 'off' === $selected ); ?>
			<p>
				<label for="abss-wizard-backup-type"><?php echo esc_html__( 'Backup type', 'ab-security-shield' ); ?></label><br />
				<select id="abss-wizard-backup-type" name="wizard[backup_default_type]">
					<option value="full" <?php selected( 'full', $type ); ?>><?php echo esc_html__( 'Full (database + files)', 'ab-security-shield' ); ?></option>
					<option value="database" <?php selected( 'database', $type ); ?>><?php echo esc_html__( 'Database only', 'ab-security-shield' ); ?></option>
					<option value="files" <?php selected( 'files', $type ); ?>><?php echo esc_html__( 'Files only', 'ab-security-shield' ); ?></option>
				</select>
			</p>
			<p>
				<label for="abss-wizard-backup-retention"><?php echo esc_html__( 'Backups to keep (oldest are deleted beyond this)', 'ab-security-shield' ); ?></label><br />
				<input type="number" id="abss-wizard-backup-retention" name="wizard[backup_retention]" min="1" max="50" value="<?php echo esc_attr( (string) $retention ); ?>" />
			</p>
		</fieldset>
		<?php $this->where_to_click( __( 'Security Shield > Backup (create/download/restore) and Settings > Backup (schedule)', 'ab-security-shield' ), add_query_arg( array( 'page' => BackupPage::SLUG ), admin_url( 'admin.php' ) ) ); ?>
		<?php $this->form_buttons( 'backup' ); ?>
		<?php
	}

	/**
	 * Step 7: email alerts.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return void
	 */
	private function render_email_step( array $settings ) {
		$email = isset( $settings['alerts_email'] ) ? (string) $settings['alerts_email'] : '';
		?>
		<p><?php echo esc_html__( 'Alerts cover serious events only (lockouts, malware findings, integrity issues, suspicious activity) and are throttled so an attack cannot flood your inbox. The weekly report summarises the last 7 days from data already on this site. Confirm the recipient and send a test so you know mail actually arrives.', 'ab-security-shield' ); ?></p>
		<?php $this->form_open( 'email' ); ?>
		<fieldset>
			<legend class="screen-reader-text"><?php echo esc_html__( 'Email alerts', 'ab-security-shield' ); ?></legend>
			<p>
				<label for="abss-wizard-alerts-email"><?php echo esc_html__( 'Alert recipient email (blank uses the site admin email)', 'ab-security-shield' ); ?></label><br />
				<input type="email" id="abss-wizard-alerts-email" name="wizard[alerts_email]" class="regular-text" value="<?php echo esc_attr( $email ); ?>" placeholder="<?php echo esc_attr( (string) get_option( 'admin_email', '' ) ); ?>" />
			</p>
			<?php $this->checkbox_option( 'alerts_enabled', __( 'Email alerts on', 'ab-security-shield' ), __( 'Throttled, serious events only.', 'ab-security-shield' ), ! empty( $settings['alerts_enabled'] ), true ); ?>
			<?php $this->checkbox_option( 'weekly_report_enabled', __( 'Weekly security report', 'ab-security-shield' ), __( 'Plain-text summary every week to the same recipient.', 'ab-security-shield' ), ! empty( $settings['weekly_report_enabled'] ), true ); ?>
			<?php $this->checkbox_option( 'send_test_email', __( 'Send a test email now', 'ab-security-shield' ), __( 'Sent to the recipient above when you click Apply. Check inbox and spam.', 'ab-security-shield' ), true, true ); ?>
		</fieldset>
		<?php $this->where_to_click( __( 'Security Shield > Settings > Email alerts; test buttons also live on the dashboard', 'ab-security-shield' ), $this->settings_url( 'alerts' ) ); ?>
		<?php $this->form_buttons( 'email' ); ?>
		<?php
	}

	/**
	 * Step 8: central management role.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return void
	 */
	private function render_central_step( array $settings ) {
		$role = isset( $settings['central_role'] ) ? (string) $settings['central_role'] : 'standalone';
		?>
		<p><?php echo esc_html__( 'Central management lets one hub site watch many client sites: health counts, settings profiles, scan triggers and alerts. Only counts and version numbers leave a client site, never secrets. Most sites should stay standalone — skip this step unless you manage client sites. Warning: whoever controls the hub can push settings to every paired site, so the hub must be your most protected site.', 'ab-security-shield' ); ?></p>
		<?php $this->form_open( 'central' ); ?>
		<fieldset>
			<legend class="screen-reader-text"><?php echo esc_html__( 'Central management role', 'ab-security-shield' ); ?></legend>
			<?php $this->radio_option( 'central_role', 'standalone', __( 'Standalone (this site only)', 'ab-security-shield' ), __( 'No agent endpoints, no hub. The right choice for a single site.', 'ab-security-shield' ), 'standalone' === $role, true ); ?>
			<?php $this->radio_option( 'central_role', 'agent', __( 'Agent (client site)', 'ab-security-shield' ), __( 'This site can be paired to one hub with a one-time code from the Central page.', 'ab-security-shield' ), 'agent' === $role ); ?>
			<?php $this->radio_option( 'central_role', 'hub', __( 'Hub (manage client sites)', 'ab-security-shield' ), __( 'This site keeps the registry of paired client sites. Pair sites from the Central page.', 'ab-security-shield' ), 'hub' === $role ); ?>
		</fieldset>
		<?php $this->where_to_click( __( 'Security Shield > Central (pairing codes, site registry, profiles)', 'ab-security-shield' ), add_query_arg( array( 'page' => CentralPage::SLUG ), admin_url( 'admin.php' ) ) ); ?>
		<?php $this->form_buttons( 'central' ); ?>
		<?php
	}

	/**
	 * Step 9: summary + checklist.
	 *
	 * @param array<string,mixed> $state Wizard state.
	 * @return void
	 */
	private function render_finish_step( array $state ) {
		$steps = SetupWizard::steps();
		?>
		<p><?php echo esc_html__( 'Review what this wizard applied and what was skipped. Everything below stays editable under Security Shield > Settings, and the dashboard keeps a suggested-next-steps checklist until each item is done or dismissed.', 'ab-security-shield' ); ?></p>
		<table class="widefat striped abss-wizard-summary">
			<thead><tr>
				<th scope="col"><?php echo esc_html__( 'Step', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Result', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Changes', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Actions', 'ab-security-shield' ); ?></th>
			</tr></thead>
			<tbody>
			<?php foreach ( $steps as $key => $title ) : ?>
				<?php if ( 'finish' === $key ) : ?>
					<?php continue; ?>
				<?php endif; ?>
				<tr>
					<td><a href="<?php echo esc_url( self::url( $key ) ); ?>"><?php echo esc_html( $title ); ?></a></td>
					<td>
						<?php
						$status = $state['steps'][ $key ]['status'];
						echo esc_html(
							'applied' === $status
								? __( 'Applied', 'ab-security-shield' )
								: ( 'skipped' === $status
									? __( 'Skipped', 'ab-security-shield' )
									: ( 'undone' === $status ? __( 'Undone', 'ab-security-shield' ) : __( 'Not done yet', 'ab-security-shield' ) ) )
						);
						?>
					</td>
					<td>
						<?php if ( empty( $state['steps'][ $key ]['changes'] ) ) : ?>
							<?php echo esc_html__( 'No settings changed.', 'ab-security-shield' ); ?>
						<?php else : ?>
							<ul class="abss-wizard-changes">
							<?php foreach ( $state['steps'][ $key ]['changes'] as $change ) : ?>
								<li>
									<?php
									if ( 'note' === $change['key'] ) {
										echo esc_html( $change['to'] );
									} else {
										echo esc_html(
											sprintf(
												/* translators: 1: setting label, 2: old value, 3: new value. */
												__( '%1$s: %2$s → %3$s', 'ab-security-shield' ),
												$change['label'],
												$change['from'],
												$change['to']
											)
										);
									}
									?>
								</li>
							<?php endforeach; ?>
							</ul>
						<?php endif; ?>
					</td>
					<td>
						<?php $this->render_undo_form( $key, $state ); ?>
						<a class="button button-small" href="<?php echo esc_url( self::url( $key ) ); ?>">
							<?php
							echo esc_html(
								'applied' === $state['steps'][ $key ]['status']
									? __( 'Change', 'ab-security-shield' )
									: __( 'Revisit', 'ab-security-shield' )
							);
							?>
						</a>
					</td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>

		<h3><?php echo esc_html__( 'Suggested next steps', 'ab-security-shield' ); ?></h3>
		<?php self::render_checklist( get_current_user_id() ); ?>

		<?php $this->form_open( 'finish' ); ?>
		<?php $this->form_buttons( 'finish', __( 'Finish setup', 'ab-security-shield' ) ); ?>

		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="abss_setup_wizard" />
			<input type="hidden" name="wizard_action" value="restart" />
			<?php wp_nonce_field( 'abss_setup_wizard' ); ?>
			<?php submit_button( __( 'Run the wizard again', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
		</form>
		<?php
	}

	/**
	 * Render the suggested-next-steps checklist (shared by
	 * the wizard finish step and the dashboard card).
	 *
	 * @param int $user_id Current user ID.
	 * @return void
	 */
	public static function render_checklist( $user_id ) {
		$items = SetupWizard::suggested_steps( $user_id );
		?>
		<ul class="abss-checklist">
			<?php foreach ( $items as $item ) : ?>
				<?php if ( $item['dismissed'] && ! $item['done'] ) : ?>
					<?php continue; ?>
				<?php endif; ?>
				<li class="<?php echo esc_attr( $item['done'] ? 'abss-checklist-done' : 'abss-checklist-todo' ); ?>">
					<span aria-hidden="true"><?php echo $item['done'] ? '&#10003;' : '&#9675;'; ?></span>
					<strong><?php echo esc_html( $item['label'] ); ?></strong>
					<span class="abss-pill <?php echo esc_attr( $item['done'] ? 'abss-pill-on' : 'abss-pill-phase' ); ?>">
						<?php echo esc_html( $item['done'] ? __( 'Done', 'ab-security-shield' ) : __( 'To do', 'ab-security-shield' ) ); ?>
					</span>
					<br /><span class="description"><?php echo esc_html( $item['description'] ); ?></span>
					<?php if ( ! $item['done'] ) : ?>
						<br /><a href="<?php echo esc_url( $item['url'] ); ?>"><?php echo esc_html__( 'Go there', 'ab-security-shield' ); ?></a>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;">
							<input type="hidden" name="action" value="abss_setup_wizard_dismiss" />
							<input type="hidden" name="dismiss" value="checklist" />
							<input type="hidden" name="item" value="<?php echo esc_attr( $item['id'] ); ?>" />
							<?php wp_nonce_field( 'abss_setup_wizard_dismiss' ); ?>
							<button type="submit" class="button-link"><?php echo esc_html__( 'Dismiss', 'ab-security-shield' ); ?></button>
						</form>
					<?php endif; ?>
				</li>
			<?php endforeach; ?>
		</ul>
		<?php
	}
}
