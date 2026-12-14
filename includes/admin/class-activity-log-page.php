<?php
/**
 * Activity log admin page: filterable, paginated event table.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\ActivityLog;

defined( 'ABSPATH' ) || exit;

/**
 * Renders the activity log screen.
 */
class ActivityLogPage {

	/**
	 * Page slug.
	 */
	const SLUG = 'ab-security-shield-activity-log';

	/**
	 * Rows per page.
	 */
	const PER_PAGE = 20;

	/**
	 * Render the activity log.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		$log         = new ActivityLog();
		$event_types = ActivityLog::event_types();

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only filter/pagination parameters on an admin screen; values are validated against an allowlist / cast to int and never change state.
		$filter = isset( $_GET['abss_event'] ) ? sanitize_key( wp_unslash( $_GET['abss_event'] ) ) : '';
		$page   = isset( $_GET['paged'] ) ? max( 1, (int) $_GET['paged'] ) : 1;
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		if ( '' !== $filter && ! isset( $event_types[ $filter ] ) ) {
			$filter = '';
		}

		$total       = $log->count_events( $filter );
		$total_pages = max( 1, (int) ceil( $total / self::PER_PAGE ) );
		$page        = min( $page, $total_pages );
		$events      = $log->get_events( $page, self::PER_PAGE, $filter );

		?>
		<div class="wrap abss-wrap">
			<h1><?php echo esc_html__( 'Activity Log', 'ab-security-shield' ); ?></h1>

			<p><?php echo esc_html__( 'Security events recorded by this plugin. Passwords, tokens and API keys are never logged. Entries are deleted automatically after the retention period in settings.', 'ab-security-shield' ); ?></p>

			<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
				<input type="hidden" name="page" value="<?php echo esc_attr( self::SLUG ); ?>" />
				<label for="abss-event-filter"><?php echo esc_html__( 'Event type', 'ab-security-shield' ); ?></label>
				<select id="abss-event-filter" name="abss_event">
					<option value=""><?php echo esc_html__( 'All events', 'ab-security-shield' ); ?></option>
					<?php foreach ( $event_types as $type => $label ) : ?>
						<option value="<?php echo esc_attr( $type ); ?>" <?php selected( $filter, $type ); ?>>
							<?php echo esc_html( $label ); ?>
						</option>
					<?php endforeach; ?>
				</select>
				<?php submit_button( __( 'Filter', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>

			<?php if ( empty( $events ) ) : ?>
				<p><strong><?php echo esc_html__( 'No events recorded yet.', 'ab-security-shield' ); ?></strong></p>
			<?php else : ?>
				<table class="widefat striped">
					<thead>
						<tr>
							<th scope="col"><?php echo esc_html__( 'Time', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Event', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'User', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'IP address', 'ab-security-shield' ); ?></th>
							<th scope="col"><?php echo esc_html__( 'Description', 'ab-security-shield' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $events as $event ) : ?>
							<tr>
								<td><?php echo esc_html( $this->format_time( $event->created_at ) ); ?></td>
								<td><?php echo esc_html( isset( $event_types[ $event->event_type ] ) ? $event_types[ $event->event_type ] : $event->event_type ); ?></td>
								<td>
									<?php
									echo esc_html(
										'' !== $event->user_login
											? $event->user_login . ( (int) $event->user_id > 0 ? ' (#' . (int) $event->user_id . ')' : '' )
											: '—'
									);
									?>
								</td>
								<td>
									<?php if ( '' !== $event->ip_address ) : ?>
										<code><?php echo esc_html( $event->ip_address ); ?></code>
									<?php else : ?>
										—
									<?php endif; ?>
								</td>
								<td><?php echo esc_html( $event->description ); ?></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>

				<p class="abss-pagination">
					<?php
					/* translators: 1: current page, 2: total pages, 3: total events. */
					echo esc_html( sprintf( __( 'Page %1$d of %2$d (%3$d events)', 'ab-security-shield' ), $page, $total_pages, $total ) );
					?>
					<?php if ( $page > 1 ) : ?>
						<a href="<?php echo esc_url( $this->page_url( $page - 1, $filter ) ); ?>"><?php echo esc_html__( 'Previous', 'ab-security-shield' ); ?></a>
					<?php endif; ?>
					<?php if ( $page < $total_pages ) : ?>
						<a href="<?php echo esc_url( $this->page_url( $page + 1, $filter ) ); ?>"><?php echo esc_html__( 'Next', 'ab-security-shield' ); ?></a>
					<?php endif; ?>
				</p>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * URL for a log page with the current filter.
	 *
	 * @param int    $page   Page number.
	 * @param string $filter Event type filter.
	 * @return string
	 */
	private function page_url( $page, $filter ) {
		$args = array(
			'page'  => self::SLUG,
			'paged' => $page,
		);

		if ( '' !== $filter ) {
			$args['abss_event'] = $filter;
		}

		return add_query_arg( $args, admin_url( 'admin.php' ) );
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
