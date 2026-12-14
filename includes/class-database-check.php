<?php
/**
 * Database check and manual cleanup.
 *
 * Safety rules for this module:
 * - Checks are read-only, bounded and prepared.
 * - Cleanup is manual only, one category per request, batched
 *   with a hard limit, and only ever removes well-defined junk:
 *   expired transients, revisions, old auto-drafts, spam/trashed
 *   comments, orphaned meta rows and oEmbed cache meta.
 * - Never offered: changing the table prefix, deleting users,
 *   deleting options other than expired transients, truncating
 *   tables, OPTIMIZE/REPAIR (table locks on shared hosting), or
 *   any scheduled/automatic cleanup.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Read-only database checks plus conservative manual cleanup.
 */
class DatabaseCheck {

	/**
	 * Option storing the last check summary for the dashboard.
	 */
	const SUMMARY_OPTION = 'abss_database_check';

	/**
	 * Hard limit of rows deleted per cleanup click (SQL batches).
	 */
	const BATCH_LIMIT = 1000;

	/**
	 * Smaller batch for deletions that go through core APIs,
	 * because each one fires hooks and clears caches.
	 */
	const CORE_API_BATCH_LIMIT = 100;

	/**
	 * Autoloaded-options warning threshold in bytes (800 KB).
	 */
	const AUTOLOAD_WARNING_BYTES = 819200;

	/**
	 * Junk count above which a check becomes a warning.
	 */
	const LARGE_COUNT = 1000;

	/**
	 * Post types whose old auto-drafts may be cleaned up.
	 * Custom post types are excluded: some plugins park drafts
	 * in auto-draft status as working data.
	 *
	 * @var string[]
	 */
	const AUTO_DRAFT_POST_TYPES = array( 'post', 'page', 'product' );

	/**
	 * Postmeta key prefixes that are never treated as orphaned.
	 * These belong to WooCommerce orders: under HPOS order IDs
	 * are not posts, so legacy order meta in postmeta looks
	 * orphaned while still being live order data.
	 *
	 * @var string[]
	 */
	const PROTECTED_POSTMETA_PREFIXES = array(
		'_order_',
		'_billing_',
		'_shipping_',
		'_payment_',
		'_transaction_',
		'_customer_',
		'_cart_',
		'_recorded_',
		'_coupons',
		'_reduced_stock',
	);

	/**
	 * Clock override for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock Optional time() replacement for tests.
	 */
	public function __construct( $clock = null ) {
		$this->clock = $clock;
	}

	/**
	 * Current Unix time.
	 *
	 * @return int
	 */
	private function now() {
		return null !== $this->clock ? (int) call_user_func( $this->clock ) : time();
	}

	/**
	 * Cleanup categories that may be deleted, with admin labels.
	 *
	 * Anything not listed here can never be deleted by this module.
	 *
	 * @return array<string,string>
	 */
	public static function cleanup_categories() {
		return array(
			'expired_transients'   => __( 'Expired transients', 'ab-security-shield' ),
			'revisions'            => __( 'Post revisions', 'ab-security-shield' ),
			'auto_drafts'          => __( 'Old auto-drafts', 'ab-security-shield' ),
			'spam_comments'        => __( 'Spam comments', 'ab-security-shield' ),
			'trashed_comments'     => __( 'Trashed comments', 'ab-security-shield' ),
			'orphaned_postmeta'    => __( 'Orphaned post meta', 'ab-security-shield' ),
			'orphaned_commentmeta' => __( 'Orphaned comment meta', 'ab-security-shield' ),
			'orphaned_usermeta'    => __( 'Orphaned user meta', 'ab-security-shield' ),
			'oembed_cache'         => __( 'oEmbed cache', 'ab-security-shield' ),
		);
	}

	/**
	 * Run all read-only checks and store a summary for the dashboard.
	 *
	 * Each check: label, status (ok|info|warning), count (int|null),
	 * display (human value), explanation, cleanup (category or '').
	 *
	 * @return array<string,array<string,mixed>>
	 */
	public function run_checks() {
		global $wpdb;

		$checks = array();

		// Table prefix. Report only: renaming a live prefix is
		// dangerous and is never offered by this plugin.
		$is_default_prefix = ( 'wp_' === $wpdb->prefix );
		$checks['prefix']  = array(
			'label'       => __( 'Table prefix', 'ab-security-shield' ),
			'status'      => $is_default_prefix ? 'warning' : 'ok',
			'count'       => null,
			'display'     => $wpdb->prefix,
			'explanation' => $is_default_prefix
				? __( 'Your tables use the default wp_ prefix, which automated attacks guess first. A custom prefix is only a minor obstacle to attackers, not real protection, and changing it on a live site is risky — this plugin will not do it. If you want it changed, do it during a planned migration with a full backup.', 'ab-security-shield' )
				: __( 'Your tables use a custom prefix instead of the default wp_.', 'ab-security-shield' ),
			'cleanup'     => '',
		);

		$autoload           = $this->autoload_stats();
		$checks['autoload'] = array(
			'label'       => __( 'Autoloaded options', 'ab-security-shield' ),
			'status'      => $autoload['total_bytes'] > self::AUTOLOAD_WARNING_BYTES ? 'warning' : 'ok',
			'count'       => $autoload['total_bytes'],
			'display'     => self::format_bytes( $autoload['total_bytes'] ),
			'explanation' => sprintf(
				/* translators: 1: warning threshold, 2: largest autoloaded options list. */
				__( 'Autoloaded options load on every page view. Above %1$s they can slow the site down; the usual cause is a plugin storing large data there. Largest: %2$s. This plugin never deletes options — remove or fix the plugin that owns a bloated option instead.', 'ab-security-shield' ),
				self::format_bytes( self::AUTOLOAD_WARNING_BYTES ),
				$autoload['largest_text']
			),
			'cleanup'     => '',
		);

		$checks['expired_transients'] = $this->count_check(
			__( 'Expired transients', 'ab-security-shield' ),
			$this->count_expired_transients(),
			__( 'Temporary cached values whose expiry time has passed, including site transients. WordPress normally clears these itself; leftovers are safe to delete.', 'ab-security-shield' ),
			'expired_transients'
		);

		$checks['revisions'] = $this->count_check(
			__( 'Post revisions', 'ab-security-shield' ),
			$this->count_posts( 'post_type', 'revision' ),
			__( 'Saved earlier versions of posts and pages. Deleting them removes the ability to restore those versions.', 'ab-security-shield' ),
			'revisions'
		);

		$checks['auto_drafts'] = $this->count_check(
			__( 'Old auto-drafts', 'ab-security-shield' ),
			$this->count_old_auto_drafts(),
			__( 'Abandoned auto-drafts older than 7 days, for posts, pages and products only. Recent auto-drafts and custom post types are never touched.', 'ab-security-shield' ),
			'auto_drafts'
		);

		$checks['trashed_posts'] = $this->count_check(
			__( 'Trashed posts', 'ab-security-shield' ),
			$this->count_posts( 'post_status', 'trash' ),
			__( 'Posts and pages in the trash. Empty the trash from the Posts screen when you are sure; this plugin does not delete trashed content for you.', 'ab-security-shield' ),
			''
		);

		$checks['spam_comments'] = $this->count_check(
			__( 'Spam comments', 'ab-security-shield' ),
			$this->count_comments( 'spam' ),
			__( 'Comments marked as spam. Check for false positives in Comments > Spam before deleting.', 'ab-security-shield' ),
			'spam_comments'
		);

		$checks['trashed_comments'] = $this->count_check(
			__( 'Trashed comments', 'ab-security-shield' ),
			$this->count_comments( 'trash' ),
			__( 'Comments in the trash, already removed from the site.', 'ab-security-shield' ),
			'trashed_comments'
		);

		$checks['orphaned_postmeta'] = $this->count_check(
			__( 'Orphaned post meta', 'ab-security-shield' ),
			$this->count_orphans( 'postmeta', 'post_id', 'posts', 'ID' ),
			__( 'Meta rows whose post no longer exists. Usually left behind by deleted content or removed plugins. WooCommerce order meta (order/billing/shipping/payment keys) is always excluded: under HPOS those rows belong to orders, not posts.', 'ab-security-shield' ),
			'orphaned_postmeta',
			true
		);

		$checks['orphaned_commentmeta'] = $this->count_check(
			__( 'Orphaned comment meta', 'ab-security-shield' ),
			$this->count_orphans( 'commentmeta', 'comment_id', 'comments', 'comment_ID' ),
			__( 'Meta rows whose comment no longer exists.', 'ab-security-shield' ),
			'orphaned_commentmeta',
			true
		);

		$checks['orphaned_usermeta'] = $this->count_check(
			__( 'Orphaned user meta', 'ab-security-shield' ),
			$this->count_orphans( 'usermeta', 'user_id', 'users', 'ID' ),
			__( 'Meta rows whose user no longer exists. Users themselves are never deleted by this plugin.', 'ab-security-shield' ),
			'orphaned_usermeta',
			true
		);

		$checks['orphaned_term_relationships'] = $this->count_check(
			__( 'Orphaned term relationships', 'ab-security-shield' ),
			$this->count_orphans( 'term_relationships', 'object_id', 'posts', 'ID' ),
			__( 'Category/tag links pointing at posts that no longer exist. Report only: some plugins legitimately link terms to non-post objects, so this plugin will not delete these rows.', 'ab-security-shield' ),
			'',
			true
		);

		$checks['oembed_cache'] = $this->count_check(
			__( 'oEmbed cache', 'ab-security-shield' ),
			$this->count_oembed_cache(),
			__( 'Cached embed HTML (for example YouTube/Twitter embeds). Safe to delete; WordPress rebuilds it on demand.', 'ab-security-shield' ),
			'oembed_cache'
		);

		$checks['duplicate_user_emails'] = $this->duplicate_user_emails_check();
		$checks['administrators']        = $this->administrators_check();
		$checks['serialized_objects']    = $this->serialized_objects_check();
		$checks['unknown_cron_hooks']    = $this->unknown_cron_hooks_check();
		$checks['tables_without_pk']     = $this->tables_without_primary_key_check();

		$size              = $this->database_size();
		$checks['db_size'] = array(
			'label'       => __( 'Database size', 'ab-security-shield' ),
			'status'      => 'info',
			'count'       => $size['total_bytes'],
			'display'     => null === $size['total_bytes']
				? __( 'Could not determine', 'ab-security-shield' )
				: self::format_bytes( $size['total_bytes'] ),
			'explanation' => null === $size['total_bytes']
				? __( 'Table sizes could not be read from this database server, so no size is shown rather than a guessed one.', 'ab-security-shield' )
				: sprintf(
					/* translators: %s: largest tables list. */
					__( 'Total size of this site\'s core, WooCommerce and Security Shield tables (other installs sharing the database are excluded). Largest tables: %s.', 'ab-security-shield' ),
					$size['largest_text']
				),
			'cleanup'     => '',
		);

		$warnings = 0;
		foreach ( $checks as $check ) {
			if ( 'warning' === $check['status'] ) {
				++$warnings;
			}
		}

		update_option(
			self::SUMMARY_OPTION,
			array(
				'checked_at' => $this->now(),
				'warnings'   => $warnings,
			),
			false
		);

		return $checks;
	}

	/**
	 * Last stored check summary, or null if never checked.
	 *
	 * @return array{checked_at:int,warnings:int}|null
	 */
	public static function last_summary() {
		$summary = get_option( self::SUMMARY_OPTION, null );
		if ( ! is_array( $summary ) || ! isset( $summary['checked_at'], $summary['warnings'] ) ) {
			return null;
		}
		return array(
			'checked_at' => (int) $summary['checked_at'],
			'warnings'   => (int) $summary['warnings'],
		);
	}

	/**
	 * Delete one cleanup category, batched. Manual use only.
	 *
	 * @param string   $category Cleanup category key.
	 * @param int|null $limit    Requested batch size; clamped to the hard limit.
	 * @return array{category:string,deleted:int,remaining:int}|null Null for unknown category.
	 */
	public function cleanup( $category, $limit = null ) {
		if ( ! isset( self::cleanup_categories()[ $category ] ) ) {
			return null;
		}

		$limit   = null === $limit ? self::BATCH_LIMIT : max( 1, min( self::BATCH_LIMIT, (int) $limit ) );
		$deleted = 0;

		switch ( $category ) {
			case 'expired_transients':
				$deleted = $this->delete_expired_transients( $limit );
				break;
			case 'revisions':
				$deleted = $this->delete_revisions( min( $limit, self::CORE_API_BATCH_LIMIT ) );
				break;
			case 'auto_drafts':
				$deleted = $this->delete_old_auto_drafts( min( $limit, self::CORE_API_BATCH_LIMIT ) );
				break;
			case 'spam_comments':
				$deleted = $this->delete_comments( 'spam', min( $limit, self::CORE_API_BATCH_LIMIT ) );
				break;
			case 'trashed_comments':
				$deleted = $this->delete_comments( 'trash', min( $limit, self::CORE_API_BATCH_LIMIT ) );
				break;
			case 'orphaned_postmeta':
				$deleted = $this->delete_orphans( 'postmeta', 'meta_id', 'post_id', 'posts', 'ID', $limit );
				break;
			case 'orphaned_commentmeta':
				$deleted = $this->delete_orphans( 'commentmeta', 'meta_id', 'comment_id', 'comments', 'comment_ID', $limit );
				break;
			case 'orphaned_usermeta':
				$deleted = $this->delete_orphans( 'usermeta', 'umeta_id', 'user_id', 'users', 'ID', $limit );
				break;
			case 'oembed_cache':
				$deleted = $this->delete_oembed_cache( $limit );
				break;
		}

		$remaining = $this->remaining_count( $category );

		( new ActivityLog() )->log(
			'database_cleanup',
			sprintf(
				/* translators: 1: cleanup category label, 2: rows deleted, 3: rows remaining. */
				__( 'Database cleanup: %1$s — deleted %2$d, %3$d remaining.', 'ab-security-shield' ),
				self::cleanup_categories()[ $category ],
				$deleted,
				$remaining
			)
		);

		return array(
			'category'  => $category,
			'deleted'   => $deleted,
			'remaining' => $remaining,
		);
	}

	/**
	 * Remaining count for a cleanup category after a batch.
	 *
	 * @param string $category Cleanup category key.
	 * @return int
	 */
	private function remaining_count( $category ) {
		switch ( $category ) {
			case 'expired_transients':
				return $this->count_expired_transients();
			case 'revisions':
				return $this->count_posts( 'post_type', 'revision' );
			case 'auto_drafts':
				return $this->count_old_auto_drafts();
			case 'spam_comments':
				return $this->count_comments( 'spam' );
			case 'trashed_comments':
				return $this->count_comments( 'trash' );
			case 'orphaned_postmeta':
				return $this->count_orphans( 'postmeta', 'post_id', 'posts', 'ID' );
			case 'orphaned_commentmeta':
				return $this->count_orphans( 'commentmeta', 'comment_id', 'comments', 'comment_ID' );
			case 'orphaned_usermeta':
				return $this->count_orphans( 'usermeta', 'user_id', 'users', 'ID' );
			case 'oembed_cache':
				return $this->count_oembed_cache();
		}
		return 0;
	}

	/**
	 * Shape a count-based check result.
	 *
	 * @param string $label       Check label.
	 * @param int    $count       Row count.
	 * @param string $explanation Plain-language explanation.
	 * @param string $cleanup     Cleanup category or '' for report only.
	 * @param bool   $orphan      Orphans warn at any non-zero count.
	 * @return array<string,mixed>
	 */
	private function count_check( $label, $count, $explanation, $cleanup, $orphan = false ) {
		$count = max( 0, (int) $count );

		if ( 0 === $count ) {
			$status = 'ok';
		} elseif ( $orphan || $count > self::LARGE_COUNT ) {
			$status = 'warning';
		} else {
			$status = 'info';
		}

		return array(
			'label'       => $label,
			'status'      => $status,
			'count'       => $count,
			'display'     => (string) $count,
			'explanation' => $explanation,
			'cleanup'     => $cleanup,
		);
	}

	/**
	 * Prefixed table name for a core table suffix.
	 *
	 * @param string $suffix Core table suffix, e.g. 'posts'.
	 * @return string
	 */
	private function table( $suffix ) {
		global $wpdb;
		return $wpdb->prefix . $suffix;
	}

	/**
	 * Autoloaded options total size and largest entries (names only).
	 *
	 * @return array{total_bytes:int,largest_text:string}
	 */
	private function autoload_stats() {
		global $wpdb;

		// WordPress 6.6+ uses on/off/auto values; older sites use yes/no.
		$autoload_values = array( 'yes', 'on', 'auto', 'auto-on' );
		$placeholders    = implode( ',', array_fill( 0, count( $autoload_values ), '%s' ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Prepared statement; only the fixed placeholder list is interpolated.
		$total = $wpdb->get_var( $wpdb->prepare( "SELECT COALESCE(SUM(LENGTH(option_value)), 0) FROM %i WHERE autoload IN ({$placeholders})", array_merge( array( $this->table( 'options' ) ), $autoload_values ) ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Prepared statement; only the fixed placeholder list is interpolated. Names and sizes only, never values.
		$largest = $wpdb->get_results( $wpdb->prepare( "SELECT option_name, LENGTH(option_value) AS size_bytes FROM %i WHERE autoload IN ({$placeholders}) ORDER BY size_bytes DESC LIMIT 10", array_merge( array( $this->table( 'options' ) ), $autoload_values ) ) );

		$parts = array();
		if ( is_array( $largest ) ) {
			foreach ( $largest as $row ) {
				$parts[] = $row->option_name . ' (' . self::format_bytes( (int) $row->size_bytes ) . ')';
			}
		}

		return array(
			'total_bytes'  => max( 0, (int) $total ),
			'largest_text' => $parts ? implode( ', ', $parts ) : __( 'none', 'ab-security-shield' ),
		);
	}

	/**
	 * Count expired transient timeout rows (single-site options table).
	 *
	 * @return int
	 */
	private function count_expired_transients() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement.
		$count = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE (option_name LIKE %s OR option_name LIKE %s) AND (option_value + 0) < %d',
				$this->table( 'options' ),
				$wpdb->esc_like( '_transient_timeout_' ) . '%',
				$wpdb->esc_like( '_site_transient_timeout_' ) . '%',
				$this->now()
			)
		);

		return max( 0, (int) $count );
	}

	/**
	 * Delete expired transients as timeout+value pairs via core API.
	 *
	 * @param int $limit Batch limit.
	 * @return int Pairs processed.
	 */
	private function delete_expired_transients( $limit ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement.
		$names = $wpdb->get_col(
			$wpdb->prepare(
				'SELECT option_name FROM %i WHERE (option_name LIKE %s OR option_name LIKE %s) AND (option_value + 0) < %d LIMIT %d',
				$this->table( 'options' ),
				$wpdb->esc_like( '_transient_timeout_' ) . '%',
				$wpdb->esc_like( '_site_transient_timeout_' ) . '%',
				$this->now(),
				$limit
			)
		);

		if ( ! is_array( $names ) ) {
			return 0;
		}

		$deleted = 0;
		foreach ( $names as $name ) {
			if ( 0 === strpos( $name, '_site_transient_timeout_' ) ) {
				delete_site_transient( substr( $name, strlen( '_site_transient_timeout_' ) ) );
				++$deleted;
			} elseif ( 0 === strpos( $name, '_transient_timeout_' ) ) {
				delete_transient( substr( $name, strlen( '_transient_timeout_' ) ) );
				++$deleted;
			}
		}

		return $deleted;
	}

	/**
	 * Count posts by a fixed column/value pair.
	 *
	 * @param string $column 'post_type' or 'post_status' (internal only).
	 * @param string $value  Column value.
	 * @return int
	 */
	private function count_posts( $column, $value ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement; column is an internal fixed string.
		$count = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE %i = %s',
				$this->table( 'posts' ),
				$column,
				$value
			)
		);

		return max( 0, (int) $count );
	}

	/**
	 * Count auto-drafts older than 7 days.
	 *
	 * @return int
	 */
	private function count_old_auto_drafts() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement.
		$count = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE post_status = %s AND post_type IN (%s, %s, %s) AND post_date_gmt < %s',
				$this->table( 'posts' ),
				'auto-draft',
				self::AUTO_DRAFT_POST_TYPES[0],
				self::AUTO_DRAFT_POST_TYPES[1],
				self::AUTO_DRAFT_POST_TYPES[2],
				gmdate( 'Y-m-d H:i:s', $this->now() - ( 7 * DAY_IN_SECONDS ) )
			)
		);

		return max( 0, (int) $count );
	}

	/**
	 * Count comments by approval status.
	 *
	 * @param string $status 'spam' or 'trash'.
	 * @return int
	 */
	private function count_comments( $status ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement.
		$count = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE comment_approved = %s',
				$this->table( 'comments' ),
				$status
			)
		);

		return max( 0, (int) $count );
	}

	/**
	 * Count meta rows whose parent row no longer exists.
	 *
	 * @param string $meta_table   Meta table suffix.
	 * @param string $foreign_key  Meta table parent-id column.
	 * @param string $parent_table Parent table suffix.
	 * @param string $parent_key   Parent table primary key column.
	 * @return int
	 */
	private function count_orphans( $meta_table, $foreign_key, $parent_table, $parent_key ) {
		global $wpdb;

		if ( 'postmeta' === $meta_table ) {
			// Protected WooCommerce order meta keys are excluded
			// inline (one NOT LIKE per protected prefix).
			// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Prepared statement; identifiers are internal fixed strings, values passed as one merged array argument.
			$count = $wpdb->get_var(
				$wpdb->prepare(
					'SELECT COUNT(*) FROM %i AS meta LEFT JOIN %i AS parent ON parent.%i = meta.%i WHERE parent.%i IS NULL AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s',
					array_merge(
						array(
							$this->table( $meta_table ),
							$this->table( $parent_table ),
							$parent_key,
							$foreign_key,
							$parent_key,
						),
						$this->protected_postmeta_patterns()
					)
				)
			);

			// phpcs:enable
			return max( 0, (int) $count );
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement; identifiers are internal fixed strings.
		$count = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i AS meta LEFT JOIN %i AS parent ON parent.%i = meta.%i WHERE parent.%i IS NULL',
				$this->table( $meta_table ),
				$this->table( $parent_table ),
				$parent_key,
				$foreign_key,
				$parent_key
			)
		);

		return max( 0, (int) $count );
	}

	/**
	 * Escaped LIKE patterns for protected WooCommerce order
	 * meta key prefixes, in PROTECTED_POSTMETA_PREFIXES order.
	 *
	 * @return string[]
	 */
	private function protected_postmeta_patterns() {
		global $wpdb;

		$patterns = array();
		foreach ( self::PROTECTED_POSTMETA_PREFIXES as $prefix ) {
			$patterns[] = $wpdb->esc_like( $prefix ) . '%';
		}

		return $patterns;
	}

	/**
	 * Count oEmbed cache postmeta rows.
	 *
	 * @return int
	 */
	private function count_oembed_cache() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement.
		$count = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE meta_key LIKE %s',
				$this->table( 'postmeta' ),
				$wpdb->esc_like( '_oembed_' ) . '%'
			)
		);

		return max( 0, (int) $count );
	}


	/**
	 * Duplicate user email addresses (counts only, never the
	 * addresses). WordPress normally prevents duplicates;
	 * finding them means imports, manual edits or another
	 * plugin bypassed that, which can confuse password
	 * resets. Report only: users are never deleted here.
	 *
	 * @return array<string,mixed>
	 */
	private function duplicate_user_emails_check() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement; counts only.
		$count = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM (SELECT LOWER(user_email) AS email FROM %i WHERE user_email <> %s GROUP BY LOWER(user_email) HAVING COUNT(*) > 1) AS dup_emails',
				$this->table( 'users' ),
				''
			)
		);

		$count = max( 0, (int) $count );

		return array(
			'label'       => __( 'Duplicate user emails', 'ab-security-shield' ),
			'status'      => $count > 0 ? 'warning' : 'ok',
			'count'       => $count,
			'display'     => (string) $count,
			'explanation' => $count > 0
				? __( 'Email addresses shared by more than one user account (addresses are not shown). WordPress normally prevents this; duplicates usually come from imports or manual database edits and can confuse password resets. Review the accounts under Users and merge or correct them manually — this plugin never deletes users.', 'ab-security-shield' )
				: __( 'No email address is shared by more than one user account.', 'ab-security-shield' ),
			'cleanup'     => '',
		);
	}

	/**
	 * Administrator accounts: count plus usernames (capped).
	 * Usernames are already visible to administrators under
	 * Users; no emails or other details are shown.
	 *
	 * @return array<string,mixed>
	 */
	private function administrators_check() {
		global $wpdb;

		// Fetch one past the display cap so an unexpectedly
		// large admin list is reported honestly as capped.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement; usernames only.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT u.user_login FROM %i AS u INNER JOIN %i AS m ON m.user_id = u.ID WHERE m.meta_key = %s AND m.meta_value LIKE %s ORDER BY u.user_login ASC LIMIT %d',
				$this->table( 'users' ),
				$this->table( 'usermeta' ),
				$wpdb->prefix . 'capabilities',
				'%' . $wpdb->esc_like( '"administrator"' ) . '%',
				101
			)
		);

		$names = array();
		if ( is_array( $rows ) ) {
			foreach ( $rows as $row ) {
				if ( isset( $row->user_login ) ) {
					$names[] = (string) $row->user_login;
				}
			}
		}

		$count   = count( $names );
		$capped  = $count > 100;
		$shown   = array_slice( $names, 0, 20 );
		$display = $capped ? '100+' : (string) $count;

		if ( 0 === $count ) {
			$status      = 'warning';
			$explanation = __( 'No administrator account was found. Without one nobody can manage the site; create one via WP-CLI or your hosting tools if this is not expected (for example on a multisite network, where super admins are managed separately).', 'ab-security-shield' );
		} else {
			$status      = 'info';
			$explanation = sprintf(
				/* translators: %s: administrator usernames, capped list. */
				__( 'Administrator accounts: %s. Every administrator can install plugins and edit the site, so remove or demote any account you do not recognise under Users. This plugin never deletes users.', 'ab-security-shield' ),
				implode( ', ', $shown ) . ( $count > count( $shown ) ? ', …' : '' )
			);
		}

		return array(
			'label'       => __( 'Administrators', 'ab-security-shield' ),
			'status'      => $status,
			'count'       => $capped ? 100 : $count,
			'display'     => $display,
			'explanation' => $explanation,
			'cleanup'     => '',
		);
	}

	/**
	 * Options containing serialized PHP objects: count plus
	 * option names (capped), never values. WordPress
	 * unserializes option values when reading them, so an
	 * object stored by an unknown source is an
	 * object-injection surface worth reviewing; many
	 * plugins also store objects legitimately. Transient
	 * rows are excluded (short-lived cache). Candidate
	 * fetch is bounded; values are only pattern-checked
	 * in memory and never displayed or logged.
	 *
	 * @return array<string,mixed>
	 */
	private function serialized_objects_check() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement; names reported, values only pattern-checked.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT option_name, option_value FROM %i WHERE option_value LIKE %s AND option_name NOT LIKE %s AND option_name NOT LIKE %s LIMIT %d',
				$this->table( 'options' ),
				'%' . $wpdb->esc_like( 'O:' ) . '%',
				$wpdb->esc_like( '_transient_' ) . '%',
				$wpdb->esc_like( '_site_transient_' ) . '%',
				200
			)
		);

		$names      = array();
		$candidates = is_array( $rows ) ? count( $rows ) : 0;
		if ( is_array( $rows ) ) {
			foreach ( $rows as $row ) {
				if ( isset( $row->option_name, $row->option_value )
					&& self::contains_serialized_object( (string) $row->option_value ) ) {
					$names[] = (string) $row->option_name;
				}
			}
		}

		$count  = count( $names );
		$capped = $candidates >= 200;

		return array(
			'label'       => __( 'Options with serialized objects', 'ab-security-shield' ),
			'status'      => $count > 0 ? 'info' : 'ok',
			'count'       => $count,
			'display'     => ( $capped ? '≥' : '' ) . $count,
			'explanation' => $count > 0
				? sprintf(
					/* translators: %s: option names, capped list. */
					__( 'Options storing serialized PHP objects (names only, values are never shown; transients excluded): %1$s. Many plugins do this legitimately. Review any name you do not recognise: WordPress unserializes options when reading them, so an object planted by an attacker is an object-injection risk. Report only — options are never deleted here.%2$s', 'ab-security-shield' ),
					implode( ', ', array_slice( $names, 0, 10 ) ) . ( $count > 10 ? ', …' : '' ),
					$capped ? ' ' . __( 'The candidate scan hit its 200-row cap, so the real count may be higher.', 'ab-security-shield' ) : ''
				)
				: __( 'No persistent option stores a serialized PHP object (transients excluded).', 'ab-security-shield' ),
			'cleanup'     => '',
		);
	}

	/**
	 * Whether a stored value contains a serialized object
	 * marker (O:<length>:"ClassName") at a value boundary.
	 * The value itself is never unserialized.
	 *
	 * @param string $value Stored option value.
	 * @return bool
	 */
	public static function contains_serialized_object( $value ) {
		return 1 === preg_match( '/(^|[;{])O:\d+:"[^"]+"/', (string) $value );
	}

	/**
	 * Scheduled cron hooks that belong to neither WordPress
	 * core, this plugin, nor any currently loaded code
	 * (no registered callback). Leftovers from removed
	 * plugins are common; an unknown hook can also be
	 * persistence planted by an attacker. Names capped;
	 * report only — hooks are never unscheduled here,
	 * because a plugin that registers its callback lazily
	 * would break.
	 *
	 * @return array<string,mixed>
	 */
	private function unknown_cron_hooks_check() {
		$cron = function_exists( '_get_cron_array' ) ? _get_cron_array() : get_option( 'cron', array() );

		$hooks = array();
		if ( is_array( $cron ) ) {
			foreach ( $cron as $timestamp => $scheduled ) {
				if ( ! is_numeric( $timestamp ) || ! is_array( $scheduled ) ) {
					continue;
				}
				foreach ( array_keys( $scheduled ) as $hook ) {
					$hooks[] = (string) $hook;
				}
			}
		}

		$known = self::known_cron_hooks();
		foreach ( array_unique( $hooks ) as $hook ) {
			if ( function_exists( 'has_action' ) && has_action( $hook ) ) {
				$known[] = $hook;
			}
		}

		$unknown = self::unknown_cron_hooks( $hooks, $known );
		$count   = count( $unknown );

		return array(
			'label'       => __( 'Unknown cron hooks', 'ab-security-shield' ),
			'status'      => $count > 0 ? 'warning' : 'ok',
			'count'       => $count,
			'display'     => (string) $count,
			'explanation' => $count > 0
				? sprintf(
					/* translators: %s: cron hook names, capped list. */
					__( 'Scheduled hooks with no matching core, Security Shield or loaded-plugin callback: %s. These are usually leftovers from removed plugins, but an unknown hook can also be attacker persistence, so check each name. A plugin that registers its callback only when cron runs can also appear here. Report only — nothing is unscheduled automatically.', 'ab-security-shield' ),
					implode( ', ', array_slice( $unknown, 0, 20 ) ) . ( $count > 20 ? ', …' : '' )
				)
				: __( 'Every scheduled cron hook belongs to WordPress core, Security Shield or a loaded plugin/theme.', 'ab-security-shield' ),
			'cleanup'     => '',
		);
	}

	/**
	 * Cron hooks belonging to WordPress core or this plugin.
	 *
	 * @return string[]
	 */
	public static function known_cron_hooks() {
		return array(
			// WordPress core.
			'wp_update_plugins',
			'wp_update_themes',
			'wp_update_core',
			'wp_version_check',
			'wp_maybe_auto_update',
			'wp_scheduled_delete',
			'wp_scheduled_auto_draft_delete',
			'delete_expired_transients',
			'wp_privacy_delete_old_export_files',
			'wp_site_health_scheduled_check',
			'recovery_mode_clean_expired_keys',
			'wp_https_detection',
			'publish_future_post',
			'do_pings',
			'wp_scheduled_split_terms',
			'wp_batch_split_terms',
			'update_network_counts',
			'update_user_counts',
			'wp_delete_temp_updater_backups',
			// This plugin.
			ActivityLog::CRON_HOOK,
			FileIntegrity::CRON_HOOK,
			FileIntegrity::CONTINUE_HOOK,
			VulnerabilityCheck::CRON_HOOK,
			WeeklyReport::CRON_HOOK,
			MalwareScan::CRON_HOOK,
			MalwareScan::CONTINUE_HOOK,
			CentralManagement::CRON_HOOK,
			VulnerableAutoUpdate::CRON_HOOK,
			BackupManager::CRON_HOOK,
		);
	}

	/**
	 * Hooks from a scheduled list that are not known.
	 * Pure helper for testing.
	 *
	 * @param string[] $hooks Scheduled hook names (duplicates allowed).
	 * @param string[] $known Known hook names.
	 * @return string[] Sorted unique unknown hooks.
	 */
	public static function unknown_cron_hooks( array $hooks, array $known ) {
		$unknown = array_values( array_diff( array_unique( $hooks ), $known ) );
		sort( $unknown );
		return $unknown;
	}

	/**
	 * Known site tables without a primary key, from
	 * information_schema. Honestly undetermined when the
	 * server does not provide it (for example SQLite).
	 * Sibling installs sharing the database are excluded
	 * the same way as the size check.
	 *
	 * @return array<string,mixed>
	 */
	private function tables_without_primary_key_check() {
		global $wpdb;

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement; read-only schema report.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT t.table_name AS name, s.index_name AS pk FROM information_schema.TABLES AS t LEFT JOIN information_schema.STATISTICS AS s ON s.table_schema = t.table_schema AND s.table_name = t.table_name AND s.index_name = %s WHERE t.table_schema = DATABASE() AND t.table_name LIKE %s',
				'PRIMARY',
				$wpdb->esc_like( $wpdb->prefix ) . '%'
			)
		);
		$wpdb->suppress_errors( $suppress );

		$known   = $this->known_table_names();
		$seen    = 0;
		$without = array();
		if ( is_array( $rows ) ) {
			foreach ( $rows as $row ) {
				if ( ! isset( $row->name ) || ! isset( $known[ $row->name ] ) ) {
					continue;
				}
				++$seen;
				if ( empty( $row->pk ) && ! in_array( $row->name, $without, true ) ) {
					$without[] = (string) $row->name;
				}
			}
		}

		if ( 0 === $seen ) {
			return array(
				'label'       => __( 'Tables without a primary key', 'ab-security-shield' ),
				'status'      => 'info',
				'count'       => null,
				'display'     => __( 'Could not determine', 'ab-security-shield' ),
				'explanation' => __( 'Table schema details could not be read from this database server (for example SQLite), so no result is shown rather than a guessed one.', 'ab-security-shield' ),
				'cleanup'     => '',
			);
		}

		$count = count( $without );

		return array(
			'label'       => __( 'Tables without a primary key', 'ab-security-shield' ),
			'status'      => $count > 0 ? 'warning' : 'ok',
			'count'       => $count,
			'display'     => (string) $count,
			'explanation' => $count > 0
				? sprintf(
					/* translators: %s: table names, capped list. */
					__( 'Known site tables with no primary key: %s. Core and WooCommerce tables all have one; a missing key usually means a plugin created the table badly, which hurts performance and replication. Report only — altering tables can lock them, so fix it via the owning plugin or a planned migration with a backup.', 'ab-security-shield' ),
					implode( ', ', array_slice( $without, 0, 10 ) ) . ( $count > 10 ? ', …' : '' )
				)
				: __( 'Every known site table has a primary key.', 'ab-security-shield' ),
			'cleanup'     => '',
		);
	}

	/**
	 * Database size from information_schema, honestly unavailable
	 * on servers that do not provide it (e.g. SQLite).
	 *
	 * @return array{total_bytes:int|null,largest_text:string}
	 */
	private function database_size() {
		global $wpdb;

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement; read-only size report.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT table_name AS name, (data_length + index_length) AS size_bytes FROM information_schema.TABLES WHERE table_schema = DATABASE() AND table_name LIKE %s ORDER BY size_bytes DESC',
				$wpdb->esc_like( $wpdb->prefix ) . '%'
			)
		);
		$wpdb->suppress_errors( $suppress );

		if ( ! is_array( $rows ) || array() === $rows ) {
			return array(
				'total_bytes'  => null,
				'largest_text' => '',
			);
		}

		// Only count tables this site is known to own: core
		// tables, this plugin's tables and WooCommerce tables.
		// A prefix LIKE alone also matches other installs
		// sharing the database (wp_2_posts, wp_shop_...).
		$known = $this->known_table_names();

		$total = 0;
		$parts = array();
		foreach ( $rows as $row ) {
			if ( ! isset( $known[ $row->name ] ) ) {
				continue;
			}
			$total += (int) $row->size_bytes;
			if ( count( $parts ) < 5 ) {
				$parts[] = $row->name . ' (' . self::format_bytes( (int) $row->size_bytes ) . ')';
			}
		}

		// Some servers (e.g. SQLite integrations) emulate
		// information_schema with zero sizes; that is not a real
		// measurement, so report it as undetermined.
		if ( $total <= 0 ) {
			return array(
				'total_bytes'  => null,
				'largest_text' => '',
			);
		}

		return array(
			'total_bytes'  => $total,
			'largest_text' => implode( ', ', $parts ),
		);
	}

	/**
	 * Table names belonging to this site: WordPress core
	 * tables, this plugin's tables and known WooCommerce
	 * tables, all with this site's prefix.
	 *
	 * @return array<string,bool> Set of table names.
	 */
	private function known_table_names() {
		global $wpdb;

		$suffixes = array(
			// This plugin.
			'abss_login_attempts',
			'abss_activity_log',
			'abss_rate_limits',
			'abss_totp_replay',
			'abss_webauthn_credentials',
			'abss_webauthn_challenges',
			'abss_central_sites',
			'abss_central_nonces',
			// WooCommerce (incl. HPOS).
			'woocommerce_order_items',
			'woocommerce_order_itemmeta',
			'woocommerce_tax_rates',
			'woocommerce_tax_rate_locations',
			'woocommerce_shipping_zones',
			'woocommerce_shipping_zone_locations',
			'woocommerce_shipping_zone_methods',
			'woocommerce_payment_tokens',
			'woocommerce_payment_tokenmeta',
			'woocommerce_log',
			'woocommerce_api_keys',
			'woocommerce_attribute_taxonomies',
			'woocommerce_downloadable_product_permissions',
			'woocommerce_sessions',
			'wc_orders',
			'wc_orders_meta',
			'wc_order_addresses',
			'wc_order_operational_data',
			'wc_order_stats',
			'wc_product_meta_lookup',
			'wc_customer_lookup',
			'wc_tax_rate_classes',
			'wc_reserved_stock',
			'wc_rate_limits',
			'wc_admin_notes',
			'wc_admin_note_actions',
		);

		$core_suffixes = array();
		if ( isset( $wpdb->tables ) && is_array( $wpdb->tables ) ) {
			foreach ( $wpdb->tables as $suffix ) {
				if ( is_string( $suffix ) ) {
					$core_suffixes[] = $suffix;
				}
			}
		}

		if ( ! empty( $core_suffixes ) ) {
			$suffixes = array_merge( $suffixes, $core_suffixes );
		} else {
			$suffixes = array_merge(
				$suffixes,
				array( 'posts', 'postmeta', 'comments', 'commentmeta', 'options', 'users', 'usermeta', 'terms', 'termmeta', 'term_taxonomy', 'term_relationships', 'links' )
			);
		}

		$known = array();
		foreach ( $suffixes as $suffix ) {
			$known[ $wpdb->prefix . $suffix ] = true;
		}

		return $known;
	}

	/**
	 * Delete a batch of post revisions via the core API.
	 *
	 * @param int $limit Batch limit.
	 * @return int
	 */
	private function delete_revisions( $limit ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement.
		$ids = $wpdb->get_col(
			$wpdb->prepare(
				'SELECT ID FROM %i WHERE post_type = %s LIMIT %d',
				$this->table( 'posts' ),
				'revision',
				$limit
			)
		);

		return $this->delete_post_ids( $ids, true );
	}

	/**
	 * Delete a batch of auto-drafts older than 7 days via core API.
	 *
	 * @param int $limit Batch limit.
	 * @return int
	 */
	private function delete_old_auto_drafts( $limit ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement.
		$ids = $wpdb->get_col(
			$wpdb->prepare(
				'SELECT ID FROM %i WHERE post_status = %s AND post_type IN (%s, %s, %s) AND post_date_gmt < %s LIMIT %d',
				$this->table( 'posts' ),
				'auto-draft',
				self::AUTO_DRAFT_POST_TYPES[0],
				self::AUTO_DRAFT_POST_TYPES[1],
				self::AUTO_DRAFT_POST_TYPES[2],
				gmdate( 'Y-m-d H:i:s', $this->now() - ( 7 * DAY_IN_SECONDS ) ),
				$limit
			)
		);

		return $this->delete_post_ids( $ids, false );
	}

	/**
	 * Delete post IDs through core APIs so hooks/caches stay correct.
	 *
	 * @param mixed $ids       ID list from the database.
	 * @param bool  $revisions Use wp_delete_post_revision() when true.
	 * @return int
	 */
	private function delete_post_ids( $ids, $revisions ) {
		if ( ! is_array( $ids ) ) {
			return 0;
		}

		$deleted = 0;
		foreach ( $ids as $id ) {
			$result = $revisions ? wp_delete_post_revision( (int) $id ) : wp_delete_post( (int) $id, true );
			if ( $result ) {
				++$deleted;
			}
		}

		return $deleted;
	}

	/**
	 * Delete a batch of spam/trashed comments via the core API.
	 *
	 * @param string $status 'spam' or 'trash'.
	 * @param int    $limit  Batch limit.
	 * @return int
	 */
	private function delete_comments( $status, $limit ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement.
		$ids = $wpdb->get_col(
			$wpdb->prepare(
				'SELECT comment_ID FROM %i WHERE comment_approved = %s LIMIT %d',
				$this->table( 'comments' ),
				$status,
				$limit
			)
		);

		if ( ! is_array( $ids ) ) {
			return 0;
		}

		$deleted = 0;
		foreach ( $ids as $id ) {
			if ( wp_delete_comment( (int) $id, true ) ) {
				++$deleted;
			}
		}

		return $deleted;
	}

	/**
	 * Delete a batch of orphaned meta rows.
	 *
	 * Select-then-delete by primary key: portable across MySQL and
	 * SQLite (no DELETE ... LIMIT / multi-table DELETE), and the
	 * orphan condition is re-checked by the SELECT each run.
	 *
	 * @param string $meta_table   Meta table suffix.
	 * @param string $primary_key  Meta table primary key column.
	 * @param string $foreign_key  Meta table parent-id column.
	 * @param string $parent_table Parent table suffix.
	 * @param string $parent_key   Parent table primary key column.
	 * @param int    $limit        Batch limit.
	 * @return int
	 */
	private function delete_orphans( $meta_table, $primary_key, $foreign_key, $parent_table, $parent_key, $limit ) {
		global $wpdb;

		if ( 'postmeta' === $meta_table ) {
			// Protected WooCommerce order meta keys excluded inline.
			// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Prepared statement; identifiers are internal fixed strings, values passed as one merged array argument.
			$ids = $wpdb->get_col(
				$wpdb->prepare(
					'SELECT meta.%i FROM %i AS meta LEFT JOIN %i AS parent ON parent.%i = meta.%i WHERE parent.%i IS NULL AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s AND meta.meta_key NOT LIKE %s LIMIT %d',
					array_merge(
						array(
							$primary_key,
							$this->table( $meta_table ),
							$this->table( $parent_table ),
							$parent_key,
							$foreign_key,
							$parent_key,
						),
						$this->protected_postmeta_patterns(),
						array( $limit )
					)
				)
			);

			// phpcs:enable
			return $this->delete_rows_by_id( $meta_table, $primary_key, $ids );
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement; identifiers are internal fixed strings.
		$ids = $wpdb->get_col(
			$wpdb->prepare(
				'SELECT meta.%i FROM %i AS meta LEFT JOIN %i AS parent ON parent.%i = meta.%i WHERE parent.%i IS NULL LIMIT %d',
				$primary_key,
				$this->table( $meta_table ),
				$this->table( $parent_table ),
				$parent_key,
				$foreign_key,
				$parent_key,
				$limit
			)
		);

		return $this->delete_rows_by_id( $meta_table, $primary_key, $ids );
	}

	/**
	 * Delete a batch of oEmbed cache postmeta rows.
	 *
	 * @param int $limit Batch limit.
	 * @return int
	 */
	private function delete_oembed_cache( $limit ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Prepared statement.
		$ids = $wpdb->get_col(
			$wpdb->prepare(
				'SELECT meta_id FROM %i WHERE meta_key LIKE %s LIMIT %d',
				$this->table( 'postmeta' ),
				$wpdb->esc_like( '_oembed_' ) . '%',
				$limit
			)
		);

		return $this->delete_rows_by_id( 'postmeta', 'meta_id', $ids );
	}

	/**
	 * Delete rows by primary key list, fully prepared.
	 *
	 * @param string $table_suffix Table suffix.
	 * @param string $primary_key  Primary key column.
	 * @param mixed  $ids          ID list from the database.
	 * @return int Rows deleted.
	 */
	private function delete_rows_by_id( $table_suffix, $primary_key, $ids ) {
		global $wpdb;

		if ( ! is_array( $ids ) || array() === $ids ) {
			return 0;
		}

		$ids          = array_map( 'intval', $ids );
		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Prepared statement; only the fixed placeholder list is interpolated and IDs are passed as one array argument, IDs were just selected as orphans/cache.
		$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE %i IN ({$placeholders})", array_merge( array( $this->table( $table_suffix ), $primary_key ), $ids ) ) );

		return false === $deleted ? 0 : (int) $deleted;
	}

	/**
	 * Human-readable byte size.
	 *
	 * @param int $bytes Byte count.
	 * @return string
	 */
	public static function format_bytes( $bytes ) {
		$bytes = max( 0, (int) $bytes );
		if ( $bytes < 1024 ) {
			return $bytes . ' B';
		}
		if ( $bytes < 1048576 ) {
			return number_format_i18n( $bytes / 1024, 1 ) . ' KB';
		}
		if ( $bytes < 1073741824 ) {
			return number_format_i18n( $bytes / 1048576, 1 ) . ' MB';
		}
		return number_format_i18n( $bytes / 1073741824, 2 ) . ' GB';
	}
}
