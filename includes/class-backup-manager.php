<?php
/**
 * Backup and restore: database + wp-content files.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/*
 * Backup / restore.
 *
 * Safety model (restore is destructive-adjacent, so every
 * step is verified before anything is overwritten):
 * - Backups are zip archives in a protected directory
 *   (wp-content/abss-backups/<random hex>/), with a JSON
 *   manifest inside the zip and a sidecar copy next to it.
 *   The manifest records type, time, versions, table list,
 *   per-file SHA-256 hashes and the database dump hash.
 *   The sidecar additionally records the archive hash.
 * - Optional passphrase encryption (manual backups only):
 *   AES-256-GCM in 1 MB authenticated chunks, key derived
 *   with PBKDF2-HMAC-SHA256 (200,000 iterations, random
 *   salt). The passphrase is never stored. Lost passphrase
 *   = unrecoverable backup, stated in the UI. Scheduled
 *   backups are not encrypted because no passphrase can be
 *   supplied unattended without storing it.
 * - Restore verifies, before touching anything: sidecar
 *   vs archive hash, decryption tags, zip entry names
 *   (allowlist: manifest.json, database.sql and
 *   files/{plugins,themes,uploads,mu-plugins}/... only, no
 *   traversal), pre-extraction archive stat caps (archive
 *   size, entry count, per-entry and total uncompressed
 *   size, compression ratio, free disk space) so a zip
 *   bomb is refused before anything is extracted,
 *   manifest consistency, database dump hash,
 *   every file hash, and every SQL statement (only DROP /
 *   CREATE / INSERT for tables named in the manifest AND
 *   on the exact current-blog allowlist — a known core /
 *   plugin table suffix for this blog's prefix, or a table
 *   already in this blog's inventory — INSERT as a plain
 *   literal VALUES list only, plus a small SET whitelist.
 *   A bare prefix match is never enough: prefix-extension
 *   siblings such as wp_2_users (a subsite) or
 *   wp_shop_users (another install sharing the database)
 *   are refused when the prefix is wp_, and CREATE TABLE
 *   tails are an allowlist too (storage engine, charset,
 *   collation and a few numeric options; MERGE/UNION,
 *   FEDERATED/CONNECTION, DATA/INDEX DIRECTORY and
 *   partitioning are refused).
 *   A pre-restore safety backup is
 *   created first and the restore aborts if it fails.
 *   Maintenance mode is enabled during restore. File
 *   restore overwrites/adds files from the backup; it does
 *   NOT delete newer files that are not in the backup, and
 *   it never touches wp-config.php (not part of wp-content
 *   backups) or the backup/quarantine directories.
 * - Database restore refuses a backup whose table prefix
 *   differs from this site's prefix instead of rewriting
 *   SQL. MySQL DDL commits implicitly, so a failed restore
 *   can be partial: the safety backup is the way back and
 *   the result says so honestly.
 * - Backups contain secrets (the full database). The
 *   directory is deny-all protected like quarantine, the
 *   UI warns about downloads, hub/agent status carries
 *   counts only, and uninstall keeps backups (like
 *   quarantine) so deleting the plugin never destroys the
 *   owner's only copy.
 * - Honest limits: this runs inside PHP requests/cron, so
 *   very large sites can exceed host time/memory/disk
 *   limits. Operations are chunked and bounded, disk space
 *   is estimated before starting, and failures are
 *   reported, but this is not a replacement for
 *   host-level backups. Keep an off-site copy.
 */

use Throwable;
use ZipArchive;

/**
 * Creates, lists, downloads, imports and restores backups.
 */
class BackupManager {

	/**
	 * Backup directory name under wp-content.
	 */
	const DIR_NAME = 'abss-backups';

	/**
	 * Scheduled-backup cron hook.
	 */
	const CRON_HOOK = 'abss_backup_schedule';

	/**
	 * Lock option (atomic add_option, stale stealing).
	 */
	const LOCK_OPTION = 'abss_backup_lock';

	/**
	 * State option (last run summary).
	 */
	const STATE_OPTION = 'abss_backup_state';

	/**
	 * Manifest format identifier.
	 */
	const FORMAT = 'abss-backup';

	/**
	 * Manifest format version.
	 */
	const FORMAT_VERSION = 1;

	/**
	 * Stored archive filename inside each backup directory.
	 */
	const ARCHIVE_NAME = 'backup.zip';

	/**
	 * Stored encrypted archive filename.
	 */
	const ENCRYPTED_NAME = 'backup.zip.enc';

	/**
	 * Sidecar manifest filename.
	 */
	const MANIFEST_NAME = 'manifest.json';

	/**
	 * Wp-content subdirectories included in file backups.
	 */
	const FILE_ROOTS = array( 'plugins', 'themes', 'uploads', 'mu-plugins' );

	/**
	 * Directory names never backed up (caches, temp dirs,
	 * and this plugin's own protected storage).
	 */
	const EXCLUDED_DIRS = array( 'cache', 'upgrade', 'abss-backups', 'abss-quarantine' );

	/**
	 * Rows per SELECT batch while dumping.
	 */
	const DB_BATCH_ROWS = 500;

	/**
	 * Approximate bytes per INSERT statement.
	 */
	const DB_INSERT_BYTES = 524288;

	/**
	 * Encryption chunk size (plaintext bytes).
	 */
	const ENCRYPT_CHUNK = 1048576;

	/**
	 * PBKDF2 iterations for backup encryption.
	 */
	const ENCRYPT_ITERATIONS = 200000;

	/**
	 * Maximum accepted uploaded backup size (bytes). Also
	 * the cap on any archive opened for verification, so a
	 * stored archive larger than this is refused before
	 * extraction rather than expanded.
	 */
	const MAX_UPLOAD_BYTES = 2147483648;

	/**
	 * Maximum zip entries accepted in one archive
	 * (checked from the central directory, before
	 * extraction).
	 */
	const MAX_ARCHIVE_ENTRIES = 100000;

	/**
	 * Maximum total uncompressed bytes in one archive.
	 * Generous for legitimate sites (the archive itself is
	 * capped at 2 GB) while bounding zip-bomb expansion;
	 * the free-disk check is the tighter guard on small
	 * hosts.
	 */
	const MAX_UNCOMPRESSED_BYTES = 10737418240;

	/**
	 * Maximum uncompressed bytes for the database dump
	 * entry. File entries are capped at MAX_UPLOAD_BYTES
	 * (the per-file backup setting cannot exceed 2 GB)
	 * and the manifest at MAX_MANIFEST_BYTES.
	 */
	const MAX_DATABASE_BYTES = 4294967296;

	/**
	 * Maximum uncompressed manifest size. The manifest is
	 * read into memory, so it gets its own small cap.
	 */
	const MAX_MANIFEST_BYTES = 67108864;

	/**
	 * Maximum accepted compression ratio for a large
	 * entry. Real site files and SQL dumps compress far
	 * below this; a ratio above it is a zip bomb or a
	 * crafted central directory.
	 */
	const MAX_COMPRESSION_RATIO = 200;

	/**
	 * WordPress per-blog table suffixes (after the blog
	 * prefix). Exact allowlist for restore targets that
	 * may not exist yet on this install.
	 *
	 * @var string[]
	 */
	const CORE_BLOG_TABLE_SUFFIXES = array(
		'posts',
		'comments',
		'links',
		'options',
		'postmeta',
		'terms',
		'term_taxonomy',
		'term_relationships',
		'termmeta',
		'commentmeta',
	);

	/**
	 * WordPress global table suffixes. These live under
	 * the base prefix, so they are only restore targets
	 * when restoring the main/single site whose prefix is
	 * the base prefix — never from a subsite, where
	 * wp_2_users is not a real table and wp_users belongs
	 * to the whole network.
	 *
	 * @var string[]
	 */
	const CORE_GLOBAL_TABLE_SUFFIXES = array( 'users', 'usermeta' );

	/**
	 * WordPress multisite-global table suffixes (base
	 * prefix, main site only).
	 *
	 * @var string[]
	 */
	const CORE_MS_GLOBAL_TABLE_SUFFIXES = array(
		'blogs',
		'blogmeta',
		'signups',
		'site',
		'sitemeta',
		'sitecategories',
		'registration_log',
	);

	/**
	 * Known plugin table-suffix prefixes allowed even
	 * when the table does not exist yet on this install
	 * (for example restoring a WooCommerce backup before
	 * WooCommerce has created its tables). Deliberately
	 * short: every pattern also matches a hypothetical
	 * sibling install using that prefix extension, so
	 * unknown plugin tables must already exist in this
	 * blog's inventory to be restored. A core-suffix tail
	 * (wp_wc_users) is refused before patterns apply.
	 *
	 * @var string[]
	 */
	const KNOWN_PLUGIN_TABLE_PREFIXES = array(
		'woocommerce_',
		'wc_',
		'actionscheduler_',
		'abss_',
		'yoast_',
	);

	/**
	 * Storage engines a restored CREATE TABLE may name.
	 * Local engines only: MERGE (UNION over other
	 * tables), FEDERATED/CONNECT/SPIDER (remote tables),
	 * CSV/ARCHIVE/BLACKHOLE and friends are refused.
	 *
	 * @var string[]
	 */
	const ALLOWED_TABLE_ENGINES = array( 'innodb', 'myisam', 'aria', 'memory', 'rocksdb' );

	/**
	 * Table charsets a restored CREATE TABLE may name.
	 * Multibyte charsets where a backslash can be a trail
	 * byte (gbk, big5, sjis, …) are excluded so table
	 * definitions cannot change how later statements
	 * parse.
	 *
	 * @var string[]
	 */
	const ALLOWED_TABLE_CHARSETS = array( 'utf8mb4', 'utf8mb3', 'utf8', 'latin1', 'ascii', 'binary' );

	/**
	 * Clock callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Site root (ABSPATH). Injectable for tests.
	 *
	 * @var string
	 */
	private $base_path;

	/**
	 * Wp-content directory. Injectable for tests.
	 *
	 * @var string
	 */
	private $content_dir;

	/**
	 * Backup storage directory. Injectable for tests.
	 *
	 * @var string
	 */
	private $backup_dir;

	/**
	 * Database handle ($wpdb). Injectable for tests.
	 *
	 * @var object|null
	 */
	private $db;

	/**
	 * Lock token held by this instance, if any.
	 *
	 * @var string
	 */
	private $lock_token = '';

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock      Optional clock for tests.
	 * @param string|null   $base_path  Optional site root for tests.
	 * @param string|null   $content_dir Optional wp-content dir for tests.
	 * @param string|null   $backup_dir Optional backup dir for tests.
	 * @param object|null   $db         Optional $wpdb-like handle for tests.
	 */
	public function __construct( $clock = null, $base_path = null, $content_dir = null, $backup_dir = null, $db = null ) {
		$this->clock       = $clock;
		$this->base_path   = null !== $base_path ? rtrim( $base_path, '/' ) . '/' : ABSPATH;
		$this->content_dir = null !== $content_dir
			? rtrim( $content_dir, '/' ) . '/'
			: ( defined( 'WP_CONTENT_DIR' ) ? rtrim( WP_CONTENT_DIR, '/' ) . '/' : $this->base_path . 'wp-content/' );
		$this->backup_dir  = null !== $backup_dir
			? rtrim( $backup_dir, '/' ) . '/'
			: $this->content_dir . self::DIR_NAME . '/';
		$this->db          = $db;
	}

	/**
	 * Register the schedule cron and keep it in sync with
	 * settings. Called on every load (cheap: one schedule
	 * lookup, same pattern as vulnerable auto-update).
	 *
	 * @return void
	 */
	public function register() {
		add_action( self::CRON_HOOK, array( $this, 'run_scheduled' ) );
		$this->sync_schedule();
	}

	/**
	 * Backup storage directory (trailing slash).
	 *
	 * @return string
	 */
	public function backup_dir() {
		return $this->backup_dir;
	}

	/**
	 * Nginx snippet denying web access to backups. Apache/
	 * IIS deny files do not apply on nginx; the plugin never
	 * edits server configuration.
	 *
	 * @return string
	 */
	public static function nginx_snippet() {
		return "# AB Security Shield backups: never serve backup archives.\n"
			. '# Adjust the path if wp-content is relocated or WordPress is in a subdirectory.' . "\n"
			. 'location ^~ /wp-content/' . self::DIR_NAME . "/ {\n"
			. "    deny all;\n"
			. "    return 403;\n"
			. "}\n";
	}

	/**
	 * Whether the zip extension needed for backups exists.
	 *
	 * @return bool
	 */
	public static function zip_available() {
		return class_exists( 'ZipArchive' );
	}

	/**
	 * Scheduled backup entry point (cron).
	 *
	 * @return array<string,mixed> Create result.
	 */
	public function run_scheduled() {
		$schedule = (string) Settings::get( 'backup_schedule', 'off' );
		if ( ! in_array( $schedule, array( 'daily', 'weekly' ), true ) ) {
			return array(
				'ok'    => false,
				'error' => 'disabled',
			);
		}
		$type   = (string) Settings::get( 'backup_default_type', 'full' );
		$result = $this->create_backup(
			array(
				'type'    => $type,
				'trigger' => 'scheduled',
			)
		);
		$this->notify_scheduled( $result );
		return $result;
	}

	/**
	 * Keep the cron schedule in sync with settings.
	 *
	 * @return void
	 */
	private function sync_schedule() {
		if ( ! function_exists( 'wp_next_scheduled' ) || ! function_exists( 'wp_get_schedule' ) ) {
			return;
		}
		$schedule = (string) Settings::get( 'backup_schedule', 'off' );
		if ( ! in_array( $schedule, array( 'daily', 'weekly' ), true ) ) {
			if ( wp_next_scheduled( self::CRON_HOOK ) ) {
				wp_clear_scheduled_hook( self::CRON_HOOK );
			}
			return;
		}
		if ( wp_get_schedule( self::CRON_HOOK ) !== $schedule ) {
			if ( false !== wp_get_schedule( self::CRON_HOOK ) ) {
				wp_clear_scheduled_hook( self::CRON_HOOK );
			}
			$interval = 'weekly' === $schedule ? WEEK_IN_SECONDS : DAY_IN_SECONDS;
			wp_schedule_event( $this->now() + $interval, $schedule, self::CRON_HOOK );
		}
	}

	/**
	 * Next scheduled backup timestamp, or 0.
	 *
	 * @return int
	 */
	public function next_scheduled() {
		if ( ! function_exists( 'wp_next_scheduled' ) ) {
			return 0;
		}
		$next = wp_next_scheduled( self::CRON_HOOK );
		return false !== $next ? (int) $next : 0;
	}

	/**
	 * Create a backup.
	 *
	 * @param array<string,mixed> $args {.
	 *     @type string $type          full|database|files|pre_update.
	 *     @type string $trigger       manual|scheduled|pre_update|pre_restore.
	 *     @type string $passphrase    Optional encryption passphrase
	 *                                 (manual only, min 12 chars).
	 *     @type string $component_dir For pre_update: wp-content-relative
	 *                                 directory (plugins/<slug> or
	 *                                 themes/<slug>) to include.
	 *     @type string $label         Short label for history.
	 * }
	 * @return array<string,mixed> Result: ok, id, error, manifest.
	 */
	public function create_backup( array $args = array() ) {
		if ( ! $this->acquire_lock() ) {
			return $this->failure( __( 'Another backup or restore is already running. Wait for it to finish, then try again.', 'ab-security-shield' ), 'already_running' );
		}
		try {
			return $this->create_backup_locked( $args );
		} finally {
			$this->release_lock();
		}
	}

	/**
	 * Create a backup with the lock already held.
	 *
	 * @param array<string,mixed> $args See create_backup().
	 * @return array<string,mixed>
	 */
	private function create_backup_locked( array $args ) {
		$type       = isset( $args['type'] ) ? (string) $args['type'] : 'full';
		$trigger    = isset( $args['trigger'] ) ? (string) $args['trigger'] : 'manual';
		$passphrase = isset( $args['passphrase'] ) ? (string) $args['passphrase'] : '';
		$label      = isset( $args['label'] ) ? substr( (string) $args['label'], 0, 191 ) : '';

		if ( ! in_array( $type, array( 'full', 'database', 'files', 'pre_update' ), true ) ) {
			return $this->failure( __( 'Unknown backup type.', 'ab-security-shield' ), 'bad_type' );
		}
		if ( ! self::zip_available() ) {
			return $this->failure( __( 'The PHP zip extension (ZipArchive) is not available on this server, so backups cannot be created. Ask your host to enable php-zip.', 'ab-security-shield' ), 'no_zip' );
		}
		if ( '' !== $passphrase && strlen( $passphrase ) < 12 ) {
			return $this->failure( __( 'The encryption passphrase must be at least 12 characters. Nothing was backed up.', 'ab-security-shield' ), 'weak_passphrase' );
		}
		if ( '' !== $passphrase && 'manual' !== $trigger ) {
			return $this->failure( __( 'Encryption is only available for manual backups: a passphrase cannot be supplied unattended without storing it.', 'ab-security-shield' ), 'encryption_manual_only' );
		}

		$include_db    = in_array( $type, array( 'full', 'database', 'pre_update' ), true );
		$include_files = in_array( $type, array( 'full', 'files', 'pre_update' ), true );

		// Collect the file list first so disk space can be
		// estimated before writing anything.
		$collected = array(
			'files'              => array(),
			'dirs'               => array(),
			'bytes'              => 0,
			'skipped_large'      => array(),
			'skipped_symlinks'   => 0,
			'skipped_unreadable' => 0,
		);
		if ( $include_files ) {
			$roots = self::FILE_ROOTS;
			if ( 'pre_update' === $type ) {
				$component = isset( $args['component_dir'] ) ? trim( str_replace( '\\', '/', (string) $args['component_dir'] ), '/' ) : '';
				if ( '' === $component ) {
					// Single-file plugin: database-only pre-update backup.
					$roots = array();
				} elseif ( 1 !== preg_match( '#^(plugins|themes)/[A-Za-z0-9._-]+$#', $component ) ) {
					return $this->failure( __( 'Invalid component directory for the pre-update backup.', 'ab-security-shield' ), 'bad_component' );
				} else {
					$roots = array( $component );
				}
			}
			$collected = $this->collect_files( $roots );
		}

		$db_estimate = $include_db ? $this->estimate_database_bytes() : 0;
		$needed      = (int) ( ( $collected['bytes'] + $db_estimate ) * 1.2 ) + 10485760;
		$free        = $this->free_disk_bytes();
		if ( null !== $free && $free < $needed ) {
			return $this->failure(
				sprintf(
					/* translators: 1: estimated bytes needed, 2: free bytes. */
					__( 'Not enough free disk space for this backup (estimated %1$s needed, %2$s free). Free space or reduce the backup type, then try again. Nothing was written.', 'ab-security-shield' ),
					size_format( $needed ),
					size_format( $free )
				),
				'disk_space'
			);
		}

		if ( ! $this->ensure_protected_dir( $this->backup_dir ) ) {
			return $this->failure( __( 'The backup directory could not be created or protected. Nothing was backed up.', 'ab-security-shield' ), 'storage' );
		}

		$id       = '';
		$item_dir = '';
		for ( $attempt = 0; $attempt < 3; $attempt++ ) {
			try {
				$candidate = bin2hex( random_bytes( 16 ) );
			} catch ( Throwable $e ) {
				return $this->failure( __( 'No secure random source is available, so backup storage cannot be created safely.', 'ab-security-shield' ), 'no_random' );
			}
			$candidate_dir = $this->backup_dir . $candidate . '/';
			if ( ! file_exists( $candidate_dir ) && ! is_link( rtrim( $candidate_dir, '/' ) ) ) {
				$id       = $candidate;
				$item_dir = $candidate_dir;
				break;
			}
		}
		if ( '' === $id || ! $this->ensure_protected_dir( $item_dir, true ) ) {
			return $this->failure( __( 'The backup storage directory could not be created.', 'ab-security-shield' ), 'storage' );
		}

		if ( function_exists( 'wp_raise_memory_limit' ) ) {
			wp_raise_memory_limit( 'admin' );
		}

		$manifest = array(
			'format'             => self::FORMAT,
			'format_version'     => self::FORMAT_VERSION,
			'id'                 => $id,
			'created_at'         => $this->now(),
			'type'               => $type,
			'trigger'            => $trigger,
			'label'              => $label,
			'site_url'           => function_exists( 'home_url' ) ? home_url( '/' ) : '',
			'wordpress_version'  => isset( $GLOBALS['wp_version'] ) ? (string) $GLOBALS['wp_version'] : '',
			'plugin_version'     => defined( 'ABSS_VERSION' ) ? ABSS_VERSION : '',
			'php_version'        => PHP_VERSION,
			'table_prefix'       => $include_db ? $this->db_prefix() : '',
			'tables'             => array(),
			'table_rows'         => array(),
			'database_file'      => '',
			'database_sha256'    => '',
			'database_bytes'     => 0,
			'files'              => array(),
			'dirs'               => $collected['dirs'],
			'files_count'        => 0,
			'files_bytes'        => 0,
			'skipped_large'      => $collected['skipped_large'],
			'skipped_symlinks'   => $collected['skipped_symlinks'],
			'skipped_unreadable' => $collected['skipped_unreadable'],
			'encrypted'          => '' !== $passphrase,
		);

		$zip_path = $item_dir . self::ARCHIVE_NAME;
		$zip      = new ZipArchive();
		if ( true !== $zip->open( $zip_path, ZipArchive::CREATE | ZipArchive::EXCL ) ) {
			$this->remove_backup_dir( $item_dir );
			return $this->failure( __( 'The backup archive could not be created.', 'ab-security-shield' ), 'zip_open' );
		}

		$dump_path = '';
		if ( $include_db ) {
			$dump_path = $item_dir . 'database.sql.tmp';
			$dump      = $this->dump_database( $dump_path );
			if ( ! $dump['ok'] ) {
				$zip->close();
				$this->remove_backup_dir( $item_dir );
				return $this->failure( $dump['error'], 'db_dump' );
			}
			$manifest['tables']          = $dump['tables'];
			$manifest['table_rows']      = $dump['table_rows'];
			$manifest['database_file']   = 'database.sql';
			$manifest['database_bytes']  = (int) filesize( $dump_path );
			$manifest['database_sha256'] = (string) $this->hash_file( $dump_path );
			$zip->addFile( $dump_path, 'database.sql' );
		}

		foreach ( $collected['files'] as $relative => $full ) {
			$hash = $this->hash_file( $full );
			$size = filesize( $full );
			if ( null === $hash || false === $size ) {
				++$manifest['skipped_unreadable'];
				continue;
			}
			if ( ! $zip->addFile( $full, 'files/' . $relative ) ) {
				++$manifest['skipped_unreadable'];
				continue;
			}
			$manifest['files'][ $relative ] = array(
				'size'   => (int) $size,
				'sha256' => $hash,
			);
			$manifest['files_bytes']       += (int) $size;
		}
		$manifest['files_count'] = count( $manifest['files'] );

		$manifest_json = wp_json_encode( $manifest, JSON_PRETTY_PRINT );
		if ( false === $manifest_json || ! $zip->addFromString( self::MANIFEST_NAME, $manifest_json ) ) {
			$zip->close();
			$this->remove_backup_dir( $item_dir );
			return $this->failure( __( 'The backup manifest could not be written.', 'ab-security-shield' ), 'manifest' );
		}
		if ( ! $zip->close() ) {
			$this->remove_backup_dir( $item_dir );
			return $this->failure( __( 'The backup archive could not be finished (disk full or file changed during backup?). Nothing was kept.', 'ab-security-shield' ), 'zip_close' );
		}
		if ( '' !== $dump_path && is_file( $dump_path ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Removing the temporary dump after it is inside the archive.
			@unlink( $dump_path );
		}

		$archive_path = $zip_path;
		if ( '' !== $passphrase ) {
			$encrypted_path = $item_dir . self::ENCRYPTED_NAME;
			$encrypted      = self::encrypt_file( $zip_path, $encrypted_path, $passphrase );
			if ( ! $encrypted['ok'] ) {
				$this->remove_backup_dir( $item_dir );
				return $this->failure( $encrypted['error'], 'encrypt' );
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Removing the plaintext archive after encryption.
			@unlink( $zip_path );
			$archive_path = $encrypted_path;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- Backups contain the full database; owner-only.
		@chmod( $archive_path, 0600 );

		$sidecar                   = $manifest;
		$sidecar['archive_file']   = basename( $archive_path );
		$sidecar['archive_bytes']  = (int) filesize( $archive_path );
		$sidecar['archive_sha256'] = (string) $this->hash_file( $archive_path );
		if ( ! $this->write_sidecar( $item_dir, $sidecar ) ) {
			$this->remove_backup_dir( $item_dir );
			return $this->failure( __( 'The backup metadata could not be written, so the backup was discarded rather than kept unverifiable.', 'ab-security-shield' ), 'manifest' );
		}

		$this->save_state(
			array(
				'last_backup_at' => $this->now(),
				'last_backup_id' => $id,
				'last_trigger'   => $trigger,
				'last_error'     => '',
			)
		);
		$this->log_event(
			'backup_created',
			sprintf(
				/* translators: 1: backup type, 2: trigger, 3: archive size, 4: file count, 5: table count. */
				__( 'Backup created (%1$s, %2$s): %3$s, %4$d files, %5$d database tables.', 'ab-security-shield' ),
				$type,
				$trigger,
				size_format( $sidecar['archive_bytes'] ),
				$manifest['files_count'],
				count( $manifest['tables'] )
			)
		);

		if ( 'pre_restore' !== $trigger ) {
			$this->prune_retention();
		} else {
			$this->prune_pre_restore();
		}

		return array(
			'ok'       => true,
			'id'       => $id,
			'error'    => '',
			'manifest' => $sidecar,
		);
	}

	/**
	 * Collect files under the given wp-content-relative
	 * roots. Symlinks are skipped (never followed), cache /
	 * temp / own-storage directories are excluded, and
	 * files over the configured per-file cap are skipped
	 * and reported in the manifest.
	 *
	 * @param string[] $roots wp-content-relative directories.
	 * @return array<string,mixed>
	 */
	private function collect_files( array $roots ) {
		$max_bytes = max( 1, (int) Settings::get( 'backup_max_file_mb', 100 ) ) * 1048576;
		$result    = array(
			'files'              => array(),
			'dirs'               => array(),
			'bytes'              => 0,
			'skipped_large'      => array(),
			'skipped_symlinks'   => 0,
			'skipped_unreadable' => 0,
		);
		foreach ( $roots as $root ) {
			$full_root = $this->content_dir . $root;
			if ( is_link( $full_root ) || ! is_dir( $full_root ) ) {
				continue;
			}
			$this->collect_from_dir( $full_root, $root, $max_bytes, $result );
		}
		sort( $result['dirs'] );
		return $result;
	}

	/**
	 * Recursive file collection (bounded by the filesystem
	 * itself; unreadable entries are counted, not fatal).
	 *
	 * @param string              $full_dir  Absolute directory.
	 * @param string              $relative  wp-content-relative directory.
	 * @param int                 $max_bytes Per-file cap.
	 * @param array<string,mixed> $result    Accumulator (by reference).
	 * @return void
	 */
	private function collect_from_dir( $full_dir, $relative, $max_bytes, array &$result ) {
		$result['dirs'][] = $relative;
		$entries          = scandir( $full_dir );
		if ( false === $entries ) {
			++$result['skipped_unreadable'];
			return;
		}
		sort( $entries );
		foreach ( $entries as $entry ) {
			if ( '.' === $entry || '..' === $entry ) {
				continue;
			}
			$full = $full_dir . '/' . $entry;
			$rel  = $relative . '/' . $entry;
			if ( is_link( $full ) ) {
				++$result['skipped_symlinks'];
				continue;
			}
			if ( is_dir( $full ) ) {
				if ( in_array( $entry, self::EXCLUDED_DIRS, true ) ) {
					continue;
				}
				// Never include backup/quarantine storage even
				// if it was relocated inside a backed-up root.
				$real = realpath( $full );
				if ( false !== $real && $this->is_own_storage( $real ) ) {
					continue;
				}
				$this->collect_from_dir( $full, $rel, $max_bytes, $result );
				continue;
			}
			if ( ! is_file( $full ) || ! is_readable( $full ) ) {
				++$result['skipped_unreadable'];
				continue;
			}
			$size = filesize( $full );
			if ( false === $size ) {
				++$result['skipped_unreadable'];
				continue;
			}
			if ( $size > $max_bytes ) {
				if ( count( $result['skipped_large'] ) < 50 ) {
					$result['skipped_large'][] = $rel;
				}
				continue;
			}
			$result['files'][ $rel ] = $full;
			$result['bytes']        += (int) $size;
		}
	}

	/**
	 * Whether a real path is inside this plugin's backup or
	 * quarantine storage.
	 *
	 * @param string $real Real path.
	 * @return bool
	 */
	private function is_own_storage( $real ) {
		foreach ( array( $this->backup_dir, $this->content_dir . Quarantine::DIR_NAME . '/' ) as $dir ) {
			$dir_real = realpath( $dir );
			if ( false !== $dir_real
				&& ( $real === $dir_real || 0 === strpos( $real . '/', rtrim( $dir_real, '/' ) . '/' ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Database handle.
	 *
	 * @return object
	 */
	private function db() {
		if ( null !== $this->db ) {
			return $this->db;
		}
		global $wpdb;
		return $wpdb;
	}

	/**
	 * Table prefix of this site (the current blog).
	 *
	 * @return string
	 */
	private function db_prefix() {
		$db = $this->db();
		return isset( $db->prefix ) ? (string) $db->prefix : '';
	}

	/**
	 * Base table prefix (network prefix on multisite).
	 * Falls back to the blog prefix when the handle does
	 * not expose one.
	 *
	 * @return string
	 */
	private function db_base_prefix() {
		$db = $this->db();
		return isset( $db->base_prefix ) && '' !== (string) $db->base_prefix
			? (string) $db->base_prefix : $this->db_prefix();
	}

	/**
	 * Whether this install is multisite.
	 *
	 * @return bool
	 */
	private static function is_multisite_install() {
		return function_exists( 'is_multisite' ) && is_multisite();
	}

	/**
	 * Every table/view in the database, name => type
	 * ('BASE TABLE' or 'VIEW'), from SHOW FULL TABLES
	 * with a SHOW TABLES fallback. This is the inventory
	 * the exact restore allowlist is checked against;
	 * names alone never grant scope (see
	 * table_name_in_scope() for the boundary rules that
	 * keep sibling tables out of the inventory route).
	 *
	 * @return array<string,string>
	 */
	private function table_inventory() {
		$db        = $this->db();
		$inventory = array();
		try {
			$rows = $db->get_results( 'SHOW FULL TABLES', ARRAY_N );
			if ( is_array( $rows ) && array() !== $rows ) {
				foreach ( $rows as $row ) {
					$name = isset( $row[0] ) ? (string) $row[0] : '';
					if ( '' !== $name ) {
						$inventory[ $name ] = isset( $row[1] )
							? strtoupper( (string) $row[1] ) : 'BASE TABLE';
					}
				}
				return $inventory;
			}
			$names = $db->get_col( 'SHOW TABLES' );
			foreach ( is_array( $names ) ? $names : array() as $name ) {
				$name = (string) $name;
				if ( '' !== $name ) {
					$inventory[ $name ] = 'BASE TABLE';
				}
			}
		} catch ( Throwable $e ) {
			return array();
		}
		return $inventory;
	}

	/**
	 * Whether a table name belongs to the current blog
	 * under the exact restore allowlist:
	 *
	 * - prefix + an exact core blog suffix, or a global /
	 *   multisite-global suffix when restoring the site
	 *   whose prefix is the base prefix;
	 * - prefix + a known plugin table pattern
	 *   (KNOWN_PLUGIN_TABLE_PREFIXES);
	 * - or a table already in this blog's inventory.
	 *
	 * Prefix-extension siblings are refused before any
	 * of those routes: a numeric segment after the prefix
	 * (wp_2_posts is subsite 2 when the prefix is wp_;
	 * subsite tables are only in scope when the current
	 * blog prefix is wp_2_), and a core suffix behind an
	 * extra segment (wp_shop_users / wp_shop_postmeta /
	 * wp_shop_posts_backup are another install's tables,
	 * not this blog's). The unavoidable residual is a
	 * sibling table whose name is indistinguishable from
	 * a current-blog plugin table (wp_shop_orders when
	 * the prefix is wp_ and that table already exists):
	 * no name-based rule can separate it from a shop
	 * plugin's own table, so the inventory route admits
	 * it and the manifest must still declare it.
	 *
	 * @param string                 $table        Table name.
	 * @param string                 $prefix       Current blog prefix.
	 * @param string|null            $base_prefix  Base prefix; null derives
	 *                                             it from a numeric blog
	 *                                             prefix (wp_2_ => wp_).
	 * @param bool                   $is_multisite Multisite install.
	 * @param array<string,int>|null $inventory    Flipped set of existing
	 *                                             base-table names, or null
	 *                                             when inventory is unknown.
	 * @return bool
	 */
	private static function table_name_in_scope( $table, $prefix, $base_prefix = null, $is_multisite = false, $inventory = null ) {
		$table  = (string) $table;
		$prefix = (string) $prefix;
		if ( '' === $prefix || strlen( $table ) > 64
			|| 1 !== preg_match( '/^[A-Za-z0-9_]+$/', $table )
			|| 0 !== strpos( $table, $prefix ) ) {
			return false;
		}
		$suffix = substr( $table, strlen( $prefix ) );
		if ( '' === $suffix || '_' === $suffix[0] ) {
			return false;
		}
		if ( null === $base_prefix ) {
			// Static callers may not know the base prefix:
			// a trailing numeric segment is a multisite
			// blog prefix (wp_2_ is blog 2 of base wp_).
			$base_prefix  = $prefix;
			$is_multisite = $is_multisite
				|| 1 === preg_match( '/^(.+_)[0-9]+_$/', $prefix, $m );
			if ( isset( $m[1] ) ) {
				$base_prefix = $m[1];
			}
		}

		// Subsite / prefix-extension segment: wp_2_* is
		// never the current blog's table when the current
		// prefix is wp_ (when restoring blog 2 the prefix
		// itself is wp_2_ and the suffix is plain).
		if ( 1 === preg_match( '/^[0-9]+(?:_|$)/', $suffix ) ) {
			return false;
		}

		if ( in_array( $suffix, self::CORE_BLOG_TABLE_SUFFIXES, true ) ) {
			return true;
		}
		if ( in_array( $suffix, self::CORE_GLOBAL_TABLE_SUFFIXES, true ) ) {
			// Global tables live under the base prefix:
			// in scope only for the main/single site.
			return $prefix === $base_prefix;
		}
		if ( in_array( $suffix, self::CORE_MS_GLOBAL_TABLE_SUFFIXES, true ) ) {
			if ( $prefix !== $base_prefix ) {
				return false;
			}
			if ( $is_multisite ) {
				return true;
			}
			// Single site: a leftover network table is
			// only in scope if it actually exists here.
			return null !== $inventory && isset( $inventory[ $table ] );
		}

		// Another install's core table behind an extra
		// segment: wp_shop_users, wp_old_options,
		// wp_shop_posts_backup. Checked before plugin
		// patterns and inventory, so an existing sibling
		// table can never ride either route in.
		$core = implode(
			'|',
			array_merge(
				self::CORE_BLOG_TABLE_SUFFIXES,
				self::CORE_GLOBAL_TABLE_SUFFIXES,
				self::CORE_MS_GLOBAL_TABLE_SUFFIXES
			)
		);
		if ( 1 === preg_match( '/^[^_]+(?:_[^_]+)*_(?:' . $core . ')(?:_|$)/', $suffix ) ) {
			return false;
		}

		foreach ( self::KNOWN_PLUGIN_TABLE_PREFIXES as $pattern ) {
			if ( 0 === strpos( $suffix, $pattern ) ) {
				$rest = substr( $suffix, strlen( $pattern ) );
				return '' !== $rest
					&& 1 !== preg_match( '/^[0-9]+(?:_|$)/', $rest );
			}
		}

		return null !== $inventory && isset( $inventory[ $table ] );
	}

	/**
	 * Scope validator bound to this blog: prefix, base
	 * prefix, multisite state and the live table
	 * inventory (base tables only; views are never
	 * restore targets).
	 *
	 * @param array<string,int>|null $inventory_override Flipped inventory set
	 *                                                    to use instead of
	 *                                                    querying (backup
	 *                                                    creation passes its
	 *                                                    own, views included
	 *                                                    so they can be
	 *                                                    counted as skipped).
	 * @return callable(string):bool
	 */
	private function restore_table_validator( $inventory_override = null ) {
		$prefix       = $this->db_prefix();
		$base_prefix  = $this->db_base_prefix();
		$is_multisite = self::is_multisite_install();
		$inventory    = array();
		if ( null !== $inventory_override ) {
			$inventory = $inventory_override;
		} else {
			foreach ( $this->table_inventory() as $name => $type ) {
				if ( 'VIEW' !== $type ) {
					$inventory[ $name ] = 1;
				}
			}
		}
		// Core tables $wpdb knows about count as inventory
		// even if SHOW TABLES was unavailable, so a
		// legitimate restore is not refused on a host
		// where the inventory query fails.
		$db = $this->db();
		foreach ( array( 'tables', 'global_tables', 'ms_global_tables' ) as $property ) {
			if ( isset( $db->$property ) && is_array( $db->$property ) ) {
				foreach ( $db->$property as $suffix ) {
					if ( is_string( $suffix ) && '' !== $suffix ) {
						$inventory[ $prefix . $suffix ]      = 1;
						$inventory[ $base_prefix . $suffix ] = 1;
					}
				}
			}
		}

		return static function ( $table ) use ( $prefix, $base_prefix, $is_multisite, $inventory ) {
			return self::table_name_in_scope(
				$table,
				$prefix,
				$base_prefix,
				$is_multisite,
				$inventory
			);
		};
	}

	/**
	 * Tables to back up: this blog's tables under the
	 * same exact scope rules as restore (so a backup
	 * never contains subsite/sibling tables its own
	 * restore would refuse), or every table when the
	 * owner opted in. Views are skipped (their
	 * definition references other tables; recreate them
	 * manually if needed).
	 *
	 * @return array{tables:string[],views_skipped:int}
	 */
	private function database_tables() {
		$all           = (bool) Settings::get( 'backup_include_all_tables', false );
		$inventory     = $this->table_inventory();
		$in_scope      = $this->restore_table_validator( array_fill_keys( array_keys( $inventory ), 1 ) );
		$tables        = array();
		$views_skipped = 0;
		foreach ( $inventory as $name => $type ) {
			if ( ! $all && ! $in_scope( $name ) ) {
				continue;
			}
			if ( 'VIEW' === $type ) {
				++$views_skipped;
				continue;
			}
			$tables[] = $name;
		}
		sort( $tables );
		return array(
			'tables'        => $tables,
			'views_skipped' => $views_skipped,
		);
	}

	/**
	 * Rough database size estimate for the disk check.
	 * Returns 0 when it cannot be estimated (the check then
	 * only covers files; a full disk still fails honestly
	 * during the write).
	 *
	 * @return int
	 */
	private function estimate_database_bytes() {
		try {
			$db       = $this->db();
			$rows     = $db->get_results( 'SHOW TABLE STATUS', ARRAY_A );
			$total    = 0;
			$all      = (bool) Settings::get( 'backup_include_all_tables', false );
			$in_scope = $this->restore_table_validator();
			foreach ( is_array( $rows ) ? $rows : array() as $row ) {
				$name = isset( $row['Name'] ) ? (string) $row['Name'] : '';
				if ( ! $all && ! $in_scope( $name ) ) {
					continue;
				}
				$total += (int) ( isset( $row['Data_length'] ) ? $row['Data_length'] : 0 )
					+ (int) ( isset( $row['Index_length'] ) ? $row['Index_length'] : 0 );
			}
			return $total;
		} catch ( Throwable $e ) {
			return 0;
		}
	}

	/**
	 * Free disk bytes for the backup directory, or null
	 * when unknown.
	 *
	 * @return int|null
	 */
	private function free_disk_bytes() {
		$dir = is_dir( $this->backup_dir ) ? $this->backup_dir : $this->content_dir;
		try {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- disk_free_space() warns on some hosts; unknown free space is handled.
			$free = @disk_free_space( $dir );
		} catch ( Throwable $e ) {
			$free = false;
		}
		return false !== $free ? (int) $free : null;
	}

	/**
	 * Stream a SQL dump of the selected tables to a file.
	 * Rows are read in batches and INSERT statements are
	 * chunked, so memory stays bounded on large tables.
	 *
	 * @param string $path Destination file.
	 * @return array{ok:bool,error:string,tables:string[],table_rows:array<string,int>}
	 */
	private function dump_database( $path ) {
		$db     = $this->db();
		$info   = $this->database_tables();
		$tables = $info['tables'];
		if ( array() === $tables ) {
			return array(
				'ok'         => false,
				'error'      => __( 'No database tables were found to back up.', 'ab-security-shield' ),
				'tables'     => array(),
				'table_rows' => array(),
			);
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- Streaming the database dump to a file inside protected backup storage.
		$handle = @fopen( $path, 'wb' );
		if ( false === $handle ) {
			return array(
				'ok'         => false,
				'error'      => __( 'The database dump file could not be created.', 'ab-security-shield' ),
				'tables'     => array(),
				'table_rows' => array(),
			);
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- The dump contains the full database; owner-only.
		@chmod( $path, 0600 );

		$write = static function ( $text ) use ( $handle ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			return false !== fwrite( $handle, $text );
		};

		$header = "-- AB Security Shield database backup\n"
			. '-- Created: ' . gmdate( 'Y-m-d H:i:s' ) . " UTC\n"
			. '-- Table prefix: ' . $this->db_prefix() . "\n"
			. ( $info['views_skipped'] > 0 ? '-- Views skipped: ' . $info['views_skipped'] . " (recreate manually if needed)\n" : '' )
			. "SET FOREIGN_KEY_CHECKS=0;\n";
		if ( ! $write( $header ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			fclose( $handle );
			return $this->dump_failure();
		}

		$table_rows = array();
		foreach ( $tables as $table ) {
			$create = $db->get_row( $db->prepare( 'SHOW CREATE TABLE %i', $table ), ARRAY_N );
			if ( ! is_array( $create ) || ! isset( $create[1] ) || '' === (string) $create[1] ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
				fclose( $handle );
				return $this->dump_failure(
					sprintf(
						/* translators: %s: table name. */
						__( 'The structure of table %s could not be read, so the backup was aborted rather than kept incomplete.', 'ab-security-shield' ),
						$table
					)
				);
			}
			$sql = "-- Table: {$table}\n"
				. 'DROP TABLE IF EXISTS `' . $table . "`;\n"
				. rtrim( (string) $create[1], "; \t\r\n" ) . ";\n";
			if ( ! $write( $sql ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
				fclose( $handle );
				return $this->dump_failure();
			}

			$rows_total = 0;
			$offset     = 0;
			while ( true ) {
				$rows = $db->get_results(
					$db->prepare( 'SELECT * FROM %i LIMIT %d OFFSET %d', $table, self::DB_BATCH_ROWS, $offset ),
					ARRAY_A
				);
				if ( ! is_array( $rows ) ) {
					// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
					fclose( $handle );
					return $this->dump_failure();
				}
				if ( array() === $rows ) {
					break;
				}
				$columns = array_keys( $rows[0] );
				$prefix  = 'INSERT INTO `' . $table . '` (`' . implode( '`,`', $columns ) . '`) VALUES ';
				$chunk   = '';
				foreach ( $rows as $row ) {
					$values = array();
					foreach ( $columns as $column ) {
						$values[] = self::sql_value( isset( $row[ $column ] ) ? $row[ $column ] : null );
					}
					$tuple = '(' . implode( ',', $values ) . ')';
					if ( '' !== $chunk && strlen( $chunk ) + strlen( $tuple ) > self::DB_INSERT_BYTES ) {
						if ( ! $write( $prefix . $chunk . ";\n" ) ) {
							// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
							fclose( $handle );
							return $this->dump_failure();
						}
						$chunk = '';
					}
					$chunk .= ( '' === $chunk ? '' : ',' ) . $tuple;
					++$rows_total;
				}
				if ( '' !== $chunk && ! $write( $prefix . $chunk . ";\n" ) ) {
					// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
					fclose( $handle );
					return $this->dump_failure();
				}
				$offset += count( $rows );
				if ( count( $rows ) < self::DB_BATCH_ROWS ) {
					break;
				}
			}
			$table_rows[ $table ] = $rows_total;
		}

		if ( ! $write( "SET FOREIGN_KEY_CHECKS=1;\n" ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			fclose( $handle );
			return $this->dump_failure();
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
		fclose( $handle );

		return array(
			'ok'         => true,
			'error'      => '',
			'tables'     => $tables,
			'table_rows' => $table_rows,
		);
	}

	/**
	 * Standard dump failure result.
	 *
	 * @param string $error Optional specific error.
	 * @return array{ok:bool,error:string,tables:array,table_rows:array}
	 */
	private function dump_failure( $error = '' ) {
		return array(
			'ok'         => false,
			'error'      => '' !== $error ? $error : __( 'Writing the database dump failed (disk full?). The backup was aborted.', 'ab-security-shield' ),
			'tables'     => array(),
			'table_rows' => array(),
		);
	}

	/**
	 * SQL literal for one value. Binary strings (invalid
	 * UTF-8 or control bytes) become hex literals so they
	 * survive the round trip byte-for-byte; text is escaped
	 * with MySQL string escapes.
	 *
	 * @param mixed $value Raw value from $wpdb.
	 * @return string
	 */
	public static function sql_value( $value ) {
		if ( null === $value ) {
			return 'NULL';
		}
		if ( is_bool( $value ) ) {
			return $value ? '1' : '0';
		}
		if ( is_int( $value ) || is_float( $value ) ) {
			return (string) $value;
		}
		$value = (string) $value;
		if ( 1 !== preg_match( '//u', $value )
			|| 1 === preg_match( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $value ) ) {
			return "X'" . bin2hex( $value ) . "'";
		}
		$escaped = str_replace(
			array( '\\', "'", '"', "\0", "\n", "\r", "\x1A" ),
			array( '\\\\', "\\'", '\\"', '\\0', '\\n', '\\r', '\\Z' ),
			$value
		);
		return "'" . $escaped . "'";
	}

	/**
	 * All stored backups, newest first. Reads sidecar
	 * manifests only; archives are not opened for listing.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public function list_backups() {
		$backups = array();
		if ( ! is_dir( $this->backup_dir ) ) {
			return $backups;
		}
		$entries = scandir( $this->backup_dir );
		foreach ( false !== $entries ? $entries : array() as $entry ) {
			if ( 1 !== preg_match( '/^[a-f0-9]{32}$/', $entry ) ) {
				continue;
			}
			$manifest = $this->read_sidecar( $entry );
			if ( null !== $manifest ) {
				$backups[] = $manifest;
			}
		}
		usort(
			$backups,
			static function ( $a, $b ) {
				return (int) $b['created_at'] <=> (int) $a['created_at'];
			}
		);
		return $backups;
	}

	/**
	 * One backup manifest by ID, or null.
	 *
	 * @param string $id Backup ID (random hex).
	 * @return array<string,mixed>|null
	 */
	public function get_backup( $id ) {
		if ( 1 !== preg_match( '/^[a-f0-9]{32}$/', (string) $id ) ) {
			return null;
		}
		return $this->read_sidecar( (string) $id );
	}

	/**
	 * Read and minimally validate a sidecar manifest.
	 *
	 * @param string $id Backup ID.
	 * @return array<string,mixed>|null
	 */
	private function read_sidecar( $id ) {
		$path = $this->backup_dir . $id . '/' . self::MANIFEST_NAME;
		if ( is_link( $path ) || ! is_file( $path ) ) {
			return null;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading this plugin's own small manifest file.
		$json = file_get_contents( $path );
		if ( false === $json ) {
			return null;
		}
		$manifest = json_decode( $json, true );
		if ( ! is_array( $manifest )
			|| self::FORMAT !== ( isset( $manifest['format'] ) ? $manifest['format'] : '' )
			|| ! isset( $manifest['created_at'], $manifest['type'], $manifest['archive_file'] ) ) {
			return null;
		}
		$manifest['id'] = $id;
		return $manifest;
	}

	/**
	 * Write the sidecar manifest (0600).
	 *
	 * @param string              $item_dir Backup directory.
	 * @param array<string,mixed> $manifest Manifest.
	 * @return bool
	 */
	private function write_sidecar( $item_dir, array $manifest ) {
		$json = wp_json_encode( $manifest, JSON_PRETTY_PRINT );
		if ( false === $json ) {
			return false;
		}
		$path = $item_dir . self::MANIFEST_NAME;
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- Writing this plugin's own backup manifest.
		if ( false === @file_put_contents( $path, $json ) ) {
			return false;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- Manifest describes a full-database backup; owner-only.
		@chmod( $path, 0600 );
		return true;
	}

	/**
	 * Archive path + download filename for a backup, or
	 * null. The archive hash is verified before download
	 * so a tampered/corrupt archive is never handed out as
	 * a good backup.
	 *
	 * @param string $id Backup ID.
	 * @return array{path:string,filename:string,bytes:int}|null
	 */
	public function download_info( $id ) {
		$manifest = $this->get_backup( $id );
		if ( null === $manifest ) {
			return null;
		}
		$archive = isset( $manifest['archive_file'] ) ? (string) $manifest['archive_file'] : '';
		if ( ! in_array( $archive, array( self::ARCHIVE_NAME, self::ENCRYPTED_NAME ), true ) ) {
			return null;
		}
		$path = $this->backup_dir . $id . '/' . $archive;
		if ( is_link( $path ) || ! is_file( $path ) ) {
			return null;
		}
		$hash = $this->hash_file( $path );
		if ( null === $hash || ! isset( $manifest['archive_sha256'] )
			|| ! hash_equals( (string) $manifest['archive_sha256'], $hash ) ) {
			return null;
		}
		$date     = gmdate( 'Ymd-His', (int) $manifest['created_at'] );
		$filename = 'abss-backup-' . $date . '-' . substr( (string) $id, 0, 8 )
			. ( self::ENCRYPTED_NAME === $archive ? '.zip.enc' : '.zip' );
		return array(
			'path'     => $path,
			'filename' => $filename,
			'bytes'    => (int) filesize( $path ),
		);
	}

	/**
	 * Permanently delete one backup. Explicit confirm
	 * required; retention pruning uses the internal path.
	 *
	 * @param string $id      Backup ID.
	 * @param bool   $confirm Explicit admin confirmation.
	 * @return array<string,mixed>
	 */
	public function delete_backup( $id, $confirm = false ) {
		if ( ! $confirm ) {
			return $this->failure( __( 'Deleting a backup requires explicit confirmation. Nothing was deleted.', 'ab-security-shield' ), 'confirm' );
		}
		if ( null === $this->get_backup( $id ) ) {
			return $this->failure( __( 'That backup does not exist.', 'ab-security-shield' ), 'not_found' );
		}
		if ( ! $this->acquire_lock() ) {
			return $this->failure( __( 'Another backup or restore is already running.', 'ab-security-shield' ), 'already_running' );
		}
		try {
			$this->remove_backup_dir( $this->backup_dir . $id . '/' );
			$gone = null === $this->get_backup( $id );
			if ( $gone ) {
				$this->log_event(
					'backup_deleted',
					__( 'A backup was permanently deleted by an administrator.', 'ab-security-shield' )
				);
			}
			return $gone
				? array(
					'ok'    => true,
					'id'    => (string) $id,
					'error' => '',
				)
				: $this->failure( __( 'The backup could not be deleted completely. Check file permissions.', 'ab-security-shield' ), 'delete_failed' );
		} finally {
			$this->release_lock();
		}
	}

	/**
	 * Retention: keep the newest N manual/scheduled/
	 * pre-update backups, delete older ones. Only this
	 * plugin's own backup directories are ever removed.
	 *
	 * @return int Number deleted.
	 */
	private function prune_retention() {
		$keep    = max( 1, (int) Settings::get( 'backup_retention', 5 ) );
		$regular = array();
		foreach ( $this->list_backups() as $backup ) {
			if ( 'pre_restore' !== ( isset( $backup['trigger'] ) ? $backup['trigger'] : '' ) ) {
				$regular[] = $backup;
			}
		}
		$deleted = 0;
		foreach ( array_slice( $regular, $keep ) as $old ) {
			$this->remove_backup_dir( $this->backup_dir . $old['id'] . '/' );
			if ( null === $this->get_backup( $old['id'] ) ) {
				++$deleted;
			}
		}
		if ( $deleted > 0 ) {
			$this->log_event(
				'backup_deleted',
				sprintf(
					/* translators: %d: number of old backups deleted by retention. */
					__( 'Backup retention deleted %d old backup(s).', 'ab-security-shield' ),
					$deleted
				)
			);
		}
		return $deleted;
	}

	/**
	 * Pre-restore safety backups are kept separately: the
	 * newest three, so a restore never deletes the safety
	 * copy it just made via regular retention.
	 *
	 * @return void
	 */
	private function prune_pre_restore() {
		$safety = array();
		foreach ( $this->list_backups() as $backup ) {
			if ( 'pre_restore' === ( isset( $backup['trigger'] ) ? $backup['trigger'] : '' ) ) {
				$safety[] = $backup;
			}
		}
		foreach ( array_slice( $safety, 3 ) as $old ) {
			$this->remove_backup_dir( $this->backup_dir . $old['id'] . '/' );
		}
	}

	/**
	 * Counts for weekly report / hub status (counts and
	 * age only — never paths, sizes or contents).
	 *
	 * @return array<string,int>
	 */
	public function summary_counts() {
		$backups = $this->list_backups();
		$state   = get_option( self::STATE_OPTION, array() );
		$state   = is_array( $state ) ? $state : array();
		return array(
			'backups'         => count( $backups ),
			'last_backup_at'  => array() !== $backups ? (int) $backups[0]['created_at'] : 0,
			'last_restore_at' => isset( $state['last_restore_at'] ) ? (int) $state['last_restore_at'] : 0,
		);
	}

	/**
	 * Last-run state.
	 *
	 * @return array<string,mixed>
	 */
	public function get_state() {
		$state = get_option( self::STATE_OPTION, array() );
		return is_array( $state ) ? $state : array();
	}

	/**
	 * Merge into the state option.
	 *
	 * @param array<string,mixed> $values Values.
	 * @return void
	 */
	private function save_state( array $values ) {
		update_option( self::STATE_OPTION, array_merge( $this->get_state(), $values ), false );
	}

	/**
	 * Restore a backup. Admin action only (capability +
	 * nonce in the handler); the typed confirmation is
	 * checked here as well so no caller can skip it.
	 *
	 * @param string $id           Backup ID.
	 * @param string $confirm_text Must be exactly RESTORE.
	 * @param string $passphrase   For encrypted backups.
	 * @return array<string,mixed> Result with ok/error and
	 *                             safety_backup_id.
	 */
	public function restore_backup( $id, $confirm_text, $passphrase = '' ) {
		if ( 'RESTORE' !== (string) $confirm_text ) {
			return $this->failure( __( 'Restore requires typing RESTORE to confirm. Nothing was changed.', 'ab-security-shield' ), 'confirm' );
		}
		$manifest = $this->get_backup( $id );
		if ( null === $manifest ) {
			return $this->failure( __( 'That backup does not exist.', 'ab-security-shield' ), 'not_found' );
		}
		if ( ! self::zip_available() ) {
			return $this->failure( __( 'The PHP zip extension (ZipArchive) is not available, so backups cannot be restored on this server.', 'ab-security-shield' ), 'no_zip' );
		}
		if ( ! $this->acquire_lock() ) {
			return $this->failure( __( 'Another backup or restore is already running.', 'ab-security-shield' ), 'already_running' );
		}
		try {
			return $this->restore_locked( (string) $id, $manifest, (string) $passphrase );
		} finally {
			$this->release_lock();
		}
	}

	/**
	 * Restore with the lock held. Verification of the whole
	 * archive happens before the safety backup and before
	 * anything is overwritten.
	 *
	 * @param string              $id         Backup ID.
	 * @param array<string,mixed> $manifest   Sidecar manifest.
	 * @param string              $passphrase Encryption passphrase.
	 * @return array<string,mixed>
	 */
	private function restore_locked( $id, array $manifest, $passphrase ) {
		$verified = $this->verify_archive( $id, $manifest, $passphrase );
		if ( ! $verified['ok'] ) {
			$this->log_event(
				'backup_restore_failed',
				sprintf(
					/* translators: %s: failure reason. */
					__( 'Backup restore was refused before changing anything: %s', 'ab-security-shield' ),
					$verified['error']
				)
			);
			return $this->failure( $verified['error'], $verified['code'] );
		}
		$staging      = $verified['staging'];
		$inner        = $verified['manifest'];
		$has_database = '' !== ( isset( $inner['database_file'] ) ? (string) $inner['database_file'] : '' );
		$has_files    = ! empty( $inner['files'] ) || ! empty( $inner['dirs'] );

		// Database prefix must match: rewriting SQL for a
		// different prefix is refused, not attempted. The
		// manifest claim alone is not trusted either —
		// validate_sql_dump() also requires every declared
		// table and statement target to carry this prefix.
		$inner_prefix = isset( $inner['table_prefix'] ) ? (string) $inner['table_prefix'] : '';
		if ( $has_database && $inner_prefix !== $this->db_prefix() ) {
			$this->remove_staging( $staging );
			return $this->failure(
				sprintf(
					/* translators: 1: backup table prefix, 2: site table prefix. */
					__( 'This backup uses table prefix %1$s but this site uses %2$s, so the database restore was refused. Restore it on a site with the same prefix, or migrate the dump manually.', 'ab-security-shield' ),
					$inner_prefix,
					$this->db_prefix()
				),
				'prefix_mismatch'
			);
		}

		// Validate every SQL statement before executing any.
		$dump_path = $staging . 'database.sql';
		if ( $has_database ) {
			$tables     = isset( $inner['tables'] ) && is_array( $inner['tables'] ) ? $inner['tables'] : array();
			$validation = $this->validate_sql_dump( $dump_path, $tables );
			if ( ! $validation['ok'] ) {
				$this->remove_staging( $staging );
				$this->log_event(
					'backup_restore_failed',
					sprintf(
						/* translators: %s: failure reason. */
						__( 'Backup restore was refused: the database dump failed validation (%s). Nothing was changed.', 'ab-security-shield' ),
						$validation['error']
					)
				);
				return $this->failure( $validation['error'], 'sql_validation' );
			}
		}

		// Pre-restore safety backup of the current state.
		$safety_type = 'full';
		if ( $has_database && ! $has_files ) {
			$safety_type = 'database';
		} elseif ( $has_files && ! $has_database ) {
			$safety_type = 'files';
		}
		$safety = $this->create_backup_locked(
			array(
				'type'    => $safety_type,
				'trigger' => 'pre_restore',
				'label'   => 'Before restoring backup ' . substr( $id, 0, 8 ),
			)
		);
		if ( ! $safety['ok'] ) {
			$this->remove_staging( $staging );
			return $this->failure(
				sprintf(
					/* translators: %s: safety backup failure reason. */
					__( 'Restore aborted: the pre-restore safety backup failed (%s). Nothing was changed.', 'ab-security-shield' ),
					$safety['error']
				),
				'safety_backup'
			);
		}
		$safety_id = $safety['id'];

		$maintenance = $this->enable_maintenance_mode();
		$errors      = array();
		$files_done  = 0;
		$tables_done = 0;
		try {
			if ( $has_database ) {
				$db_result   = $this->execute_sql_dump( $dump_path, $maintenance );
				$tables_done = $db_result['tables'];
				// The dump contains the options table as it
				// was when the backup was taken, including
				// this plugin's lock row with its old token.
				// Re-assert our lock so release works and no
				// stale lock blocks the next backup.
				$this->reassert_lock();
				if ( ! $db_result['ok'] ) {
					$errors[] = $db_result['error'];
				}
			}
			if ( array() === $errors && $has_files ) {
				$file_result = $this->restore_files( $staging, $inner, $maintenance );
				$files_done  = $file_result['files'];
				if ( ! $file_result['ok'] ) {
					$errors[] = $file_result['error'];
				}
			}
		} finally {
			$this->disable_maintenance_mode( $maintenance );
			$this->remove_staging( $staging );
		}

		if ( function_exists( 'wp_cache_flush' ) ) {
			wp_cache_flush();
		}

		if ( array() !== $errors ) {
			$this->save_state(
				array(
					'last_restore_at'    => $this->now(),
					'last_restore_error' => implode( ' ', $errors ),
				)
			);
			$this->log_event(
				'backup_restore_failed',
				sprintf(
					/* translators: 1: error, 2: safety backup ID prefix. */
					__( 'Backup restore did not complete: %1$s The pre-restore safety backup (%2$s) holds the state from before the restore; restoring it returns the site to that state.', 'ab-security-shield' ),
					implode( ' ', $errors ),
					substr( $safety_id, 0, 8 )
				)
			);
			$result                     = $this->failure( implode( ' ', $errors ), 'restore_failed' );
			$result['safety_backup_id'] = $safety_id;
			return $result;
		}

		$this->save_state(
			array(
				'last_restore_at'    => $this->now(),
				'last_restore_error' => '',
			)
		);
		$this->log_event(
			'backup_restored',
			sprintf(
				/* translators: 1: backup date, 2: table count, 3: file count, 4: safety backup ID prefix. */
				__( 'Backup from %1$s restored by an administrator (%2$d tables, %3$d files). Pre-restore safety backup: %4$s.', 'ab-security-shield' ),
				gmdate( 'Y-m-d H:i:s', (int) $inner['created_at'] ) . ' UTC',
				$tables_done,
				$files_done,
				substr( $safety_id, 0, 8 )
			)
		);

		return array(
			'ok'               => true,
			'id'               => $id,
			'error'            => '',
			'safety_backup_id' => $safety_id,
			'tables'           => $tables_done,
			'files'            => $files_done,
		);
	}

	/**
	 * Verify an archive end to end and extract it to a
	 * staging directory inside backup storage. Nothing
	 * outside staging is touched here.
	 *
	 * @param string              $id         Backup ID.
	 * @param array<string,mixed> $manifest   Sidecar manifest.
	 * @param string              $passphrase Encryption passphrase.
	 * @return array<string,mixed> ok, error, code, staging, manifest (inner).
	 */
	private function verify_archive( $id, array $manifest, $passphrase ) {
		$archive = isset( $manifest['archive_file'] ) ? (string) $manifest['archive_file'] : '';
		if ( ! in_array( $archive, array( self::ARCHIVE_NAME, self::ENCRYPTED_NAME ), true ) ) {
			return $this->verify_failure( __( 'The backup metadata names an unknown archive file, so it was not trusted.', 'ab-security-shield' ), 'bad_archive' );
		}
		$path = $this->backup_dir . $id . '/' . $archive;
		if ( is_link( $path ) || ! is_file( $path ) ) {
			return $this->verify_failure( __( 'The backup archive file is missing.', 'ab-security-shield' ), 'missing' );
		}
		// Size cap before hashing/decrypting (the encrypted
		// form is only slightly larger than the archive).
		$stored_bytes = filesize( $path );
		if ( false === $stored_bytes || $stored_bytes > self::MAX_UPLOAD_BYTES + 1048576 ) {
			return $this->verify_failure( __( 'The backup archive is larger than the 2 GB limit, so it was refused before extraction. Restore it with host tools instead.', 'ab-security-shield' ), 'archive_too_large' );
		}
		$hash = $this->hash_file( $path );
		if ( null === $hash || ! isset( $manifest['archive_sha256'] )
			|| ! hash_equals( (string) $manifest['archive_sha256'], $hash ) ) {
			return $this->verify_failure( __( 'The backup archive does not match its recorded hash, so it may be corrupt or tampered with. It was not restored.', 'ab-security-shield' ), 'hash_mismatch' );
		}

		$staging = $this->make_staging_dir();
		if ( null === $staging ) {
			return $this->verify_failure( __( 'A staging directory for restore could not be created.', 'ab-security-shield' ), 'storage' );
		}

		$zip_path = $path;
		if ( self::ENCRYPTED_NAME === $archive ) {
			if ( '' === $passphrase ) {
				$this->remove_staging( $staging );
				return $this->verify_failure( __( 'This backup is encrypted: enter its passphrase to restore it.', 'ab-security-shield' ), 'passphrase_required' );
			}
			$zip_path  = $staging . 'decrypted.zip';
			$decrypted = self::decrypt_file( $path, $zip_path, $passphrase );
			if ( ! $decrypted['ok'] ) {
				$this->remove_staging( $staging );
				return $this->verify_failure( $decrypted['error'], 'decrypt' );
			}
		}

		// Archive size cap before opening, then central-
		// directory stat caps (entry count, uncompressed
		// sizes, ratio, free disk) before the manifest is
		// read into memory or anything is extracted: a zip
		// bomb is refused here, not expanded into staging.
		$archive_bytes = filesize( $zip_path );
		if ( false === $archive_bytes || $archive_bytes > self::MAX_UPLOAD_BYTES ) {
			$this->remove_staging( $staging );
			return $this->verify_failure( __( 'The backup archive is larger than the 2 GB limit, so it was refused before extraction. Restore it with host tools instead.', 'ab-security-shield' ), 'archive_too_large' );
		}
		$zip = new ZipArchive();
		if ( true !== $zip->open( $zip_path ) ) {
			$this->remove_staging( $staging );
			return $this->verify_failure( __( 'The backup archive could not be opened (corrupt zip?).', 'ab-security-shield' ), 'zip_open' );
		}
		// phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- ZipArchive API property name.
		if ( $zip->numFiles > self::MAX_ARCHIVE_ENTRIES ) {
			$zip->close();
			$this->remove_staging( $staging );
			return $this->verify_failure( __( 'The backup archive contains too many entries, so it was refused before extraction.', 'ab-security-shield' ), 'archive_too_large' );
		}
		$stats = self::archive_entry_stats( $zip );
		if ( null === $stats ) {
			$zip->close();
			$this->remove_staging( $staging );
			return $this->verify_failure( __( 'The backup archive entry metadata could not be read, so it was refused before extraction.', 'ab-security-shield' ), 'bad_entry' );
		}
		$stat_error = self::archive_stat_error( $stats, (int) $archive_bytes, $this->free_disk_bytes() );
		if ( null !== $stat_error ) {
			$zip->close();
			$this->remove_staging( $staging );
			return $this->verify_failure( $stat_error['error'], $stat_error['code'] );
		}

		// Entry allowlist: manifest, database dump and files
		// under the four wp-content roots. Anything else
		// (traversal, absolute paths, wp-config, executables
		// at content root) refuses the whole archive.
		$entries = array();
		// phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- ZipArchive API property name.
		for ( $i = 0; $i < $zip->numFiles; $i++ ) {
			$name = $zip->getNameIndex( $i );
			if ( false === $name || ! self::is_allowed_entry( $name ) ) {
				$zip->close();
				$this->remove_staging( $staging );
				return $this->verify_failure(
					sprintf(
						/* translators: %s: unexpected archive entry name. */
						__( 'The backup archive contains an unexpected entry (%s), so the whole archive was refused.', 'ab-security-shield' ),
						is_string( $name ) ? substr( $name, 0, 191 ) : '?'
					),
					'bad_entry'
				);
			}
			if ( isset( $entries[ $name ] ) ) {
				$zip->close();
				$this->remove_staging( $staging );
				return $this->verify_failure( __( 'The backup archive contains duplicate entries, so it was refused.', 'ab-security-shield' ), 'bad_entry' );
			}
			$entries[ $name ] = true;
		}
		if ( ! isset( $entries[ self::MANIFEST_NAME ] ) ) {
			$zip->close();
			$this->remove_staging( $staging );
			return $this->verify_failure( __( 'The backup archive has no manifest, so it was refused.', 'ab-security-shield' ), 'no_manifest' );
		}

		$inner_json = self::read_manifest_entry( $zip, $stats );
		$inner      = false !== $inner_json ? json_decode( $inner_json, true ) : null;
		if ( ! is_array( $inner )
			|| self::FORMAT !== ( isset( $inner['format'] ) ? $inner['format'] : '' )
			|| (int) ( isset( $inner['format_version'] ) ? $inner['format_version'] : 0 ) > self::FORMAT_VERSION ) {
			$zip->close();
			$this->remove_staging( $staging );
			return $this->verify_failure( __( 'The backup manifest is missing, invalid, or from a newer plugin version.', 'ab-security-shield' ), 'bad_manifest' );
		}
		$inner_id = isset( $inner['id'] ) ? (string) $inner['id'] : '';
		$imported = isset( $manifest['imported_from_id'] ) ? (string) $manifest['imported_from_id'] : '';
		if ( $inner_id !== $id && $inner_id !== $imported ) {
			$zip->close();
			$this->remove_staging( $staging );
			return $this->verify_failure( __( 'The archive manifest does not match the stored backup metadata, so it was refused.', 'ab-security-shield' ), 'manifest_mismatch' );
		}

		// Extract to staging through capped streams (entry
		// names already allowlisted, so extraction cannot
		// escape staging; actual expanded bytes are bounded
		// even if the central directory understated them).
		$extract_error = self::extract_entries_capped( $zip, $stats, $staging );
		if ( null !== $extract_error ) {
			$zip->close();
			$this->remove_staging( $staging );
			return $this->verify_failure( $extract_error['error'], $extract_error['code'] );
		}
		$zip->close();
		if ( $zip_path !== $path && is_file( $zip_path ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Removing the decrypted temporary archive after extraction.
			@unlink( $zip_path );
		}

		// Verify dump + every file against manifest hashes.
		$has_database = '' !== ( isset( $inner['database_file'] ) ? (string) $inner['database_file'] : '' );
		if ( $has_database ) {
			$dump = $staging . 'database.sql';
			$hash = is_file( $dump ) ? $this->hash_file( $dump ) : null;
			if ( null === $hash || ! hash_equals( (string) $inner['database_sha256'], $hash ) ) {
				$this->remove_staging( $staging );
				return $this->verify_failure( __( 'The database dump inside the backup does not match its recorded hash. Nothing was restored.', 'ab-security-shield' ), 'hash_mismatch' );
			}
		} elseif ( isset( $entries['database.sql'] ) ) {
			$this->remove_staging( $staging );
			return $this->verify_failure( __( 'The archive contains a database dump its manifest does not declare, so it was refused.', 'ab-security-shield' ), 'bad_manifest' );
		}

		$declared = isset( $inner['files'] ) && is_array( $inner['files'] ) ? $inner['files'] : array();
		foreach ( $declared as $relative => $info ) {
			if ( ! self::is_allowed_file_relative( (string) $relative )
				|| ! is_array( $info ) || ! isset( $info['sha256'] ) ) {
				$this->remove_staging( $staging );
				return $this->verify_failure( __( 'The backup manifest declares an invalid file path, so the archive was refused.', 'ab-security-shield' ), 'bad_manifest' );
			}
			$staged = $staging . 'files/' . $relative;
			$hash   = is_file( $staged ) && ! is_link( $staged ) ? $this->hash_file( $staged ) : null;
			if ( null === $hash || ! hash_equals( (string) $info['sha256'], $hash ) ) {
				$this->remove_staging( $staging );
				return $this->verify_failure(
					sprintf(
						/* translators: %s: file path inside the backup. */
						__( 'File %s inside the backup does not match its recorded hash. Nothing was restored.', 'ab-security-shield' ),
						(string) $relative
					),
					'hash_mismatch'
				);
			}
		}
		// No undeclared files smuggled alongside declared ones.
		foreach ( array_keys( $entries ) as $entry ) {
			if ( 0 === strpos( $entry, 'files/' ) && '/' !== substr( $entry, -1 ) ) {
				$relative = substr( $entry, 6 );
				if ( ! isset( $declared[ $relative ] ) ) {
					$this->remove_staging( $staging );
					return $this->verify_failure(
						sprintf(
							/* translators: %s: undeclared archive entry. */
							__( 'The archive contains a file its manifest does not declare (%s), so it was refused.', 'ab-security-shield' ),
							$entry
						),
						'bad_manifest'
					);
				}
			}
		}

		return array(
			'ok'       => true,
			'error'    => '',
			'code'     => '',
			'staging'  => $staging,
			'manifest' => $inner,
		);
	}

	/**
	 * Verify-failure result.
	 *
	 * @param string $error Message.
	 * @param string $code  Machine code.
	 * @return array<string,mixed>
	 */
	private function verify_failure( $error, $code ) {
		return array(
			'ok'       => false,
			'error'    => $error,
			'code'     => $code,
			'staging'  => '',
			'manifest' => array(),
		);
	}

	/**
	 * Whether a zip entry name is allowed in a backup.
	 *
	 * @param string $name Entry name.
	 * @return bool
	 */
	public static function is_allowed_entry( $name ) {
		$name = (string) $name;
		if ( '' === $name || false !== strpos( $name, '\\' )
			|| false !== strpos( $name, "\0" ) || '/' === $name[0]
			|| 1 === preg_match( '/^[A-Za-z]:/', $name ) ) {
			return false;
		}
		foreach ( explode( '/', $name ) as $part ) {
			if ( '..' === $part ) {
				return false;
			}
		}
		if ( self::MANIFEST_NAME === $name || 'database.sql' === $name ) {
			return true;
		}
		if ( 0 !== strpos( $name, 'files/' ) ) {
			return false;
		}
		$relative = substr( $name, 6 );
		if ( '/' === substr( $name, -1 ) ) {
			$relative = rtrim( $relative, '/' );
			return '' !== $relative && self::is_allowed_file_relative( $relative . '/x' );
		}
		return self::is_allowed_file_relative( $relative );
	}

	/**
	 * Whether a wp-content-relative file path is inside the
	 * backed-up roots and free of traversal.
	 *
	 * @param string $relative Relative path.
	 * @return bool
	 */
	public static function is_allowed_file_relative( $relative ) {
		$relative = (string) $relative;
		if ( '' === $relative || false !== strpos( $relative, '\\' )
			|| false !== strpos( $relative, "\0" ) || '/' === $relative[0] ) {
			return false;
		}
		$parts = explode( '/', $relative );
		if ( count( $parts ) < 2 || ! in_array( $parts[0], self::FILE_ROOTS, true ) ) {
			return false;
		}
		foreach ( $parts as $part ) {
			if ( '' === $part || '.' === $part || '..' === $part
				|| in_array( $part, array( 'abss-backups', 'abss-quarantine' ), true ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Pre-extraction archive stat checks, run from the zip
	 * central directory before anything is extracted or
	 * read into memory: archive size, entry count,
	 * per-entry and total uncompressed size, compression
	 * ratio, entry type (no symlinks/devices/encrypted
	 * entries) and, when known, free disk space for the
	 * extracted total plus a margin.
	 *
	 * @param array<int,array{name:string,size:int,comp_size:int,external_attr?:int,encryption_method?:int}> $entries       Entry stats (ZipArchive::statIndex shape).
	 * @param int                                                                                            $archive_bytes Archive file size.
	 * @param int|null                                                                                       $free_bytes    Free disk bytes, or null when unknown.
	 * @return array{code:string,error:string}|null Failure, or null when within caps.
	 */
	public static function archive_stat_error( array $entries, $archive_bytes, $free_bytes = null ) {
		$fail = static function ( $error ) {
			return array(
				'code'  => 'archive_too_large',
				'error' => $error,
			);
		};

		if ( $archive_bytes < 0 || $archive_bytes > self::MAX_UPLOAD_BYTES ) {
			return $fail( __( 'The backup archive is larger than the 2 GB limit, so it was refused before extraction. Restore it with host tools instead.', 'ab-security-shield' ) );
		}
		if ( count( $entries ) > self::MAX_ARCHIVE_ENTRIES ) {
			return $fail( __( 'The backup archive contains too many entries, so it was refused before extraction.', 'ab-security-shield' ) );
		}

		$total      = 0;
		$total_comp = 0;
		foreach ( $entries as $entry ) {
			$name = isset( $entry['name'] ) ? (string) $entry['name'] : '';
			$size = isset( $entry['size'] ) ? $entry['size'] : null;
			$comp = isset( $entry['comp_size'] ) ? $entry['comp_size'] : null;
			if ( ! is_int( $size ) || ! is_int( $comp ) || $size < 0 || $comp < 0 ) {
				return $fail( __( 'The backup archive has invalid entry size metadata, so it was refused before extraction.', 'ab-security-shield' ) );
			}
			if ( isset( $entry['encryption_method'] ) && 0 !== (int) $entry['encryption_method'] ) {
				return $fail( __( 'The backup archive contains encrypted zip entries, which this plugin never creates, so it was refused.', 'ab-security-shield' ) );
			}
			// Unix file type from external attributes, when
			// present: only regular files and directories.
			// A symlink entry could redirect later entries
			// outside staging during extraction.
			$mode = isset( $entry['external_attr'] ) ? ( (int) $entry['external_attr'] >> 16 ) & 0170000 : 0;
			if ( 0 !== $mode && 0100000 !== $mode && 0040000 !== $mode ) {
				return array(
					'code'  => 'bad_entry',
					'error' => sprintf(
						/* translators: %s: archive entry name. */
						__( 'The backup archive entry %s is not a regular file, so the whole archive was refused.', 'ab-security-shield' ),
						substr( $name, 0, 191 )
					),
				);
			}

			$cap = self::MAX_UPLOAD_BYTES;
			if ( self::MANIFEST_NAME === $name ) {
				$cap = self::MAX_MANIFEST_BYTES;
			} elseif ( 'database.sql' === $name ) {
				$cap = self::MAX_DATABASE_BYTES;
			}
			if ( $size > $cap ) {
				return $fail(
					sprintf(
						/* translators: %s: archive entry name. */
						__( 'The backup archive entry %s is larger than this plugin will extract, so the archive was refused before extraction.', 'ab-security-shield' ),
						substr( $name, 0, 191 )
					)
				);
			}
			if ( $size > 16777216
				&& ( 0 === $comp || $size > $comp * self::MAX_COMPRESSION_RATIO ) ) {
				return $fail(
					sprintf(
						/* translators: %s: archive entry name. */
						__( 'The backup archive entry %s has an implausible compression ratio (zip bomb?), so the archive was refused before extraction.', 'ab-security-shield' ),
						substr( $name, 0, 191 )
					)
				);
			}

			$total      += $size;
			$total_comp += $comp;
			if ( $total > self::MAX_UNCOMPRESSED_BYTES ) {
				return $fail( __( 'The backup archive expands to more than the 10 GB extraction limit, so it was refused before extraction. Restore it with host tools instead.', 'ab-security-shield' ) );
			}
		}

		// Compressed entry data cannot exceed the archive
		// that contains it; a central directory claiming
		// otherwise is crafted.
		if ( $archive_bytes > 0 && $total_comp > $archive_bytes ) {
			return $fail( __( 'The backup archive has inconsistent entry size metadata, so it was refused before extraction.', 'ab-security-shield' ) );
		}

		if ( null !== $free_bytes && $free_bytes < $total + 16777216 ) {
			return array(
				'code'  => 'disk_space',
				'error' => sprintf(
					/* translators: 1: extracted bytes needed, 2: free bytes. */
					__( 'Not enough free disk space to extract this backup (estimated %1$s needed, %2$s free). Free space, then try again. Nothing was extracted.', 'ab-security-shield' ),
					function_exists( 'size_format' ) ? size_format( $total + 16777216 ) : (string) ( $total + 16777216 ),
					function_exists( 'size_format' ) ? size_format( $free_bytes ) : (string) $free_bytes
				),
			);
		}

		return null;
	}

	/**
	 * Collect central-directory stats for every entry of
	 * an open archive, for archive_stat_error().
	 *
	 * @param ZipArchive $zip Open archive.
	 * @return array<int,array<string,mixed>>|null Stats, or null when a stat cannot be read.
	 */
	private static function archive_entry_stats( ZipArchive $zip ) {
		$stats = array();
		// phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- ZipArchive API property name.
		for ( $i = 0; $i < $zip->numFiles; $i++ ) {
			$stat = $zip->statIndex( $i );
			if ( false === $stat || ! isset( $stat['name'], $stat['size'], $stat['comp_size'] ) ) {
				return null;
			}
			// statIndex() omits external attributes; fetch
			// them so symlink/device entries can be refused.
			$opsys = 0;
			$attr  = 0;
			if ( $zip->getExternalAttributesIndex( $i, $opsys, $attr )
				&& ZipArchive::OPSYS_UNIX === $opsys ) {
				$stat['external_attr'] = $attr;
			}
			$stats[] = $stat;
		}
		return $stats;
	}

	/**
	 * Uncompressed size cap for one archive entry by name.
	 *
	 * @param string $name Entry name.
	 * @return int
	 */
	private static function entry_size_cap( $name ) {
		if ( self::MANIFEST_NAME === $name ) {
			return self::MAX_MANIFEST_BYTES;
		}
		if ( 'database.sql' === $name ) {
			return self::MAX_DATABASE_BYTES;
		}
		return self::MAX_UPLOAD_BYTES;
	}

	/**
	 * Read the manifest entry through a capped stream.
	 * getFromName() would load whatever the entry actually
	 * expands to, and a crafted central directory can
	 * understate the uncompressed size, so the actual
	 * byte count is enforced while reading and must match
	 * the declared size exactly.
	 *
	 * @param ZipArchive $zip   Open archive.
	 * @param array      $stats Entry stats.
	 * @return string|false Manifest JSON, or false.
	 */
	private static function read_manifest_entry( ZipArchive $zip, array $stats ) {
		$declared = null;
		foreach ( $stats as $stat ) {
			if ( self::MANIFEST_NAME === $stat['name'] ) {
				$declared = (int) $stat['size'];
				break;
			}
		}
		if ( null === $declared ) {
			return false;
		}
		$stream = $zip->getStream( self::MANIFEST_NAME );
		if ( false === $stream ) {
			return false;
		}
		$json = '';
		while ( ! feof( $stream ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			$chunk = fread( $stream, 65536 );
			if ( false === $chunk ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
				fclose( $stream );
				return false;
			}
			$json .= $chunk;
			if ( strlen( $json ) > self::MAX_MANIFEST_BYTES ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
				fclose( $stream );
				return false;
			}
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
		fclose( $stream );
		return strlen( $json ) === $declared ? $json : false;
	}

	/**
	 * Extract entries to staging through capped streams,
	 * counting actual bytes written. ZipArchive::extractTo()
	 * trusts the central directory, whose uncompressed
	 * sizes a crafted archive can understate to slip a zip
	 * bomb past the stat caps; here expansion is bounded
	 * while it happens (per-entry cap, ratio cap, total
	 * cap) and the actual size must match the declared
	 * size exactly. Entry names must already have passed
	 * is_allowed_entry().
	 *
	 * @param ZipArchive $zip     Open archive.
	 * @param array      $stats   Entry stats.
	 * @param string     $staging Staging directory (trailing slash).
	 * @return array{code:string,error:string}|null Failure, or null on success.
	 */
	private static function extract_entries_capped( ZipArchive $zip, array $stats, $staging ) {
		$fail  = static function ( $code, $error ) {
			return array(
				'code'  => $code,
				'error' => $error,
			);
		};
		$total = 0;
		foreach ( $stats as $stat ) {
			$name = (string) $stat['name'];
			if ( ! self::is_allowed_entry( $name ) ) {
				return $fail( 'bad_entry', __( 'The backup archive contains an unexpected entry, so the whole archive was refused.', 'ab-security-shield' ) );
			}
			$destination = $staging . $name;
			if ( '/' === substr( $name, -1 ) ) {
				if ( 0 !== (int) $stat['size'] ) {
					return $fail( 'bad_entry', __( 'The backup archive has a directory entry with contents, so it was refused.', 'ab-security-shield' ) );
				}
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.PHP.NoSilencedErrors.Discouraged -- Creating staging directories inside protected backup storage.
				if ( ! is_dir( $destination ) && ! @mkdir( $destination, 0755, true ) && ! is_dir( $destination ) ) {
					return $fail( 'extract', __( 'The backup archive could not be extracted to staging.', 'ab-security-shield' ) );
				}
				continue;
			}

			$parent = dirname( $destination );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.PHP.NoSilencedErrors.Discouraged -- Creating staging directories inside protected backup storage.
			if ( ! is_dir( $parent ) && ! @mkdir( $parent, 0755, true ) && ! is_dir( $parent ) ) {
				return $fail( 'extract', __( 'The backup archive could not be extracted to staging.', 'ab-security-shield' ) );
			}
			if ( is_link( $parent ) || is_link( $destination ) || is_dir( $destination ) ) {
				return $fail( 'bad_entry', __( 'The backup archive contains conflicting entries, so it was refused.', 'ab-security-shield' ) );
			}

			$comp  = (int) $stat['comp_size'];
			$limit = self::entry_size_cap( $name );
			if ( $comp > 0 ) {
				$limit = min( $limit, max( 16777216, $comp * self::MAX_COMPRESSION_RATIO ) );
			}
			$limit = min( $limit, self::MAX_UNCOMPRESSED_BYTES - $total );

			$stream = $zip->getStream( $name );
			if ( false === $stream ) {
				return $fail( 'extract', __( 'The backup archive could not be extracted to staging.', 'ab-security-shield' ) );
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- Extracting a verified entry into protected staging.
			$out = @fopen( $destination, 'wb' );
			if ( false === $out ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
				fclose( $stream );
				return $fail( 'extract', __( 'The backup archive could not be extracted to staging.', 'ab-security-shield' ) );
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- Staged backups contain the full database; owner-only.
			@chmod( $destination, 0600 );

			$written = 0;
			$error   = null;
			while ( ! feof( $stream ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
				$chunk = fread( $stream, 65536 );
				if ( false === $chunk ) {
					$error = $fail( 'extract', __( 'The backup archive could not be extracted to staging.', 'ab-security-shield' ) );
					break;
				}
				if ( '' === $chunk ) {
					break;
				}
				$written += strlen( $chunk );
				if ( $written > $limit ) {
					$error = $fail(
						'archive_too_large',
						sprintf(
							/* translators: %s: archive entry name. */
							__( 'The backup archive entry %s expands beyond the extraction limits (zip bomb?), so the archive was refused and staging was discarded.', 'ab-security-shield' ),
							substr( $name, 0, 191 )
						)
					);
					break;
				}
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
				if ( false === fwrite( $out, $chunk ) ) {
					$error = $fail( 'extract', __( 'The backup archive could not be extracted to staging (disk full?).', 'ab-security-shield' ) );
					break;
				}
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			fclose( $stream );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			fclose( $out );
			if ( null !== $error ) {
				return $error;
			}
			if ( $written !== (int) $stat['size'] ) {
				return $fail(
					'bad_entry',
					sprintf(
						/* translators: %s: archive entry name. */
						__( 'The backup archive entry %s does not match its declared size, so the archive was refused and staging was discarded.', 'ab-security-shield' ),
						substr( $name, 0, 191 )
					)
				);
			}
			$total += $written;
		}
		return null;
	}

	/**
	 * Validate every statement in a dump without executing:
	 * only DROP/CREATE/INSERT for manifest tables on the
	 * exact current-blog allowlist (known core/plugin
	 * suffix for this blog, or already in this blog's
	 * table inventory — never a bare prefix match, so
	 * wp_2_users / wp_shop_users are refused when the
	 * prefix is wp_) and a SET whitelist. This is what
	 * makes restoring an uploaded backup safe to attempt:
	 * a crafted manifest cannot name a sibling install's
	 * or a subsite's tables in a shared database.
	 *
	 * @param string   $path   Dump file.
	 * @param string[] $tables Manifest table list.
	 * @return array{ok:bool,error:string,statements:int}
	 */
	private function validate_sql_dump( $path, array $tables ) {
		$prefix = $this->db_prefix();
		if ( '' === $prefix ) {
			return array(
				'ok'         => false,
				'error'      => __( 'This site has an empty table prefix, so a database restore cannot be confined to this site\'s tables and was refused.', 'ab-security-shield' ),
				'statements' => 0,
			);
		}
		$in_scope = $this->restore_table_validator();
		foreach ( $tables as $table ) {
			if ( ! is_string( $table ) || ! $in_scope( $table ) ) {
				return array(
					'ok'         => false,
					'error'      => sprintf(
						/* translators: 1: table name, 2: site table prefix. */
						__( 'The backup manifest declares table %1$s, which is not one of this blog\'s tables (prefix %2$s), so the database restore was refused. Subsite, sibling-install and unknown tables are not restored; install the plugin that owns an unknown table first so the table exists, or restore those tables with host tools.', 'ab-security-shield' ),
						is_string( $table ) ? substr( $table, 0, 64 ) : '?',
						$prefix
					),
					'statements' => 0,
				);
			}
		}
		$allowed = array_flip( array_map( 'strval', $tables ) );
		$count   = 0;
		$error   = '';
		$ok      = $this->each_sql_statement(
			$path,
			static function ( $statement ) use ( $allowed, $prefix, $in_scope, &$count, &$error ) {
				++$count;
				$verdict = self::validate_sql_statement( $statement, $allowed, $prefix, $in_scope );
				if ( true !== $verdict ) {
					$error = $verdict;
					return false;
				}
				return true;
			}
		);
		if ( ! $ok ) {
			return array(
				'ok'         => false,
				'error'      => '' !== $error ? $error : __( 'The database dump could not be read.', 'ab-security-shield' ),
				'statements' => $count,
			);
		}
		if ( 0 === $count ) {
			return array(
				'ok'         => false,
				'error'      => __( 'The database dump is empty.', 'ab-security-shield' ),
				'statements' => 0,
			);
		}
		return array(
			'ok'         => true,
			'error'      => '',
			'statements' => $count,
		);
	}

	/**
	 * Validate one SQL statement against the allowlist.
	 * When $prefix is given (the restore/import path
	 * always passes this site's prefix), the target table
	 * must also be on the exact current-blog allowlist
	 * for that prefix (see table_name_in_scope()), so a
	 * manifest naming a sibling install's or a subsite's
	 * tables in a shared database is refused even though
	 * it declares them. An empty prefix fails closed.
	 * $table_validator, when given, is the inventory-aware
	 * scope check from restore_table_validator(); without
	 * it the static known-suffix/pattern rules apply and
	 * unknown plugin tables are refused.
	 *
	 * @param string            $statement       Statement without trailing semicolon.
	 * @param array<string,int> $allowed         Allowed table names (flipped).
	 * @param string|null       $prefix          Required table prefix, or null for manifest-only.
	 * @param callable|null     $table_validator Inventory-aware scope check.
	 * @return true|string True, or an error message.
	 */
	public static function validate_sql_statement( $statement, array $allowed, $prefix = null, $table_validator = null ) {
		$sql = trim( (string) $statement );
		if ( '' === $sql ) {
			return true;
		}
		if ( 1 === preg_match( '/^SET\s+FOREIGN_KEY_CHECKS\s*=\s*[01]$/i', $sql ) ) {
			return true;
		}
		// SQL_MODE / NAMES are only accepted in forms that
		// cannot change how later statements parse relative
		// to this validator: NO_BACKSLASH_ESCAPES and
		// ANSI_QUOTES change string/identifier parsing, and
		// multibyte charsets where backslash can be a trail
		// byte (gbk, big5, sjis) do the same.
		if ( 1 === preg_match( '/^SET\s+SQL_MODE\s*=\s*\'([A-Za-z0-9_, ]*)\'$/i', $sql, $m ) ) {
			return 1 === preg_match( '/NO_BACKSLASH_ESCAPES|ANSI_QUOTES/i', $m[1] )
				? __( 'The dump sets a SQL mode that changes string parsing, so it was refused.', 'ab-security-shield' )
				: true;
		}
		if ( 1 === preg_match( '/^SET\s+NAMES\s+([A-Za-z0-9_]+)$/i', $sql, $m ) ) {
			return in_array( strtolower( $m[1] ), array( 'utf8', 'utf8mb4', 'latin1', 'ascii', 'binary' ), true )
				? true
				: __( 'The dump sets a character set that changes string parsing, so it was refused.', 'ab-security-shield' );
		}

		// True when the table is declared and in current-
		// blog scope, otherwise the refusal message.
		$in_scope      = static function ( $table ) use ( $prefix, $table_validator ) {
			if ( null === $prefix ) {
				return true;
			}
			if ( '' === $prefix ) {
				return false;
			}
			return null !== $table_validator
				? (bool) call_user_func( $table_validator, $table )
				: self::table_name_in_scope( $table, $prefix );
		};
		$table_verdict = static function ( $table, $verb ) use ( $allowed, $prefix, $in_scope ) {
			if ( ! isset( $allowed[ $table ] ) ) {
				return sprintf(
					/* translators: 1: verb (drops/creates/inserts into), 2: table name. */
					__( 'The dump %1$s table %2$s, which its manifest does not declare.', 'ab-security-shield' ),
					$verb,
					$table
				);
			}
			if ( ! $in_scope( $table ) ) {
				return sprintf(
					/* translators: 1: verb (drops/creates/inserts into), 2: table name, 3: site table prefix. */
					__( 'The dump %1$s table %2$s, which is not one of this blog\'s tables (prefix %3$s), so it was refused.', 'ab-security-shield' ),
					$verb,
					$table,
					$prefix
				);
			}
			return true;
		};

		if ( 1 === preg_match( '/^DROP TABLE IF EXISTS `([A-Za-z0-9_]+)`$/i', $sql, $m ) ) {
			return $table_verdict( $m[1], 'drops' );
		}
		if ( 1 === preg_match( '/^CREATE TABLE `([A-Za-z0-9_]+)`\s*\(/is', $sql, $m ) ) {
			$verdict = $table_verdict( $m[1], 'creates' );
			if ( true !== $verdict ) {
				return $verdict;
			}
			// Scan with string literals blanked out, so a
			// column default like 'select' or 'references
			// `x`' is data, not a keyword.
			$ddl = self::strip_sql_string_literals( $sql );
			// No executable extras smuggled into DDL, and no
			// filesystem / federated-connection table options.
			// The tail after the column list is allowlisted
			// separately below; this denylist covers the
			// column-definition body (generated columns,
			// expression defaults, index definitions).
			if ( false !== strpos( $ddl, '/*!' )
				|| 1 === preg_match( '/\b(SELECT|INSERT|UPDATE|DELETE|UNION|TRIGGER|PROCEDURE|FUNCTION|LOAD_FILE|SLEEP|BENCHMARK|GET_LOCK|RELEASE_LOCK|MASTER_POS_WAIT|INTO\s+OUTFILE|INTO\s+DUMPFILE)\b/i', $ddl )
				|| 1 === preg_match( '/\b(?:DATA|INDEX)\s+DIRECTORY\b/i', $ddl )
				|| 1 === preg_match( '/\b(?:CONNECTION|TABLESPACE|PARTITION|FEDERATED|MERGE)\b/i', $ddl ) ) {
				return __( 'The dump contains a CREATE TABLE with disallowed keywords.', 'ab-security-shield' );
			}
			$tail_verdict = self::validate_create_table_tail( $ddl );
			if ( true !== $tail_verdict ) {
				return $tail_verdict;
			}
			// Foreign keys may only reference this blog's
			// tables (or, without a prefix, declared ones):
			// a REFERENCES clause must not reach a sibling
			// install or a subsite. Unbackticked or
			// schema-qualified references are refused rather
			// than parsed loosely.
			if ( 1 === preg_match( '/\bREFERENCES\s+`[A-Za-z0-9_]+`\s*\./i', $ddl ) ) {
				return __( 'The dump contains a CREATE TABLE with a schema-qualified foreign-key reference, so it was refused.', 'ab-security-shield' );
			}
			$references = preg_match_all( '/\bREFERENCES\s+`([A-Za-z0-9_]+)`/i', $ddl, $refs );
			if ( false === $references
				|| preg_match_all( '/\bREFERENCES\b/i', $ddl ) !== $references ) {
				return __( 'The dump contains a CREATE TABLE with an unquoted foreign-key reference, so it was refused.', 'ab-security-shield' );
			}
			foreach ( $refs[1] as $referenced ) {
				$reference_in_scope = null !== $prefix
					? $in_scope( $referenced )
					: isset( $allowed[ $referenced ] );
				if ( ! $reference_in_scope ) {
					return sprintf(
						/* translators: %s: referenced table name. */
						__( 'The dump creates a foreign key referencing table %s, which is outside this site\'s tables, so it was refused.', 'ab-security-shield' ),
						$referenced
					);
				}
			}
			return true;
		}
		if ( 1 === preg_match( '/^INSERT\s+INTO\s+`([A-Za-z0-9_]+)`/i', $sql, $m ) ) {
			$verdict = $table_verdict( $m[1], 'inserts into' );
			if ( true !== $verdict ) {
				return $verdict;
			}
			return self::validate_insert_values( $sql, strlen( $m[0] ) );
		}
		return sprintf(
			/* translators: %s: start of the rejected statement. */
			__( 'The dump contains a statement type that is never restored (%s...). Only DROP/CREATE/INSERT for manifest tables are allowed.', 'ab-security-shield' ),
			substr( preg_replace( '/\s+/', ' ', $sql ), 0, 60 )
		);
	}

	/**
	 * Validate the table-options tail of a CREATE TABLE
	 * (everything after the column list's closing paren)
	 * against an allowlist: a local storage engine, a
	 * safe charset/collation and a few numeric/format
	 * options. Anything else — ENGINE=MERGE with UNION=,
	 * ENGINE=FEDERATED with CONNECTION=, DATA/INDEX
	 * DIRECTORY, TABLESPACE, PARTITION BY, SLEEP() and
	 * every other option — is refused rather than
	 * denylisted one keyword at a time. Input is the
	 * literal-blanked DDL, so COMMENT/COMPRESSION/
	 * ENCRYPTION values arrive as ''.
	 *
	 * @param string $ddl Literal-blanked CREATE TABLE statement.
	 * @return true|string True, or an error message.
	 */
	private static function validate_create_table_tail( $ddl ) {
		$fail = __( 'The dump contains a CREATE TABLE with table options that are never restored (only a local storage engine, charset/collation and plain format options are allowed), so it was refused.', 'ab-security-shield' );

		$open = strpos( $ddl, '(' );
		if ( false === $open ) {
			return $fail;
		}
		$depth  = 0;
		$length = strlen( $ddl );
		$close  = null;
		for ( $i = $open; $i < $length; $i++ ) {
			if ( '(' === $ddl[ $i ] ) {
				++$depth;
			} elseif ( ')' === $ddl[ $i ] ) {
				--$depth;
				if ( 0 === $depth ) {
					$close = $i;
					break;
				}
			}
		}
		if ( null === $close || '' === trim( substr( $ddl, $open + 1, $close - $open - 1 ) ) ) {
			return $fail;
		}

		$tail = trim( substr( $ddl, $close + 1 ) );
		$tail = rtrim( $tail, "; \t\r\n" );
		if ( '' === $tail ) {
			return true;
		}

		// One allowlisted option at a time; options may be
		// space- or comma-separated.
		$options     = array(
			'engine'     => '/\GENGINE\s*=?\s*([A-Za-z0-9_]+)/i',
			'charset'    => '/\G(?:DEFAULT\s+)?(?:CHARSET|CHARACTER\s+SET)\s*=?\s*([A-Za-z0-9_]+)/i',
			'collate'    => '/\G(?:DEFAULT\s+)?COLLATE\s*=?\s*([A-Za-z0-9_]+)/i',
			'numeric'    => '/\G(?:AUTO_INCREMENT|AVG_ROW_LENGTH|KEY_BLOCK_SIZE|MAX_ROWS|MIN_ROWS|STATS_SAMPLE_PAGES|PAGE_COMPRESSION_LEVEL)\s*=?\s*[0-9]+/i',
			'flag'       => '/\G(?:CHECKSUM|DELAY_KEY_WRITE|PACK_KEYS|PAGE_CHECKSUM|PAGE_COMPRESSED|TRANSACTIONAL|STATS_PERSISTENT|STATS_AUTO_RECALC|TABLE_CHECKSUM)\s*=?\s*(?:0|1|DEFAULT)\b/i',
			'row_format' => '/\GROW_FORMAT\s*=?\s*(?:DEFAULT|DYNAMIC|FIXED|COMPRESSED|REDUNDANT|COMPACT)\b/i',
			'quoted'     => "/\\G(?:COMMENT|COMPRESSION|ENCRYPTION)\\s*=?\\s*''/i",
		);
		$pos         = 0;
		$tail_length = strlen( $tail );
		while ( $pos < $tail_length ) {
			$pos += strspn( $tail, " \t\r\n,", $pos );
			if ( $pos >= $tail_length ) {
				break;
			}
			$matched = false;
			foreach ( $options as $kind => $pattern ) {
				if ( 1 !== preg_match( $pattern, $tail, $m, 0, $pos ) ) {
					continue;
				}
				if ( 'engine' === $kind
					&& ! in_array( strtolower( $m[1] ), self::ALLOWED_TABLE_ENGINES, true ) ) {
					return $fail;
				}
				if ( 'charset' === $kind
					&& ! in_array( strtolower( $m[1] ), self::ALLOWED_TABLE_CHARSETS, true ) ) {
					return $fail;
				}
				if ( 'collate' === $kind ) {
					$collation = strtolower( $m[1] );
					$prefix_ok = 'binary' === $collation;
					foreach ( self::ALLOWED_TABLE_CHARSETS as $charset ) {
						if ( 0 === strpos( $collation, $charset . '_' ) ) {
							$prefix_ok = true;
							break;
						}
					}
					if ( ! $prefix_ok ) {
						return $fail;
					}
				}
				$pos    += strlen( $m[0] );
				$matched = true;
				break;
			}
			if ( ! $matched ) {
				return $fail;
			}
		}
		return true;
	}

	/**
	 * Validate the tail of an INSERT statement: exactly
	 * "(column, ...) VALUES (literal, ...), (...)" and
	 * nothing else. Only literal values are accepted
	 * (NULL, TRUE/FALSE, numbers, hex/binary literals and
	 * single-quoted strings — everything sql_value()
	 * emits), so a crafted dump cannot smuggle a
	 * subquery, function call, column reference or
	 * ON DUPLICATE KEY UPDATE tail past the head check.
	 *
	 * @param string $sql SQL statement.
	 * @param int    $pos Offset just after the table name.
	 * @return true|string True, or an error message.
	 */
	private static function validate_insert_values( $sql, $pos ) {
		$fail   = __( 'The dump contains an INSERT that is not a plain literal VALUES list (subqueries, functions and update tails are never restored), so it was refused.', 'ab-security-shield' );
		$length = strlen( $sql );
		$skip   = static function () use ( $sql, $length, &$pos ) {
			if ( $pos < $length ) {
				$pos += strspn( $sql, " \t\r\n", $pos );
			}
		};

		// Column list: backticked identifiers, no duplicates.
		$skip();
		if ( $pos >= $length || '(' !== $sql[ $pos ] ) {
			return $fail;
		}
		++$pos;
		$columns = array();
		while ( true ) {
			$skip();
			if ( 1 !== preg_match( '/\G`([A-Za-z0-9_]+)`/', $sql, $m, 0, $pos )
				|| isset( $columns[ $m[1] ] ) ) {
				return $fail;
			}
			$columns[ $m[1] ] = true;
			$pos             += strlen( $m[0] );
			$skip();
			if ( $pos < $length && ',' === $sql[ $pos ] ) {
				++$pos;
				continue;
			}
			if ( $pos < $length && ')' === $sql[ $pos ] ) {
				++$pos;
				break;
			}
			return $fail;
		}

		$skip();
		if ( 0 !== substr_compare( $sql, 'VALUES', $pos, 6, true )
			|| ( $pos + 6 < $length && 1 === preg_match( '/[A-Za-z0-9_]/', $sql[ $pos + 6 ] ) ) ) {
			return $fail;
		}
		$pos += 6;

		// One or more literal tuples, then the end.
		while ( true ) {
			$skip();
			if ( $pos >= $length || '(' !== $sql[ $pos ] ) {
				return $fail;
			}
			++$pos;
			$values = 0;
			while ( true ) {
				$skip();
				$next = self::scan_sql_literal( $sql, $pos );
				if ( null === $next ) {
					return $fail;
				}
				$pos = $next;
				++$values;
				$skip();
				if ( $pos < $length && ',' === $sql[ $pos ] ) {
					++$pos;
					continue;
				}
				if ( $pos < $length && ')' === $sql[ $pos ] ) {
					++$pos;
					break;
				}
				return $fail;
			}
			if ( count( $columns ) !== $values ) {
				return $fail;
			}
			$skip();
			if ( $pos < $length && ',' === $sql[ $pos ] ) {
				++$pos;
				continue;
			}
			break;
		}

		$skip();
		if ( $pos < $length && ';' === $sql[ $pos ] ) {
			++$pos;
			$skip();
		}
		return $pos === $length ? true : $fail;
	}

	/**
	 * Scan one SQL literal at $pos. Returns the offset
	 * just past it, or null when the text at $pos is not
	 * a plain literal.
	 *
	 * @param string $sql SQL statement.
	 * @param int    $pos Offset of the literal.
	 * @return int|null
	 */
	private static function scan_sql_literal( $sql, $pos ) {
		$length = strlen( $sql );
		if ( $pos >= $length ) {
			return null;
		}
		$char = $sql[ $pos ];

		// Single-quoted string with backslash and doubled
		// quote escapes (the forms sql_value() emits).
		if ( "'" === $char ) {
			++$pos;
			while ( $pos < $length ) {
				$pos += strcspn( $sql, "'\\", $pos );
				if ( $pos >= $length ) {
					return null;
				}
				if ( '\\' === $sql[ $pos ] ) {
					$pos += 2;
					continue;
				}
				if ( $pos + 1 < $length && "'" === $sql[ $pos + 1 ] ) {
					$pos += 2;
					continue;
				}
				return $pos + 1;
			}
			return null;
		}

		// Hex / binary literals: X'...', B'...'.
		if ( ( 'X' === $char || 'x' === $char || 'B' === $char || 'b' === $char )
			&& $pos + 1 < $length && "'" === $sql[ $pos + 1 ] ) {
			$pattern = ( 'X' === $char || 'x' === $char )
				? '/\G[Xx]\'[0-9A-Fa-f]+\'/'
				: '/\G[Bb]\'[01]+\'/';
			return 1 === preg_match( $pattern, $sql, $m, 0, $pos )
				? $pos + strlen( $m[0] ) : null;
		}

		// Keywords that are literals, not references.
		foreach ( array( 'NULL', 'TRUE', 'FALSE' ) as $keyword ) {
			$word = strlen( $keyword );
			if ( 0 === substr_compare( $sql, $keyword, $pos, $word, true )
				&& ( $pos + $word >= $length
					|| 1 !== preg_match( '/[A-Za-z0-9_]/', $sql[ $pos + $word ] ) ) ) {
				return $pos + $word;
			}
		}

		// Hex number, then decimal / scientific number.
		if ( 1 === preg_match( '/\G0[xX][0-9A-Fa-f]+/', $sql, $m, 0, $pos ) ) {
			return $pos + strlen( $m[0] );
		}
		if ( 1 === preg_match( '/\G[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?/', $sql, $m, 0, $pos ) ) {
			return $pos + strlen( $m[0] );
		}

		return null;
	}

	/**
	 * Blank out single- and double-quoted string literals
	 * (backslash and doubled-quote escapes honoured) and
	 * backticked identifiers (except a REFERENCES target,
	 * which the caller inspects) so keyword scans over DDL
	 * do not mistake column-default text or a column named
	 * `select` for executable keywords. Unterminated literals
	 * leave the statement unchanged, so scans still see
	 * everything.
	 *
	 * @param string $sql SQL statement.
	 * @return string
	 */
	private static function strip_sql_string_literals( $sql ) {
		$length = strlen( $sql );
		$out    = '';
		$pos    = 0;
		while ( $pos < $length ) {
			$span = strcspn( $sql, "'\"`", $pos );
			$out .= substr( $sql, $pos, $span );
			$pos += $span;
			if ( $pos >= $length ) {
				break;
			}
			if ( '`' === $sql[ $pos ] ) {
				$end = strpos( $sql, '`', $pos + 1 );
				if ( false === $end ) {
					return $sql;
				}
				// Keep a REFERENCES target for the caller;
				// blank every other identifier.
				$out .= 1 === preg_match( '/\\bREFERENCES\\s*$/i', $out )
					? substr( $sql, $pos, $end - $pos + 1 ) : '``';
				$pos  = $end + 1;
				continue;
			}
			$quote  = $sql[ $pos ];
			$scan   = $pos + 1;
			$closed = false;
			while ( $scan < $length ) {
				$scan += strcspn( $sql, $quote . '\\', $scan );
				if ( $scan >= $length ) {
					break;
				}
				if ( '\\' === $sql[ $scan ] ) {
					$scan += 2;
					continue;
				}
				if ( $scan + 1 < $length && $quote === $sql[ $scan + 1 ] ) {
					$scan += 2;
					continue;
				}
				$closed = true;
				++$scan;
				break;
			}
			if ( ! $closed ) {
				return $sql;
			}
			$out .= "''";
			$pos  = $scan;
		}
		return $out;
	}

	/**
	 * Execute a validated dump statement by statement.
	 *
	 * @param string              $path        Dump file.
	 * @param array<string,mixed> $maintenance Maintenance state.
	 * @return array{ok:bool,error:string,tables:int}
	 */
	private function execute_sql_dump( $path, array $maintenance ) {
		$db     = $this->db();
		$tables = array();
		$error  = '';
		$ok     = $this->each_sql_statement(
			$path,
			function ( $statement ) use ( $db, $maintenance, &$tables, &$error ) {
				$this->refresh_maintenance_mode( $maintenance );
				if ( 1 === preg_match( '/^CREATE TABLE `([A-Za-z0-9_]+)`/i', trim( $statement ), $m ) ) {
					$tables[ $m[1] ] = true;
				}
				$result = $db->query( $statement );
				$last   = isset( $db->last_error ) ? (string) $db->last_error : '';
				if ( false === $result || '' !== $last ) {
					$error = sprintf(
						/* translators: %s: database error. */
						__( 'Database restore stopped on an error (%s). The restore may be partial because MySQL commits table changes immediately.', 'ab-security-shield' ),
						'' !== $last ? $last : __( 'unknown database error', 'ab-security-shield' )
					);
					return false;
				}
				return true;
			}
		);
		return array(
			'ok'     => $ok,
			'error'  => $error,
			'tables' => count( $tables ),
		);
	}

	/**
	 * Stream SQL statements from a dump file to a callback.
	 * Splits on semicolons outside strings/backticks/comments
	 * without loading the whole dump into memory. Returning
	 * false from the callback stops iteration.
	 *
	 * @param string   $path     Dump file.
	 * @param callable $callback Receives each statement (no
	 *                           trailing semicolon, comments
	 *                           stripped).
	 * @return bool False when the callback stopped iteration
	 *              or the file could not be read.
	 */
	private function each_sql_statement( $path, $callback ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- Streaming a verified dump from staging.
		$handle = @fopen( $path, 'rb' );
		if ( false === $handle ) {
			return false;
		}
		$buffer    = '';
		$statement = '';
		$state     = 'normal'; // Parser state name.
		while ( ! feof( $handle ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			$chunk = fread( $handle, 65536 );
			if ( false === $chunk ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
				fclose( $handle );
				return false;
			}
			$buffer .= $chunk;
			$length  = strlen( $buffer );
			$i       = 0;
			while ( $i < $length ) {
				$char = $buffer[ $i ];
				$next = $i + 1 < $length ? $buffer[ $i + 1 ] : '';
				// Keep the last byte for lookahead unless EOF.
				if ( $i === $length - 1 && ! feof( $handle ) ) {
					break;
				}
				switch ( $state ) {
					case 'single':
					case 'double':
						$statement .= $char;
						if ( '\\' === $char && '' !== $next ) {
							$statement .= $next;
							$i         += 2;
							continue 2;
						}
						if ( ( 'single' === $state && "'" === $char )
							|| ( 'double' === $state && '"' === $char ) ) {
							if ( $next === $char ) {
								$statement .= $next;
								$i         += 2;
								continue 2;
							}
							$state = 'normal';
						}
						++$i;
						break;
					case 'backtick':
						$statement .= $char;
						if ( '`' === $char ) {
							$state = 'normal';
						}
						++$i;
						break;
					case 'line_comment':
						if ( "\n" === $char ) {
							$state = 'normal';
						}
						++$i;
						break;
					case 'block_comment':
						if ( '*' === $char && '/' === $next ) {
							$state = 'normal';
							$i    += 2;
						} else {
							++$i;
						}
						break;
					default:
						if ( '-' === $char && '-' === $next ) {
							$state = 'line_comment';
							$i    += 2;
						} elseif ( '#' === $char ) {
							$state = 'line_comment';
							++$i;
						} elseif ( '/' === $char && '*' === $next ) {
							$state = 'block_comment';
							$i    += 2;
						} elseif ( "'" === $char ) {
							$state      = 'single';
							$statement .= $char;
							++$i;
						} elseif ( '"' === $char ) {
							$state      = 'double';
							$statement .= $char;
							++$i;
						} elseif ( '`' === $char ) {
							$state      = 'backtick';
							$statement .= $char;
							++$i;
						} elseif ( ';' === $char ) {
							++$i;
							if ( '' !== trim( $statement ) ) {
								if ( false === call_user_func( $callback, trim( $statement ) ) ) {
									// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
									fclose( $handle );
									return false;
								}
							}
							$statement = '';
						} else {
							$statement .= $char;
							++$i;
						}
						break;
				}
			}
			$buffer = substr( $buffer, $i );
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
		fclose( $handle );
		if ( '' !== trim( $statement ) ) {
			return false !== call_user_func( $callback, trim( $statement ) );
		}
		return true;
	}

	/**
	 * Split a SQL string into statements (test helper over
	 * the same state machine used for dumps).
	 *
	 * @param string $sql SQL text.
	 * @return string[]
	 */
	public static function split_sql_statements( $sql ) {
		$tmp = tempnam( sys_get_temp_dir(), 'abss-sql-' );
		if ( false === $tmp ) {
			return array();
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Temporary file for the SQL splitter helper.
		file_put_contents( $tmp, $sql );
		$manager    = new self();
		$statements = array();
		$manager->each_sql_statement(
			$tmp,
			static function ( $statement ) use ( &$statements ) {
				$statements[] = $statement;
				return true;
			}
		);
		// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Removing the splitter temporary file.
		@unlink( $tmp );
		return $statements;
	}

	/**
	 * Copy staged files into wp-content. Overwrites/adds
	 * only; never deletes, never follows symlinks, never
	 * writes into backup/quarantine storage.
	 *
	 * @param string              $staging     Staging directory.
	 * @param array<string,mixed> $inner       Inner manifest.
	 * @param array<string,mixed> $maintenance Maintenance state.
	 * @return array{ok:bool,error:string,files:int}
	 */
	private function restore_files( $staging, array $inner, array $maintenance ) {
		$dirs = isset( $inner['dirs'] ) && is_array( $inner['dirs'] ) ? $inner['dirs'] : array();
		foreach ( $dirs as $dir ) {
			$dir = (string) $dir;
			if ( ! self::is_allowed_file_relative( $dir . '/x' ) ) {
				continue;
			}
			$full = $this->content_dir . $dir;
			if ( is_link( $full ) ) {
				return array(
					'ok'    => false,
					'error' => sprintf(
						/* translators: %s: directory path. */
						__( 'File restore stopped: %s is a symbolic link, so writing through it was refused.', 'ab-security-shield' ),
						$dir
					),
					'files' => 0,
				);
			}
			if ( ! is_dir( $full ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.PHP.NoSilencedErrors.Discouraged -- Recreating a backed-up directory during restore.
				@mkdir( $full, 0755, true );
			}
		}

		$files = isset( $inner['files'] ) && is_array( $inner['files'] ) ? $inner['files'] : array();
		$done  = 0;
		foreach ( $files as $relative => $info ) {
			$this->refresh_maintenance_mode( $maintenance );
			$relative    = (string) $relative;
			$source      = $staging . 'files/' . $relative;
			$destination = $this->content_dir . $relative;
			$parent      = dirname( $destination );
			if ( is_link( $destination ) || is_link( $parent ) ) {
				return array(
					'ok'    => false,
					'error' => sprintf(
						/* translators: %s: file path. */
						__( 'File restore stopped: %s (or its directory) is a symbolic link, so overwriting through it was refused. Files restored before this point remain restored.', 'ab-security-shield' ),
						$relative
					),
					'files' => $done,
				);
			}
			if ( ! is_dir( $parent ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.PHP.NoSilencedErrors.Discouraged -- Recreating a backed-up directory during restore.
				if ( ! @mkdir( $parent, 0755, true ) && ! is_dir( $parent ) ) {
					return array(
						'ok'    => false,
						'error' => sprintf(
							/* translators: %s: directory path. */
							__( 'File restore stopped: the directory for %s could not be created.', 'ab-security-shield' ),
							$relative
						),
						'files' => $done,
					);
				}
			}
			$parent_real  = realpath( $parent );
			$content_real = realpath( $this->content_dir );
			if ( false === $parent_real || false === $content_real
				|| 0 !== strpos( $parent_real . '/', rtrim( $content_real, '/' ) . '/' ) ) {
				return array(
					'ok'    => false,
					'error' => sprintf(
						/* translators: %s: file path. */
						__( 'File restore stopped: %s resolves outside wp-content, so it was refused.', 'ab-security-shield' ),
						$relative
					),
					'files' => $done,
				);
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_copy, WordPress.PHP.NoSilencedErrors.Discouraged -- Restoring a hash-verified staged file into wp-content.
			if ( ! @copy( $source, $destination ) ) {
				return array(
					'ok'    => false,
					'error' => sprintf(
						/* translators: %s: file path. */
						__( 'File restore stopped: %s could not be written (permissions or disk full?). Files restored before this point remain restored.', 'ab-security-shield' ),
						$relative
					),
					'files' => $done,
				);
			}
			$hash = $this->hash_file( $destination );
			if ( null === $hash || ! hash_equals( (string) $info['sha256'], $hash ) ) {
				return array(
					'ok'    => false,
					'error' => sprintf(
						/* translators: %s: file path. */
						__( 'File restore stopped: %s does not match its backup hash after copying. Verify it manually.', 'ab-security-shield' ),
						$relative
					),
					'files' => $done,
				);
			}
			++$done;
		}
		return array(
			'ok'    => true,
			'error' => '',
			'files' => $done,
		);
	}

	/**
	 * Import an uploaded backup archive into storage after
	 * full verification (manifest, hashes, entry allowlist,
	 * SQL statement validation). Importing never restores;
	 * restore is a separate confirmed action.
	 *
	 * @param string $tmp_path  Uploaded temporary file.
	 * @param string $passphrase For encrypted archives.
	 * @return array<string,mixed> Result with new backup id.
	 */
	public function import_backup( $tmp_path, $passphrase = '' ) {
		if ( ! self::zip_available() ) {
			return $this->failure( __( 'The PHP zip extension (ZipArchive) is not available, so backups cannot be imported on this server.', 'ab-security-shield' ), 'no_zip' );
		}
		if ( ! is_file( $tmp_path ) || is_link( $tmp_path ) ) {
			return $this->failure( __( 'The uploaded file could not be read.', 'ab-security-shield' ), 'upload' );
		}
		$size = filesize( $tmp_path );
		if ( false === $size || $size > self::MAX_UPLOAD_BYTES ) {
			return $this->failure( __( 'The uploaded backup is larger than the 2 GB import limit. Restore it with host tools instead.', 'ab-security-shield' ), 'too_large' );
		}

		// Preflight before the upload is copied into storage:
		// for a plain archive, central-directory stat caps
		// and a disk check covering both the stored copy
		// and extraction; for an encrypted archive (stats
		// are inside the ciphertext), a disk check covering
		// the copy plus the decrypted archive. Extraction
		// itself is re-checked in verify_archive().
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- Reading the uploaded archive header.
		$handle = @fopen( $tmp_path, 'rb' );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
		$magic = false !== $handle ? fread( $handle, 8 ) : false;
		if ( false !== $handle ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			fclose( $handle );
		}
		$encrypted = 'ABSSENC1' === $magic;
		$free      = $this->free_disk_bytes();
		if ( $encrypted ) {
			if ( null !== $free && $free < $size * 2 + 16777216 ) {
				return $this->failure( __( 'Not enough free disk space to import this encrypted backup (the stored copy and its decrypted archive must both fit). Free space, then try again. Nothing was stored.', 'ab-security-shield' ), 'disk_space' );
			}
		} else {
			$preflight = new ZipArchive();
			if ( true === $preflight->open( $tmp_path ) ) {
				// phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- ZipArchive API property name.
				$stats = $preflight->numFiles > self::MAX_ARCHIVE_ENTRIES
					? null : self::archive_entry_stats( $preflight );
				$preflight->close();
				if ( null === $stats ) {
					return $this->failure( __( 'The uploaded backup contains too many entries or unreadable entry metadata, so it was refused before extraction. Nothing was stored.', 'ab-security-shield' ), 'archive_too_large' );
				}
				$stat_error = self::archive_stat_error(
					$stats,
					(int) $size,
					null !== $free ? $free - (int) $size : null
				);
				if ( null !== $stat_error ) {
					return $this->failure( $stat_error['error'], $stat_error['code'] );
				}
			} elseif ( null !== $free && $free < $size + 16777216 ) {
				return $this->failure( __( 'Not enough free disk space to store this uploaded backup. Free space, then try again. Nothing was stored.', 'ab-security-shield' ), 'disk_space' );
			}
		}

		if ( ! $this->acquire_lock() ) {
			return $this->failure( __( 'Another backup or restore is already running.', 'ab-security-shield' ), 'already_running' );
		}
		try {
			if ( ! $this->ensure_protected_dir( $this->backup_dir ) ) {
				return $this->failure( __( 'The backup directory could not be created or protected.', 'ab-security-shield' ), 'storage' );
			}
			// Stage the upload under a fresh backup ID, then
			// run the exact restore verification over it.
			$id       = '';
			$item_dir = '';
			for ( $attempt = 0; $attempt < 3; $attempt++ ) {
				try {
					$candidate = bin2hex( random_bytes( 16 ) );
				} catch ( Throwable $e ) {
					return $this->failure( __( 'No secure random source is available.', 'ab-security-shield' ), 'no_random' );
				}
				$candidate_dir = $this->backup_dir . $candidate . '/';
				if ( ! file_exists( $candidate_dir ) ) {
					$id       = $candidate;
					$item_dir = $candidate_dir;
					break;
				}
			}
			if ( '' === $id || ! $this->ensure_protected_dir( $item_dir, true ) ) {
				return $this->failure( __( 'Backup storage could not be created for the import.', 'ab-security-shield' ), 'storage' );
			}

			// Encryption was detected by magic header, not
			// filename, in the preflight above.
			$archive_name = $encrypted ? self::ENCRYPTED_NAME : self::ARCHIVE_NAME;
			$archive_path = $item_dir . $archive_name;
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_copy, WordPress.PHP.NoSilencedErrors.Discouraged -- Storing the uploaded backup archive in protected storage.
			if ( ! @copy( $tmp_path, $archive_path ) ) {
				$this->remove_backup_dir( $item_dir );
				return $this->failure( __( 'The uploaded backup could not be stored (disk full?).', 'ab-security-shield' ), 'storage' );
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- Imported backups contain a full database; owner-only.
			@chmod( $archive_path, 0600 );

			// Provisional sidecar so verify_archive() can run;
			// replaced with the verified inner manifest below.
			$provisional = array(
				'format'         => self::FORMAT,
				'id'             => $id,
				'created_at'     => $this->now(),
				'type'           => 'full',
				'archive_file'   => $archive_name,
				'archive_bytes'  => (int) filesize( $archive_path ),
				'archive_sha256' => (string) $this->hash_file( $archive_path ),
			);
			if ( ! $this->write_sidecar( $item_dir, $provisional ) ) {
				$this->remove_backup_dir( $item_dir );
				return $this->failure( __( 'Backup metadata could not be written for the import.', 'ab-security-shield' ), 'storage' );
			}

			// The inner manifest carries the original ID; tell
			// verification to accept it via imported_from_id
			// once known. First pass: read it from the zip
			// (decrypting to staging when needed).
			$inner = $this->peek_inner_manifest( $archive_path, $encrypted, (string) $passphrase );
			if ( null === $inner ) {
				$this->remove_backup_dir( $item_dir );
				return $this->failure(
					$encrypted && '' === (string) $passphrase
						? __( 'This backup is encrypted: enter its passphrase to import it.', 'ab-security-shield' )
						: __( 'That file is not a valid AB Security Shield backup (no readable manifest, wrong passphrase, or corrupt archive).', 'ab-security-shield' ),
					'bad_manifest'
				);
			}
			$provisional['imported_from_id'] = isset( $inner['id'] ) ? (string) $inner['id'] : '';
			$this->write_sidecar( $item_dir, $provisional );

			$verified = $this->verify_archive( $id, $provisional, (string) $passphrase );
			if ( ! $verified['ok'] ) {
				$this->remove_backup_dir( $item_dir );
				return $this->failure(
					sprintf(
						/* translators: %s: verification failure reason. */
						__( 'The uploaded backup failed verification and was not kept: %s', 'ab-security-shield' ),
						$verified['error']
					),
					$verified['code']
				);
			}
			$staging = $verified['staging'];
			$inner   = $verified['manifest'];

			// SQL statements are validated at import too, so a
			// hostile dump is rejected before it is ever stored.
			// The manifest prefix must match this site: a
			// different-prefix database backup can never be
			// restored here, so it is not kept.
			if ( '' !== ( isset( $inner['database_file'] ) ? (string) $inner['database_file'] : '' ) ) {
				$inner_prefix = isset( $inner['table_prefix'] ) ? (string) $inner['table_prefix'] : '';
				if ( $inner_prefix !== $this->db_prefix() ) {
					$this->remove_staging( $staging );
					$this->remove_backup_dir( $item_dir );
					return $this->failure(
						sprintf(
							/* translators: 1: backup table prefix, 2: site table prefix. */
							__( 'This backup uses table prefix %1$s but this site uses %2$s, so it was not imported. Import it on a site with the same prefix, or migrate the dump manually.', 'ab-security-shield' ),
							$inner_prefix,
							$this->db_prefix()
						),
						'prefix_mismatch'
					);
				}
				$tables     = isset( $inner['tables'] ) && is_array( $inner['tables'] ) ? $inner['tables'] : array();
				$validation = $this->validate_sql_dump( $staging . 'database.sql', $tables );
				if ( ! $validation['ok'] ) {
					$this->remove_staging( $staging );
					$this->remove_backup_dir( $item_dir );
					return $this->failure(
						sprintf(
							/* translators: %s: validation failure reason. */
							__( 'The uploaded backup was rejected: %s', 'ab-security-shield' ),
							$validation['error']
						),
						'sql_validation'
					);
				}
			}
			$this->remove_staging( $staging );

			$sidecar                     = $inner;
			$sidecar['id']               = $id;
			$sidecar['imported_from_id'] = isset( $inner['id'] ) ? (string) $inner['id'] : '';
			$sidecar['imported_at']      = $this->now();
			$sidecar['archive_file']     = $archive_name;
			$sidecar['archive_bytes']    = (int) filesize( $archive_path );
			$sidecar['archive_sha256']   = (string) $this->hash_file( $archive_path );
			if ( ! $this->write_sidecar( $item_dir, $sidecar ) ) {
				$this->remove_backup_dir( $item_dir );
				return $this->failure( __( 'Backup metadata could not be written for the import.', 'ab-security-shield' ), 'storage' );
			}

			$this->log_event(
				'backup_imported',
				sprintf(
					/* translators: 1: backup type, 2: original creation date. */
					__( 'A %1$s backup (created %2$s) was imported by an administrator after verification. Importing does not restore it.', 'ab-security-shield' ),
					isset( $inner['type'] ) ? (string) $inner['type'] : 'full',
					gmdate( 'Y-m-d H:i:s', (int) $inner['created_at'] ) . ' UTC'
				)
			);

			return array(
				'ok'       => true,
				'id'       => $id,
				'error'    => '',
				'manifest' => $sidecar,
			);
		} finally {
			$this->release_lock();
		}
	}

	/**
	 * Read the inner manifest of an archive without full
	 * verification (import first pass).
	 *
	 * @param string $archive_path Archive path.
	 * @param bool   $encrypted    Whether it is encrypted.
	 * @param string $passphrase   Passphrase.
	 * @return array<string,mixed>|null
	 */
	private function peek_inner_manifest( $archive_path, $encrypted, $passphrase ) {
		$zip_path = $archive_path;
		$temp     = '';
		if ( $encrypted ) {
			if ( '' === $passphrase ) {
				return null;
			}
			$temp = $archive_path . '.decrypted.tmp';
			if ( ! self::decrypt_file( $archive_path, $temp, $passphrase )['ok'] ) {
				return null;
			}
			$zip_path = $temp;
		}
		$zip   = new ZipArchive();
		$inner = null;
		// Stat caps before the manifest is read into memory:
		// an oversized manifest entry is a memory bomb even
		// though nothing is extracted here. Disk space is
		// checked by the import preflight / verify_archive().
		$archive_bytes = filesize( $zip_path );
		if ( false !== $archive_bytes && $archive_bytes <= self::MAX_UPLOAD_BYTES
			&& true === $zip->open( $zip_path ) ) {
			// phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- ZipArchive API property name.
			$stats = $zip->numFiles > self::MAX_ARCHIVE_ENTRIES
				? null : self::archive_entry_stats( $zip );
			$json  = null !== $stats
				&& null === self::archive_stat_error( $stats, (int) $archive_bytes )
				? self::read_manifest_entry( $zip, $stats ) : false;
			if ( false !== $json ) {
				$decoded = json_decode( $json, true );
				if ( is_array( $decoded ) && self::FORMAT === ( isset( $decoded['format'] ) ? $decoded['format'] : '' ) ) {
					$inner = $decoded;
				}
			}
			$zip->close();
		}
		if ( '' !== $temp && is_file( $temp ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Removing the decrypted temporary archive.
			@unlink( $temp );
		}
		return $inner;
	}

	/**
	 * Encrypt a file with a passphrase: AES-256-GCM in
	 * authenticated 1 MB chunks, PBKDF2-HMAC-SHA256 key.
	 * Format: ABSSENC1 | salt16 | base_nonce8 |
	 * iterations u32be | chunk_size u32be, then per chunk:
	 * ciphertext_len u32be | tag16 | ciphertext. The chunk
	 * counter is bound into nonce and AAD, so chunks cannot
	 * be reordered, dropped silently or spliced.
	 *
	 * @param string $source     Plaintext file.
	 * @param string $dest       Encrypted destination.
	 * @param string $passphrase Passphrase (never stored).
	 * @return array{ok:bool,error:string}
	 */
	public static function encrypt_file( $source, $dest, $passphrase ) {
		if ( ! function_exists( 'openssl_encrypt' ) ) {
			return array(
				'ok'    => false,
				'error' => __( 'OpenSSL is not available, so backup encryption cannot be used on this server.', 'ab-security-shield' ),
			);
		}
		try {
			$salt       = random_bytes( 16 );
			$base_nonce = random_bytes( 8 );
		} catch ( Throwable $e ) {
			return array(
				'ok'    => false,
				'error' => __( 'No secure random source is available for encryption.', 'ab-security-shield' ),
			);
		}
		$key    = hash_pbkdf2( 'sha256', (string) $passphrase, $salt, self::ENCRYPT_ITERATIONS, 32, true );
		$header = 'ABSSENC1' . $salt . $base_nonce
			. pack( 'N', self::ENCRYPT_ITERATIONS ) . pack( 'N', self::ENCRYPT_CHUNK );

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- Streaming backup encryption.
		$in = @fopen( $source, 'rb' );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- Streaming backup encryption.
		$out = @fopen( $dest, 'wb' );
		if ( false === $in || false === $out ) {
			if ( false !== $in ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
				fclose( $in );
			}
			if ( false !== $out ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
				fclose( $out );
			}
			return array(
				'ok'    => false,
				'error' => __( 'The backup could not be encrypted (file access failed).', 'ab-security-shield' ),
			);
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
		$ok      = false !== fwrite( $out, $header );
		$counter = 0;
		while ( $ok && ! feof( $in ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			$plain = fread( $in, self::ENCRYPT_CHUNK );
			if ( false === $plain ) {
				$ok = false;
				break;
			}
			if ( '' === $plain ) {
				break;
			}
			$tag    = '';
			$cipher = openssl_encrypt(
				$plain,
				'aes-256-gcm',
				$key,
				OPENSSL_RAW_DATA,
				$base_nonce . pack( 'N', $counter ),
				$tag,
				$header . pack( 'N', $counter ),
				16
			);
			if ( false === $cipher ) {
				$ok = false;
				break;
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			$ok = false !== fwrite( $out, pack( 'N', strlen( $cipher ) ) . $tag . $cipher );
			++$counter;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
		fclose( $in );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
		fclose( $out );
		if ( ! $ok ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Removing a partial encrypted archive.
			@unlink( $dest );
			return array(
				'ok'    => false,
				'error' => __( 'Encrypting the backup failed. Nothing was kept.', 'ab-security-shield' ),
			);
		}
		return array(
			'ok'    => true,
			'error' => '',
		);
	}

	/**
	 * Decrypt a file written by encrypt_file(). Any tag
	 * mismatch (wrong passphrase or tampering) fails the
	 * whole decryption and removes the partial output.
	 *
	 * @param string $source     Encrypted file.
	 * @param string $dest       Plaintext destination.
	 * @param string $passphrase Passphrase.
	 * @return array{ok:bool,error:string}
	 */
	public static function decrypt_file( $source, $dest, $passphrase ) {
		if ( ! function_exists( 'openssl_decrypt' ) ) {
			return array(
				'ok'    => false,
				'error' => __( 'OpenSSL is not available, so encrypted backups cannot be opened on this server.', 'ab-security-shield' ),
			);
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- Streaming backup decryption.
		$in = @fopen( $source, 'rb' );
		if ( false === $in ) {
			return array(
				'ok'    => false,
				'error' => __( 'The encrypted backup could not be read.', 'ab-security-shield' ),
			);
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
		$header = fread( $in, 40 );
		if ( false === $header || 40 !== strlen( $header ) || 'ABSSENC1' !== substr( $header, 0, 8 ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			fclose( $in );
			return array(
				'ok'    => false,
				'error' => __( 'That file is not an AB Security Shield encrypted backup.', 'ab-security-shield' ),
			);
		}
		$salt       = substr( $header, 8, 16 );
		$base_nonce = substr( $header, 24, 8 );
		$iterations = unpack( 'N', substr( $header, 32, 4 ) )[1];
		$chunk_size = unpack( 'N', substr( $header, 36, 4 ) )[1];
		if ( $iterations < 10000 || $iterations > 5000000
			|| $chunk_size < 1024 || $chunk_size > 16777216 ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			fclose( $in );
			return array(
				'ok'    => false,
				'error' => __( 'The encrypted backup header is invalid, so it was refused.', 'ab-security-shield' ),
			);
		}
		$key = hash_pbkdf2( 'sha256', (string) $passphrase, $salt, $iterations, 32, true );

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- Streaming backup decryption.
		$out = @fopen( $dest, 'wb' );
		if ( false === $out ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			fclose( $in );
			return array(
				'ok'    => false,
				'error' => __( 'The decrypted backup could not be written.', 'ab-security-shield' ),
			);
		}
		$ok      = true;
		$counter = 0;
		while ( ! feof( $in ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			$len_bytes = fread( $in, 4 );
			if ( false === $len_bytes || '' === $len_bytes ) {
				break;
			}
			if ( 4 !== strlen( $len_bytes ) ) {
				$ok = false;
				break;
			}
			$length = unpack( 'N', $len_bytes )[1];
			if ( $length < 1 || $length > $chunk_size ) {
				$ok = false;
				break;
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			$tag = fread( $in, 16 );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			$cipher = fread( $in, $length );
			if ( false === $tag || 16 !== strlen( $tag )
				|| false === $cipher || strlen( $cipher ) !== $length ) {
				$ok = false;
				break;
			}
			$plain = openssl_decrypt(
				$cipher,
				'aes-256-gcm',
				$key,
				OPENSSL_RAW_DATA,
				$base_nonce . pack( 'N', $counter ),
				$tag,
				$header . pack( 'N', $counter )
			);
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
			if ( false === $plain || false === fwrite( $out, $plain ) ) {
				$ok = false;
				break;
			}
			++$counter;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
		fclose( $in );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming backup/dump/encryption I/O inside protected storage; WP_Filesystem cannot stream.
		fclose( $out );
		if ( ! $ok || 0 === $counter ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Removing partial plaintext after failed decryption.
			@unlink( $dest );
			return array(
				'ok'    => false,
				'error' => __( 'Decryption failed: wrong passphrase or the encrypted backup is corrupt/tampered with. Nothing was restored.', 'ab-security-shield' ),
			);
		}
		return array(
			'ok'    => true,
			'error' => '',
		);
	}

	/**
	 * Enable WordPress maintenance mode for a restore.
	 * Only removes the file afterwards when this restore
	 * created it.
	 *
	 * @return array{created:bool,path:string}
	 */
	private function enable_maintenance_mode() {
		$path = $this->base_path . '.maintenance';
		if ( file_exists( $path ) ) {
			return array(
				'created' => false,
				'path'    => $path,
			);
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- Enabling maintenance mode during restore (WordPress core mechanism).
		$written = @file_put_contents( $path, "<?php\n\$upgrading = " . $this->now() . ";\n" );
		return array(
			'created' => false !== $written,
			'path'    => $path,
		);
	}

	/**
	 * Refresh the maintenance timestamp so a long restore
	 * does not expire out of maintenance mode (core treats
	 * files older than 10 minutes as stale).
	 *
	 * @param array<string,mixed> $maintenance Maintenance state.
	 * @return void
	 */
	private function refresh_maintenance_mode( array $maintenance ) {
		if ( empty( $maintenance['created'] ) ) {
			return;
		}
		static $last = 0;
		if ( $this->now() - $last < 240 ) {
			return;
		}
		$last = $this->now();
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- Refreshing maintenance mode during a long restore.
		@file_put_contents( $maintenance['path'], "<?php\n\$upgrading = " . $this->now() . ";\n" );
	}

	/**
	 * Remove maintenance mode if this restore created it.
	 *
	 * @param array<string,mixed> $maintenance Maintenance state.
	 * @return void
	 */
	private function disable_maintenance_mode( array $maintenance ) {
		if ( ! empty( $maintenance['created'] ) && is_file( $maintenance['path'] ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Ending maintenance mode after restore.
			@unlink( $maintenance['path'] );
		}
	}

	/**
	 * Email the owner about a scheduled backup result.
	 *
	 * @param array<string,mixed> $result Create result.
	 * @return void
	 */
	private function notify_scheduled( array $result ) {
		if ( ! Settings::get( 'backup_notify', true )
			|| ! Settings::get( 'alerts_enabled', true )
			|| ! function_exists( 'wp_mail' ) ) {
			return;
		}
		$recipient = ( new EmailAlerts() )->recipient();
		if ( '' === $recipient ) {
			return;
		}
		$site = function_exists( 'get_bloginfo' ) ? get_bloginfo( 'name' ) : '';
		if ( ! empty( $result['ok'] ) ) {
			$manifest = $result['manifest'];
			wp_mail(
				$recipient,
				sprintf(
					/* translators: %s: site name. */
					__( '[%s] Scheduled backup completed', 'ab-security-shield' ),
					$site
				),
				sprintf(
					/* translators: 1: backup type, 2: archive size, 3: file count, 4: table count. */
					__( "A scheduled %1\$s backup completed: %2\$s, %3\$d files, %4\$d database tables.\n\nThe backup is stored on this server under wp-content/abss-backups/. Download a copy and keep it off-site: a server failure or compromise can take the site and its on-server backups together.", 'ab-security-shield' ),
					$manifest['type'],
					size_format( (int) $manifest['archive_bytes'] ),
					(int) $manifest['files_count'],
					count( (array) $manifest['tables'] )
				)
			);
		} else {
			$this->save_state( array( 'last_error' => (string) $result['error'] ) );
			wp_mail(
				$recipient,
				sprintf(
					/* translators: %s: site name. */
					__( '[%s] Scheduled backup FAILED', 'ab-security-shield' ),
					$site
				),
				sprintf(
					/* translators: %s: failure reason. */
					__( "The scheduled backup failed: %s\n\nNo new backup was created. Check Security Shield > Backup and your hosting disk space.", 'ab-security-shield' ),
					(string) $result['error']
				)
			);
		}
	}

	/**
	 * Create a protected staging directory inside backup
	 * storage.
	 *
	 * @return string|null Staging path with trailing slash.
	 */
	private function make_staging_dir() {
		if ( ! $this->ensure_protected_dir( $this->backup_dir ) ) {
			return null;
		}
		try {
			$name = 'staging-' . bin2hex( random_bytes( 8 ) );
		} catch ( Throwable $e ) {
			return null;
		}
		$dir = $this->backup_dir . $name . '/';
		return $this->ensure_protected_dir( $dir, true ) ? $dir : null;
	}

	/**
	 * Remove a staging directory tree (only ever a direct
	 * staging-* child of backup storage).
	 *
	 * @param string $dir Staging directory.
	 * @return void
	 */
	private function remove_staging( $dir ) {
		$trimmed = rtrim( str_replace( '\\', '/', (string) $dir ), '/' );
		$parent  = rtrim( str_replace( '\\', '/', $this->backup_dir ), '/' );
		if ( dirname( $trimmed ) !== $parent
			|| 1 !== preg_match( '/^staging-[a-f0-9]{16}$/', basename( $trimmed ) )
			|| is_link( $trimmed ) ) {
			return;
		}
		$this->remove_tree( $trimmed );
	}

	/**
	 * Remove one backup directory (only ever a direct
	 * random-hex child of backup storage).
	 *
	 * @param string $dir Backup directory.
	 * @return void
	 */
	private function remove_backup_dir( $dir ) {
		$trimmed = rtrim( str_replace( '\\', '/', (string) $dir ), '/' );
		$parent  = rtrim( str_replace( '\\', '/', $this->backup_dir ), '/' );
		if ( dirname( $trimmed ) !== $parent
			|| 1 !== preg_match( '/^[a-f0-9]{32}$/', basename( $trimmed ) )
			|| is_link( $trimmed ) ) {
			return;
		}
		$this->remove_tree( $trimmed );
	}

	/**
	 * Recursively delete a directory tree without following
	 * symlinks.
	 *
	 * @param string $dir Directory.
	 * @return void
	 */
	private function remove_tree( $dir ) {
		if ( is_link( $dir ) || ! is_dir( $dir ) ) {
			return;
		}
		$entries = scandir( $dir );
		foreach ( false !== $entries ? $entries : array() as $entry ) {
			if ( '.' === $entry || '..' === $entry ) {
				continue;
			}
			$path = $dir . '/' . $entry;
			if ( is_dir( $path ) && ! is_link( $path ) ) {
				$this->remove_tree( $path );
			} else {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Deleting this plugin's own backup/staging files.
				@unlink( $path );
			}
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir, WordPress.PHP.NoSilencedErrors.Discouraged -- Deleting this plugin's own backup/staging directory.
		@rmdir( $dir );
	}

	/**
	 * Create a directory (0700) with deny-all protection
	 * files, repairing tampered protection files. Same
	 * model as quarantine storage.
	 *
	 * @param string $dir         Directory with trailing slash.
	 * @param bool   $must_create Fail when it already exists.
	 * @return bool
	 */
	private function ensure_protected_dir( $dir, $must_create = false ) {
		$trimmed = rtrim( $dir, '/' );
		if ( is_link( $trimmed ) || ( file_exists( $trimmed ) && ! is_dir( $trimmed ) ) ) {
			return false;
		}
		if ( $must_create && is_dir( $dir ) ) {
			return false;
		}
		if ( ! is_dir( $dir ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.PHP.NoSilencedErrors.Discouraged -- Creating protected backup storage.
			if ( ! @mkdir( $dir, 0700, ! $must_create ) && ! is_dir( $dir ) ) {
				return false;
			}
			if ( is_link( $trimmed ) ) {
				return false;
			}
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- Backup storage holds full-database archives; owner-only.
		@chmod( $dir, 0700 );
		$protection = array(
			'index.php'  => "<?php\n// Silence is golden.\n",
			'.htaccess'  => "Require all denied\n<IfModule !mod_authz_core.c>\nOrder deny,allow\nDeny from all\n</IfModule>\n",
			'web.config' => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration>\n  <system.webServer>\n    <authorization>\n      <deny users=\"*\" />\n    </authorization>\n  </system.webServer>\n</configuration>\n",
		);
		foreach ( $protection as $name => $contents ) {
			$path = $dir . $name;
			if ( is_link( $path ) || ( file_exists( $path ) && ! is_file( $path ) ) ) {
				return false;
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Verifying a small protection file this class owns.
			$actual = is_file( $path ) ? file_get_contents( $path ) : false;
			if ( ! is_string( $actual ) || ! hash_equals( $contents, $actual ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- Writing/repairing deny-all protection files in backup storage.
				if ( false === @file_put_contents( $path, $contents ) ) {
					return false;
				}
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- Protection files must stay readable by the web server to deny access.
			@chmod( $path, 0644 );
		}
		return true;
	}

	/**
	 * Acquire the backup/restore lock (atomic add_option,
	 * 2-hour stale stealing for crashed operations).
	 *
	 * @return bool
	 */
	private function acquire_lock() {
		try {
			$token = bin2hex( random_bytes( 8 ) );
		} catch ( Throwable $e ) {
			$token = hash( 'sha256', (string) $this->now() . '|' . getmypid() );
		}
		$value = array(
			'token' => $token,
			'at'    => $this->now(),
		);
		if ( add_option( self::LOCK_OPTION, $value, '', false ) ) {
			$this->lock_token = $token;
			return true;
		}
		$existing = get_option( self::LOCK_OPTION, array() );
		if ( is_array( $existing ) && isset( $existing['at'] )
			&& $this->now() - (int) $existing['at'] > 7200 ) {
			delete_option( self::LOCK_OPTION );
			if ( add_option( self::LOCK_OPTION, $value, '', false ) ) {
				$this->lock_token = $token;
				return true;
			}
		}
		return false;
	}

	/**
	 * Re-assert the lock row after a database restore
	 * overwrote the options table (including the lock row
	 * as it was at backup time).
	 *
	 * @return void
	 */
	private function reassert_lock() {
		if ( '' === $this->lock_token ) {
			return;
		}
		delete_option( self::LOCK_OPTION );
		add_option(
			self::LOCK_OPTION,
			array(
				'token' => $this->lock_token,
				'at'    => $this->now(),
			),
			'',
			false
		);
	}

	/**
	 * Release the lock if this instance holds it.
	 *
	 * @return void
	 */
	private function release_lock() {
		if ( '' === $this->lock_token ) {
			return;
		}
		$existing = get_option( self::LOCK_OPTION, array() );
		if ( is_array( $existing ) && isset( $existing['token'] )
			&& hash_equals( (string) $existing['token'], $this->lock_token ) ) {
			delete_option( self::LOCK_OPTION );
		}
		$this->lock_token = '';
	}

	/**
	 * SHA-256 of a file, or null when unreadable.
	 *
	 * @param string $full Absolute path.
	 * @return string|null
	 */
	private function hash_file( $full ) {
		try {
			$hash = hash_file( 'sha256', $full );
		} catch ( Throwable $e ) {
			$hash = false;
		}
		return false !== $hash ? strtolower( $hash ) : null;
	}

	/**
	 * Standard failure result.
	 *
	 * @param string $error Message.
	 * @param string $code  Machine code.
	 * @return array<string,mixed>
	 */
	private function failure( $error, $code = '' ) {
		return array(
			'ok'    => false,
			'id'    => '',
			'error' => $error,
			'code'  => $code,
		);
	}

	/**
	 * Record an activity-log event.
	 *
	 * @param string $event_type  Event type key.
	 * @param string $description Description.
	 * @return void
	 */
	private function log_event( $event_type, $description ) {
		try {
			if ( class_exists( __NAMESPACE__ . '\\ActivityLog' )
				&& ActivityLog::is_known_event_type( $event_type ) ) {
				( new ActivityLog( $this->clock ) )->log( $event_type, $description );
				return;
			}
		} catch ( Throwable $e ) {
			return;
		}
		if ( function_exists( 'do_action' ) ) {
			/** This action is documented in class-activity-log.php. */
			do_action(
				'abss_security_event',
				$event_type,
				array(
					'user_login'  => '',
					'ip_address'  => '',
					'description' => substr( (string) $description, 0, 255 ),
				)
			);
		}
	}

	/**
	 * Current Unix timestamp.
	 *
	 * @return int
	 */
	private function now() {
		return null !== $this->clock ? (int) call_user_func( $this->clock ) : time();
	}
}
