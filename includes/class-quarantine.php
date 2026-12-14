<?php
/**
 * Manual file quarantine for malware findings.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/*
 * Manual file quarantine for malware findings.
 *
 * Quarantine is ALWAYS a deliberate administrator action on
 * one named file. Nothing in this plugin quarantines,
 * deletes or restores a file automatically on a signature
 * match: the scanner is report-only, and this class only
 * moves a file when an admin explicitly asks (capability +
 * nonce in the admin_post handlers, or a direct call from
 * other admin code that has already checked both).
 *
 * Safety model:
 * - Only regular files inside ABSPATH can be quarantined.
 *   Symlinks, directories, paths outside the install,
 *   wp-config.php and a small list of core-critical files
 *   are refused with guidance instead of being moved
 *   (moving them would break the site and destroy the
 *   evidence needed to clean it properly).
 * - Metadata (original path, SHA-256, size, time, admin,
 *   finding reference) is written to the
 *   abss_quarantine_items option BEFORE the file moves, so
 *   an interrupted operation can be reconciled afterwards:
 *   reconcile() reports metadata without a file and files
 *   without metadata, and never silently deletes either.
 * - Quarantined files live in
 *   wp-content/abss-quarantine/<random hex>/file.quarantined
 *   (random_bytes() only; the operation fails honestly if
 *   no secure random source is available). The directory is
 *   protected with index.php, an .htaccess denying all
 *   access and a web.config denying all access, and files
 *   are chmod 0600. That is defence in depth, not a
 *   guarantee: on a misconfigured server the .quarantined
 *   extension and random directory name are what stop
 *   direct execution/access.
 * - Restore verifies the quarantined file's hash before
 *   and after moving it back, re-validates the destination
 *   inside ABSPATH (metadata in the database is not
 *   trusted), and refuses to overwrite an existing file
 *   unless the admin explicitly confirms — in which case
 *   the existing file is quarantined first as a backup.
 * - Permanent deletion requires an explicit confirm flag.
 *   Metadata tombstones are kept so the history of what
 *   was quarantined/restored/deleted survives in the
 *   option and in activity-log events.
 *
 */

use Throwable;


/**
 * Manual, admin-only file quarantine.
 */
class Quarantine {

	/**
	 * Option storing quarantine metadata (autoload off).
	 */
	const ITEMS_OPTION = 'abss_quarantine_items';

	/**
	 * Quarantine directory name under wp-content.
	 */
	const DIR_NAME = 'abss-quarantine';

	/**
	 * Stored filename inside each random item directory.
	 * The extension is deliberately not executable.
	 */
	const STORED_NAME = 'file.quarantined';

	/**
	 * Core-critical relative paths that are never moved.
	 * Quarantining any of these breaks the site outright;
	 * the guidance is to restore/compare against an
	 * official WordPress copy or a known-good backup.
	 */
	const REFUSED_PATHS = array(
		'wp-config.php',
		'wp-load.php',
		'wp-settings.php',
		'wp-blog-header.php',
		'index.php',
		'wp-includes/version.php',
	);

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
	 * Quarantine directory. Injectable for tests.
	 *
	 * @var string
	 */
	private $quarantine_dir;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock          Optional clock for tests.
	 * @param string|null   $base_path      Optional site root for tests.
	 * @param string|null   $quarantine_dir Optional quarantine dir for tests.
	 */
	public function __construct( $clock = null, $base_path = null, $quarantine_dir = null ) {
		$this->clock     = $clock;
		$this->base_path = null !== $base_path ? rtrim( $base_path, '/' ) . '/' : ABSPATH;
		if ( null !== $quarantine_dir ) {
			$this->quarantine_dir = rtrim( $quarantine_dir, '/' ) . '/';
		} elseif ( defined( 'WP_CONTENT_DIR' ) ) {
			$this->quarantine_dir = rtrim( WP_CONTENT_DIR, '/' ) . '/' . self::DIR_NAME . '/';
		} else {
			$this->quarantine_dir = $this->base_path . 'wp-content/' . self::DIR_NAME . '/';
		}
	}

	/**
	 * Register admin_post handlers. Integration: Plugin::run()
	 * must call ( new Quarantine() )->register() (admin only
	 * is fine; the handlers check capability + nonce anyway).
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'admin_post_abss_quarantine_file', array( $this, 'handle_quarantine_request' ) );
		add_action( 'admin_post_abss_quarantine_restore', array( $this, 'handle_restore_request' ) );
		add_action( 'admin_post_abss_quarantine_delete', array( $this, 'handle_delete_request' ) );
		add_action( 'admin_post_abss_quarantine_reconcile', array( $this, 'handle_reconcile_request' ) );
	}

	/**
	 * Quarantine directory path (with trailing slash).
	 *
	 * @return string
	 */
	public function quarantine_dir() {
		return $this->quarantine_dir;
	}

	/**
	 * Nginx server snippet denying web access to quarantine.
	 * Apache/IIS deny files do not apply on nginx, so this
	 * must be added to the server block by the site owner;
	 * the plugin never edits server configuration. Adjust
	 * the path when wp-content is relocated or WordPress is
	 * installed in a subdirectory.
	 *
	 * @return string
	 */
	public static function nginx_snippet() {
		return "# AB Security Shield quarantine: never serve quarantined files.\n"
			. '# Adjust the path if wp-content is relocated or WordPress is in a subdirectory.' . "\n"
			. 'location ^~ /wp-content/' . self::DIR_NAME . "/ {\n"
			. "    deny all;\n"
			. "    return 403;\n"
			. "}\n";
	}

	/**
	 * Read-only quarantine-directory protection status for
	 * the admin screen. Viewing status never creates or
	 * repairs anything; repair happens only during an
	 * explicit quarantine action.
	 *
	 * @return array<string,mixed>
	 */
	public function protection_status() {
		$dir    = $this->quarantine_dir;
		$exists = is_dir( $dir );
		$status = array(
			'dir'                => $dir,
			'exists'             => $exists,
			'is_symlink'         => is_link( rtrim( $dir, '/' ) ),
			'permissions'        => null,
			'index_present'      => false,
			'index_correct'      => false,
			'htaccess_present'   => false,
			'htaccess_correct'   => false,
			'web_config_present' => false,
			'web_config_correct' => false,
			'stored_name'        => self::STORED_NAME,
			'stored_extension'   => pathinfo( self::STORED_NAME, PATHINFO_EXTENSION ),
			'non_executable'     => 'quarantined' === pathinfo( self::STORED_NAME, PATHINFO_EXTENSION ),
			'protected'          => false,
		);

		if ( $exists ) {
			$perms = fileperms( $dir );
			if ( false !== $perms ) {
				$status['permissions'] = $perms & 0777;
			}
			$keys = array(
				'index.php'  => 'index',
				'.htaccess'  => 'htaccess',
				'web.config' => 'web_config',
			);
			foreach ( self::protection_files() as $name => $contents ) {
				$path                        = $dir . $name;
				$key                         = $keys[ $name ];
				$status[ $key . '_present' ] = is_file( $path ) && ! is_link( $path );
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Read-only verification of a small protection file this class owns.
				$actual                      = $status[ $key . '_present' ] ? file_get_contents( $path ) : false;
				$status[ $key . '_correct' ] = is_string( $actual ) && hash_equals( $contents, $actual );
			}
		}

		$status['protected'] = $exists
			&& ! $status['is_symlink']
			&& $status['index_correct']
			&& $status['htaccess_correct']
			&& $status['web_config_correct']
			&& $status['non_executable'];

		return $status;
	}

	/**
	 * All quarantine items, newest first. Includes restored
	 * and deleted tombstones (history), each with a status.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public function list_items() {
		$items = $this->load_items();
		$items = array_values( $items );
		usort(
			$items,
			static function ( $a, $b ) {
				return (int) ( isset( $b['quarantined_at'] ) ? $b['quarantined_at'] : 0 )
					<=> (int) ( isset( $a['quarantined_at'] ) ? $a['quarantined_at'] : 0 );
			}
		);
		return $items;
	}

	/**
	 * One item by ID, or null.
	 *
	 * @param string $id Item ID (random hex).
	 * @return array<string,mixed>|null
	 */
	public function get_item( $id ) {
		$items = $this->load_items();
		return isset( $items[ (string) $id ] ) ? $items[ (string) $id ] : null;
	}

	/**
	 * Guidance shown when a file is refused quarantine.
	 *
	 * @param string $relative_path Path relative to ABSPATH.
	 * @return string
	 */
	public static function guidance_for_refused( $relative_path ) {
		if ( 'wp-config.php' === basename( (string) $relative_path ) ) {
			return __( 'wp-config.php is never quarantined: moving it takes the site offline and it contains your database credentials and salts. Compare it against a known-good backup, remove only lines you cannot explain, then rotate the salts/keys and the database password if anything looked injected.', 'ab-security-shield' );
		}
		return __( 'This is a core-critical file and is never quarantined: moving it breaks WordPress itself. Compare it with the official WordPress release (File Integrity scan) or a known-good backup and replace it from that trusted source if it differs. Never download a replacement from an unofficial site.', 'ab-security-shield' );
	}

	/**
	 * Quarantine one file. Manual admin action only; callers
	 * from the web must check capability + nonce first (the
	 * admin_post handler below does).
	 *
	 * @param string $path    Absolute path, or path relative to ABSPATH.
	 * @param string $finding Finding reference (rule/file) for history.
	 * @return array{ok:bool,id:string,error:string,guidance:string}
	 */
	public function quarantine_file( $path, $finding = '' ) {
		$validated = $this->validate_source_path( $path );
		if ( ! $validated['ok'] ) {
			return array(
				'ok'       => false,
				'id'       => '',
				'error'    => $validated['error'],
				'guidance' => $validated['guidance'],
			);
		}
		$full     = $validated['full'];
		$relative = $validated['relative'];

		$hash = $this->hash_file( $full );
		$size = filesize( $full );
		if ( null === $hash || false === $size ) {
			return $this->failure( __( 'The file could not be read, so it was not quarantined.', 'ab-security-shield' ) );
		}

		if ( ! $this->ensure_protected_dir( $this->quarantine_dir ) ) {
			return $this->failure( __( 'The quarantine directory could not be created or protected. The file was not moved.', 'ab-security-shield' ) );
		}

		// Random 128-bit item directory; regenerate on the
		// vanishingly unlikely collision with an existing
		// directory or metadata ID instead of reusing it.
		$id       = '';
		$item_dir = '';
		$existing = $this->load_items();
		for ( $attempt = 0; $attempt < 3; $attempt++ ) {
			try {
				$candidate = bin2hex( random_bytes( 16 ) );
			} catch ( Throwable $e ) {
				// No secure random source: fail honestly rather
				// than fall back to a predictable directory name.
				return $this->failure( __( 'No secure random source is available, so quarantine cannot create an unpredictable storage directory. The file was not moved.', 'ab-security-shield' ) );
			}
			$candidate_dir = $this->quarantine_dir . $candidate . '/';
			if ( ! isset( $existing[ $candidate ] )
				&& ! file_exists( $candidate_dir )
				&& ! is_link( rtrim( $candidate_dir, '/' ) ) ) {
				$id       = $candidate;
				$item_dir = $candidate_dir;
				break;
			}
		}
		if ( '' === $id || ! $this->ensure_protected_dir( $item_dir, true ) ) {
			return $this->failure( __( 'The quarantine item directory could not be created. The file was not moved.', 'ab-security-shield' ) );
		}

		$item = array(
			'id'             => $id,
			'original_path'  => $relative,
			'hash'           => $hash,
			'size'           => (int) $size,
			'quarantined_at' => $this->now(),
			'admin_id'       => function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0,
			'finding'        => substr( (string) $finding, 0, 255 ),
			'status'         => 'pending',
			'restored_at'    => 0,
			'deleted_at'     => 0,
		);

		// Metadata BEFORE the move: an interrupted operation
		// is then visible to reconcile() instead of leaving
		// an unexplained missing file.
		$items        = $this->load_items();
		$items[ $id ] = $item;
		$this->save_items( $items );

		$stored = $item_dir . self::STORED_NAME;
		if ( ! $this->move_file( $full, $stored, $hash ) ) {
			// Synchronous failure: roll the metadata back so
			// reconcile() is reserved for true interruptions.
			unset( $items[ $id ] );
			$this->save_items( $items );
			$this->remove_item_dir( $item_dir );
			return $this->failure( __( 'The file could not be moved into quarantine. It has not been changed.', 'ab-security-shield' ) );
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- Restricting a quarantined (possibly malicious) file to the owner.
		@chmod( $stored, 0600 );

		$items[ $id ]['status'] = 'quarantined';
		$this->save_items( $items );

		$this->log_event(
			'quarantine_file',
			sprintf(
				/* translators: 1: relative file path, 2: finding reference. */
				__( 'File quarantined by an administrator: %1$s (%2$s). It was moved, not deleted, and can be restored from quarantine.', 'ab-security-shield' ),
				$relative,
				'' !== $item['finding'] ? $item['finding'] : __( 'no finding reference', 'ab-security-shield' )
			)
		);

		return array(
			'ok'       => true,
			'id'       => $id,
			'error'    => '',
			'guidance' => '',
		);
	}

	/**
	 * Restore a quarantined file to its original path.
	 *
	 * @param string $id                Item ID.
	 * @param bool   $confirm_overwrite Explicit admin confirmation to
	 *                                  replace an existing destination
	 *                                  (the existing file is quarantined
	 *                                  first as a backup).
	 * @return array{ok:bool,id:string,error:string,guidance:string,backup_id:string}
	 */
	public function restore( $id, $confirm_overwrite = false ) {
		$item = $this->get_item( $id );
		if ( null === $item ) {
			return $this->failure( __( 'That quarantine item does not exist.', 'ab-security-shield' ) );
		}
		if ( ! in_array( $item['status'], array( 'quarantined', 'pending' ), true ) ) {
			return $this->failure( __( 'That quarantine item is not in quarantine (already restored or deleted).', 'ab-security-shield' ) );
		}

		$stored = $this->stored_path( $item );
		if ( null === $stored || ! is_file( $stored ) ) {
			return $this->failure( __( 'The quarantined file is missing. Run reconcile to see the full picture; nothing was restored.', 'ab-security-shield' ) );
		}
		$stored_hash = $this->hash_file( $stored );
		if ( null === $stored_hash || ! hash_equals( (string) $item['hash'], $stored_hash ) ) {
			$this->log_event(
				'quarantine_reconcile_issue',
				sprintf(
					/* translators: %s: relative file path. */
					__( 'Quarantine restore refused: the stored copy of %s no longer matches its recorded hash, so it may have been tampered with.', 'ab-security-shield' ),
					(string) $item['original_path']
				)
			);
			return $this->failure( __( 'The quarantined copy no longer matches its recorded hash, so it was not restored. Investigate before trusting it.', 'ab-security-shield' ) );
		}

		// Metadata is database content and is not trusted:
		// re-validate the destination from scratch.
		$destination = $this->validate_destination_path( (string) $item['original_path'] );
		if ( ! $destination['ok'] ) {
			return array(
				'ok'        => false,
				'id'        => (string) $id,
				'error'     => $destination['error'],
				'guidance'  => $destination['guidance'],
				'backup_id' => '',
			);
		}
		$full = $destination['full'];

		$backup_id = '';
		if ( file_exists( $full ) || is_link( $full ) ) {
			if ( ! $confirm_overwrite ) {
				return $this->failure( __( 'A file already exists at the original path, so restore was refused. Confirm overwrite explicitly if you want it replaced; the existing file will be quarantined first as a backup.', 'ab-security-shield' ) );
			}
			if ( is_link( $full ) || ! is_file( $full ) ) {
				return $this->failure( __( 'The existing destination is not a regular file, so it cannot be backed up and replaced safely.', 'ab-security-shield' ) );
			}
			$backup = $this->quarantine_file( $full, 'pre-restore backup for quarantine item ' . (string) $id );
			if ( ! $backup['ok'] ) {
				return $this->failure( __( 'The existing file could not be backed up into quarantine, so restore was refused.', 'ab-security-shield' ) );
			}
			$backup_id = $backup['id'];
		}

		$parent = dirname( $full );
		if ( ! is_dir( $parent ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.PHP.NoSilencedErrors.Discouraged -- Recreating the original parent directory for a restore.
			if ( ! @mkdir( $parent, 0755, true ) && ! is_dir( $parent ) ) {
				return $this->failure( __( 'The original directory could not be recreated, so the file was not restored.', 'ab-security-shield' ) );
			}
		}
		// The parent must still resolve inside ABSPATH after
		// creation (symlink-swap protection).
		$parent_real = realpath( $parent );
		$base_real   = realpath( $this->base_path );
		if ( false === $parent_real || false === $base_real
			|| 0 !== strpos( $parent_real . '/', rtrim( $base_real, '/' ) . '/' ) ) {
			return $this->failure( __( 'The destination directory resolves outside the WordPress install, so restore was refused.', 'ab-security-shield' ) );
		}

		if ( ! $this->move_file( $stored, $full, (string) $item['hash'] ) ) {
			return $this->failure( __( 'The file could not be moved back. It remains in quarantine.', 'ab-security-shield' ) );
		}

		$restored_hash = $this->hash_file( $full );
		if ( null === $restored_hash || ! hash_equals( (string) $item['hash'], $restored_hash ) ) {
			$this->log_event(
				'quarantine_reconcile_issue',
				sprintf(
					/* translators: %s: relative file path. */
					__( 'Quarantine restore of %s moved the file but the restored copy does not match the recorded hash. Verify the file manually.', 'ab-security-shield' ),
					(string) $item['original_path']
				)
			);
			return $this->failure( __( 'The file was moved back but does not match its recorded hash. Verify it manually before trusting it.', 'ab-security-shield' ) );
		}

		$items = $this->load_items();
		if ( isset( $items[ (string) $id ] ) ) {
			$items[ (string) $id ]['status']      = 'restored';
			$items[ (string) $id ]['restored_at'] = $this->now();
			$this->save_items( $items );
		}
		$this->remove_item_dir( $this->quarantine_dir . (string) $id . '/' );

		$this->log_event(
			'quarantine_restored',
			sprintf(
				/* translators: %s: relative file path. */
				__( 'Quarantined file restored by an administrator: %s. Its hash matches the quarantine record.', 'ab-security-shield' ),
				(string) $item['original_path']
			)
		);

		return array(
			'ok'        => true,
			'id'        => (string) $id,
			'error'     => '',
			'guidance'  => '',
			'backup_id' => $backup_id,
		);
	}

	/**
	 * Permanently delete a quarantined file. Requires the
	 * explicit confirm flag; there is no other path to
	 * deletion in this class.
	 *
	 * @param string $id      Item ID.
	 * @param bool   $confirm Explicit admin confirmation.
	 * @return array{ok:bool,id:string,error:string,guidance:string}
	 */
	public function delete_permanently( $id, $confirm = false ) {
		if ( ! $confirm ) {
			return $this->failure( __( 'Permanent deletion requires explicit confirmation. Nothing was deleted.', 'ab-security-shield' ) );
		}
		$item = $this->get_item( $id );
		if ( null === $item ) {
			return $this->failure( __( 'That quarantine item does not exist.', 'ab-security-shield' ) );
		}
		if ( ! in_array( $item['status'], array( 'quarantined', 'pending' ), true ) ) {
			return $this->failure( __( 'That quarantine item is not in quarantine (already restored or deleted).', 'ab-security-shield' ) );
		}
		$stored = $this->stored_path( $item );
		if ( null === $stored || ! is_file( $stored ) ) {
			return $this->failure( __( 'The quarantined file is missing. Run reconcile; the metadata was kept so the gap stays visible.', 'ab-security-shield' ) );
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Explicitly confirmed permanent deletion of a quarantined file.
		if ( ! @unlink( $stored ) ) {
			return $this->failure( __( 'The quarantined file could not be deleted.', 'ab-security-shield' ) );
		}
		$this->remove_item_dir( $this->quarantine_dir . (string) $id . '/' );

		$items = $this->load_items();
		if ( isset( $items[ (string) $id ] ) ) {
			$items[ (string) $id ]['status']     = 'deleted';
			$items[ (string) $id ]['deleted_at'] = $this->now();
			$this->save_items( $items );
		}

		$this->log_event(
			'quarantine_deleted',
			sprintf(
				/* translators: %s: relative file path. */
				__( 'Quarantined file permanently deleted by an administrator: %s.', 'ab-security-shield' ),
				(string) $item['original_path']
			)
		);

		return array(
			'ok'       => true,
			'id'       => (string) $id,
			'error'    => '',
			'guidance' => '',
		);
	}

	/**
	 * Reconcile metadata against the quarantine directory.
	 *
	 * Reports (never silently fixes or deletes):
	 * - metadata_without_file: item says quarantined/pending
	 *   but the stored file is absent. For a pending item
	 *   whose original file still exists this is an
	 *   interrupted-before-move operation.
	 * - file_without_metadata: a stored file/directory with
	 *   no metadata item.
	 * - hash_mismatch: stored file differs from its record.
	 * - interrupted_after_move: pending item whose stored
	 *   file exists and matches (the move finished, the
	 *   status update did not).
	 *
	 * With $repair, interrupted_after_move items are marked
	 * quarantined and interrupted_before_move pending
	 * metadata is dropped (the original file is untouched).
	 * Nothing else is changed; orphan files and mismatches
	 * always need a human decision.
	 *
	 * @param bool $repair Apply the two safe repairs above.
	 * @return array<string,mixed> Report with issue lists and counts.
	 */
	public function reconcile( $repair = false ) {
		$report = array(
			'metadata_without_file'   => array(),
			'file_without_metadata'   => array(),
			'hash_mismatch'           => array(),
			'interrupted_after_move'  => array(),
			'interrupted_before_move' => array(),
			'ok'                      => 0,
			'repaired'                => 0,
		);

		$items = $this->load_items();
		$seen  = array();
		foreach ( $items as $id => $item ) {
			if ( ! in_array( $item['status'], array( 'quarantined', 'pending' ), true ) ) {
				continue;
			}
			$seen[ (string) $id ] = true;
			$stored               = $this->quarantine_dir . (string) $id . '/' . self::STORED_NAME;
			if ( ! is_file( $stored ) ) {
				$original = $this->base_path . (string) $item['original_path'];
				if ( 'pending' === $item['status'] && is_file( $original ) ) {
					$report['interrupted_before_move'][] = (string) $id;
					if ( $repair ) {
						unset( $items[ $id ] );
						$this->remove_item_dir( $this->quarantine_dir . (string) $id . '/' );
						++$report['repaired'];
					}
				} else {
					$report['metadata_without_file'][] = (string) $id;
				}
				continue;
			}
			$hash = $this->hash_file( $stored );
			if ( null === $hash || ! hash_equals( (string) $item['hash'], $hash ) ) {
				$report['hash_mismatch'][] = (string) $id;
				continue;
			}
			if ( 'pending' === $item['status'] ) {
				$report['interrupted_after_move'][] = (string) $id;
				if ( $repair ) {
					$items[ $id ]['status'] = 'quarantined';
					++$report['repaired'];
				}
			} else {
				++$report['ok'];
			}
		}
		if ( $repair && $report['repaired'] > 0 ) {
			$this->save_items( $items );
		}

		if ( is_dir( $this->quarantine_dir ) ) {
			$entries = scandir( $this->quarantine_dir );
			foreach ( false !== $entries ? $entries : array() as $entry ) {
				if ( '.' === $entry || '..' === $entry || ! is_dir( $this->quarantine_dir . $entry ) ) {
					continue;
				}
				if ( ! isset( $seen[ $entry ] )
					&& is_file( $this->quarantine_dir . $entry . '/' . self::STORED_NAME ) ) {
					$report['file_without_metadata'][] = $entry;
				}
			}
		}

		$issues = count( $report['metadata_without_file'] )
			+ count( $report['file_without_metadata'] )
			+ count( $report['hash_mismatch'] )
			+ count( $report['interrupted_after_move'] )
			+ count( $report['interrupted_before_move'] );
		if ( $issues > 0 ) {
			$this->log_event(
				'quarantine_reconcile_issue',
				sprintf(
					/* translators: %d: number of quarantine inconsistencies. */
					__( 'Quarantine reconcile found %d inconsistency(ies) between quarantine metadata and stored files. Nothing was deleted; review under Security Shield > Malware Scan.', 'ab-security-shield' ),
					$issues
				)
			);
		}
		$report['issues'] = $issues;
		return $report;
	}

	/**
	 * Admin handler: quarantine one file.
	 * POST: path (relative to ABSPATH), finding.
	 *
	 * @return void
	 */
	public function handle_quarantine_request() {
		$this->authorize( 'abss_quarantine_file' );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in authorize() via check_admin_referer().
		$path = isset( $_POST['path'] ) ? sanitize_text_field( wp_unslash( $_POST['path'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in authorize() via check_admin_referer().
		$finding = isset( $_POST['finding'] ) ? sanitize_text_field( wp_unslash( $_POST['finding'] ) ) : '';
		$result  = $this->quarantine_file( $path, $finding );
		$this->redirect_back( $result['ok'] ? 'quarantined' : 'quarantine-failed' );
	}

	/**
	 * Admin handler: restore one item.
	 * POST: item_id, confirm_overwrite (optional checkbox).
	 *
	 * @return void
	 */
	public function handle_restore_request() {
		$this->authorize( 'abss_quarantine_restore' );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in authorize() via check_admin_referer().
		$id = isset( $_POST['item_id'] ) ? sanitize_text_field( wp_unslash( $_POST['item_id'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in authorize() via check_admin_referer().
		$confirm = ! empty( $_POST['confirm_overwrite'] );
		$result  = $this->restore( $id, $confirm );
		$this->redirect_back( $result['ok'] ? 'quarantine-restored' : 'quarantine-restore-failed' );
	}

	/**
	 * Admin handler: permanently delete one item.
	 * POST: item_id, confirm_delete (required checkbox).
	 *
	 * @return void
	 */
	public function handle_delete_request() {
		$this->authorize( 'abss_quarantine_delete' );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in authorize() via check_admin_referer().
		$id = isset( $_POST['item_id'] ) ? sanitize_text_field( wp_unslash( $_POST['item_id'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in authorize() via check_admin_referer().
		$confirm = ! empty( $_POST['confirm_delete'] );
		$result  = $this->delete_permanently( $id, $confirm );
		$this->redirect_back( $result['ok'] ? 'quarantine-deleted' : 'quarantine-delete-failed' );
	}

	/**
	 * Admin handler: reconcile metadata vs stored files.
	 * POST: repair (optional checkbox for the safe repairs).
	 *
	 * @return void
	 */
	public function handle_reconcile_request() {
		$this->authorize( 'abss_quarantine_reconcile' );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in authorize() via check_admin_referer().
		$repair = ! empty( $_POST['repair'] );
		$report = $this->reconcile( $repair );
		$this->redirect_back( 0 === $report['issues'] ? 'quarantine-reconciled' : 'quarantine-reconcile-issues' );
	}

	/**
	 * Capability + nonce gate for every handler.
	 *
	 * @param string $nonce_action Nonce action name.
	 * @return void
	 */
	private function authorize( $nonce_action ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}
		check_admin_referer( $nonce_action );
	}

	/**
	 * Redirect back to the malware scan page with a status.
	 *
	 * @param string $status Status query value.
	 * @return void
	 */
	private function redirect_back( $status ) {
		wp_safe_redirect(
			add_query_arg(
				array(
					'page'        => 'ab-security-shield-malware-scan',
					'abss-status' => $status,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Validate a file to quarantine: regular file, not a
	 * symlink, real path inside ABSPATH, not refused, not
	 * already inside quarantine.
	 *
	 * @param string $path Absolute or ABSPATH-relative path.
	 * @return array{ok:bool,full:string,relative:string,error:string,guidance:string}
	 */
	private function validate_source_path( $path ) {
		$relative = $this->to_relative_path( $path );
		if ( null === $relative ) {
			return $this->invalid( __( 'That path is outside the WordPress install, so it cannot be quarantined.', 'ab-security-shield' ) );
		}
		if ( $this->is_refused( $relative ) ) {
			return array(
				'ok'       => false,
				'full'     => '',
				'relative' => $relative,
				'error'    => __( 'This file is refused quarantine.', 'ab-security-shield' ),
				'guidance' => self::guidance_for_refused( $relative ),
			);
		}
		$full = $this->base_path . $relative;
		if ( is_link( $full ) ) {
			return $this->invalid( __( 'Symbolic links are not quarantined (the link target could be anywhere). Quarantine the real file instead, if it is inside the install.', 'ab-security-shield' ) );
		}
		if ( ! is_file( $full ) ) {
			return $this->invalid( __( 'That file does not exist or is not a regular file.', 'ab-security-shield' ) );
		}
		$real      = realpath( $full );
		$base_real = realpath( $this->base_path );
		if ( false === $real || false === $base_real
			|| 0 !== strpos( $real, rtrim( $base_real, '/' ) . '/' ) ) {
			return $this->invalid( __( 'That path resolves outside the WordPress install, so it cannot be quarantined.', 'ab-security-shield' ) );
		}
		$quarantine_real = realpath( $this->quarantine_dir );
		if ( false !== $quarantine_real
			&& 0 === strpos( $real, rtrim( $quarantine_real, '/' ) . '/' ) ) {
			return $this->invalid( __( 'That file is already inside quarantine.', 'ab-security-shield' ) );
		}
		// Recompute the relative path from the real path so
		// metadata always holds the canonical location.
		$relative = substr( $real, strlen( rtrim( $base_real, '/' ) ) + 1 );
		if ( $this->is_refused( $relative ) ) {
			return array(
				'ok'       => false,
				'full'     => '',
				'relative' => $relative,
				'error'    => __( 'This file is refused quarantine.', 'ab-security-shield' ),
				'guidance' => self::guidance_for_refused( $relative ),
			);
		}
		return array(
			'ok'       => true,
			'full'     => $real,
			'relative' => $relative,
			'error'    => '',
			'guidance' => '',
		);
	}

	/**
	 * Validate a restore destination from metadata: inside
	 * ABSPATH, no traversal, not a refused path. The file
	 * itself need not exist.
	 *
	 * @param string $relative_path Stored relative path.
	 * @return array{ok:bool,full:string,relative:string,error:string,guidance:string}
	 */
	private function validate_destination_path( $relative_path ) {
		$relative = $this->to_relative_path( $relative_path );
		if ( null === $relative || '' === $relative ) {
			return $this->invalid( __( 'The recorded original path is outside the WordPress install, so restore was refused.', 'ab-security-shield' ) );
		}
		if ( $this->is_refused( $relative ) ) {
			return array(
				'ok'       => false,
				'full'     => '',
				'relative' => $relative,
				'error'    => __( 'The recorded original path is a refused core-critical file, so restore was refused.', 'ab-security-shield' ),
				'guidance' => self::guidance_for_refused( $relative ),
			);
		}
		return array(
			'ok'       => true,
			'full'     => $this->base_path . $relative,
			'relative' => $relative,
			'error'    => '',
			'guidance' => '',
		);
	}

	/**
	 * Normalise a path to ABSPATH-relative, or null when it
	 * escapes the install. Pure string logic (no realpath):
	 * dot segments are resolved lexically so traversal in
	 * stored metadata cannot slip through.
	 *
	 * @param string $path Absolute or relative path.
	 * @return string|null
	 */
	private function to_relative_path( $path ) {
		$path = str_replace( '\\', '/', trim( (string) $path ) );
		if ( '' === $path || false !== strpos( $path, "\0" ) ) {
			return null;
		}
		$base = rtrim( str_replace( '\\', '/', $this->base_path ), '/' ) . '/';
		if ( 0 === strpos( $path, $base ) ) {
			$path = substr( $path, strlen( $base ) );
		} elseif ( '/' === $path[0] || 1 === preg_match( '/^[A-Za-z]:\//', $path ) ) {
			// Absolute path outside the install. It may still
			// resolve inside via symlinks, but quarantine
			// deliberately accepts only install-relative or
			// install-prefixed paths from the admin UI.
			$real      = realpath( $path );
			$base_real = realpath( $this->base_path );
			if ( false === $real || false === $base_real
				|| 0 !== strpos( str_replace( '\\', '/', $real ), rtrim( str_replace( '\\', '/', $base_real ), '/' ) . '/' ) ) {
				return null;
			}
			$path = substr( str_replace( '\\', '/', $real ), strlen( rtrim( str_replace( '\\', '/', $base_real ), '/' ) ) + 1 );
		}
		$parts = array();
		foreach ( explode( '/', $path ) as $part ) {
			if ( '' === $part || '.' === $part ) {
				continue;
			}
			if ( '..' === $part ) {
				if ( array() === $parts ) {
					return null;
				}
				array_pop( $parts );
				continue;
			}
			$parts[] = $part;
		}
		return implode( '/', $parts );
	}

	/**
	 * Whether a relative path is refused quarantine.
	 *
	 * @param string $relative Relative path.
	 * @return bool
	 */
	private function is_refused( $relative ) {
		if ( 'wp-config.php' === basename( (string) $relative ) ) {
			return true;
		}
		return in_array( (string) $relative, self::REFUSED_PATHS, true );
	}

	/**
	 * Stored file path for an item, or null for a malformed
	 * ID (IDs are random hex; anything else is not trusted
	 * as a path component).
	 *
	 * @param array<string,mixed> $item Item metadata.
	 * @return string|null
	 */
	private function stored_path( array $item ) {
		$id = isset( $item['id'] ) ? (string) $item['id'] : '';
		if ( 1 !== preg_match( '/^[a-f0-9]{32}$/', $id ) ) {
			return null;
		}
		return $this->quarantine_dir . $id . '/' . self::STORED_NAME;
	}

	/**
	 * Exact contents of the deny-all protection files.
	 *
	 * @return array<string,string>
	 */
	private static function protection_files() {
		return array(
			'index.php'  => "<?php\n// Silence is golden.\n",
			'.htaccess'  => "Require all denied\n<IfModule !mod_authz_core.c>\nOrder deny,allow\nDeny from all\n</IfModule>\n",
			'web.config' => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration>\n  <system.webServer>\n    <authorization>\n      <deny users=\"*\" />\n    </authorization>\n  </system.webServer>\n</configuration>\n",
		);
	}

	/**
	 * Create a directory (0700) with deny-all protection
	 * files, repairing protection files whose contents
	 * were emptied or tampered with. A symlinked directory
	 * or protection file is refused outright: following it
	 * could write outside quarantine.
	 *
	 * @param string $dir         Directory path with trailing slash.
	 * @param bool   $must_create Fail when the directory already exists
	 *                            (random item directories).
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
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.PHP.NoSilencedErrors.Discouraged -- Creating the protected quarantine directory.
			if ( ! @mkdir( $dir, 0700, ! $must_create ) && ! is_dir( $dir ) ) {
				return false;
			}
			if ( is_link( $trimmed ) ) {
				return false;
			}
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- Quarantine holds possibly malicious files; owner-only.
		@chmod( $dir, 0700 );
		foreach ( self::protection_files() as $name => $contents ) {
			$path = $dir . $name;
			if ( is_link( $path ) || ( file_exists( $path ) && ! is_file( $path ) ) ) {
				return false;
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Verifying a small protection file this class owns before trusting it.
			$actual = is_file( $path ) ? file_get_contents( $path ) : false;
			if ( ! is_string( $actual ) || ! hash_equals( $contents, $actual ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- Writing/repairing deny-all protection files into quarantine.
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
	 * Remove an item directory and its protection files.
	 * Only ever called on directories this class created.
	 *
	 * @param string $dir Item directory with trailing slash.
	 * @return void
	 */
	private function remove_item_dir( $dir ) {
		// Only a direct random-hex child of the quarantine
		// directory may ever be removed. Tampered metadata
		// or a supplied ID containing traversal, an absolute
		// path or a symlink must not turn cleanup into a
		// delete primitive elsewhere.
		$trimmed = rtrim( str_replace( '\\', '/', (string) $dir ), '/' );
		$parent  = rtrim( str_replace( '\\', '/', $this->quarantine_dir ), '/' );
		if ( dirname( $trimmed ) !== $parent
			|| 1 !== preg_match( '/^[a-f0-9]{32}$/', basename( $trimmed ) )
			|| is_link( $trimmed ) ) {
			return;
		}
		$dir = $trimmed . '/';
		foreach ( array( self::STORED_NAME, 'index.php', '.htaccess', 'web.config' ) as $name ) {
			if ( is_file( $dir . $name ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Cleaning up a quarantine item directory this class created.
				@unlink( $dir . $name );
			}
		}
		if ( is_dir( $dir ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir, WordPress.PHP.NoSilencedErrors.Discouraged -- Cleaning up a quarantine item directory this class created.
			@rmdir( $dir );
		}
	}

	/**
	 * Move a file, falling back to copy+verify+unlink across
	 * filesystems. The source is only unlinked after the
	 * copy's hash matches.
	 *
	 * @param string $from          Source path.
	 * @param string $to            Destination path.
	 * @param string $expected_hash Expected SHA-256.
	 * @return bool
	 */
	private function move_file( $from, $to, $expected_hash ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename, WordPress.PHP.NoSilencedErrors.Discouraged -- Moving a file into/out of quarantine (admin action).
		if ( @rename( $from, $to ) ) {
			return true;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_copy, WordPress.PHP.NoSilencedErrors.Discouraged -- Cross-filesystem quarantine move fallback.
		if ( ! @copy( $from, $to ) ) {
			return false;
		}
		$copied_hash = $this->hash_file( $to );
		if ( null === $copied_hash || ! hash_equals( $expected_hash, $copied_hash ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Removing a failed quarantine copy; the source is untouched.
			@unlink( $to );
			return false;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged -- Completing a verified cross-filesystem quarantine move.
		return @unlink( $from );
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
	 * Load metadata items (id => item).
	 *
	 * @return array<string,array<string,mixed>>
	 */
	private function load_items() {
		$stored = get_option( self::ITEMS_OPTION, array() );
		if ( ! is_array( $stored ) ) {
			return array();
		}
		$items = array();
		foreach ( $stored as $id => $item ) {
			if ( is_array( $item ) && isset( $item['id'] ) ) {
				$items[ (string) $item['id'] ] = $item;
			} elseif ( is_array( $item ) ) {
				$item['id']            = (string) $id;
				$items[ (string) $id ] = $item;
			}
		}
		return $items;
	}

	/**
	 * Persist metadata items.
	 *
	 * @param array<string,array<string,mixed>> $items Items.
	 * @return void
	 */
	private function save_items( array $items ) {
		update_option( self::ITEMS_OPTION, $items, false );
	}

	/**
	 * Standard failure result.
	 *
	 * @param string $error Error message.
	 * @return array{ok:bool,id:string,error:string,guidance:string}
	 */
	private function failure( $error ) {
		return array(
			'ok'       => false,
			'id'       => '',
			'error'    => $error,
			'guidance' => '',
		);
	}

	/**
	 * Invalid-path validation result.
	 *
	 * @param string $error Error message.
	 * @return array{ok:bool,full:string,relative:string,error:string,guidance:string}
	 */
	private function invalid( $error ) {
		return array(
			'ok'       => false,
			'full'     => '',
			'relative' => '',
			'error'    => $error,
			'guidance' => '',
		);
	}

	/**
	 * Record an activity-log event. New quarantine event
	 * types are not yet in ActivityLog's known list (that
	 * file is integrated separately), so until then the
	 * abss_security_event action is fired directly — the
	 * same action ActivityLog fires for known types, which
	 * is what email alerts listen to. Once the types are
	 * registered there, ActivityLog handles both storage
	 * and the action, with no double-firing.
	 *
	 * @param string $event_type  Event type key.
	 * @param string $description Event description.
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
	 * Current Unix timestamp (injectable clock for tests).
	 *
	 * @return int
	 */
	private function now() {
		return null !== $this->clock ? (int) call_user_func( $this->clock ) : time();
	}
}
