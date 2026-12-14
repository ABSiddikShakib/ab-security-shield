<?php
/**
 * Minimal local QR code generator (byte mode, error correction
 * level L, versions 1-10, fixed mask 0).
 *
 * Exists so two-factor enrolment can show a scannable QR code
 * without sending the TOTP secret to an external QR service and
 * without a runtime dependency. Level L is enough for a screen
 * displayed code; any mask is valid QR, so mask evaluation is
 * skipped and mask 0 is always used.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * QR code matrix and SVG rendering.
 */
class QrCode {

	/**
	 * Error correction table, level L:
	 * version => array( ec_codewords_per_block, groups )
	 * where each group is array( block_count, data_codewords_each ).
	 *
	 * @var array<int,array{0:int,1:array<int,array{0:int,1:int}>}>
	 */
	const EC_TABLE = array(
		1  => array( 7, array( array( 1, 19 ) ) ),
		2  => array( 10, array( array( 1, 34 ) ) ),
		3  => array( 15, array( array( 1, 55 ) ) ),
		4  => array( 20, array( array( 1, 80 ) ) ),
		5  => array( 26, array( array( 1, 108 ) ) ),
		6  => array( 18, array( array( 2, 68 ) ) ),
		7  => array( 20, array( array( 2, 78 ) ) ),
		8  => array( 24, array( array( 2, 97 ) ) ),
		9  => array( 30, array( array( 2, 116 ) ) ),
		10 => array( 18, array( array( 2, 68 ), array( 2, 69 ) ) ),
	);

	/**
	 * Alignment pattern centre coordinates per version.
	 *
	 * @var array<int,int[]>
	 */
	const ALIGNMENT = array(
		1  => array(),
		2  => array( 6, 18 ),
		3  => array( 6, 22 ),
		4  => array( 6, 26 ),
		5  => array( 6, 30 ),
		6  => array( 6, 34 ),
		7  => array( 6, 22, 38 ),
		8  => array( 6, 24, 42 ),
		9  => array( 6, 26, 46 ),
		10 => array( 6, 28, 50 ),
	);

	/**
	 * Version information bits for versions 7-10.
	 *
	 * @var array<int,int>
	 */
	const VERSION_INFO = array(
		7  => 0x07c94,
		8  => 0x085bc,
		9  => 0x09a99,
		10 => 0x0a4d3,
	);

	/**
	 * Remainder bits per version.
	 *
	 * @var array<int,int>
	 */
	const REMAINDER_BITS = array(
		1  => 0,
		2  => 7,
		3  => 7,
		4  => 7,
		5  => 7,
		6  => 7,
		7  => 0,
		8  => 0,
		9  => 0,
		10 => 0,
	);

	/**
	 * Encode text into a QR module matrix.
	 *
	 * @param string $text Text to encode (bytes).
	 * @return array<int,array<int,bool>>|null Rows of modules, or null if too long.
	 */
	public static function matrix( $text ) {
		$version = self::choose_version( strlen( $text ) );

		if ( null === $version ) {
			return null;
		}

		$data_codewords = self::data_codewords( $text, $version );
		$blocks         = self::make_blocks( $data_codewords, $version );
		$bits           = self::interleave( $blocks, $version );

		return self::draw( $bits, $version );
	}

	/**
	 * Render text as an inline SVG QR code with a quiet zone.
	 *
	 * @param string $text  Text to encode.
	 * @param int    $scale Pixels per module.
	 * @return string SVG markup, or empty if the text is too long.
	 */
	public static function svg( $text, $scale = 6 ) {
		$matrix = self::matrix( $text );

		if ( null === $matrix ) {
			return '';
		}

		$size   = count( $matrix );
		$border = 4;
		$total  = ( $size + $border * 2 ) * $scale;
		$path   = '';

		for ( $y = 0; $y < $size; $y++ ) {
			$run_start = null;
			for ( $x = 0; $x <= $size; $x++ ) {
				$dark = $x < $size && $matrix[ $y ][ $x ];
				if ( $dark && null === $run_start ) {
					$run_start = $x;
				} elseif ( ! $dark && null !== $run_start ) {
					$path     .= sprintf(
						'M%d %dh%dv%dh-%dz',
						( $run_start + $border ) * $scale,
						( $y + $border ) * $scale,
						( $x - $run_start ) * $scale,
						$scale,
						( $x - $run_start ) * $scale
					);
					$run_start = null;
				}
			}
		}

		return sprintf(
			'<svg xmlns="http://www.w3.org/2000/svg" width="%1$d" height="%1$d" viewBox="0 0 %1$d %1$d" role="img" aria-label="%2$s"><rect width="%1$d" height="%1$d" fill="#fff"/><path d="%3$s" fill="#000"/></svg>',
			$total,
			esc_attr__( 'Two-factor setup QR code', 'ab-security-shield' ),
			$path
		);
	}

	/**
	 * Smallest version whose data capacity fits the text.
	 *
	 * @param int $length Byte length.
	 * @return int|null
	 */
	private static function choose_version( $length ) {
		foreach ( self::EC_TABLE as $version => $spec ) {
			$capacity_bits = self::data_capacity( $version ) * 8;
			$needed_bits   = 4 + ( 10 <= $version ? 16 : 8 ) + $length * 8;

			if ( $needed_bits <= $capacity_bits ) {
				return $version;
			}
		}

		return null;
	}

	/**
	 * Total data codewords for a version.
	 *
	 * @param int $version QR version.
	 * @return int
	 */
	private static function data_capacity( $version ) {
		$total = 0;
		foreach ( self::EC_TABLE[ $version ][1] as $group ) {
			$total += $group[0] * $group[1];
		}
		return $total;
	}

	/**
	 * Build padded data codewords: mode, length, bytes, terminator.
	 *
	 * @param string $text    Text to encode.
	 * @param int    $version QR version.
	 * @return int[]
	 */
	private static function data_codewords( $text, $version ) {
		$capacity = self::data_capacity( $version );
		$bits     = '';

		$bits .= '0100'; // Byte mode.
		$bits .= str_pad( decbin( strlen( $text ) ), 10 <= $version ? 16 : 8, '0', STR_PAD_LEFT );

		$length = strlen( $text );
		for ( $i = 0; $i < $length; $i++ ) {
			$bits .= str_pad( decbin( ord( $text[ $i ] ) ), 8, '0', STR_PAD_LEFT );
		}

		$bits .= str_repeat( '0', min( 4, $capacity * 8 - strlen( $bits ) ) );
		$bits .= str_repeat( '0', ( 8 - strlen( $bits ) % 8 ) % 8 );

		$pad       = array( 0xec, 0x11 );
		$pad_count = $capacity - intdiv( strlen( $bits ), 8 );
		for ( $i = 0; $i < $pad_count; $i++ ) {
			$bits .= str_pad( decbin( $pad[ $i % 2 ] ), 8, '0', STR_PAD_LEFT );
		}

		$codewords = array();
		for ( $i = 0; $i < $capacity; $i++ ) {
			$codewords[] = bindec( substr( $bits, $i * 8, 8 ) );
		}

		return $codewords;
	}

	/**
	 * Split data into blocks and compute Reed-Solomon EC per block.
	 *
	 * @param int[] $data    Data codewords.
	 * @param int   $version QR version.
	 * @return array<int,array{data:int[],ec:int[]}>
	 */
	private static function make_blocks( array $data, $version ) {
		list( $ec_length, $groups ) = self::EC_TABLE[ $version ];

		$blocks = array();
		$offset = 0;

		foreach ( $groups as $group ) {
			for ( $b = 0; $b < $group[0]; $b++ ) {
				$block_data = array_slice( $data, $offset, $group[1] );
				$offset    += $group[1];
				$blocks[]   = array(
					'data' => $block_data,
					'ec'   => self::reed_solomon( $block_data, $ec_length ),
				);
			}
		}

		return $blocks;
	}

	/**
	 * Interleave block data then EC, append remainder bits.
	 *
	 * @param array<int,array{data:int[],ec:int[]}> $blocks  Blocks.
	 * @param int                                   $version QR version.
	 * @return string Bit string.
	 */
	private static function interleave( array $blocks, $version ) {
		$bits = '';

		$max_data = max(
			array_map(
				static function ( $block ) {
					return count( $block['data'] );
				},
				$blocks
			)
		);

		for ( $i = 0; $i < $max_data; $i++ ) {
			foreach ( $blocks as $block ) {
				if ( isset( $block['data'][ $i ] ) ) {
					$bits .= str_pad( decbin( $block['data'][ $i ] ), 8, '0', STR_PAD_LEFT );
				}
			}
		}

		$ec_length = count( $blocks[0]['ec'] );
		for ( $i = 0; $i < $ec_length; $i++ ) {
			foreach ( $blocks as $block ) {
				$bits .= str_pad( decbin( $block['ec'][ $i ] ), 8, '0', STR_PAD_LEFT );
			}
		}

		$bits .= str_repeat( '0', self::REMAINDER_BITS[ $version ] );

		return $bits;
	}

	/**
	 * Reed-Solomon error correction codewords over GF(256).
	 *
	 * @param int[] $data      Data codewords.
	 * @param int   $ec_length EC codewords to produce.
	 * @return int[]
	 */
	private static function reed_solomon( array $data, $ec_length ) {
		$generator = array( 1 );
		for ( $i = 0; $i < $ec_length; $i++ ) {
			$generator = self::poly_multiply( $generator, array( 1, self::gf_exp( $i ) ) );
		}

		$remainder = array_fill( 0, $ec_length, 0 );

		foreach ( $data as $byte ) {
			$factor = $byte ^ $remainder[0];
			array_shift( $remainder );
			$remainder[] = 0;

			for ( $i = 0; $i < $ec_length; $i++ ) {
				$remainder[ $i ] ^= self::gf_multiply( $generator[ $i + 1 ], $factor );
			}
		}

		return $remainder;
	}

	/**
	 * Multiply two polynomials over GF(256).
	 *
	 * @param int[] $a First polynomial.
	 * @param int[] $b Second polynomial.
	 * @return int[]
	 */
	private static function poly_multiply( array $a, array $b ) {
		$result = array_fill( 0, count( $a ) + count( $b ) - 1, 0 );

		foreach ( $a as $i => $av ) {
			foreach ( $b as $j => $bv ) {
				$result[ $i + $j ] ^= self::gf_multiply( $av, $bv );
			}
		}

		return $result;
	}

	/**
	 * GF(256) exponent of 2.
	 *
	 * @param int $power Power.
	 * @return int
	 */
	private static function gf_exp( $power ) {
		$value = 1;
		for ( $i = 0; $i < $power % 255; $i++ ) {
			$value <<= 1;
			if ( $value & 0x100 ) {
				$value ^= 0x11d;
			}
		}
		return $value;
	}

	/**
	 * GF(256) multiplication.
	 *
	 * @param int $a First value.
	 * @param int $b Second value.
	 * @return int
	 */
	private static function gf_multiply( $a, $b ) {
		$result = 0;
		while ( $b > 0 ) {
			if ( $b & 1 ) {
				$result ^= $a;
			}
			$a <<= 1;
			if ( $a & 0x100 ) {
				$a ^= 0x11d;
			}
			$b >>= 1;
		}
		return $result;
	}

	/**
	 * Draw function patterns and place data bits with mask 0.
	 *
	 * @param string $bits    Final bit string.
	 * @param int    $version QR version.
	 * @return array<int,array<int,bool>>
	 */
	private static function draw( $bits, $version ) {
		$size     = $version * 4 + 17;
		$matrix   = array_fill( 0, $size, array_fill( 0, $size, false ) );
		$reserved = array_fill( 0, $size, array_fill( 0, $size, false ) );

		$set = static function ( $x, $y, $dark ) use ( &$matrix, &$reserved, $size ) {
			if ( $x >= 0 && $x < $size && $y >= 0 && $y < $size ) {
				$matrix[ $y ][ $x ]   = $dark;
				$reserved[ $y ][ $x ] = true;
			}
		};

		// Timing patterns.
		for ( $i = 0; $i < $size; $i++ ) {
			$set( 6, $i, 0 === $i % 2 );
			$set( $i, 6, 0 === $i % 2 );
		}

		// Finder patterns with separators.
		foreach ( array( array( 3, 3 ), array( $size - 4, 3 ), array( 3, $size - 4 ) ) as $centre ) {
			for ( $dy = -4; $dy <= 4; $dy++ ) {
				for ( $dx = -4; $dx <= 4; $dx++ ) {
					$distance = max( abs( $dx ), abs( $dy ) );
					$set( $centre[0] + $dx, $centre[1] + $dy, 3 === $distance || $distance <= 1 );
				}
			}
		}

		// Alignment patterns.
		$centres = self::ALIGNMENT[ $version ];
		foreach ( $centres as $cy ) {
			foreach ( $centres as $cx ) {
				$near_finder = ( $cx <= 8 && $cy <= 8 )
					|| ( $cx >= $size - 9 && $cy <= 8 )
					|| ( $cx <= 8 && $cy >= $size - 9 );
				if ( $near_finder ) {
					continue;
				}
				for ( $dy = -2; 2 >= $dy; $dy++ ) {
					for ( $dx = -2; 2 >= $dx; $dx++ ) {
						$is_centre = 0 === $dx && 0 === $dy;
						$set( $cx + $dx, $cy + $dy, $is_centre || 2 === max( abs( $dx ), abs( $dy ) ) );
					}
				}
			}
		}

		// Reserve format information areas (filled after data).
		for ( $i = 0; $i < 9; $i++ ) {
			$set( 8, $i, $matrix[ $i ][8] );
			$set( $i, 8, $matrix[8][ $i ] );
		}
		for ( $i = 0; $i < 8; $i++ ) {
			$set( $size - 1 - $i, 8, false );
			$set( 8, $size - 1 - $i, false );
		}

		// Version information.
		if ( 7 <= $version ) {
			$info = self::VERSION_INFO[ $version ];
			for ( $i = 0; $i < 18; $i++ ) {
				$bit = 1 === ( ( $info >> $i ) & 1 );
				$set( $size - 11 + $i % 3, intdiv( $i, 3 ), $bit );
				$set( intdiv( $i, 3 ), $size - 11 + $i % 3, $bit );
			}
		}

		// Place data bits in the upward zigzag, mask 0.
		$bit_index = 0;
		$bit_count = strlen( $bits );

		for ( $right = $size - 1; $right >= 1; $right -= 2 ) {
			if ( 6 === $right ) {
				$right = 5;
			}
			for ( $vertical = 0; $vertical < $size; $vertical++ ) {
				for ( $j = 0; $j < 2; $j++ ) {
					$x      = $right - $j;
					$upward = ( ( $right + 1 ) & 2 ) === 0;
					$y      = $upward ? $size - 1 - $vertical : $vertical;

					if ( $reserved[ $y ][ $x ] ) {
						continue;
					}

					$dark = $bit_index < $bit_count && '1' === $bits[ $bit_index ];
					++$bit_index;

					if ( 0 === ( $x + $y ) % 2 ) {
						$dark = ! $dark;
					}

					$matrix[ $y ][ $x ] = $dark;
				}
			}
		}

		// Format information: EC level L (01), mask 0 (000).
		$format = self::format_bits();
		$get    = static function ( $i ) use ( $format ) {
			return 1 === ( ( $format >> $i ) & 1 );
		};

		for ( $i = 0; $i <= 5; $i++ ) {
			$set( 8, $i, $get( $i ) );
		}
		$set( 8, 7, $get( 6 ) );
		$set( 8, 8, $get( 7 ) );
		$set( 7, 8, $get( 8 ) );
		for ( $i = 9; $i < 15; $i++ ) {
			$set( 14 - $i, 8, $get( $i ) );
		}
		for ( $i = 0; $i < 8; $i++ ) {
			$set( $size - 1 - $i, 8, $get( $i ) );
		}
		for ( $i = 8; $i < 15; $i++ ) {
			$set( 8, $size - 15 + $i, $get( $i ) );
		}
		$set( 8, $size - 8, true ); // Dark module.

		return $matrix;
	}

	/**
	 * 15-bit format information for EC level L, mask 0.
	 *
	 * @return int
	 */
	private static function format_bits() {
		$data      = 0x08; // L = 01, mask = 000 => 01000.
		$remainder = $data;
		for ( $i = 0; $i < 10; $i++ ) {
			$remainder = ( $remainder << 1 ) ^ ( ( $remainder >> 9 ) * 0x537 );
		}

		return ( ( $data << 10 ) | ( $remainder & 0x3ff ) ) ^ 0x5412;
	}
}
