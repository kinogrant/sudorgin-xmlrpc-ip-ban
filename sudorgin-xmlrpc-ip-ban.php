<?php
/**
 * Plugin Name:       Sudorgin XML-RPC IP Ban
 * Plugin URI:        https://sudorgin.net/blog/xmlrpc-php-ip-ban/
 * Description:       Bans the IP address that sends requests to xmlrpc.php. Starts in trial mode: it only lists addresses until you switch banning on.
 * Version:           1.0.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Valerii Sudorgin
 * Author URI:        https://sudorgin.net/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       sudorgin-xmlrpc-ip-ban
 * Domain Path:       /languages
 */

defined( 'ABSPATH' ) || exit;

const SXBAN_PAGE = 'sudorgin-xmlrpc-ip-ban';

/* ---------- Settings and addresses ---------- */

function sxban_settings() {
	$stored = get_option( 'sxban_settings' );
	return array_merge(
		array(
			'mode'    => 'observe', // off, observe, ban.
			'days'    => 30,        // 0 = no end.
			'max'     => 2000,
			'allow'   => array(),
			'proxies' => array(),
		),
		is_array( $stored ) ? $stored : array()
	);
}

/** Canonical form of an address, '' if it is not one. IPv4-mapped IPv6 becomes IPv4. */
function sxban_ip( $value ) {
	$value = trim( (string) $value );
	if ( ! filter_var( $value, FILTER_VALIDATE_IP ) ) {
		return '';
	}
	$bin = inet_pton( $value );
	if ( 16 === strlen( $bin ) && 0 === strncmp( $bin, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12 ) ) {
		$bin = substr( $bin, 12 );
	}
	return (string) inet_ntop( $bin );
}

/** True if the address is in the list of addresses and CIDR ranges. */
function sxban_in_list( $ip, array $ranges ) {
	$bin = '' === $ip ? false : inet_pton( $ip );
	if ( false === $bin ) {
		return false;
	}
	foreach ( $ranges as $range ) {
		$part = explode( '/', $range );
		$net  = inet_pton( $part[0] );
		if ( false === $net || strlen( $net ) !== strlen( $bin ) ) {
			continue;
		}
		$bits  = isset( $part[1] ) ? (int) $part[1] : 8 * strlen( $net );
		$bytes = intdiv( $bits, 8 );
		if ( substr( $bin, 0, $bytes ) !== substr( $net, 0, $bytes ) ) {
			continue;
		}
		$rest = $bits % 8;
		if ( ! $rest || 0 === ( ( ord( $bin[ $bytes ] ) ^ ord( $net[ $bytes ] ) ) & ( ( 0xff << ( 8 - $rest ) ) & 0xff ) ) ) {
			return true;
		}
	}
	return false;
}

/** Splits textarea lines into accepted addresses or ranges and rejected lines. */
function sxban_parse_list( $text ) {
	$good = array();
	$bad  = array();
	foreach ( preg_split( '/[\s,;]+/', (string) $text, -1, PREG_SPLIT_NO_EMPTY ) as $line ) {
		$part = explode( '/', $line );
		$ip   = sxban_ip( $part[0] );
		if ( '' === $ip || count( $part ) > 2 ) {
			$bad[] = $line;
			continue;
		}
		if ( ! isset( $part[1] ) ) {
			$good[] = $ip;
			continue;
		}
		$full = false === strpos( $ip, ':' ) ? 32 : 128;
		$min  = 32 === $full ? 8 : 16; // A shorter prefix would cover a large part of the internet.
		if ( ! ctype_digit( $part[1] ) || (int) $part[1] < $min || (int) $part[1] > $full ) {
			$bad[] = $line;
			continue;
		}
		$good[] = $ip . '/' . (int) $part[1];
	}
	return array( array_values( array_unique( $good ) ), $bad );
}

/** https://www.cloudflare.com/ips/ , read on 2026-12-30. */
function sxban_cloudflare_ranges() {
	return array(
		'173.245.48.0/20',
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'141.101.64.0/18',
		'108.162.192.0/18',
		'190.93.240.0/20',
		'188.114.96.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'162.158.0.0/15',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'172.64.0.0/13',
		'131.0.72.0/22',
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	);
}

function sxban_server_value( $name ) {
	return isset( $_SERVER[ $name ] ) ? sanitize_text_field( wp_unslash( $_SERVER[ $name ] ) ) : '';
}

/**
 * The visitor's address: REMOTE_ADDR, unless it is a proxy named in the settings.
 * Only then X-Forwarded-For is read, right to left, because anyone can send that header.
 */
function sxban_client_ip( array $settings ) {
	$ip = sxban_ip( sxban_server_value( 'REMOTE_ADDR' ) );
	if ( '' === $ip || ! sxban_in_list( $ip, $settings['proxies'] ) ) {
		return $ip;
	}
	foreach ( array_reverse( explode( ',', sxban_server_value( 'HTTP_X_FORWARDED_FOR' ) ) ) as $item ) {
		$item = sxban_ip( $item );
		if ( '' === $item || ! sxban_in_list( $item, $settings['proxies'] ) ) {
			return $item; // '' = unknown visitor, nobody gets banned.
		}
	}
	return '';
}

function sxban_is_public( $ip ) {
	return (bool) filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
}

/** Addresses that are never banned. */
function sxban_is_exempt( $ip, array $settings ) {
	if ( ! sxban_is_public( $ip ) || sxban_ip( sxban_server_value( 'SERVER_ADDR' ) ) === $ip ) {
		return true;
	}
	// 100.64.0.0/10 is carrier-grade NAT, used inside hosting networks.
	return sxban_in_list( $ip, array_merge( array( '100.64.0.0/10' ), $settings['allow'], $settings['proxies'], sxban_cloudflare_ranges() ) );
}

/** The server itself and the never ban list: the only ones that keep XML-RPC while banning is on. */
function sxban_keeps_xmlrpc( $ip, array $settings ) {
	return '' !== $ip && ( sxban_ip( sxban_server_value( 'SERVER_ADDR' ) ) === $ip || sxban_in_list( $ip, array_merge( array( '127.0.0.0/8', '::1' ), $settings['allow'] ) ) );
}

/* ---------- Lists ---------- */

/** The name of an address in the lists. IPv6 is listed as its /64 network: one visitor usually has all of it. */
function sxban_key( $ip ) {
	return false === strpos( $ip, ':' ) ? $ip : (string) inet_ntop( substr( inet_pton( $ip ), 0, 8 ) . str_repeat( "\0", 8 ) );
}

function sxban_is_active_entry( $time, array $settings ) {
	return ! $settings['days'] || time() - (int) $time < (int) $settings['days'] * DAY_IN_SECONDS;
}

/** Drops expired entries and keeps the newest ones within the limit. */
function sxban_prune( array $entries, array $settings ) {
	foreach ( $entries as $ip => $time ) {
		if ( ! sxban_is_active_entry( $time, $settings ) ) {
			unset( $entries[ $ip ] );
		}
	}
	if ( count( $entries ) > (int) $settings['max'] ) {
		asort( $entries );
		$entries = array_slice( $entries, -(int) $settings['max'], null, true );
	}
	return $entries;
}

function sxban_entries( $name ) {
	$entries = get_option( $name );
	return is_array( $entries ) ? $entries : array();
}

/**
 * Changes a list under a database lock and on a fresh copy, so simultaneous requests do not overwrite each other.
 * Returns the list as it was before the change.
 * shortcut: without the lock (not granted in 2 seconds, or a database without GET_LOCK) one entry can be lost.
 */
function sxban_change( $name, callable $change ) {
	global $wpdb;
	$lock = 'sxban_' . md5( DB_NAME . $wpdb->prefix );
	// A database without GET_LOCK must not print its error into the response or log it on every request.
	$quiet = $wpdb->suppress_errors( true );
	$got = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 2)', $lock ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- a lock, nothing to cache.
	$wpdb->suppress_errors( $quiet );
	// Options read when this request started may be out of date by now.
	wp_cache_delete( $name, 'options' );
	wp_cache_delete( 'alloptions', 'options' );
	wp_cache_delete( 'notoptions', 'options' );
	$old = sxban_entries( $name );
	$new = $change( $old );
	if ( $new !== $old ) {
		update_option( $name, $new, 'sxban_bans' === $name );
	}
	if ( '1' === (string) $got ) {
		$quiet = $wpdb->suppress_errors( true );
		$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->suppress_errors( $quiet );
	}
	return $old;
}

/** Stores a new address. Nothing is written when it is already listed. */
function sxban_remember( $name, $ip, array $settings ) {
	$add = static function ( $entries ) use ( $ip, $settings ) {
		if ( isset( $entries[ $ip ] ) && sxban_is_active_entry( $entries[ $ip ], $settings ) ) {
			return $entries;
		}
		unset( $entries[ $ip ] );
		$entries        = sxban_prune( $entries, array_merge( $settings, array( 'max' => (int) $settings['max'] - 1 ) ) );
		$entries[ $ip ] = time();
		return $entries;
	};
	$entries = sxban_entries( $name );
	if ( $add( $entries ) !== $entries ) {
		sxban_change( $name, $add );
	}
}

/* ---------- The check ---------- */

function sxban_is_disabled() {
	return defined( 'SXBAN_DISABLE' ) && SXBAN_DISABLE;
}

function sxban_is_xmlrpc_request() {
	if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
		return true;
	}
	// Not parse_url(): it reads "//xmlrpc.php" as a host name. Not sanitize_text_field(): it removes %xx.
	$uri  = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only compared, never stored or printed.
	$path = rawurldecode( substr( $uri, 0, strcspn( $uri, '?#' ) ) );
	$path = strtolower( preg_replace( '#/+#', '/', $path ) );
	return '/xmlrpc.php' === substr( $path, -11 );
}

/** A logged-in administrator is never blocked. xmlrpc.php itself drops all cookies, so this works on pages only. */
function sxban_is_admin_visitor() {
	$user = wp_validate_auth_cookie( '', 'logged_in' );
	return $user && user_can( $user, 'manage_options' );
}

function sxban_deny() {
	if ( ! defined( 'DONOTCACHEPAGE' ) ) {
		define( 'DONOTCACHEPAGE', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- the constant page cache plugins read.
	}
	nocache_headers();
	status_header( 403 );
	header( 'Content-Type: text/plain; charset=UTF-8' );
	header( 'X-Robots-Tag: noindex, nofollow' );
	exit( 'Forbidden' );
}

function sxban_guard() {
	if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() || sxban_is_disabled() ) {
		return;
	}
	$settings = sxban_settings();
	if ( 'off' === $settings['mode'] ) {
		return;
	}
	$ip = sxban_client_ip( $settings );
	$xmlrpc = sxban_is_xmlrpc_request();
	if ( sxban_is_exempt( $ip, $settings ) ) {
		// Cloudflare, local and unknown addresses are never banned, but that does not open XML-RPC to them.
		if ( 'ban' === $settings['mode'] && $xmlrpc && ! sxban_keeps_xmlrpc( $ip, $settings ) ) {
			sxban_deny();
		}
		return;
	}
	$key = sxban_key( $ip );
	// Only a POST without an Origin header counts: a foreign page can make a visitor's browser send the rest.
	$counts = $xmlrpc && 'POST' === sxban_server_value( 'REQUEST_METHOD' ) && '' === sxban_server_value( 'HTTP_ORIGIN' );

	if ( 'ban' !== $settings['mode'] ) {
		if ( $counts ) {
			sxban_remember( 'sxban_seen', $key, $settings );
		}
		return;
	}

	$bans   = sxban_entries( 'sxban_bans' );
	$banned = isset( $bans[ $key ] ) && sxban_is_active_entry( $bans[ $key ], $settings );
	if ( ( ! $banned && ! $xmlrpc ) || sxban_is_admin_visitor() ) {
		return;
	}
	if ( ! $banned && $counts ) {
		sxban_remember( 'sxban_bans', $key, $settings );
	}
	sxban_deny();
}
add_action( 'plugins_loaded', 'sxban_guard', 1 );

// While banning is on, do not invite other sites to send pingbacks to xmlrpc.php.
add_action(
	'init',
	static function () {
		$settings = sxban_settings();
		if ( 'ban' !== $settings['mode'] || sxban_is_disabled() ) {
			return;
		}
		remove_action( 'wp_head', 'rsd_link' );
		add_filter(
			'wp_headers',
			static function ( $headers ) {
				unset( $headers['X-Pingback'] );
				return $headers;
			}
		);
	}
);

/* ---------- Activation, deactivation ---------- */

function sxban_each_site( $network_wide, callable $job ) {
	if ( ! is_multisite() || ! $network_wide ) {
		$job();
		return;
	}
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $site ) {
		switch_to_blog( $site );
		$job();
		restore_current_blog();
	}
}

/** Every activation starts in trial mode with empty lists, also after the folder was renamed by hand. */
register_activation_hook(
	__FILE__,
	static function ( $network_wide ) {
		sxban_each_site(
			$network_wide,
			static function () {
				update_option( 'sxban_settings', array_merge( sxban_settings(), array( 'mode' => 'observe' ) ) );
				delete_option( 'sxban_bans' );
				delete_option( 'sxban_seen' );
				add_option( 'sxban_bans', array(), '', true );
				add_option( 'sxban_notice', 'show' );
			}
		);
	}
);

register_deactivation_hook(
	__FILE__,
	static function ( $network_wide ) {
		sxban_each_site(
			$network_wide,
			static function () {
				delete_option( 'sxban_bans' );
				delete_option( 'sxban_seen' );
			}
		);
	}
);

/* ---------- Admin ---------- */

add_action(
	'init',
	static function () {
		load_plugin_textdomain( 'sudorgin-xmlrpc-ip-ban', false, dirname( plugin_basename( __FILE__ ) ) . '/languages' ); // phpcs:ignore PluginCheck.CodeAnalysis.DiscouragedFunctions.load_plugin_textdomainFound -- the plugin is also installed from a zip file.
	}
);

/** The article about the plugin, in the administrator's language. */
function sxban_article_url() {
	$lang = substr( get_user_locale(), 0, 2 );
	return 'https://sudorgin.net/' . ( in_array( $lang, array( 'ru', 'uk' ), true ) ? $lang . '/' : '' ) . 'blog/xmlrpc-php-ip-ban/';
}

function sxban_page_url() {
	return admin_url( 'options-general.php?page=' . SXBAN_PAGE );
}

add_action(
	'admin_menu',
	static function () {
		add_options_page( __( 'XML-RPC IP Ban', 'sudorgin-xmlrpc-ip-ban' ), __( 'XML-RPC IP Ban', 'sudorgin-xmlrpc-ip-ban' ), 'manage_options', SXBAN_PAGE, 'sxban_render_page' );
	}
);

add_filter(
	'plugin_action_links_' . plugin_basename( __FILE__ ),
	static function ( $links ) {
		array_unshift( $links, '<a href="' . esc_url( sxban_page_url() ) . '">' . esc_html__( 'Settings', 'sudorgin-xmlrpc-ip-ban' ) . '</a>' );
		return $links;
	}
);

add_action(
	'admin_notices',
	static function () {
		$settings = sxban_settings();
		if ( ! current_user_can( 'manage_options' ) || 'show' !== get_option( 'sxban_notice' ) || 'observe' !== $settings['mode'] ) {
			return;
		}
		$hide = wp_nonce_url( admin_url( 'admin-post.php?action=sxban&op=hide_notice' ), 'sxban' );
		echo '<div class="notice notice-info"><p>';
		esc_html_e( 'XML-RPC IP Ban is in trial mode: it lists addresses that call xmlrpc.php and blocks nobody.', 'sudorgin-xmlrpc-ip-ban' );
		echo ' <a href="' . esc_url( sxban_page_url() ) . '">' . esc_html__( 'Settings', 'sudorgin-xmlrpc-ip-ban' ) . '</a>';
		echo ' | <a href="' . esc_url( sxban_article_url() ) . '" target="_blank" rel="noopener">' . esc_html__( 'Article about the plugin', 'sudorgin-xmlrpc-ip-ban' ) . '</a>';
		echo ' | <a href="' . esc_url( $hide ) . '">' . esc_html__( 'Hide this notice', 'sudorgin-xmlrpc-ip-ban' ) . '</a>';
		echo '</p></div>';
	}
);

/** Saves the form, returns the messages for the administrator. */
function sxban_save( array $input ) {
	$old  = sxban_settings();
	$new  = $old;
	$mode = isset( $input['mode'] ) ? sanitize_key( $input['mode'] ) : '';
	if ( in_array( $mode, array( 'off', 'observe', 'ban' ), true ) ) {
		$new['mode'] = $mode;
	}
	// An empty or wrong number keeps the previous value.
	foreach ( array( 'days' => array( 0, 3650 ), 'max' => array( 10, 5000 ) ) as $key => $limits ) {
		$value = trim( (string) ( $input[ $key ] ?? '' ) );
		if ( ctype_digit( $value ) ) {
			$new[ $key ] = min( $limits[1], max( $limits[0], (int) $value ) );
		}
	}

	$messages = array();
	foreach ( array( 'allow', 'proxies' ) as $key ) {
		list( $new[ $key ], $bad ) = sxban_parse_list( sanitize_textarea_field( $input[ $key ] ?? '' ) );
		if ( $bad ) {
			/* translators: %s: rejected lines. */
			$messages[] = array( 'error', sprintf( __( 'Not an IP address or range, not saved: %s', 'sudorgin-xmlrpc-ip-ban' ), implode( ', ', $bad ) ) );
		}
	}

	if ( 'ban' === $new['mode'] && 'ban' !== $old['mode'] ) {
		if ( empty( $input['confirm'] ) ) {
			$new['mode'] = $old['mode'];
			$messages[]  = array( 'error', __( 'Banning was not switched on: confirm that the address shown as yours is really yours.', 'sudorgin-xmlrpc-ip-ban' ) );
		} else {
			$me = sxban_client_ip( $new );
			// IPv6 bans hit a whole /64, so the owner's whole /64 is listed, even if one address of it already is.
			$ipv6  = false !== strpos( $me, ':' );
			$entry = $ipv6 ? sxban_key( $me ) . '/64' : $me;
			if ( ! in_array( $entry, $new['allow'], true ) && ! sxban_is_exempt( $me, $ipv6 ? array_merge( $new, array( 'allow' => array() ) ) : $new ) ) {
				$new['allow'][] = $entry;
				/* translators: %s: IP address or range. */
				$messages[] = array( 'success', sprintf( __( 'Your address %s was added to the never ban list.', 'sudorgin-xmlrpc-ip-ban' ), $entry ) );
			}
		}
	}

	update_option( 'sxban_settings', $new );
	foreach ( array( 'sxban_bans', 'sxban_seen' ) as $name ) {
		sxban_change(
			$name,
			static function ( $entries ) use ( $new ) {
				$kept = sxban_prune( $entries, $new );
				foreach ( array_keys( $kept ) as $ip ) {
					if ( sxban_is_exempt( $ip, $new ) ) {
						unset( $kept[ $ip ] );
					}
				}
				return $kept;
			}
		);
	}
	$saved = count( sxban_entries( 'sxban_bans' ) );
	if ( 'ban' === $new['mode'] && 'ban' !== $old['mode'] && $saved ) {
		/* translators: %d: number of addresses. */
		$messages[] = array( 'warning', sprintf( __( 'Bans saved earlier are in force again: %d.', 'sudorgin-xmlrpc-ip-ban' ), $saved ) );
	}
	$messages[] = array( 'success', __( 'Settings saved.', 'sudorgin-xmlrpc-ip-ban' ) );
	return $messages;
}

add_action(
	'admin_post_sxban',
	static function () {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'sudorgin-xmlrpc-ip-ban' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'sxban' );
		$op = isset( $_REQUEST['op'] ) ? sanitize_key( wp_unslash( $_REQUEST['op'] ) ) : '';

		if ( 'hide_notice' === $op ) {
			update_option( 'sxban_notice', 'hidden' );
			wp_safe_redirect( wp_get_referer() ? wp_get_referer() : sxban_page_url() );
			exit;
		}

		$messages = array();
		if ( 'save' === $op ) {
			$messages = sxban_save( wp_unslash( $_POST ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- every field is sanitized in sxban_save().
		} elseif ( 'unban' === $op ) {
			$ip   = sxban_ip( explode( '/', isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '' )[0] );
			$ip   = '' === $ip ? '' : sxban_key( $ip );
			$bans = sxban_change(
				'sxban_bans',
				static function ( $entries ) use ( $ip ) {
					unset( $entries[ $ip ] );
					return $entries;
				}
			);
			if ( isset( $bans[ $ip ] ) ) {
				/* translators: %s: IP address. */
				$messages[] = array( 'success', sprintf( __( 'The ban on %s was removed.', 'sudorgin-xmlrpc-ip-ban' ), $ip ) );
			} else {
				$messages[] = array( 'error', __( 'This address is not in the list of bans.', 'sudorgin-xmlrpc-ip-ban' ) );
			}
		} elseif ( 'clear' === $op ) {
			sxban_change( 'sxban_bans', '__return_empty_array' );
			sxban_change( 'sxban_seen', '__return_empty_array' );
			$messages[] = array( 'success', __( 'The lists were cleared.', 'sudorgin-xmlrpc-ip-ban' ) );
		}

		foreach ( $messages as $i => $message ) {
			add_settings_error( 'sxban', 'sxban' . $i, esc_html( $message[1] ), $message[0] );
		}
		set_transient( 'settings_errors', get_settings_errors(), 30 ); // WordPress shows them on pages under Settings.
		wp_safe_redirect( add_query_arg( 'settings-updated', 'true', sxban_page_url() ) );
		exit;
	}
);

/** Reasons why banning can hit the wrong people or nobody. */
function sxban_warnings( array $settings ) {
	$warnings = array();
	$remote   = sxban_ip( sxban_server_value( 'REMOTE_ADDR' ) );
	$me       = sxban_client_ip( $settings );
	if ( ! sxban_in_list( $remote, $settings['proxies'] ) ) {
		foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR' ) as $header ) {
			$other = sxban_ip( explode( ',', sxban_server_value( $header ) )[0] );
			if ( '' !== $other && $other !== $remote ) {
				/* translators: 1: address the server sees, 2: address from a proxy header. */
				$warnings[] = sprintf( __( 'The site seems to be behind a proxy: the server sees %1$s, the proxy header says %2$s. Do not switch banning on until the server passes the real visitor address, or add the proxy to the trusted list.', 'sudorgin-xmlrpc-ip-ban' ), $remote, $other );
				break;
			}
		}
	}
	if ( ! sxban_is_public( $me ) || sxban_in_list( $me, sxban_cloudflare_ranges() ) ) {
		$warnings[] = __( 'Your address is local, unknown or belongs to Cloudflare. Such addresses are never banned. If every visitor looks like this, the plugin bans nobody until the server passes real addresses. In banning mode it still refuses xmlrpc.php to them.', 'sudorgin-xmlrpc-ip-ban' );
	}
	if ( defined( 'JETPACK__VERSION' ) ) {
		$warnings[] = __( 'Jetpack is active and works through XML-RPC. In banning mode its servers will be banned unless their addresses are in the never ban list.', 'sudorgin-xmlrpc-ip-ban' );
	}
	if ( sxban_is_disabled() ) {
		$warnings[] = __( 'SXBAN_DISABLE is set in wp-config.php: the plugin blocks nobody.', 'sudorgin-xmlrpc-ip-ban' );
	}
	return $warnings;
}

function sxban_form_start( $op ) {
	echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
	echo '<input type="hidden" name="action" value="sxban"><input type="hidden" name="op" value="' . esc_attr( $op ) . '">';
	wp_nonce_field( 'sxban' );
}

/** A list of addresses, newest first. */
function sxban_table( $title, array $entries, $can_unban ) {
	?>
	<h2><?php echo esc_html( $title ); ?> (<?php echo count( $entries ); ?>)</h2>
	<?php if ( ! $entries ) : ?>
		<p><?php esc_html_e( 'The list is empty.', 'sudorgin-xmlrpc-ip-ban' ); ?></p>
		<?php
		return;
	endif;
	?>
	<table class="widefat striped" style="max-width:640px;margin-top:12px">
		<thead><tr><th><?php esc_html_e( 'Address', 'sudorgin-xmlrpc-ip-ban' ); ?></th><th><?php esc_html_e( 'First request', 'sudorgin-xmlrpc-ip-ban' ); ?></th><th></th></tr></thead>
		<tbody>
		<?php foreach ( array_slice( $entries, 0, 200, true ) as $ip => $time ) : ?>
			<tr>
				<td><code><?php echo esc_html( false === strpos( $ip, ':' ) ? $ip : $ip . '/64' ); ?></code></td>
				<td><?php echo esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $time ) ); ?></td>
				<td>
					<?php if ( $can_unban ) : ?>
						<?php sxban_form_start( 'unban' ); ?>
							<input type="hidden" name="ip" value="<?php echo esc_attr( $ip ); ?>">
							<button type="submit" class="button button-small"><?php esc_html_e( 'Unban', 'sudorgin-xmlrpc-ip-ban' ); ?></button>
						</form>
					<?php endif; ?>
				</td>
			</tr>
		<?php endforeach; ?>
		</tbody>
	</table>
	<?php if ( $can_unban && count( $entries ) > 200 ) : ?>
		<p><?php esc_html_e( 'The newest 200 are shown. Remove any other ban here:', 'sudorgin-xmlrpc-ip-ban' ); ?></p>
		<?php sxban_form_start( 'unban' ); ?>
			<input type="text" name="ip" class="regular-text code">
			<button type="submit" class="button"><?php esc_html_e( 'Unban', 'sudorgin-xmlrpc-ip-ban' ); ?></button>
		</form>
	<?php endif; ?>
	<?php
}

function sxban_render_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$settings = sxban_settings();
	$ban_mode = 'ban' === $settings['mode'];
	$me       = sxban_client_ip( $settings );
	$entries  = sxban_prune( sxban_entries( $ban_mode ? 'sxban_bans' : 'sxban_seen' ), $settings );
	arsort( $entries );
	$saved = $ban_mode ? array() : sxban_prune( sxban_entries( 'sxban_bans' ), $settings );
	arsort( $saved );
	$modes = array(
		'observe' => __( 'Trial: list the addresses, block nobody', 'sudorgin-xmlrpc-ip-ban' ),
		'ban'     => __( 'Banning: an address that calls xmlrpc.php loses access to the site', 'sudorgin-xmlrpc-ip-ban' ),
		'off'     => __( 'Off', 'sudorgin-xmlrpc-ip-ban' ),
	);
	?>
	<div class="wrap">
		<h1><?php esc_html_e( 'XML-RPC IP Ban', 'sudorgin-xmlrpc-ip-ban' ); ?></h1>
		<p>
			<a class="button" href="<?php echo esc_url( sxban_article_url() ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Check for a new version', 'sudorgin-xmlrpc-ip-ban' ); ?></a>
			<a href="<?php echo esc_url( sxban_article_url() ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Article about the plugin', 'sudorgin-xmlrpc-ip-ban' ); ?></a> |
			<a href="<?php echo esc_url( sxban_article_url() . '#comments' ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Questions: in the comments under the article', 'sudorgin-xmlrpc-ip-ban' ); ?></a>
		</p>
		<?php foreach ( sxban_warnings( $settings ) as $warning ) : ?>
			<div class="notice notice-warning inline"><p><?php echo esc_html( $warning ); ?></p></div>
		<?php endforeach; ?>
		<p>
			<?php esc_html_e( 'Your address, as the server sees it:', 'sudorgin-xmlrpc-ip-ban' ); ?>
			<code><?php echo esc_html( $me ? $me : '?' ); ?></code>.
			<?php esc_html_e( 'Compare it with any "what is my IP" service before you switch banning on.', 'sudorgin-xmlrpc-ip-ban' ); ?>
		</p>

		<?php sxban_form_start( 'save' ); ?>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Mode', 'sudorgin-xmlrpc-ip-ban' ); ?></th>
				<td>
					<fieldset>
						<?php foreach ( $modes as $value => $label ) : ?>
							<label><input type="radio" name="mode" value="<?php echo esc_attr( $value ); ?>" <?php checked( $settings['mode'], $value ); ?>> <?php echo esc_html( $label ); ?></label><br>
						<?php endforeach; ?>
						<p class="description"><?php esc_html_e( 'The WordPress mobile app works through XML-RPC: using it bans the address of your phone. One address can belong to many people (mobile network, office, VPN), and the ban closes the site to all of them.', 'sudorgin-xmlrpc-ip-ban' ); ?></p>
						<?php if ( ! $ban_mode ) : ?>
							<p><label><input type="checkbox" name="confirm" value="1"> <?php esc_html_e( 'The address shown above is really mine', 'sudorgin-xmlrpc-ip-ban' ); ?></label></p>
						<?php endif; ?>
					</fieldset>
				</td>
			</tr>
			<tr>
				<th scope="row"><label for="sxban-days"><?php esc_html_e( 'Ban length, days', 'sudorgin-xmlrpc-ip-ban' ); ?></label></th>
				<td><input type="number" id="sxban-days" name="days" required min="0" max="3650" class="small-text" value="<?php echo (int) $settings['days']; ?>">
					<p class="description"><?php esc_html_e( '0 means no end.', 'sudorgin-xmlrpc-ip-ban' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><label for="sxban-max"><?php esc_html_e( 'Largest number of addresses in the list', 'sudorgin-xmlrpc-ip-ban' ); ?></label></th>
				<td><input type="number" id="sxban-max" name="max" required min="10" max="5000" class="small-text" value="<?php echo (int) $settings['max']; ?>">
					<p class="description"><?php esc_html_e( 'When the list is full, the oldest address leaves it.', 'sudorgin-xmlrpc-ip-ban' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><label for="sxban-allow"><?php esc_html_e( 'Never ban', 'sudorgin-xmlrpc-ip-ban' ); ?></label></th>
				<td><textarea id="sxban-allow" name="allow" rows="5" class="large-text code"><?php echo esc_textarea( implode( "\n", $settings['allow'] ) ); ?></textarea>
					<p class="description"><?php esc_html_e( 'One address or range per line, for example 203.0.113.5 or 203.0.113.0/24. Put here your office, VPN and the services that use XML-RPC.', 'sudorgin-xmlrpc-ip-ban' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><label for="sxban-proxies"><?php esc_html_e( 'Trusted proxies', 'sudorgin-xmlrpc-ip-ban' ); ?></label></th>
				<td><textarea id="sxban-proxies" name="proxies" rows="3" class="large-text code"><?php echo esc_textarea( implode( "\n", $settings['proxies'] ) ); ?></textarea>
					<p class="description"><?php esc_html_e( 'Only if your site is behind your own proxy or load balancer: then the visitor address is taken from X-Forwarded-For. Leave empty otherwise.', 'sudorgin-xmlrpc-ip-ban' ); ?></p></td>
			</tr>
		</table>
		<?php submit_button(); ?>
		</form>

		<?php if ( $entries || $saved ) : ?>
			<?php sxban_form_start( 'clear' ); ?>
				<?php submit_button( __( 'Clear the lists', 'sudorgin-xmlrpc-ip-ban' ), 'delete', 'submit', false ); ?>
			</form>
		<?php endif; ?>
		<?php
		sxban_table( $ban_mode ? __( 'Banned addresses', 'sudorgin-xmlrpc-ip-ban' ) : __( 'Addresses seen in trial mode', 'sudorgin-xmlrpc-ip-ban' ), $entries, $ban_mode );
		if ( $saved ) {
			echo '<p>' . esc_html__( 'These bans were saved earlier. They are not applied now and work again when you switch banning on.', 'sudorgin-xmlrpc-ip-ban' ) . '</p>';
			sxban_table( __( 'Saved bans', 'sudorgin-xmlrpc-ip-ban' ), $saved, true );
		}
		?>
		<p class="description"><?php esc_html_e( 'If you lock yourself out: add define( \'SXBAN_DISABLE\', true ); to wp-config.php, clear the lists here and remove the line. Or rename the plugin folder over FTP, open Plugins in the admin, rename the folder back and activate the plugin. Renaming alone does not remove bans.', 'sudorgin-xmlrpc-ip-ban' ); ?></p>
	</div>
	<?php
}
