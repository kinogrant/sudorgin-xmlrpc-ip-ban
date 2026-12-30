<?php
/**
 * Removes everything the plugin stored.
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

function sxban_uninstall_site() {
	foreach ( array( 'sxban_settings', 'sxban_bans', 'sxban_seen', 'sxban_notice' ) as $name ) {
		delete_option( $name );
	}
}

if ( is_multisite() ) {
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $sxban_site ) {
		switch_to_blog( $sxban_site );
		sxban_uninstall_site();
		restore_current_blog();
	}
} else {
	sxban_uninstall_site();
}
