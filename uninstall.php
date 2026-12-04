<?php
/** Remove only the plugin's own local cache and lock. */
if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}
delete_transient('hacktiba_pinspect_snapshot_cache');
delete_transient('hacktiba_pinspect_rate');
delete_option('hacktiba_pinspect_rate_window');
delete_option('hacktiba_pinspect_fetch_lock');
if (is_multisite() && get_current_blog_id() !== get_main_site_id()) {
    switch_to_blog(get_main_site_id());
    delete_transient('hacktiba_pinspect_snapshot_cache');
    delete_transient('hacktiba_pinspect_rate');
    delete_option('hacktiba_pinspect_rate_window');
    delete_option('hacktiba_pinspect_fetch_lock');
    restore_current_blog();
}
