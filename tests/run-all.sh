#!/bin/bash
# -----------------------------------------------------------------------
# Run fabric's test suites against real containers.
#
#   sudo tests/run-all.sh [suite ...]      suites: docs lint deploy consent backup render nginx zone zones webui pki federation resolver ntp openbao fluentbit kea ipam settings freeradius samba keycloak hardening images
#   sudo tests/run-all.sh sandbox          opt-in: full install in a systemd + Docker sandbox (about 30 min)
#
# Needs: Linux (amd64 or arm64), Docker with buildx, python3 with yaml +
# jinja2, openssl, curl, setpriv. Runs as root (chown to service uids,
# SO_PEERCRED checks). Output and scratch data: $FABRIC_TEST_OUT
# (default /tmp/fabric-tests-<run id>: each worktree its own, manual 3.1.2.6).
# -----------------------------------------------------------------------
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
RUN_ID="$(python3 "$HERE/common/test_run.py" id)" || exit 2
export FABRIC_TEST_OUT="${FABRIC_TEST_OUT:-/tmp/fabric-tests-$RUN_ID}"
SUITES=("$@")
[ ${#SUITES[@]} -eq 0 ] && SUITES=(docs lint deploy consent backup render nginx zone zones webui pki federation resolver ntp openbao fluentbit kea ipam settings freeradius samba keycloak hardening images)

[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)." >&2; exit 2; }
rm -rf "$FABRIC_TEST_OUT"; mkdir -p "$FABRIC_TEST_OUT"
echo "fabric tests on $(uname -m), output in $FABRIC_TEST_OUT"

declare -A RESULT
run() {  # name command...
    local name="$1"; shift
    echo; echo "=== $name"
    local log="$FABRIC_TEST_OUT/$name.log"
    "$@" 2>&1 | tee "$log"
    local rc=${PIPESTATUS[0]}
    if [ "$rc" -eq 0 ] && ! grep -qE '^FAIL' "$log"; then RESULT[$name]=PASS; else RESULT[$name]=FAIL; fi
}

for s in "${SUITES[@]}"; do
    case "$s" in
        docs)     run docs     bash -c "python3 \"$HERE/docs/run.py\" && python3 \"$HERE/docs/docs_stage_test.py\" && python3 \"$HERE/docs/review_ledger_test.py\" && python3 \"$HERE/dev/land_test.py\" && python3 \"$HERE/ci/logs_secret_free_test.py\" && python3 \"$HERE/ci/plan_suites_test.py\" && python3 \"$HERE/ci/gate_suites_test.py\" && python3 \"$HERE/lab/ubuntu_seed_test.py\" && python3 \"$HERE/lab/lab_secret_test.py\"" ;;
        lint)     run lint     bash "$HERE/lint/run.sh" ;;
        deploy)   run deploy   bash -c "python3 \"$HERE/deploy/restart_changed_test.py\" && python3 \"$HERE/deploy/apply_deployment_test.py\" && python3 \"$HERE/keycloak/signin_theme_test.py\" && python3 \"$HERE/deploy/running_build_test.py\" && python3 \"$HERE/agent/pending_store_test.py\" && python3 \"$HERE/agent/pending_links_test.py\" && python3 \"$HERE/deploy/check_service_settings_test.py\" && python3 \"$HERE/deploy/vars_to_save_test.py\" && python3 \"$HERE/deploy/unit_start_wait_test.py\" && python3 \"$HERE/deploy/apply_failure_test.py\" && python3 \"$HERE/deploy/install_timers_test.py\" && python3 \"$HERE/deploy/check_fixed_identity_test.py\" && for t in \"$HERE\"/proxy/*_test.py \"$HERE\"/agent/post_apps_test.py \"$HERE\"/agent/pending_apps_test.py \"$HERE\"/agent/check_app_change_test.py \"$HERE\"/agent/pending_signin_test.py; do python3 \"\$t\" || exit 1; done" ;;
        consent)  run consent  bash -c "python3 \"$HERE/consent/run.py\" && python3 \"$HERE/setup/vlan_records_to_splits_test.py\" && python3 \"$HERE/setup/site/site_test.py\" && python3 \"$HERE/setup/site/flow_test.py\" && python3 \"$HERE/setup/site/guides_test.py\" && python3 \"$HERE/setup/site/check_console_test.py\" && python3 \"$HERE/setup/site/listener_link_test.py\" && python3 \"$HERE/setup/site/attach_server_test.py\" && python3 \"$HERE/setup/site/attach_site_test.py\" && python3 \"$HERE/setup/site/site_account_test.py\" && python3 \"$HERE/setup/site/ask_restore_test.py\" && python3 \"$HERE/setup/ask_carry_over_test.py\" && python3 \"$HERE/setup/site/save_upload_test.py\" && python3 \"$HERE/setup/site/open_upload_dir_test.py\" && python3 \"$HERE/setup/site/upload_test.py\" && python3 \"$HERE/common/ask.py\" && python3 \"$HERE/common/save_vars_test.py\" && python3 \"$HERE/common/test_run_test.py\" && python3 \"$HERE/common/same_content_test.py\" && python3 \"$HERE/common/copy_tree_with_perms_test.py\" && python3 \"$HERE/common/copy_if_changed_test.py\" && python3 \"$HERE/federation/deploy_federation_endpoint_test.py\" && python3 \"$HERE/common/apply_intent_test.py\" && python3 \"$HERE/common/one_off_labels_test.py\" && python3 \"$HERE/setup/wait_ready_test.py\" && python3 \"$HERE/setup/address_checks_test.py\" && python3 \"$HERE/samba/writable_server_test.py\" && python3 \"$HERE/samba/start_dc_test.py\" && python3 \"$HERE/samba/write_bind_dlz_test.py\" && python3 \"$HERE/samba/deploy_samba_test.py\" && python3 \"$HERE/samba/ensure_join_account_test.py\" && python3 \"$HERE/samba/acl_entries_test.py\" && python3 \"$HERE/samba/id_layout_test.py\" && python3 \"$HERE/samba/ensure_schema_test.py\" && python3 \"$HERE/samba/plan_store_test.py\" && python3 \"$HERE/samba/grant_networks_test.py\" && python3 \"$HERE/samba/zone_publish_plan_test.py\" && python3 \"$HERE/setup/run_steps_test.py\" && python3 \"$HERE/setup/run_setup_test.py\" && python3 \"$HERE/setup/ask_site_number_test.py\" && python3 \"$HERE/setup/start_unit_test.py\" && python3 \"$HERE/common/systemctl_up_test.py\" && python3 \"$HERE/common/unit_settled_test.py\" && python3 \"$HERE/setup/require_terminal_test.py\" && python3 \"$HERE/setup/import_old_vars_test.py\" && python3 \"$HERE/setup/print_first_steps_test.py\" && python3 \"$HERE/setup/run_uninstall_command_test.py\" && python3 \"$HERE/setup/run_reinstall_command_test.py\" && python3 \"$HERE/move/check_new_address_test.py\" && python3 \"$HERE/move/run_move_command_test.py\" && python3 \"$HERE/setup/stop_for_copy_test.py\" && python3 \"$HERE/setup/uninstall_test.py\" && python3 \"$HERE/setup/common/sssd_sockets_test.py\" && python3 \"$HERE/setup/common/first_admin_needed_test.py\" && python3 \"$HERE/setup/common/address_in_use_test.py\" && python3 \"$HERE/setup/common/apt_install_test.py\" && bash \"$HERE/host/upgrade_from_test.sh\" && bash \"$HERE/host/wait_for_apt_test.sh\" && bash \"$HERE/host/wipe_host_test.sh\" && for t in \"$HERE\"/setup/detach/*_test.py; do python3 \"\$t\" || exit 1; done" ;;
        backup)   run backup   bash -c "for t in \"$HERE\"/backup/*_test.py \"$HERE\"/carryover/*_test.py; do python3 \"\$t\" || exit 1; done && python3 \"$HERE/agent/post_backup_test.py\" && python3 \"$HERE/agent/post_upload_test.py\"" ;;
        render)   run render   python3 "$HERE/render.py" "$FABRIC_TEST_OUT/rendered" ;;
        nginx)    run nginx    bash "$HERE/nginx_check.sh" "$FABRIC_TEST_OUT/rendered" ;;
        zone)     run zone     bash -c "python3 \"$HERE/zone_test.py\" && python3 \"$HERE/dns/ad_zone/wanted_records_test.py\" && python3 \"$HERE/dns/ad_zone/publish_ad_zone_test.py\" && python3 \"$HERE/dns/ad_zone/challenge_zones_test.py\" && python3 \"$HERE/dns/ad_zone/refuse_held_name_test.py\" && python3 \"$HERE/dns/ad_zone/ad_zone_status_test.py\" && python3 \"$HERE/dns/freeze_and_install_test.py\" && python3 \"$HERE/dns/zones_bind_lacks_test.py\" && python3 \"$HERE/dns/set_negative_ttl_test.py\" && python3 \"$HERE/dns/changed_names_test.py\" && python3 \"$HERE/dns/drop_previous_own_test.py\" && python3 \"$HERE/dns/record_aliases_test.py\" && python3 \"$HERE/dns/edit_tsig_names_test.py\" && python3 \"$HERE/dns/split/split_answers_test.py\" && python3 \"$HERE/dns/split/zone_networks_test.py\" && python3 \"$HERE/menu/edit_dns_zone_test.py\" && python3 \"$HERE/menu/edit_signin_suffix_test.py\" && python3 \"$HERE/dns/split/split_needs_filter_test.py\" && for t in \"$HERE\"/dns/links/*_test.py; do python3 \"\$t\" || exit 1; done && python3 \"$HERE/dns_filter/flush_published_names_test.py\" && python3 \"$HERE/dns_filter/blocked_parents_test.py\"" ;;
        zones)    run zones    python3 "$HERE/zones/run.py" ;;
        webui)    run webui    bash -c "python3 \"$HERE/setup/site/browser_test.py\" && python3 \"$HERE/webui/test_container.py\" && python3 \"$HERE/webui/test_devserver.py\" && python3 \"$HERE/webui/session_end_test.py\" && python3 \"$HERE/webui/test_networks.py\" && python3 \"$HERE/webui/test_backups.py\" && python3 \"$HERE/webui/test_apps.py\" && python3 \"$HERE/webui/multipart_stream_test.py\" && python3 \"$HERE/webui/test_narrow.py\" && python3 \"$HERE/webui/theme_tokens_test.py\" && python3 \"$HERE/theme/theme_test.py\" && python3 \"$HERE/webui/test_theme.py\" && python3 \"$HERE/theme/kept_test.py\"" ;;
        pki)      run pki      python3 "$HERE/pki/run.py" ;;
        federation) run federation python3 "$HERE/federation/run.py" ;;
        resolver) run resolver bash -c "python3 \"$HERE/resolver/run.py\" && python3 \"$HERE/resolver/groups.py\" && python3 \"$HERE/resolver/querylog.py\" && python3 \"$HERE/resolver/console.py\"" ;;
        ntp)      run ntp      python3 "$HERE/ntp/run.py" ;;
        openbao)  run openbao  bash -c "python3 \"$HERE/openbao/run.py\" && python3 \"$HERE/openbao/db_rotation.py\" && python3 \"$HERE/openbao/local_admin.py\"" ;;
        fluentbit) run fluentbit python3 "$HERE/fluentbit/run.py" ;;
        kea)      run kea      bash -c "python3 \"$HERE/kea/run.py\" && python3 \"$HERE/kea/scan.py\" && python3 \"$HERE/kea/reload.py\"" ;;
        ipam)     run ipam     bash -c "python3 \"$HERE/ipam/run.py\" && python3 \"$HERE/ipam/moved_plan_test.py\" && python3 \"$HERE/ipam/subnet_collision_test.py\" && python3 \"$HERE/ipam/kept_plan_subnets_test.py\" && python3 \"$HERE/ipam/move_lan_subnet_test.py\" && python3 \"$HERE/ipam/options.py\" && python3 \"$HERE/ipam/aliases.py\" && python3 \"$HERE/ipam/upgrade.py\" && python3 \"$HERE/ipam/sync.py\" && python3 \"$HERE/ipam/scan.py\" && python3 \"$HERE/ipam/scan_requests.py\" && python3 \"$HERE/ipam/networks.py\" && python3 \"$HERE/ipam/agent_routes.py\" && python3 \"$HERE/ipam/pending_networks.py\" && python3 \"$HERE/ipam/locations_test.py\" && python3 \"$HERE/ipam/rules.py\" && python3 \"$HERE/dhcp/clean_names_test.py\" && python3 \"$HERE/dhcp/reload_kea_test.py\" && for t in \"$HERE\"/dhcp/kea_key/*_test.py; do python3 \"\$t\" || exit 1; done" ;;
        settings) run settings bash -c "python3 \"$HERE/settings/run.py\" && python3 \"$HERE/settings/console.py\" && python3 \"$HERE/sizing/run.py\" && python3 \"$HERE/system/host_ram_gb_test.py\" && python3 \"$HERE/setup/preflight_test.py\" && python3 \"$HERE/system/show_app_states_test.py\" && python3 \"$HERE/system/job_runs_test.py\" && python3 \"$HERE/system/list_endpoints_test.py\" && python3 \"$HERE/clients/client_names_test.py\" && python3 \"$HERE/clients/client_routes_test.py\" && python3 \"$HERE/clients/client_roles_test.py\" && python3 \"$HERE/clients/call_limit_test.py\" && python3 \"$HERE/clients/write_client_secret_test.py\" && python3 \"$HERE/clients/verify_client_token_test.py\" && python3 \"$HERE/agent/authorize_client_test.py\" && python3 \"$HERE/webui/api_call_test.py\" && python3 \"$HERE/security/ufw_own_rule_args_test.py\" && python3 \"$HERE/speed/run.py\" && python3 \"$HERE/speed/read_cache.py\"" ;;
        freeradius) run freeradius python3 "$HERE/freeradius/run.py" ;;
        samba)    run samba    bash -c "python3 \"$HERE/samba/run.py\" && python3 \"$HERE/samba/netbios_problem_test.py\" && python3 \"$HERE/samba/signin_name_test.py\" && python3 \"$HERE/samba/signin_suffix_command_test.py\" && python3 \"$HERE/samba/dc.py\" && python3 \"$HERE/samba/publish_zone.py\" && python3 \"$HERE/samba/carry_people.py\" && python3 \"$HERE/samba/devices.py\" && python3 \"$HERE/samba/linux_join.py\" && python3 \"$HERE/samba/join_steps.py\" && python3 \"$HERE/samba/gpo.py\" && python3 \"$HERE/samba/hostgroups.py\" && python3 \"$HERE/samba/grants.py\" && python3 \"$HERE/samba/domain.py\" && python3 \"$HERE/samba/site_join.py\" && python3 \"$HERE/samba/plan_store.py\" && python3 \"$HERE/samba/ipam.py\"" ;;
        keycloak) run keycloak python3 "$HERE/keycloak/run.py" ;;
        hardening) run hardening bash "$HERE/hardening/run.sh" ;;
        images)   run images   bash "$HERE/images/run.sh" ;;
        sandbox)  run sandbox  bash "$HERE/sandbox/run.sh" ;;
        *) echo "unknown suite: $s" >&2; exit 2 ;;
    esac
done

echo; echo "=== summary ($(uname -m))"
fail=0
for s in "${SUITES[@]}"; do
    printf '  %-9s %s\n' "$s" "${RESULT[$s]}"
    [ "${RESULT[$s]}" = PASS ] || fail=1
done
exit $fail
