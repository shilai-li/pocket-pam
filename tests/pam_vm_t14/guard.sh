# Sourced by run_t14.sh. t14_guard returns non-zero, having changed nothing,
# unless every one of these holds:
#   1. the effective user is root (the lab edits the VM's sudo configuration);
#   2. POCKETPAM_T14_CONFIRM=disposable-vm is set for this run;
#   3. systemd-detect-virt --vm reports a virtual machine;
#   4. /etc/pocketpam-disposable-vm is a root-owned regular file whose content
#      equals /etc/machine-id, written by the operator inside that VM.
# The host is bare metal and has no marker, so each check alone refuses there.
# On success it exports POCKETPAM_T14_GUARD_OK=<machine-id> for the helpers,
# which check it again.

t14_guard() {
    local marker=/etc/pocketpam-disposable-vm
    local virt mid
    if [ "$(id -u)" -ne 0 ]; then
        echo "t14: refusing: run as root inside the disposable VM" >&2
        return 1
    fi
    if [ "${POCKETPAM_T14_CONFIRM:-}" != "disposable-vm" ]; then
        echo "t14: refusing: set POCKETPAM_T14_CONFIRM=disposable-vm for this run" >&2
        return 1
    fi
    if ! virt=$(systemd-detect-virt --vm 2>/dev/null) || [ "$virt" = none ]; then
        echo "t14: refusing: systemd-detect-virt --vm found no virtual machine" >&2
        return 1
    fi
    if [ -L "$marker" ] || [ ! -f "$marker" ] || [ "$(stat -c %u "$marker")" != 0 ]; then
        echo "t14: refusing: $marker is missing, not a regular file, or not owned by root" >&2
        return 1
    fi
    mid=$(cat /etc/machine-id 2>/dev/null) || mid=
    if [ -z "$mid" ] || [ "$(cat "$marker")" != "$mid" ]; then
        echo "t14: refusing: $marker does not match /etc/machine-id" >&2
        return 1
    fi
    export POCKETPAM_T14_GUARD_OK="$mid"
    echo "t14: guard passed: virt=$virt"
}
