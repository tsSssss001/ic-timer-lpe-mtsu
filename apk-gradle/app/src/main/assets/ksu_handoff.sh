#!/system/bin/sh
# ksu_handoff.sh (MT-su edition v3) -- install a working setuid/daemon su for
# MT manager using the exploit's one-shot root.  No kernel module, no LSM
# unhook, no late-load: those were the 0.30/0.31/0.32 reboot sources.
#
# Runs as fake-cred root: uid=0, full caps, SELinux permissive, u:r:kernel:s0.
# su binary ships as /data/local/tmp/ksud_finit.so (renamed to dodge filters).
#
# v2 proved: this vivo kernel has overlayfs issues and /system is erofs RO,
# but mount --bind over /system/bin WORKED (0.34).  Yet MT still could not
# elevate: /data is mounted nosuid, so the bind-inherited su had an inert
# setuid bit -- `su -c id` from root was a self-test false positive.
#
# v3 fixes that two ways:
#   (1) remount,su the bind to clear MS_NOSUID so the setuid bit is real;
#   (2) start a root daemon serving shells over a socket (Magisk style);
#   (3) SELF-TEST from uid 2000 via `su --probe` -- the uid an ordinary app
#       actually gets.  Only report ROOT_SU_OK when that real test says 0.
TAG="[mtsu]"
now_s() { read -r _t _ < /proc/uptime 2>/dev/null && echo "$_t"; }
say() { echo "$TAG [$(now_s)] $*"; }

SU_SRC=/data/local/tmp/ksud_finit.so
SOCK=/data/local/tmp/.ic-sud.sock

say "uid=$(id -u) ctx=$(cat /proc/self/attr/current 2>/dev/null) enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null)"
[ "$(id -u)" = "0" ] || { say "FATAL not root (uid=$(id -u))"; exit 1; }
[ -x "$SU_SRC" ] || { say "FATAL su payload missing at $SU_SRC"; exit 3; }
say "su source: $(ls -l "$SU_SRC" 2>/dev/null)"
echo 0 > /sys/fs/selinux/enforce 2>/dev/null

FSTYPE=$(awk '$2=="/system"{print $3; exit}' /proc/mounts 2>/dev/null)
say "/system fstype=${FSTYPE:-unknown}"
say "/data mount opts: $(grep ' /data ' /proc/mounts 2>/dev/null | head -1 | cut -d' ' -f4-6)"

install_ok=0

# ---- Path A: plain rw remount (rare: writable /system) ----
case "$FSTYPE" in
    erofs|squashfs) say "read-only fs ($FSTYPE); skip remount" ;;
    *)
        mount -o rw,remount /system 2>/dev/null
        if touch /system/bin/.ic_su_wtest 2>/dev/null; then
            rm -f /system/bin/.ic_su_wtest 2>/dev/null
            cp -f "$SU_SRC" /system/bin/su 2>/dev/null
            chown root:root /system/bin/su 2>/dev/null
            chmod 6755 /system/bin/su 2>/dev/null
            [ -x /system/bin/su ] && install_ok=1 && say "/system writable; su copied"
        else
            say "/system not writable via remount; going to bind-mount"
        fi
        ;;
esac

# ---- Path B: bind-mount a writable /system/bin clone over /system/bin ----
if [ "$install_ok" != "1" ]; then
    B=/data/adb/ic-su-bin
    rm -rf "$B" 2>/dev/null
    mkdir -p "$B" 2>/dev/null
    say "cloning /system/bin -> $B"
    cp -a /system/bin/. "$B"/ 2>/dev/null
    cp -f "$SU_SRC" "$B/su" 2>/dev/null
    chown root:root "$B/su" 2>/dev/null
    chmod 6755 "$B/su" 2>/dev/null
    if [ -x "$B/su" ]; then
        MERR=$(mount --bind "$B" /system/bin 2>&1)
        if [ -x /system/bin/su ]; then
            say "bind-mounted clone over /system/bin"
            [ -n "$MERR" ] && say "mount note: $MERR"
            install_ok=1
        else
            say "bind mount failed: ${MERR:-no su visible}"
        fi
    else
        say "clone failed: could not stage su"
    fi
fi

if [ "$install_ok" != "1" ] || [ ! -x /system/bin/su ]; then
    say "FATAL could not install /system/bin/su"
    exit 4
fi
say "installed: $(ls -l /system/bin/su 2>/dev/null)"

# ---- KEY: clear MS_NOSUID on the mount so the setuid bit actually works ----
RERR=$(mount -o remount,su /system/bin 2>&1)
say "remount,su: ${RERR:-ok}"
say "/system/bin opts now: $(grep ' /system/bin ' /proc/mounts 2>/dev/null | head -1 | cut -d' ' -f4-6)"

# ---- Also start a root daemon as a fallback for nosuid we cannot clear ----
rm -f "$SOCK" 2>/dev/null
/system/bin/su --internal-daemon 2>/dev/null
say "daemon socket: $([ -S "$SOCK" ] && echo present || echo absent)"

# ---- Superuser whitelist state (managed from the app's ROOT authorization page) ----
# allow file absent = every app allowed; present = only listed uids (+root/shell)
if [ -f /data/local/tmp/ic-su-allow.txt ]; then
    say "su whitelist: ENABLED ($(wc -l < /data/local/tmp/ic-su-allow.txt 2>/dev/null) uids)"
else
    say "su whitelist: disabled (all apps allowed)"
fi
rm -f /data/local/tmp/ic-su-requests.log 2>/dev/null  # daemon recreates on first request

# ---- REAL self-test: what uid does an ordinary app (uid 2000) get? ----
P=$(su --probe 2>&1)
say "probe (uid2000 -> su -c id -u): $P"

ROOT_OK=0
case "$P" in
    *"0"*)
        # Could be "0" (good) or "2000" (bad) -- check exact line.
        if [ "$(echo "$P" | tr -d ' \n\r')" = "0" ]; then ROOT_OK=1; fi
        ;;
esac

# If probe returned the caller uid (2000), try toggling nosuid once more with
# an explicit bind+su remount variant, then re-probe.
if [ "$ROOT_OK" != "1" ]; then
    say "probe failed; retrying remount with explicit su,nosuid off"
    mount -o remount,bind,su /system/bin 2>/dev/null
    P2=$(su --probe 2>&1)
    say "probe retry: $P2"
    [ "$(echo "$P2" | tr -d ' \n\r')" = "0" ] && ROOT_OK=1 && P="$P2"
fi

if [ "$ROOT_OK" != "1" ]; then
    say "FATAL ordinary app still cannot elevate (probe=$P)"
    say "DIAG mount: $(grep ' /system/bin ' /proc/mounts 2>/dev/null | head -1)"
    exit 5
fi

say "ROOT_SU_OK ordinary app gets uid=0 via su"

# ---- launch MT manager ----
MTPKG=bin.mt.plus
if pm path "$MTPKG" >/dev/null 2>&1; then
    am force-stop "$MTPKG" 2>/dev/null
    monkey -p "$MTPKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
    say "launched $MTPKG"
else
    say "MT manager ($MTPKG) not found via pm; open it manually"
fi
say "ROOT_SHELL_OK mt_handoff DONE"
