#include <wpe/wpe.h>
#include <wpe/webkit.h>
#include <jsc/jsc.h>

#include <glib.h>
#include <gio/gio.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
static std::string PREFIX = "/etc/squinix-installer";

static std::string run_out(const std::string &cmd) {
    std::string out;
    FILE *p = popen(cmd.c_str(), "r");
    if (!p) return out;
    char buf[4096];
    while (fgets(buf, sizeof(buf), p)) out += buf;
    pclose(p);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r')) out.pop_back();
    return out;
}

static std::string json_esc(const std::string &s) {
    std::string r;
    r.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"':  r += "\\\""; break;
            case '\\': r += "\\\\"; break;
            case '\n': r += "\\n"; break;
            case '\r': r += ""; break;
            case '\t': r += "\\t"; break;
            default:
                if ((unsigned char)c < 0x20) { char b[8]; snprintf(b, 8, "\\u%04x", c); r += b; }
                else r += c;
        }
    }
    return r;
}

static std::string jstr(const std::string &js, const std::string &key, const std::string &def = "") {
    std::string pat = "\"" + key + "\"";
    size_t p = js.find(pat);
    if (p == std::string::npos) return def;
    p = js.find(':', p + pat.size());
    if (p == std::string::npos) return def;
    ++p;
    while (p < js.size() && (js[p] == ' ' || js[p] == '\t')) ++p;
    if (p < js.size() && js[p] == '"') {
        std::string r;
        for (++p; p < js.size() && js[p] != '"'; ++p) {
            if (js[p] == '\\' && p + 1 < js.size()) { ++p; r += js[p] == 'n' ? '\n' : js[p]; }
            else r += js[p];
        }
        return r;
    }
    size_t e = p;
    while (e < js.size() && (isdigit((unsigned char)js[e]) || js[e] == '-' || js[e] == '.' || js[e] == 'e')) ++e;
    return js.substr(p, e - p);
}

static bool jbool(const std::string &js, const std::string &key) {
    std::string v = jstr(js, key, "false");
    return v == "true" || v == "1";
}

static std::string os_pretty_name() {
    std::ifstream f("/etc/os-release");
    std::string line, name = "Squinix";
    while (std::getline(f, line)) {
        if (line.rfind("PRETTY_NAME=", 0) == 0) {
            name = line.substr(12);
            if (name.size() >= 2 && name.front() == '"' && name.back() == '"')
                name = name.substr(1, name.size() - 2);
            break;
        }
    }
    return name;
}

static std::string guess_lang(const std::string &locale_default) {
    std::string env = run_out("sh -c 'echo ${LC_ALL:-$LANG}' | tr '[:upper:]' '[:lower:]' | cut -d. -f1");
    std::vector<std::pair<std::string, std::string>> m = {
        {"pt", "Portuguese-Brazil.json"}, {"es", "Spanish-Spain.json"},
        {"fr", "French-France.json"},     {"de", "German-Germany.json"},
        {"gl", "Galician-Spain.json"},
    };
    for (auto &kv : m)
        if (env.rfind(kv.first, 0) == 0) return kv.second;
    return locale_default;
}

static WebKitWebView *g_view = nullptr;
static std::mutex g_mtx;
static std::vector<std::string> g_pending;

static void js_exec(const std::string &code) {
    webkit_web_view_evaluate_javascript(g_view, code.c_str(), -1,
                                        nullptr, nullptr, nullptr, nullptr, nullptr);
}

static void emit(const std::string &event, const std::string &json) {
    std::lock_guard<std::mutex> lk(g_mtx);
    g_pending.push_back("window.squinix&&squinix.handle(\"" + event + "\"," + json + ");");
}

static void emit_str(const std::string &event, const std::string &s) {
    emit(event, "\"" + json_esc(s) + "\"");
}

static gboolean drain_pending(gpointer) {
    std::vector<std::string> batch;
    { std::lock_guard<std::mutex> lk(g_mtx); batch.swap(g_pending); }
    std::string all;
    for (auto &b : batch) all += b;
    if (!all.empty()) js_exec(all);
    return G_SOURCE_CONTINUE;
}

static void async(std::function<void()> fn) { std::thread(fn).detach(); }

static void probe_net() {
    async([] {
        bool ok = false;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
            sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_port = htons(53);
            sa.sin_addr.s_addr = htonl(0x08080808);
            ok = connect(fd, (sockaddr *)&sa, sizeof(sa)) == 0;
            close(fd);
        }
        emit("net_ok", ok ? "true" : "false");
    });
}

static std::vector<std::string> split_lines(const std::string &s) {
    std::vector<std::string> v; std::string cur;
    std::istringstream is(s);
    while (std::getline(is, cur)) v.push_back(cur);
    return v;
}

static void probe_ifaces() {
    async([] {
        std::string out = run_out("nmcli -t -f DEVICE,TYPE,STATE device 2>/dev/null | sed 's/\\\\:/\\x01/g'");
        std::string js = "[";
        bool first = true;
        for (auto &l : split_lines(out)) {
            std::string a = l, b, c;
            auto p1 = l.find('\x01'); if (p1 == std::string::npos) continue;
            a = l.substr(0, p1);
            auto p2 = l.find('\x01', p1 + 1); if (p2 == std::string::npos) continue;
            b = l.substr(p1 + 1, p2 - p1 - 1); c = l.substr(p2 + 1);
            if (a.empty()) continue;
            js += (first ? "" : ",") + std::string("{\"device\":\"") + json_esc(a) + "\",\"type\":\"" +
                  json_esc(b) + "\",\"state\":\"" + json_esc(c) + "\"}";
            first = false;
        }
        emit("net_ifaces", js + "]");
    });
}

static void probe_wifi() {
    async([] {
        run_out("nmcli radio wifi on >/dev/null 2>&1");
        std::string out = run_out("nmcli -t -f SSID,SIGNAL,SECURITY device wifi list --rescan yes 2>/dev/null | sed 's/\\\\:/\\x01/g'");
        std::string js = "["; bool first = true;
        for (auto &l : split_lines(out)) {
            auto p1 = l.find('\x01'); if (p1 == std::string::npos) continue;
            auto p2 = l.find('\x01', p1 + 1); if (p2 == std::string::npos) continue;
            std::string ssid = l.substr(0, p1), sig = l.substr(p1 + 1, p2 - p1 - 1), sec = l.substr(p2 + 1);
            if (ssid.empty()) continue;
            js += (first ? "" : ",") + std::string("{\"ssid\":\"") + json_esc(ssid) + "\",\"signal\":" +
                  (sig.empty() ? "0" : sig) + ",\"security\":\"" + json_esc(sec) + "\"}";
            first = false;
        }
        emit("wifi_list", js + "]");
    });
}

static void probe_disks() {
    async([] {
        std::string out = run_out("lsblk -b -d -n -o NAME,SIZE,MODEL,TYPE 2>/dev/null");
        std::string js = "["; bool first = true;
        for (auto &l : split_lines(out)) {
            std::istringstream is(l);
            std::string name, size, type, model, rest;
            is >> name >> size;
            std::getline(is, rest);
            auto tp = rest.find_last_of(" \t");
            if (tp == std::string::npos) continue;
            type = rest.substr(tp + 1); model = rest.substr(0, tp);
            while (!model.empty() && isspace((unsigned char)model.front())) model.erase(model.begin());
            if (type != "disk") continue;
            long long bytes = 0; try { bytes = std::stoll(size); } catch (...) {}
            js += (first ? "" : ",") + std::string("{\"path\":\"/dev/") + json_esc(name) +
                  "\",\"model\":\"" + json_esc(model) + "\",\"bytes\":" + std::to_string(bytes) + "}";
            first = false;
        }
        emit("disks", js + "]");
    });
}

static void probe_list(const char *cmd, const char *ev) {
    async([cmd = std::string(cmd), ev = std::string(ev)] {
        std::string out = run_out(cmd);
        std::string js = "["; bool first = true;
        for (auto &l : split_lines(out)) {
            if (l.empty()) continue;
            js += (first ? "" : ",") + std::string("\"") + json_esc(l) + "\"";
            first = false;
        }
        emit(ev, js + "]");
    });
}

struct Conf {
    std::string hostname = "squinix", user, display_name, pass;
    bool luks = false; std::string luks_pass;
    std::string keymap = "us", timezone = "UTC", locale = "en_US.UTF-8";
    std::string de_pkgs, extra_pkgs, swap_mode = "zram";
    std::string disk; bool use_ext4 = false; int split_root_pct = 0;
};

static Conf g_conf;
static std::atomic<bool> g_installing{false};

static void log_line(const std::string &s) {
    for (auto &l : split_lines(s)) emit_str("log", l);
}

static bool run_cmd(const std::string &cmd, const std::string &input = "") {
    log_line("$ " + cmd);
    std::string full = cmd + " 2>&1";
    FILE *p = popen(full.c_str(), "w");
    if (!p) { log_line("ERROR: popen failed"); return false; }
    if (!input.empty()) { fputs((input + "\n").c_str(), p); fflush(p); }
    char buf[4096]; std::string out;
    while (fgets(buf, sizeof(buf), p)) out += buf;
    int rc = pclose(p);
    if (!out.empty()) log_line(out);
    bool ok = WIFEXITED(rc) && WEXITSTATUS(rc) == 0;
    if (!ok) log_line("ERROR: command failed (rc=" + std::to_string(WEXITSTATUS(rc)) + ")");
    return ok;
}

static std::string fmt_mb(long long mb) { return std::to_string(mb) + "M"; }

static void install_thread() {
    Conf &c = g_conf;
    const std::string mount = "/mnt/squinix", mapper = "cryptsquinix", vg = "squinix_vg";
    auto progress = [](int p) { emit("progress", std::to_string(p)); };

    progress(0);
    run_cmd("vgchange -an " + vg + " 2>/dev/null || true");
    run_cmd("cryptsetup close " + mapper + " 2>/dev/null || true");
    run_cmd("wipefs -a -f " + c.disk);
    run_cmd("parted -s " + c.disk + " mklabel gpt");
    run_cmd("parted -s " + c.disk + " mkpart ESP fat32 1MiB 513MiB");
    run_cmd("parted -s " + c.disk + " set 1 esp on");
    run_cmd("parted -s " + c.disk + " mkpart BOOT ext4 513MiB 1537MiB");
    run_cmd("parted -s " + c.disk + " mkpart LVM 1537MiB 100%");
    run_cmd("parted -s " + c.disk + " print");
    run_cmd("partprobe " + c.disk);
    run_cmd("udevadm settle");
    sleep(2);

    std::string sep = c.disk.find("nvme") != std::string::npos ? "p" : "";
    std::string p1 = c.disk + sep + "1", p2 = c.disk + sep + "2", p3 = c.disk + sep + "3";

    std::string lvm_dev = p3;
    if (c.luks) {
        run_cmd("cryptsetup luksFormat --type luks2 --batch-mode " + p3, c.luks_pass);
        run_cmd("cryptsetup open " + p3 + " " + mapper, c.luks_pass);
        lvm_dev = "/dev/mapper/" + mapper;
    }

    run_cmd("pvcreate -ff -y " + lvm_dev);
    run_cmd("vgcreate " + vg + " " + lvm_dev);

    std::string vgs = run_out("vgs --noheadings --units b --nosuffix -o vg_size " + vg);
    long long vg_bytes = 0;
    try { vg_bytes = (long long)std::stod(vgs); } catch (...) {}
    if (vg_bytes <= 0) {
        log_line("ERROR: could not determine VG size");
        emit("install_done", "false");
        g_installing = false;
        return;
    }
    int pct = (c.split_root_pct >= 50 && c.split_root_pct <= 95) ? c.split_root_pct : 85;
    long long pool_mb = vg_bytes / 100 * pct / (1024 * 1024);
    log_line("LVM split: root " + std::to_string(pct) + "% / VG free " + std::to_string(100 - pct) + "%");

    run_cmd("lvcreate -L " + fmt_mb(pool_mb) + " -T " + vg + "/thin_pool");
    run_cmd("lvcreate -V " + fmt_mb(pool_mb) + " -T " + vg + "/thin_pool -n root");
    run_cmd("lvchange -ay " + vg + "/root");
    run_cmd("udevadm settle");
    std::string root_dev = "/dev/mapper/" + vg + "-root";

    run_cmd("mkfs.vfat -F32 " + p1);
    run_cmd("mkfs.ext4 -F " + p2);
    std::string root_fs = "xfs";
    if (c.use_ext4) { run_cmd("mkfs.ext4 -F " + root_dev); root_fs = "ext4"; }
    else run_cmd("mkfs.xfs -f " + root_dev);
    run_cmd("udevadm settle");
    progress(25);

    std::string u_root = run_out("blkid -s UUID -o value " + root_dev);
    std::string u_boot = run_out("blkid -s UUID -o value " + p2);
    std::string u_efi = run_out("blkid -s UUID -o value " + p1);
    std::string u_p3  = c.luks ? run_out("blkid -s UUID -o value " + p3) : "";
    auto uuid = [](const std::string &u, const std::string &dev) { return u.empty() ? dev : "UUID=" + u; };
    std::string f_root = uuid(u_root, root_dev), f_boot = uuid(u_boot, p2), f_efi = uuid(u_efi, p1);
    if (u_root.empty()) log_line("WARNING: UUID detection failed, using device paths in fstab");
    progress(30);

    run_cmd("mkdir -p " + mount);
    run_cmd("mount " + root_dev + " " + mount);
    run_cmd("mkdir -p " + mount + "/boot/efi");
    run_cmd("mount " + p2 + " " + mount + "/boot");
    run_cmd("mount " + p1 + " " + mount + "/boot/efi");

    if (!run_cmd("debootstrap --arch=amd64 trixie " + mount + " http://deb.debian.org/debian")) {
        emit("install_done", "false"); g_installing = false; return;
    }
    progress(55);
    for (const char *m : {"/dev", "/dev/pts", "/proc", "/sys", "/run"})
        run_cmd(std::string("mount --bind ") + m + " " + mount + m);
    run_cmd("cp /etc/resolv.conf " + mount + "/etc/resolv.conf");

    std::vector<std::string> keep = {"/etc/motd", "/usr/lib/os-release", "/etc/os-release"};
    for (auto &f : keep)
        if (fs::exists(f)) {
            std::string dst = mount + f;
            run_cmd("mkdir -p " + dst.substr(0, dst.find_last_of('/')));
            run_cmd("cp -a " + f + " " + dst);
        }

    std::string creds = mount + "/tmp/.creds";
    { std::ofstream cf(creds); cf << c.user << ":" << c.pass << "\nroot:" << c.pass << "\n"; }
    chmod(creds.c_str(), 0600);

    std::string luks_sh = c.luks
        ? "echo \"" + mapper + " UUID=" + u_p3 + " none luks\" > /etc/crypttab\n" : "";

    std::string swap_sh;
    if (c.swap_mode == "zram") {
        swap_sh =
            "apt-get install -y --no-install-recommends zram-tools\n"
            "printf 'PERCENT=100\\nALGO=zstd\\nPRIORITY=100\\n' > /etc/default/zramswap\n"
            "systemctl enable zramswap || true\n";
    } else if (c.swap_mode.rfind("file_", 0) == 0) {
        long long mb = c.swap_mode == "file_8g" ? 8192 : c.swap_mode == "file_4g" ? 4096 : 2048;
        swap_sh = "fallocate -l " + std::to_string(mb) + "M /swapfile 2>/dev/null || "
                  "dd if=/dev/zero of=/swapfile bs=1M count=" + std::to_string(mb) + "\n"
                  "chmod 600 /swapfile\nmkswap /swapfile\n"
                  "echo '/swapfile none swap sw 0 0' >> /etc/fstab\n";
    }

    std::string distro = os_pretty_name();
    std::string pkgs = c.de_pkgs + " " + c.extra_pkgs;
    std::string chroot_pkgs = pkgs.empty() ? "" :
        "apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold " + pkgs + "\n";

    std::string script = R"(#!/bin/bash
set -e
export DEBIAN_FRONTEND=noninteractive
echo 'deb http://deb.debian.org/debian trixie main contrib non-free non-free-firmware' > /etc/apt/sources.list
echo 'deb http://security.debian.org/debian-security trixie-security main contrib non-free' >> /etc/apt/sources.list
mkdir -p /etc/apt/preferences.d
cat << 'EOF' > /etc/apt/preferences.d/99-block-desktop-base
Package: desktop-base
Pin: release *
Pin-Priority: -2
EOF
apt-get update
apt-get install -y --no-install-recommends debootstrap python3 linux-image-amd64 sudo network-manager )"
        R"(firmware-linux grub-efi-amd64-signed shim-signed locales keyboard-configuration console-setup ca-certificates plymouth plymouth-themes lvm2 )"
        R"(xfsprogs grub-common gawk inotify-tools git make efibootmgr curl xz-utils zram-tools
sed -i "s/^# *LOCALE UTF-8/LOCALE UTF-8/" /etc/locale.gen || true
locale-gen || true
echo "LANG=LOCALE" > /etc/default/locale
echo 'XKBLAYOUT="KEYMAP"' > /etc/default/keyboard
dpkg-reconfigure -f noninteractive keyboard-configuration
ln -sf /usr/share/zoneinfo/TIMEZONE /etc/localtime
systemctl enable NetworkManager
LUKS_SH
userdel -r live 2>/dev/null || true
useradd -m -s /bin/bash -c "DISPNAME" -G sudo USER
chpasswd < /tmp/.creds
shred -u /tmp/.creds 2>/dev/null || rm -f /tmp/.creds
echo "HOSTNAME" > /etc/hostname
echo "127.0.1.1    HOSTNAME" >> /etc/hosts
CHROOT_PKGS
cat << EOF > /etc/fstab
F_ROOT /               ROOT_FS defaults        0 0
F_BOOT /boot           ext4    defaults        0 2
F_EFI  /boot/efi       vfat    defaults        0 1
EOF
SWAP_SH
mkdir -p /etc/initramfs-tools/conf.d
echo "RESUME=none" > /etc/initramfs-tools/conf.d/resume
mkdir -p /etc/initramfs-tools/hooks
cat << 'HOOK' > /etc/initramfs-tools/hooks/lvm2
#!/bin/sh
PREREQS=""
prereqs() { echo "$PREREQS"; }
case "$1" in prereqs) prereqs; exit 0;; esac
. /usr/share/initramfs-tools/hook-functions
copy_exec /sbin/lvm /sbin
copy_exec /sbin/lvchange /sbin
copy_exec /sbin/vgchange /sbin
manual_add_modules dm-thin-pool dm_thin_pool dm-mod
HOOK
chmod +x /etc/initramfs-tools/hooks/lvm2
mkdir -p /etc/initramfs-tools/scripts/local-top
cat << 'SCRIPT' > /etc/initramfs-tools/scripts/local-top/activate_lvm
#!/bin/sh
PREREQS="lvm2"
prereqs() { echo "$PREREQS"; }
case "$1" in prereqs) prereqs; exit 0;; esac
vgchange -ay VG || true
SCRIPT
chmod +x /etc/initramfs-tools/scripts/local-top/activate_lvm
cat > /etc/default/grub <<'EOF'
GRUB_DEFAULT=0
GRUB_TIMEOUT=0
GRUB_DISTRIBUTOR="DISTRO"
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"
GRUB_CMDLINE_LINUX="rd.lvm.lv=VG/root"
EOF
update-initramfs -c -k all || update-initramfs -u
grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=squinix --recheck || true
grub-install --target=x86_64-efi --efi-directory=/boot/efi --removable --recheck || true
efibootmgr -c -d DISK -p 1 -L "DISTRO" -l "\\EFI\\squinix\\grubx64.efi" || true
update-grub
rm -f /s.sh
exit 0)";

    auto rep = [&script](const std::string &from, const std::string &to) {
        size_t p = 0;
        while ((p = script.find(from, p)) != std::string::npos) { script.replace(p, from.size(), to); p += to.size(); }
    };
    rep("LOCALE", c.locale); rep("KEYMAP", c.keymap); rep("TIMEZONE", c.timezone);
    rep("LUKS_SH", luks_sh); rep("USER", c.user); rep("DISPNAME", c.display_name);
    rep("HOSTNAME", c.hostname); rep("CHROOT_PKGS", chroot_pkgs);
    rep("F_ROOT", f_root); rep("ROOT_FS", root_fs); rep("F_BOOT", f_boot); rep("F_EFI", f_efi);
    rep("SWAP_SH", swap_sh); rep("VG", vg); rep("DISTRO", distro); rep("DISK", c.disk);

    std::string spath = mount + "/s.sh";
    { std::ofstream sf(spath); sf << script; }
    chmod(spath.c_str(), 0755);

    progress(60);
    if (!run_cmd("chroot " + mount + " /s.sh")) {
        log_line("ERROR: chroot install script failed");
        emit("install_done", "false"); g_installing = false; return;
    }
    progress(90);

    for (const char *m : {"/run", "/sys", "/proc", "/dev/pts", "/dev"})
        run_cmd(std::string("umount -l ") + mount + m);
    run_cmd("umount -R " + mount + " 2>/dev/null || umount -l " + mount);
    run_cmd("vgchange -an " + vg + " || true");
    if (c.luks) run_cmd("cryptsetup close " + mapper + " || true");

    progress(100);
    emit("install_done", "true");
    g_installing = false;
}

static void handle_message(WebKitUserContentManager *, JSCValue *value, gpointer) {
    gchar *raw = jsc_value_to_string(value);
    std::string msg(raw ? raw : "");
    g_free(raw);

    std::string action = jstr(msg, "action");
    if (action == "quit") {
        _exit(0);
    } else if (action == "reboot") {
        run_out("reboot");
        _exit(0);
    } else if (action == "check_net") {
        probe_net();
    } else if (action == "net_ifaces") {
        probe_ifaces();
    } else if (action == "scan_wifi") {
        probe_wifi();
    } else if (action == "connect_wifi") {
        std::string ssid = jstr(msg, "ssid"), pass = jstr(msg, "pass");
        async([ssid, pass] {
            std::string cmd = "nmcli device wifi connect \"" + ssid + "\"";
            if (!pass.empty()) cmd += " password \"" + pass + "\"";
            bool ok = run_out(cmd + " >/dev/null 2>&1 && echo ok") == "ok";
            emit("net_ok", ok ? "true" : "false");
        });
    } else if (action == "connect_wired") {
        std::string iface = jstr(msg, "iface");
        async([iface] {
            bool ok = run_out("nmcli device connect \"" + iface + "\" >/dev/null 2>&1 && echo ok") == "ok";
            emit("net_ok", ok ? "true" : "false");
        });
    } else if (action == "get_disks") {
        probe_disks();
    } else if (action == "get_locales") {
        probe_list("grep 'UTF-8' /usr/share/i18n/SUPPORTED 2>/dev/null | awk '{print $1}' | sort", "locales");
    } else if (action == "get_keymaps") {
        probe_list("localectl list-x11-keymap-layouts 2>/dev/null | sort", "keymaps");
    } else if (action == "get_timezones") {
        probe_list("timedatectl list-timezones 2>/dev/null", "timezones");
    } else if (action == "set_keymap") {
        std::string km = jstr(msg, "keymap");
        async([km] { run_out("setxkbmap \"" + km + "\" 2>/dev/null || true"); });
    } else if (action == "start_install") {
        Conf c;
        c.hostname = jstr(msg, "hostname", "squinix");
        c.user = jstr(msg, "user");
        c.display_name = jstr(msg, "display_name", c.user);
        c.pass = jstr(msg, "pass");
        c.luks = jbool(msg, "luks");
        c.luks_pass = jstr(msg, "luks_pass");
        c.keymap = jstr(msg, "keymap", "us");
        c.timezone = jstr(msg, "timezone", "UTC");
        c.locale = jstr(msg, "locale", "en_US.UTF-8");
        c.de_pkgs = jstr(msg, "de_pkgs");
        c.extra_pkgs = jstr(msg, "extra_pkgs");
        c.swap_mode = jstr(msg, "swap_mode", "zram");
        c.disk = jstr(msg, "disk");
        c.use_ext4 = jbool(msg, "use_ext4");
        try { c.split_root_pct = std::stoi(jstr(msg, "split_root_pct", "0")); } catch (...) {}
        if (c.disk.empty() || c.user.empty() || c.pass.empty() || g_installing.exchange(true)) return;
        g_conf = c;
        std::thread(install_thread).detach();
    }
}

static std::string languages_json() {
    std::vector<std::pair<std::string, std::string>> defs = {
        {"English.json", "en_US.UTF-8"},          {"Portuguese-Brazil.json", "pt_BR.UTF-8"},
        {"Spanish-Spain.json", "es_ES.UTF-8"},    {"French-France.json", "fr_FR.UTF-8"},
        {"German-Germany.json", "de_DE.UTF-8"},    {"Galician-Spain.json", "gl_ES.UTF-8"},
    };
    std::string js = "[";
    bool first = true;
    std::error_code ec;
    for (auto &d : defs) {
        fs::path p = fs::path(PREFIX) / "src/languages" / d.first;
        if (!fs::exists(p, ec)) continue;
        std::ifstream f(p);
        std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        std::string name = jstr(content, "name", d.first);
        js += (first ? "" : ",") + std::string("{\"code\":\"") + json_esc(d.first) +
              "\",\"name\":\"" + json_esc(name) + "\",\"locale\":\"" + d.second + "\"}";
        first = false;
    }
    return js + "]";
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    if (const char *p = getenv("SQUINIX_PREFIX")) PREFIX = p;

    const char *platform = getenv("WPE_PLATFORM");
    if (!platform) { setenv("WPE_PLATFORM", "drm", 1); platform = "drm"; }
    if (!strcmp(platform, "wayland"))
        g_warning("WPE_PLATFORM=wayland needs a running compositor; "
                  "the default drm platform drives the display directly on KMS/VT.");

    GMainLoop *loop = g_main_loop_new(nullptr, FALSE);

    WebKitUserContentManager *ucm = webkit_user_content_manager_new();
    if (!webkit_user_content_manager_register_script_message_handler(ucm, "squinix", nullptr))
        g_error("failed to register script message handler 'squinix'");
    g_signal_connect(ucm, "script-message-received::squinix", G_CALLBACK(handle_message), nullptr);

    // FIX: Create and assign the WPE view backend, which is strictly required in WPE WebKit
    WebKitWebViewBackend *backend = webkit_web_view_backend_new(wpe_view_backend_create(), nullptr, nullptr);
    
    g_view = WEBKIT_WEB_VIEW(g_object_new(WEBKIT_TYPE_WEB_VIEW,
        "user-content-manager", ucm,
        "web-view-backend", backend,
        nullptr));
    g_object_unref(backend);

    WebKitSettings *st = webkit_web_view_get_settings(g_view);
    webkit_settings_set_enable_write_console_messages_to_stdout(st, TRUE);
    webkit_settings_set_enable_developer_extras(st, TRUE);
    webkit_settings_set_javascript_can_access_clipboard(st, TRUE);

    std::string osname = os_pretty_name();
    std::string lang = guess_lang("English.json");
    std::string init =
        "window.squinix = window.squinix || {};\n"
        "window.squinix.preloaded = {osName:\"" + json_esc(osname) + "\",lang:\"" + json_esc(lang) +
        "\",languages:" + languages_json() + "};\n"
        "window.squinix.send = o => window.webkit.messageHandlers.squinix.postMessage(JSON.stringify(o));\n"
        "Object.freeze(window.squinix);\n";
    WebKitUserScript *us = webkit_user_script_new(
        init.c_str(), WEBKIT_USER_CONTENT_INJECT_TOP_FRAME, WEBKIT_USER_SCRIPT_INJECT_AT_DOCUMENT_START, nullptr, nullptr);
    webkit_user_content_manager_add_script(ucm, us);

    g_timeout_add(50, drain_pending, nullptr);

    std::string uri = "file://" + PREFIX + "/src/main.html";
    webkit_web_view_load_uri(g_view, uri.c_str());

    g_main_loop_run(loop);
    return 0;
}
