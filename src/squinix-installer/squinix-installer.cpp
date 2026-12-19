#define SQX_CAT_(a, b) a##b
#define SQX_CAT(a, b) SQX_CAT_(a, b)
#define SQX_BACKEND_IS_fdo 1
#define SQX_BACKEND_IS_integrated 2
#if defined(backend)
#  if SQX_CAT(SQX_BACKEND_IS_, backend) == 1
#    define SQX_USE_FDO 1
#  elif SQX_CAT(SQX_BACKEND_IS_, backend) == 2
#    define SQX_USE_INTEGRATED 1
#  else
#    error "-Dbackend must be 'fdo' or 'integrated'"
#  endif
#  undef backend
#elif defined(squinix_disable_platform)
#  define SQX_USE_FDO 1
#endif
#if defined(SQX_USE_FDO) || defined(SQX_USE_INTEGRATED)
#  define SQUINIX_WPE_PLATFORM 0
#else
#  define SQUINIX_WPE_PLATFORM 1
#endif
#ifndef SQX_USE_FDO
#  define SQX_USE_FDO 0
#endif
#ifndef SQX_USE_INTEGRATED
#  define SQX_USE_INTEGRATED 0
#endif

#include <glib.h>
#include <gio/gio.h>
#include <wpe/webkit.h>
#include <wpe/wpe.h>

#if SQUINIX_WPE_PLATFORM
#include <wpe/wpe-platform.h>
#endif

#if SQX_USE_FDO
#include <wpe/fdo.h>
#include <wpe/fdo-egl.h>
#include <wayland-client.h>
#include <wayland-egl.h>
#include <wayland-server-core.h>  // wl_shm_buffer_* (SHM frames exported by fdo)
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES2/gl2.h>
#include <GLES2/gl2ext.h>
#include <xkbcommon/xkbcommon.h>
#include <linux/input-event-codes.h>
#include <sys/mman.h>
#endif
#include <nlohmann/json.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

extern char** environ;

using json  = nlohmann::json;
using ojson = nlohmann::ordered_json;
namespace fs = std::filesystem;

// Assets are looked up in the install prefix, next to the executable and a few
// system-wide locations. The legacy "squinx" path is kept for older images.
static const std::string kSrcDir = "/etc/squinix-installer/src";
static std::string exe_dir() {
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    std::string p(buf);
    size_t s = p.rfind('/');
    return s == std::string::npos ? std::string() : p.substr(0, s);
}
static std::string find_asset(const std::string& name) {
    std::vector<std::string> dirs = {kSrcDir, "/usr/share/squinix-installer",
                                     "/usr/local/share/squinix-installer", "/etc/squinx-installer/src"};
    std::string ed = exe_dir();
    if (!ed.empty()) dirs.push_back(ed);
    for (const auto& d : dirs) {
        if (d.empty()) continue;
        std::string p = d + "/" + name;
        if (access(p.c_str(), R_OK) == 0) return p;
    }
    return {};
}
static const std::string kHtmlPath = find_asset("main.html");
static const std::string kLangPath = find_asset("languages.json");
static const std::string kIconPath  = find_asset("icon.svg");
static const char* kAppUri = "squinix://app/main.html";

static const std::string kMount    = "/mnt/arvor";
static const std::string kMapper   = "cryptarvor";
static const std::string kVg       = "arvor_vg";
static const std::string kThinPool = "arvor_thin_pool";
static const std::string kBootId   = "arvor-linux";
static const int kMinDiskGiB       = 36;

static const std::vector<std::string> kCopyFiles = {
    "/etc/weld/sources.list", "/usr/bin/nflxs", "/usr/bin/nsmd_start", "/etc/motd",
    "/etc/weld/trusted_keys/nextferret-keyring.pub"};

struct Options { bool simulate = false, windowed = false, debug = false, software = false; };
static Options opt;

struct State {
    GMainLoop* loop = nullptr;
    WebKitWebView* view = nullptr;
    std::string os_name = "Squinix";
    ojson languages = ojson::object();
    std::string default_lang = "en";
    std::atomic<bool> installing{false};
    std::mutex qmu;
    std::vector<std::string> queue;
    bool q_scheduled = false;
    bool page_ready = false;
};
static State G;

static bool starts_with(const std::string& s, const std::string& p) { return s.rfind(p, 0) == 0; }
static std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && isspace((unsigned char)s[a])) a++;
    while (b > a && isspace((unsigned char)s[b - 1])) b--;
    return s.substr(a, b - a);
}
static std::string lower(std::string s) {
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}
static std::string replace_all(std::string s, const std::string& from, const std::string& to) {
    if (from.empty()) return s;
    size_t p = 0;
    while ((p = s.find(from, p)) != std::string::npos) { s.replace(p, from.size(), to); p += to.size(); }
    return s;
}
static std::string shq(const std::string& s) {
    return "'" + replace_all(s, "'", "'\\''") + "'";
}
static bool matches(const std::string& s, const char* re) { return std::regex_match(s, std::regex(re)); }

static std::optional<std::string> read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return std::nullopt;
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}
static bool write_file(const std::string& path, const std::string& data, mode_t mode) {
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < data.size()) {
        ssize_t n = write(fd, data.data() + off, data.size() - off);
        if (n < 0) { if (errno == EINTR) continue; close(fd); return false; }
        off += (size_t)n;
    }
    fchmod(fd, mode);
    close(fd);
    return true;
}
static std::string jstr(const json& o, const char* k, const std::string& def = "") {
    if (o.is_object()) { auto it = o.find(k); if (it != o.end() && it->is_string()) return it->get<std::string>(); }
    return def;
}
static bool jbool(const json& o, const char* k) {
    if (o.is_object()) { auto it = o.find(k); if (it != o.end() && it->is_boolean()) return it->get<bool>(); }
    return false;
}
static long long jnum(const json& o, const char* k, long long def = 0) {
    if (!o.is_object()) return def;
    auto it = o.find(k);
    if (it == o.end()) return def;
    if (it->is_number()) return it->get<long long>();
    if (it->is_string()) return strtoll(it->get<std::string>().c_str(), nullptr, 10);
    return def;
}
static std::string js_str(const std::string& s) {
    return json(s).dump(-1, ' ', true, json::error_handler_t::replace);
}
static std::string js_val(const json& v) { return v.dump(-1, ' ', true, json::error_handler_t::replace); }
static void async(std::function<void()> fn) { std::thread(std::move(fn)).detach(); }

static gboolean flush_queue(gpointer) {
    std::vector<std::string> items;
    {
        std::lock_guard<std::mutex> lk(G.qmu);
        items.swap(G.queue);
        G.q_scheduled = false;
    }
    if (items.empty() || !G.view) return G_SOURCE_REMOVE;
    std::string js = "(function(){var s=window.squinix;if(!s||!s.handle)return;";
    for (auto& i : items) js += i;
    js += "})();";
    webkit_web_view_evaluate_javascript(G.view, js.c_str(), (gssize)js.size(), nullptr, nullptr, nullptr, nullptr, nullptr);
    return G_SOURCE_REMOVE;
}
static void schedule_flush_locked() {
    if (!G.q_scheduled && G.page_ready && !G.queue.empty()) {
        G.q_scheduled = true;
        g_timeout_add(40, flush_queue, nullptr);
    }
}
static void queue_js(std::string stmt) {
    std::lock_guard<std::mutex> lk(G.qmu);
    G.queue.push_back(std::move(stmt));
    schedule_flush_locked();
}
static void emit_event(const std::string& ev, const json& data) {
    queue_js("try{s.handle(" + js_str(ev) + "," + js_val(data) + ");}catch(e){}");
}

static std::string read_os_name() {
    for (const char* p : {"/etc/os-release", "/usr/lib/os-release"}) {
        auto txt = read_file(p);
        if (!txt) continue;
        std::istringstream in(*txt);
        std::string line;
        while (std::getline(in, line)) {
            if (!starts_with(line, "PRETTY_NAME=")) continue;
            std::string v = trim(line.substr(12));
            if (v.size() >= 2 && (v.front() == '"' || v.front() == '\'') && v.back() == v.front())
                v = v.substr(1, v.size() - 2);
            v = replace_all(replace_all(v, "\\\"", "\""), "\\\\", "\\");
            if (!v.empty()) return v;
        }
    }
    return "Squinix";
}

struct LangMeta { const char* code; const char* name; const char* locale; };
static const LangMeta kLangMeta[] = {
    {"en", "English", "en_US.UTF-8"},        {"pt", "Português (Brasil)", "pt_BR.UTF-8"},
    {"es", "Español", "es_ES.UTF-8"},        {"fr", "Français", "fr_FR.UTF-8"},
    {"de", "Deutsch", "de_DE.UTF-8"},        {"gl", "Galego", "gl_ES.UTF-8"},
    {"it", "Italiano", "it_IT.UTF-8"},       {"ru", "Русский", "ru_RU.UTF-8"},
    {"ja", "日本語", "ja_JP.UTF-8"},          {"zh", "中文", "zh_CN.UTF-8"}};

static const std::pair<const char*, const char*> kFallbackEn[] = {
    {"welcome_msg", "Welcome to {os}"}, {"ui_step_of", "Step {n} of {total}"}, {"cancel", "Cancel"},
    {"ok", "OK"}, {"retry", "Try again"}, {"reboot_now", "Reboot now"},
    {"subtitle", "Follow the steps to install {os} on this computer."},
    {"select_language", "Choose your language"}, {"checking", "Checking connection..."},
    {"show_password", "Show"}, {"root_fs", "Root filesystem"},
    {"username_hint", "Lowercase letters, numbers, - and _ only. Generated from the display name."},
    {"hostname_hint", "How this computer appears on the network."},
    {"install_desc", "Review your choices, then start the installation."},
    {"installing", "Installing {os}... keep the computer plugged in."},
    {"finish_hint", "You can now remove the installation media."}, {"installer", "Installer"},
    {"apps", "Applications"}, {"ui_sec_result", "Resulting layout"}, {"ui_part_bootfiles", "Boot files"},
    {"ui_part_root", "System (root)"}, {"ui_part_snap", "Snapshots (VG free)"},
    {"ui_part_snap_d", "Free space reserved for LVM snapshots"}, {"ui_disk_none", "No disks were found."},
    {"ui_disk_erase", "ALL data on {disk} will be permanently erased."},
    {"ui_disk_small", "This disk is too small. At least {min} GiB is required."},
    {"ui_failed", "Installation failed"}, {"ui_failed_hint", "Check the log below, then try again."},
    {"ui_quit_title", "Quit the installer?"}, {"ui_sum_on", "Enabled"}, {"ui_sum_off", "Disabled"},
    {"phase_disk", "Partitioning disk"}, {"phase_format", "Formatting volumes"},
    {"phase_base", "Installing base system"}, {"phase_config", "Configuring system"},
    {"phase_finish", "Finishing up"}};

static void load_languages() {
    auto txt = read_file(kLangPath);
    if (txt) {
        ojson j = ojson::parse(*txt, nullptr, false, true);
        if (j.is_object() && !j.empty()) { G.languages = std::move(j); return; }
    }
    // Built-in English is always available, so the missing file is not an error:
    // mention it only in debug mode so normal runs don't look like they failed.
    if (opt.debug)
        fprintf(stderr, "squinix: using built-in English (no usable languages.json in %s, /usr/share/squinix-installer)\n",
                kSrcDir.c_str());
    G.languages = ojson::object();
    G.languages["en"] = ojson::object();
}
static json lang_list() {
    json arr = json::array();
    for (auto& el : G.languages.items()) {
        std::string code = el.key(), name = code, loc;
        for (auto& m : kLangMeta) if (code == m.code) { name = m.name; loc = m.locale; }
        if (el.value().is_object()) {
            if (el.value().contains("_name") && el.value()["_name"].is_string()) name = el.value()["_name"].get<std::string>();
            if (el.value().contains("_locale") && el.value()["_locale"].is_string()) loc = el.value()["_locale"].get<std::string>();
        }
        if (loc.empty()) loc = code + "_" + (code.size() == 2 ? std::string{(char)toupper(code[0]), (char)toupper(code[1])} : "XX") + ".UTF-8";
        arr.push_back({{"code", code}, {"name", name}, {"locale", loc}});
    }
    return arr;
}

static std::string lang_json(const std::string& code) {
    json out = json::object();
    for (auto& kv : kFallbackEn) out[kv.first] = kv.second;
    auto merge = [&](const std::string& c) {
        auto it = G.languages.find(c);
        if (it == G.languages.end() || !it->is_object()) return;
        for (auto& el : it->items()) {
            const std::string& k = el.key();
            if (k.empty() || k[0] == '_' || starts_with(k, "slide")) continue;
            if (el.value().is_string()) out[k] = el.value().get<std::string>();
        }
    };
    merge("en");
    if (code != "en") merge(code);
    for (auto& el : out.items())
        if (el.value().is_string()) el.value() = replace_all(el.value().get<std::string>(), "{os}", G.os_name);
    return js_val(out);
}
static std::string env_locale() {
    const char* e = getenv("LC_ALL");
    if (!e || !*e) e = getenv("LANG");
    std::string s = e ? e : "";
    if (s.empty()) {
        if (auto t = read_file("/etc/default/locale")) {
            std::istringstream in(*t);
            std::string l;
            while (std::getline(in, l))
                if (starts_with(l, "LANG=")) { s = l.substr(5); s.erase(std::remove(s.begin(), s.end(), '"'), s.end()); break; }
        }
    }
    return s;
}
static void detect_default_lang() {
    std::string l = lower(env_locale());
    for (auto& el : G.languages.items()) {
        const std::string& c = el.key();
        if (starts_with(l, c) && (l.size() == c.size() || !isalpha((unsigned char)l[c.size()]))) { G.default_lang = c; return; }
    }
    G.default_lang = G.languages.contains("en") ? "en" : G.languages.begin().key();
}

using ChunkCb = std::function<void(const char*, size_t)>;

static std::vector<std::string> child_env() {
    std::vector<std::string> e;
    for (char** p = environ; p && *p; ++p) {
        std::string s = *p;
        for (const char* k : {"LC_ALL=", "LANG=", "LANGUAGE=", "DEBIAN_FRONTEND=", "PATH="})
            if (starts_with(s, k)) { s.clear(); break; }
        if (!s.empty()) e.push_back(s);
    }
    e.push_back("LC_ALL=C.UTF-8");
    e.push_back("LANG=C.UTF-8");
    e.push_back("DEBIAN_FRONTEND=noninteractive");
    e.push_back("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    return e;
}

static int spawn_wait(const std::vector<std::string>& args, const std::string* input, bool merge_err, const ChunkCb& on_chunk) {
    if (args.empty()) return 127;
    int out_p[2], in_p[2];
    if (pipe2(out_p, O_CLOEXEC) != 0) return 127;
    if (pipe2(in_p, O_CLOEXEC) != 0) { close(out_p[0]); close(out_p[1]); return 127; }
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, in_p[0], 0);
    posix_spawn_file_actions_adddup2(&fa, out_p[1], 1);
    if (merge_err) posix_spawn_file_actions_adddup2(&fa, out_p[1], 2);
    else posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);

    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    std::vector<std::string> env = child_env();
    std::vector<char*> envp;
    for (auto& e : env) envp.push_back(const_cast<char*>(e.c_str()));
    envp.push_back(nullptr);

    pid_t pid = 0;
    int rc = posix_spawnp(&pid, argv[0], &fa, nullptr, argv.data(), envp.data());
    posix_spawn_file_actions_destroy(&fa);
    close(in_p[0]);
    close(out_p[1]);
    if (rc != 0) {
        close(in_p[1]);
        close(out_p[0]);
        std::string m = args[0] + ": " + strerror(rc) + "\n";
        if (on_chunk) on_chunk(m.data(), m.size());
        return 127;
    }
    if (input) {
        size_t off = 0;
        while (off < input->size()) {
            ssize_t n = write(in_p[1], input->data() + off, input->size() - off);
            if (n < 0) { if (errno == EINTR) continue; break; }
            off += (size_t)n;
        }
    }
    close(in_p[1]);
    char buf[8192];
    for (;;) {
        ssize_t n = read(out_p[0], buf, sizeof buf);
        if (n > 0) { if (on_chunk) on_chunk(buf, (size_t)n); }
        else if (n < 0 && errno == EINTR) continue;
        else break;
    }
    close(out_p[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static std::string capture(const std::vector<std::string>& args, int* rc = nullptr) {
    std::string out;
    int r = spawn_wait(args, nullptr, false, [&](const char* d, size_t n) { out.append(d, n); });
    if (rc) *rc = r;
    return out;
}

struct LineSplitter {
    std::string cur;
    std::function<void(const std::string&)> cb;
    void feed(const char* d, size_t n) {
        for (size_t i = 0; i < n; i++) {
            char c = d[i];
            if (c == '\n' || c == '\r') flush();
            else { cur.push_back(c); if (cur.size() > 2000) flush(); }
        }
    }
    void flush() { if (!cur.empty()) { cb(cur); cur.clear(); } }
};

static bool which(const std::string& tool) {
    std::string path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    std::stringstream ss(path);
    std::string d;
    while (std::getline(ss, d, ':')) if (access((d + "/" + tool).c_str(), X_OK) == 0) return true;
    return false;
}

static bool tcp_probe(const char* ip, uint16_t port, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    inet_pton(AF_INET, ip, &a.sin_addr);
    bool ok = false;
    int r = connect(fd, (sockaddr*)&a, sizeof a);
    if (r == 0) ok = true;
    else if (errno == EINPROGRESS) {
        pollfd p{fd, POLLOUT, 0};
        if (poll(&p, 1, timeout_ms) > 0) {
            int err = 0;
            socklen_t l = sizeof err;
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l);
            ok = (err == 0);
        }
    }
    close(fd);
    return ok;
}
static bool check_connection() {
    if (opt.simulate) return true;
    return tcp_probe("8.8.8.8", 53, 3000) || tcp_probe("1.1.1.1", 53, 3000);
}
static std::vector<std::string> nmcli_split(const std::string& line) {
    std::vector<std::string> f;
    std::string cur;
    bool esc = false;
    for (char ch : line) {
        if (esc) { cur += ch; esc = false; }
        else if (ch == '\\') esc = true;
        else if (ch == ':') { f.push_back(cur); cur.clear(); }
        else cur += ch;
    }
    f.push_back(cur);
    return f;
}
static std::vector<std::string> lines_of(const std::string& s) {
    std::vector<std::string> v;
    std::istringstream in(s);
    std::string l;
    while (std::getline(in, l)) if (!trim(l).empty()) v.push_back(l);
    return v;
}
static json list_net_devices() {
    json out = json::array();
    if (opt.simulate) {
        out.push_back({{"device", "eth0"}, {"type", "ethernet"}, {"state", "disconnected"}});
        out.push_back({{"device", "wlan0"}, {"type", "wifi"}, {"state", "disconnected"}});
        return out;
    }
    for (auto& l : lines_of(capture({"nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device"}))) {
        auto p = nmcli_split(l);
        if (p.size() >= 3 && !p[0].empty()) out.push_back({{"device", p[0]}, {"type", p[1]}, {"state", p[2]}});
    }
    return out;
}
static json list_wifi() {
    json out = json::array();
    if (opt.simulate) {
        std::this_thread::sleep_for(std::chrono::milliseconds(700));
        out.push_back({{"ssid", "Squinix-5G"}, {"signal", 92}, {"security", "WPA2"}});
        out.push_back({{"ssid", "CasaNet-2.4G"}, {"signal", 71}, {"security", "WPA2"}});
        out.push_back({{"ssid", "Cafe-Free"}, {"signal", 38}, {"security", ""}});
        return out;
    }
    capture({"nmcli", "radio", "wifi", "on"});
    std::map<std::string, json> best;
    for (auto& l : lines_of(capture({"nmcli", "-t", "-f", "SSID,SIGNAL,SECURITY", "device", "wifi", "list", "--rescan", "yes"}))) {
        auto p = nmcli_split(l);
        if (p.size() < 3 || p[0].empty()) continue;
        int sig = atoi(p[1].c_str());
        auto it = best.find(p[0]);
        if (it == best.end() || it->second["signal"].get<int>() < sig)
            best[p[0]] = {{"ssid", p[0]}, {"signal", sig}, {"security", p[2]}};
    }
    for (auto& kv : best) out.push_back(kv.second);
    std::sort(out.begin(), out.end(), [](const json& a, const json& b) { return a["signal"].get<int>() > b["signal"].get<int>(); });
    return out;
}
static bool wifi_connect(const std::string& ssid, const std::string& pass) {
    if (opt.simulate) { std::this_thread::sleep_for(std::chrono::milliseconds(800)); return true; }
    std::vector<std::string> a = {"nmcli", "device", "wifi", "connect", ssid};
    if (!pass.empty()) { a.push_back("password"); a.push_back(pass); }
    return spawn_wait(a, nullptr, true, nullptr) == 0;
}
static bool wired_connect(const std::string& iface) {
    if (opt.simulate) { std::this_thread::sleep_for(std::chrono::milliseconds(800)); return true; }
    if (!matches(iface, "[A-Za-z0-9_.:][A-Za-z0-9_.:-]*")) return false;
    return spawn_wait({"nmcli", "device", "connect", iface}, nullptr, true, nullptr) == 0;
}

static std::string live_parent_disk() {
    for (const char* mp : {"/run/live/medium", "/lib/live/mount/medium", "/cdrom"}) {
        std::string src = trim(capture({"findmnt", "-n", "-o", "SOURCE", mp}));
        if (src.empty() || src[0] != '/') continue;
        auto pk = lines_of(capture({"lsblk", "-n", "-d", "-o", "PKNAME", src}));
        if (!pk.empty()) return trim(pk[0]);
        return fs::path(src).filename().string();
    }
    return "";
}
static json list_disks() {
    json out = json::array();
    if (opt.simulate) {
        out.push_back({{"path", "/dev/sda"}, {"model", "NVMe Samsung SSD 980 PRO"}, {"bytes", 500107862016LL}});
        out.push_back({{"path", "/dev/sdb"}, {"model", "SATA Crucial MX500 SSD"}, {"bytes", 1000204886016LL}});
        out.push_back({{"path", "/dev/sdc"}, {"model", "Seagate Barracuda HDD"}, {"bytes", 2000398934016LL}});
        return out;
    }
    json j = json::parse(capture({"lsblk", "-d", "-b", "-n", "-J", "-o", "NAME,SIZE,MODEL,TYPE,RO"}), nullptr, false);
    if (!j.is_object() || !j.contains("blockdevices") || !j["blockdevices"].is_array()) return out;
    std::string live = live_parent_disk();
    for (auto& d : j["blockdevices"]) {
        std::string name = jstr(d, "name");
        if (jstr(d, "type") != "disk" || name.empty() || name == live) continue;
        bool skip = false;
        for (const char* pre : {"zram", "loop", "ram", "nbd", "sr", "fd"}) if (starts_with(name, pre)) skip = true;
        if (skip || jnum(d, "ro") != 0) continue;
        if (jbool(d, "ro")) continue;
        out.push_back({{"path", "/dev/" + name}, {"model", trim(jstr(d, "model"))}, {"bytes", jnum(d, "size")}});
    }
    return out;
}

static json list_locales() {
    std::vector<std::string> v;
    if (auto t = read_file("/usr/share/i18n/SUPPORTED")) {
        for (auto& l : lines_of(*t)) {
            std::istringstream ls(l);
            std::string a, b;
            ls >> a >> b;
            if (b == "UTF-8" && a.size() > 6 && a.compare(a.size() - 6, 6, ".UTF-8") == 0) v.push_back(a);
        }
    }
    if (v.empty()) v = {"en_US.UTF-8", "pt_BR.UTF-8", "es_ES.UTF-8", "fr_FR.UTF-8", "de_DE.UTF-8", "gl_ES.UTF-8"};
    std::sort(v.begin(), v.end());
    return v;
}
static json list_keymaps() {
    std::vector<std::string> v;
    for (auto& l : lines_of(capture({"localectl", "list-x11-keymap-layouts"}))) v.push_back(trim(l));
    if (v.empty()) {
        if (auto t = read_file("/usr/share/X11/xkb/rules/base.lst")) {
            bool in = false;
            for (auto& l : lines_of(*t)) {
                if (starts_with(l, "! ")) { in = (trim(l) == "! layout"); continue; }
                if (in) { std::istringstream ls(l); std::string k; ls >> k; if (!k.empty()) v.push_back(k); }
            }
        }
    }
    if (v.empty()) v = {"us", "br", "pt", "es", "fr", "de", "it", "gb"};
    std::sort(v.begin(), v.end());
    return v;
}
static json list_timezones() {
    std::vector<std::string> v;
    for (auto& l : lines_of(capture({"timedatectl", "list-timezones"}))) v.push_back(trim(l));
    if (v.empty()) v = {"UTC", "America/New_York", "America/Sao_Paulo", "Europe/London", "Europe/Paris", "Europe/Berlin", "Europe/Madrid", "Asia/Tokyo"};
    return v;
}

static void apply_system_defaults() {
    std::string loc, key, tz;
    std::string e = env_locale();
    std::smatch m;
    if (std::regex_search(e, m, std::regex("^([a-z]{2,3}_[A-Z]{2})"))) loc = m[1].str() + ".UTF-8";
    std::string st = capture({"localectl", "status"});
    for (auto& l : lines_of(st)) {
        auto p = l.find("X11 Layout:");
        if (p != std::string::npos) { key = trim(l.substr(p + 11)); key = key.substr(0, key.find(',')); break; }
    }
    if (key.empty()) {
        for (auto& l : lines_of(capture({"setxkbmap", "-query"})))
            if (starts_with(l, "layout:")) { key = trim(l.substr(7)); key = key.substr(0, key.find(',')); break; }
    }
    tz = trim(capture({"timedatectl", "show", "-p", "Timezone", "--value"}));
    if (tz.empty()) {
        std::error_code ec;
        auto t = fs::read_symlink("/etc/localtime", ec).string();
        auto p = t.find("zoneinfo/");
        if (p != std::string::npos) tz = t.substr(p + 9);
    }
    std::string js = "try{";
    if (!loc.empty()) js += "conf.locale=" + js_str(loc) + ";";
    if (matches(key, "[A-Za-z0-9_-]+")) js += "conf.keymap=" + js_str(key) + ";";
    if (matches(tz, "[A-Za-z0-9_+/-]+")) js += "conf.timezone=" + js_str(tz) + ";";
    js += "}catch(e){}";
    queue_js(js);
}

struct Conf {
    std::string hostname, user, display, pass, luks_pass, keymap, timezone, locale;
    std::string pkgs, swap_mode, disk;
    bool luks = false, use_ext4 = false;
    int root_pct = 0;
};

static bool clean_pkgs(const std::string& in, std::string& out) {
    std::istringstream ss(in);
    std::string t;
    out.clear();
    static const std::regex re("[a-z0-9][a-z0-9+._-]*");
    while (ss >> t) {
        if (!std::regex_match(t, re)) return false;
        out += (out.empty() ? "" : " ") + t;
    }
    return true;
}
static std::string clean_label(std::string s) {
    std::string o;
    for (unsigned char c : s) if (c >= 32 && c != '"' && c != '$' && c != '`' && c != '\\' && c != ':' && c != ',') o += (char)c;
    return trim(o);
}
static std::string parse_conf(const json& j, Conf& c) {
    c.hostname = jstr(j, "hostname"); c.user = jstr(j, "user"); c.pass = jstr(j, "pass");
    c.display = clean_label(jstr(j, "display_name")); if (c.display.empty()) c.display = c.user;
    c.luks = jbool(j, "luks"); c.luks_pass = jstr(j, "luks_pass"); c.use_ext4 = jbool(j, "use_ext4");
    c.keymap = jstr(j, "keymap", "us"); c.timezone = jstr(j, "timezone", "UTC"); c.locale = jstr(j, "locale", "en_US.UTF-8");
    c.swap_mode = jstr(j, "swap_mode", "zram"); c.disk = jstr(j, "disk"); c.root_pct = (int)jnum(j, "split_root_pct");
    if (!matches(c.user, "[a-z_][a-z0-9_-]{0,31}")) return "invalid username";
    if (!matches(c.hostname, "[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?")) return "invalid hostname";
    if (c.pass.empty() || c.pass.find('\n') != std::string::npos) return "invalid password";
    if (c.luks && (c.luks_pass.empty() || c.luks_pass.find('\n') != std::string::npos)) return "invalid encryption password";
    if (!matches(c.keymap, "[A-Za-z0-9_,-]+")) return "invalid keymap";
    if (!matches(c.locale, "[A-Za-z0-9_.@-]+")) return "invalid locale";
    if (!matches(c.timezone, "[A-Za-z0-9_+/-]+") || c.timezone.find("..") != std::string::npos) return "invalid timezone";
    static const char* swaps[] = {"zram", "file_auto", "file_2g", "file_4g", "file_8g", "none"};
    if (std::none_of(std::begin(swaps), std::end(swaps), [&](const char* s) { return c.swap_mode == s; })) return "invalid swap mode";
    if (!matches(c.disk, "/dev/[A-Za-z0-9._-]+")) return "invalid disk";
    if (!clean_pkgs(jstr(j, "de_pkgs") + " " + jstr(j, "extra_pkgs"), c.pkgs)) return "invalid package name";
    if (!opt.simulate) {
        bool found = false;
        for (auto& d : list_disks()) if (jstr(d, "path") == c.disk) found = true;
        if (!found) return "disk not found: " + c.disk;
    }
    return "";
}

struct Abort { std::string msg; };

class Installer {
public:
    explicit Installer(Conf c) : c_(std::move(c)) {}

    bool run() {
        try { opt.simulate ? simulate() : install(); return true; }
        catch (const Abort& a) { log("ERROR: " + a.msg); }
        catch (const std::exception& e) { log(std::string("ERROR: ") + e.what()); }
        if (!opt.simulate) cleanup();
        return false;
    }

private:
    Conf c_;
    void log(const std::string& s) { emit_event("log", s); }
    void progress(int p) { emit_event("progress", p); }

    static std::string show(const std::vector<std::string>& a) {
        std::string s;
        for (auto& x : a) s += (s.empty() ? "" : " ") + (x.find(' ') != std::string::npos ? shq(x) : x);
        return s;
    }
    int exec(const std::vector<std::string>& a, const std::string* in = nullptr) {
        log("== " + show(a));
        LineSplitter ls;
        ls.cb = [&](const std::string& l) {
            if (starts_with(l, "##PROGRESS ")) progress(atoi(l.c_str() + 11));
            else log(l);
        };
        int rc = spawn_wait(a, in, true, [&](const char* d, size_t n) { ls.feed(d, n); });
        ls.flush();
        return rc;
    }
    void must(const std::vector<std::string>& a, const std::string* in = nullptr) {
        int rc = exec(a, in);
        if (rc != 0) throw Abort{"command failed (" + std::to_string(rc) + "): " + a[0]};
    }
    void soft(const std::vector<std::string>& a) { exec(a); }

    static bool is_mounted(const std::string& p) {
        auto t = read_file("/proc/mounts");
        return t && t->find(" " + p + " ") != std::string::npos;
    }
    void cleanup() {
        for (const char* m : {"/run", "/sys", "/proc", "/dev/pts", "/dev"})
            if (is_mounted(kMount + m)) soft({"umount", "-l", kMount + m});
        if (is_mounted(kMount) || is_mounted(kMount + "/boot")) {
            if (exec({"umount", "-R", kMount}) != 0) soft({"umount", "-l", kMount});
        }
        if (fs::exists("/dev/" + kVg)) soft({"vgchange", "-an", kVg});
        if (fs::exists("/dev/mapper/" + kMapper)) soft({"cryptsetup", "close", kMapper});
    }
    std::string part(int n) const {
        return c_.disk + (isdigit((unsigned char)c_.disk.back()) ? "p" : "") + std::to_string(n);
    }
    std::string uuid(const std::string& dev) { return trim(capture({"blkid", "-s", "UUID", "-o", "value", dev})); }
    double disk_gib() const {
        auto t = read_file("/sys/block/" + fs::path(c_.disk).filename().string() + "/size");
        return t ? strtod(t->c_str(), nullptr) * 512.0 / (1 << 30) : 0;
    }
    static int root_share(double gib) { return gib < 64 ? 75 : gib < 128 ? 80 : gib < 256 ? 85 : 90; }

    static void copy_path(const fs::path& src, const fs::path& dst) {
        std::error_code ec;
        fs::create_directories(dst.parent_path(), ec);
        if (fs::is_symlink(src, ec)) {
            auto tgt = fs::read_symlink(src, ec);
            fs::remove(dst, ec);
            fs::create_symlink(tgt, dst, ec);
        } else {
            if (fs::is_symlink(dst, ec)) fs::remove(dst, ec);
            fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
        }
    }

    void simulate() {
        const char* steps[] = {"wipefs -a /dev/sda", "parted -s /dev/sda mklabel gpt", "pvcreate /dev/sda3",
            "lvcreate -V ... -n root", "mkfs.xfs /dev/mapper/arvor_vg-root", "debootstrap trixie /mnt/arvor",
            "apt-get install ...", "update-initramfs -c -k all", "grub-install ...", "weld sync", "Installation complete."};
        const int n = (int)(sizeof steps / sizeof *steps);
        for (int i = 0; i < n; i++) {
            log(std::string("==> ") + steps[i]);
            progress((i + 1) * 100 / n);
            std::this_thread::sleep_for(std::chrono::milliseconds(900));
        }
    }

    void install();
    std::string build_script(const std::string& f_root, const std::string& f_boot, const std::string& f_efi,
                             const std::string& root_fs, const std::string& u_p3);
};

void Installer::install() {
    progress(0);
    log("Starting disk partitioning...");
    cleanup();
    const std::string& d = c_.disk;
    must({"wipefs", "-a", "-f", d});
    must({"parted", "-s", d, "mklabel", "gpt"});
    must({"parted", "-s", d, "mkpart", "ESP", "fat32", "1MiB", "513MiB"});
    must({"parted", "-s", d, "set", "1", "esp", "on"});
    must({"parted", "-s", d, "mkpart", "BOOT", "ext4", "513MiB", "1537MiB"});
    must({"parted", "-s", d, "mkpart", "LVM", "1537MiB", "100%"});
    soft({"partprobe", d});
    soft({"udevadm", "settle"});
    std::this_thread::sleep_for(std::chrono::seconds(2));
    progress(15);

    const std::string p1 = part(1), p2 = part(2), p3 = part(3);
    std::string lvm_dev = p3;
    if (c_.luks) {
        must({"cryptsetup", "-q", "luksFormat", "--type", "luks2", "--key-file=-", p3}, &c_.luks_pass);
        must({"cryptsetup", "open", "--key-file=-", p3, kMapper}, &c_.luks_pass);
        lvm_dev = "/dev/mapper/" + kMapper;
    }
    must({"pvcreate", "-ff", "-y", lvm_dev});
    must({"vgcreate", kVg, lvm_dev});

    std::string vgs = capture({"vgs", "--noheadings", "--units", "b", "--nosuffix", "-o", "vg_size", kVg});
    std::string digits;
    for (char ch : vgs) if (isdigit((unsigned char)ch) || ch == '.') digits += ch;
    double vg_bytes = digits.empty() ? 0 : strtod(digits.c_str(), nullptr);
    if (vg_bytes <= 0) throw Abort{"failed to read the volume group size"};
    int pct = (c_.root_pct >= 50 && c_.root_pct <= 95) ? c_.root_pct : root_share(disk_gib());
    long long pool_mb = (long long)(vg_bytes * pct / 100.0) / (1024 * 1024);
    if (pool_mb <= 0) throw Abort{"thin pool size too small"};
    const std::string pool = std::to_string(pool_mb) + "M";
    log("LVM split: root " + std::to_string(pct) + "% / VG free " + std::to_string(100 - pct) + "%");

    must({"lvcreate", "-y", "-L", pool, "-T", kVg + "/" + kThinPool});
    must({"lvcreate", "-y", "-V", pool, "-T", kVg + "/" + kThinPool, "-n", "root"});
    must({"lvchange", "-ay", kVg + "/root"});
    soft({"udevadm", "settle"});

    const std::string root_dev = "/dev/mapper/" + kVg + "-root";
    must({"mkfs.vfat", "-F32", p1});
    must({"mkfs.ext4", "-F", p2});
    std::string root_fs = c_.use_ext4 ? "ext4" : "xfs";
    if (c_.use_ext4) must({"mkfs.ext4", "-F", root_dev});
    else must({"mkfs.xfs", "-f", root_dev});
    soft({"udevadm", "settle"});
    std::this_thread::sleep_for(std::chrono::seconds(2));
    progress(25);

    std::string u_root = uuid(root_dev), u_boot = uuid(p2), u_efi = uuid(p1), u_p3 = c_.luks ? uuid(p3) : "";
    auto fsid = [](const std::string& u, const std::string& dev) { return u.empty() ? dev : "UUID=" + u; };
    if (u_root.empty()) log("WARNING: UUID detection failed, using absolute paths in fstab.");
    progress(30);

    std::error_code ec;
    fs::create_directories(kMount, ec);
    must({"mount", root_dev, kMount});
    fs::create_directories(kMount + "/boot", ec);
    must({"mount", p2, kMount + "/boot"});
    fs::create_directories(kMount + "/boot/efi", ec);
    must({"mount", p1, kMount + "/boot/efi"});

    must({"debootstrap", "--arch=amd64", "trixie", kMount, "http://deb.debian.org/debian"});
    progress(55);
    for (const char* m : {"/dev", "/dev/pts", "/proc", "/sys", "/run"})
        must({"mount", "--bind", m, kMount + m});

    copy_path("/etc/resolv.conf", kMount + "/etc/resolv.conf");
    if (fs::exists("/etc/apt/preferences.d/nextferret"))
        copy_path("/etc/apt/preferences.d/nextferret", kMount + "/etc/apt/preferences.d/nextferret");
    for (auto& f : kCopyFiles) {
        if (!fs::exists(f) && !fs::is_symlink(f)) continue;
        copy_path(f, kMount + f);
        if (f.find("bin") != std::string::npos)
            fs::permissions(kMount + f, fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec,
                            fs::perm_options::add, ec);
    }
    fs::create_directories(kMount + "/usr/lib", ec);
    if (fs::exists("/usr/lib/os-release")) copy_path("/usr/lib/os-release", kMount + "/usr/lib/os-release");
    else if (auto t = read_file("/etc/os-release")) write_file(kMount + "/usr/lib/os-release", *t, 0644);
    fs::remove(kMount + "/etc/os-release", ec);
    fs::create_symlink("../usr/lib/os-release", kMount + "/etc/os-release", ec);
    for (const char* f : {"/etc/lsb-release", "/etc/issue", "/etc/issue.net", "/etc/debian_version", "/usr/share/nextferret/credits.txt"})
        if (fs::exists(f) || fs::is_symlink(f)) copy_path(f, kMount + f);

    fs::create_directories(kMount + "/tmp", ec);
    if (!write_file(kMount + "/tmp/.creds", c_.user + ":" + c_.pass + "\nroot:" + c_.pass + "\n", 0600))
        throw Abort{"could not write the credentials file"};

    std::string script = build_script(fsid(u_root, root_dev), fsid(u_boot, p2), fsid(u_efi, p1), root_fs, u_p3.empty() ? p3 : "UUID=" + u_p3);
    if (!write_file(kMount + "/s.sh", script, 0700)) throw Abort{"could not write the chroot script"};
    must({"chroot", kMount, "/s.sh"});
    progress(90);
    progress(95);
    cleanup();
    progress(100);
}

std::string Installer::build_script(const std::string& f_root, const std::string& f_boot, const std::string& f_efi,
                                    const std::string& root_fs, const std::string& crypt_src) {
    std::string de_sh;
    if (!c_.pkgs.empty())
        de_sh = "apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold " + c_.pkgs;
    std::string luks_sh = c_.luks ? "echo \"" + kMapper + " " + crypt_src + " none luks\" > /etc/crypttab" : "";
    std::string swap_sh;
    if (c_.swap_mode == "zram") {
        swap_sh = "apt-get install -y --no-install-recommends zram-tools\n"
                  "cat << 'ZRAM_EOF' > /etc/default/zramswap\nPERCENT=100\nALGO=zstd\nPRIORITY=100\nZRAM_EOF\n"
                  "systemctl enable zramswap || true\n";
    } else if (starts_with(c_.swap_mode, "file_")) {
        long long mb = c_.swap_mode == "file_4g" ? 4096 : c_.swap_mode == "file_8g" ? 8192 : 2048;
        if (c_.swap_mode == "file_auto") {
            long long ram = 4096;
            if (auto t = read_file("/proc/meminfo")) {
                auto p = t->find("MemTotal:");
                if (p != std::string::npos) ram = atoll(t->c_str() + p + 9) / 1024;
            }
            mb = std::min(std::max(2048LL, ram), 8192LL);
        }
        std::string m = std::to_string(mb);
        swap_sh = "fallocate -l " + m + "M /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=" + m +
                  "\nchmod 600 /swapfile\nmkswap /swapfile\necho \"/swapfile none swap sw 0 0\" >> /etc/fstab\n";
    }
    std::string fstab = "cat << EOF > /etc/fstab\n" + f_root + " /               " + root_fs + "     defaults        0       0\n" +
                        f_boot + " /boot           ext4    defaults        0       2\n" +
                        f_efi + "  /boot/efi       vfat    defaults        0       1\nEOF\n";
    std::string distributor = clean_label(G.os_name);
    if (distributor.empty()) distributor = "Squinix";

    std::string s = R"SQXS(#!/bin/bash
set -e
export DEBIAN_FRONTEND=noninteractive
progress() { echo "##PROGRESS $1"; }

if [ -e /etc/motd ] || [ -L /etc/motd ]; then
    cp -a /etc/motd /etc/motd.custom_bak
fi
dpkg-divert --package nextferret-core --add --rename --divert /etc/debian_motd /etc/motd || true
if [ -e /etc/motd.custom_bak ]; then
    mv /etc/motd.custom_bak /etc/motd
fi

echo "deb http://deb.debian.org/debian trixie main contrib non-free non-free-firmware" > /etc/apt/sources.list
echo "deb http://security.debian.org/debian-security trixie-security main contrib non-free" >> /etc/apt/sources.list

mkdir -p /etc/apt/preferences.d
cat << 'EOF' > /etc/apt/preferences.d/99-block-desktop-base
Package: desktop-base
Pin: release *
Pin-Priority: -2
EOF

for f in /etc/os-release /usr/lib/os-release /etc/lsb-release /etc/issue /etc/issue.net /etc/debian_version; do
    if [ -e "$f" ] || [ -L "$f" ]; then
        cp -a "$f" "$f.custom_bak"
        dpkg-divert --add --package nextferret-core --rename --divert "$f.distrib" "$f" || true
        mv "$f.custom_bak" "$f"
    fi
done

apt-get update
progress 58

if [ -f /tmp/nextferret-base.deb ]; then
    apt-get install -y --no-install-recommends /tmp/nextferret-base.deb
fi

dpkg-divert --add --package nextferret-core --rename --divert /usr/bin/old-apt /usr/bin/apt
ln -sf /usr/bin/weld /usr/bin/apt

apt-get install -y --no-install-recommends debootstrap python3 linux-image-amd64 sudo network-manager firmware-linux grub-efi-amd64-signed shim-signed locales keyboard-configuration console-setup ca-certificates plymouth plymouth-themes lvm2 xfsprogs grub-common gawk inotify-tools git make efibootmgr curl xz-utils @@EXTRA_BASE@@
progress 68

sed -i "s/^# *@@LOCALE@@/@@LOCALE@@/" /etc/locale.gen || true
locale-gen || true
echo "LANG=@@LOCALE@@" > /etc/default/locale

echo 'XKBLAYOUT="@@KEYMAP@@"' > /etc/default/keyboard
dpkg-reconfigure -f noninteractive keyboard-configuration

ln -sf /usr/share/zoneinfo/@@TZ@@ /etc/localtime
systemctl enable NetworkManager

@@LUKS_SH@@

userdel -r live 2>/dev/null || true
useradd -m -s /bin/bash -c @@DISPLAY_Q@@ -G sudo @@USER@@
chpasswd < /tmp/.creds
shred -u /tmp/.creds 2>/dev/null || rm -f /tmp/.creds
echo @@HOSTNAME_Q@@ > /etc/hostname
echo "127.0.1.1    "@@HOSTNAME_Q@@ >> /etc/hosts
progress 72

@@DE_SH@@
progress 80
@@FSTAB_SH@@
@@SWAP_SH@@

if [ -d "/usr/share/plymouth/themes/blockchain" ]; then
    plymouth-set-default-theme blockchain || true
fi

mkdir -p /etc/initramfs-tools/conf.d
echo "RESUME=none" > /etc/initramfs-tools/conf.d/resume
echo "MODULES=most" > /etc/initramfs-tools/conf.d/modules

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
vgchange -ay @@VG@@ || true
SCRIPT
chmod +x /etc/initramfs-tools/scripts/local-top/activate_lvm

chmod +x /etc/initramfs-tools/hooks/arvor_lvm_rollback || true
chmod +x /etc/initramfs-tools/scripts/local-top/arvor_lvm_snapshot || true
chmod +x /usr/bin/arvor-boot-success || true
chmod +x /usr/bin/arvorctl || true
chmod +x /usr/bin/arvor-guard || true
chmod +x /etc/grub.d/10_arvor_snapshots || true
systemctl enable arvor-boot-success.service || true
systemctl enable arvor-guard.timer || true

mkdir -p /etc/default
cat > /etc/default/grub <<'EOF'
GRUB_DEFAULT=0
GRUB_TIMEOUT=0
GRUB_DISTRIBUTOR="@@DISTRIBUTOR@@"
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"
GRUB_CMDLINE_LINUX="rd.lvm.lv=@@VG@@/root"
EOF

update-initramfs -c -k all || update-initramfs -u
progress 84

grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=@@BOOTID@@ --recheck || true
grub-install --target=x86_64-efi --efi-directory=/boot/efi --removable --recheck || true

efibootmgr -c -d @@DISK@@ -p 1 -L @@BOOTLABEL@@ -l '\EFI\@@BOOTID@@\grubx64.efi' || true
update-grub
progress 88

weld sync
script -qec "weld upgrade -y -now" /dev/null
script -qec "weld install desktop_base -y -now" /dev/null
apt-get clean
rm /s.sh
exit 0
)SQXS";
    auto sub = [&](const char* k, const std::string& v) { s = replace_all(s, k, v); };
    sub("@@EXTRA_BASE@@", c_.luks ? "cryptsetup cryptsetup-initramfs" : "");
    sub("@@LOCALE@@", c_.locale);
    sub("@@KEYMAP@@", c_.keymap);
    sub("@@TZ@@", c_.timezone);
    sub("@@LUKS_SH@@", luks_sh);
    sub("@@DISPLAY_Q@@", shq(c_.display));
    sub("@@USER@@", c_.user);
    sub("@@HOSTNAME_Q@@", shq(c_.hostname));
    sub("@@DE_SH@@", de_sh);
    sub("@@FSTAB_SH@@", fstab);
    sub("@@SWAP_SH@@", swap_sh);
    sub("@@VG@@", kVg);
    sub("@@DISTRIBUTOR@@", distributor);
    sub("@@BOOTID@@", kBootId);
    sub("@@DISK@@", c_.disk);
    sub("@@BOOTLABEL@@", shq(G.os_name));
    return s;
}

static void start_worker(Conf c) {
    async([c]() mutable {
        bool ok = Installer(std::move(c)).run();
        emit_event("install_done", ok);
        G.installing = false;
    });
}

static const char* kPolishCss = R"SQXC(
html,body{-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
body{font-family:"Inter","Noto Sans","Cantarell","Ubuntu","DejaVu Sans",system-ui,sans-serif !important;
  user-select:none;-webkit-user-select:none;cursor:default;
  background:radial-gradient(1100px 520px at 100% -10%,#e7f6ec 0%,transparent 60%),#f6f7f8 !important}
input,textarea,select{user-select:text;-webkit-user-select:text}
img{-webkit-user-drag:none}
::selection{background:rgba(22,163,74,.22)}
#sidebar{background:linear-gradient(180deg,#fff 0%,#f2faf5 100%) !important;box-shadow:1px 0 0 #e5e7eb,6px 0 28px rgba(16,24,40,.04) !important}
#brand{padding:26px 0 20px !important;border-bottom-color:#eef0f2 !important}
#brand img{width:60px !important;height:60px !important;filter:drop-shadow(0 4px 10px rgba(22,163,74,.25))}
.step{margin:2px 10px 2px 0;padding:8px 16px !important;border-radius:0 10px 10px 0;transition:background .15s,color .15s}
.step.cur{box-shadow:inset 0 0 0 1px rgba(22,163,74,.12)}
.step .n{display:inline-block;min-width:18px}
#topbar{border-bottom:none !important}
#prog{height:4px !important;border-radius:3px}
#prog i,#pbar i{background:linear-gradient(90deg,#22c55e,#16a34a) !important;border-radius:4px}
#pbar{height:10px !important;border-radius:5px !important}
.page{animation:sqx-in .2s ease-out both;max-width:900px;margin:0 auto}
h1{font-size:24px !important;letter-spacing:-.01em}
fieldset{border-radius:12px !important;border-color:#e6e9ed !important;padding:16px 20px 18px !important;
  box-shadow:0 1px 2px rgba(16,24,40,.04),0 6px 18px rgba(16,24,40,.04)}
legend{letter-spacing:1.2px !important}
input:not([type=checkbox]):not([type=radio]),select{border-radius:8px !important;padding:9px 12px !important;border-color:#d5dae1 !important}
input:not([type=checkbox]):not([type=radio]):focus,select:focus{border-color:#16a34a !important;box-shadow:0 0 0 3px rgba(22,163,74,.16) !important}
.btn{border-radius:8px !important;padding:9px 20px !important;font-weight:600 !important;box-shadow:0 1px 1px rgba(16,24,40,.04)}
.btn:active{transform:translateY(1px)}
.btn:focus-visible{outline:3px solid rgba(22,163,74,.28);outline-offset:2px}
.btn.primary{background:linear-gradient(180deg,#1fb455,#16a34a) !important;box-shadow:0 2px 8px rgba(22,163,74,.32) !important}
.btn.primary:hover{filter:brightness(.95)}
.opt,.disk{border-radius:10px !important;transition:border-color .12s,background .12s,box-shadow .15s,transform .15s}
.opt:hover,.disk:hover{box-shadow:0 3px 12px rgba(16,24,40,.07);transform:translateY(-1px)}
.opt.on,.disk.on{box-shadow:0 0 0 2px rgba(22,163,74,.18) !important}
.disk .sz{color:#15803d}
.tab{border-radius:8px !important}
.list{border-radius:10px !important}
.alert{border-radius:10px !important}
.segbar{height:26px !important}
.segbar div{border-radius:6px !important;font-weight:600}
.chip{padding:4px 0 !important;font-size:13.5px !important}
#log{border-radius:10px !important}
table.sum td{padding:8px 6px !important}
.hero img{width:104px !important;height:104px !important;filter:drop-shadow(0 8px 22px rgba(22,163,74,.28));animation:sqx-float 4s ease-in-out infinite}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-thumb{background:#cfd5dc;border-radius:6px;border:2px solid transparent;background-clip:content-box}
::-webkit-scrollbar-thumb:hover{background:#b3bbc4;background-clip:content-box}
.sqx-overlay{position:fixed;inset:0;background:rgba(15,23,32,.38);display:flex;align-items:center;justify-content:center;z-index:99999;animation:sqx-in .15s ease-out both}
.sqx-modal{background:#fff;border-radius:14px;padding:22px 24px 18px;min-width:320px;max-width:480px;box-shadow:0 20px 60px rgba(0,0,0,.25);font-size:14px;line-height:1.5}
.sqx-modal p{margin:0 0 18px;white-space:pre-line}
.sqx-row{display:flex;gap:8px;justify-content:flex-end}
@keyframes sqx-in{from{opacity:0;transform:translateY(5px)}to{opacity:1;transform:none}}
@keyframes sqx-float{0%,100%{transform:translateY(0)}50%{transform:translateY(-5px)}}
)SQXC";

static const char* kShimJs = R"SQXJ((function(){
  var cfg=@@CONFIG@@, debug=@@DEBUG@@;
  window.squinix={
    preloaded:cfg,
    send:function(a){try{window.webkit.messageHandlers.squinix.postMessage(JSON.stringify(a));}catch(e){console.log('send failed',e);}}
  };
  function L(k,d){try{if(typeof t==='function'){var v=t(k);if(v&&v!==k)return v;}}catch(e){}return d;}
  function modal(msg,buttons){
    var ov=document.createElement('div');ov.className='sqx-overlay';
    var box=document.createElement('div');box.className='sqx-modal';
    var p=document.createElement('p');p.textContent=String(msg);
    var row=document.createElement('div');row.className='sqx-row';
    function key(e){if(e.key==='Escape'){close();e.preventDefault();}}
    function close(){ov.remove();document.removeEventListener('keydown',key,true);}
    buttons.forEach(function(b){
      var el=document.createElement('button');el.className='btn'+(b.primary?' primary':'');
      el.textContent=L(b.key,b.def);
      el.onclick=function(){close();if(b.fn)b.fn();};
      row.appendChild(el);if(b.primary)setTimeout(function(){el.focus();},0);
    });
    box.appendChild(p);box.appendChild(row);ov.appendChild(box);
    (document.body||document.documentElement).appendChild(ov);
    document.addEventListener('keydown',key,true);
  }
  window.alert=function(m){modal(m,[{key:'ok',def:'OK',primary:true}]);};
  var yes=false;
  window.confirm=function(m){
    if(yes){yes=false;return true;}
    var ev=window.event,target=ev&&(ev.currentTarget||ev.target);
    modal(m,[{key:'cancel',def:'Cancel'},{key:'ok',def:'OK',primary:true,fn:function(){
      yes=true;if(target&&target.click)target.click();yes=false;}}]);
    return false;
  };
  if(!debug){
    document.addEventListener('contextmenu',function(e){e.preventDefault();});
    document.addEventListener('keydown',function(e){
      var k=e.key;
      if(k==='F5'||(e.ctrlKey&&(k==='r'||k==='R'||k==='+'||k==='-'||k==='='||k==='0')))e.preventDefault();
    },true);
    window.addEventListener('wheel',function(e){if(e.ctrlKey)e.preventDefault();},{passive:false});
  }
})();)SQXJ";

static void finish_bytes(WebKitURISchemeRequest* req, const std::string& data, const char* mime) {
    gsize n = data.size();
    gpointer copy = g_memdup2(data.data(), n ? n : 1);
    GInputStream* s = g_memory_input_stream_new_from_data(copy, (gssize)n, g_free);
    webkit_uri_scheme_request_finish(req, s, (gint64)n, mime);
    g_object_unref(s);
}
static void finish_404(WebKitURISchemeRequest* req) {
    GError* e = g_error_new_literal(G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "not found");
    webkit_uri_scheme_request_finish_error(req, e);
    g_error_free(e);
}
static std::string html_escape(const std::string& s) {
    std::string o;
    for (char c : s) switch (c) { case '&': o += "&amp;"; break; case '<': o += "&lt;"; break; case '>': o += "&gt;"; break; default: o += c; }
    return o;
}
static std::string message_page(const std::string& title, const std::string& msg, bool quit_btn) {
    return "<!DOCTYPE html><meta charset=utf-8><body style=\"font-family:system-ui,sans-serif;background:#f6f7f8;color:#1f2328;"
           "display:flex;height:100vh;margin:0;align-items:center;justify-content:center\"><div style=\"background:#fff;border:1px solid #e5e7eb;"
           "border-radius:14px;padding:32px 38px;max-width:560px;box-shadow:0 10px 40px rgba(0,0,0,.08)\"><h2 style=\"margin:0 0 10px;color:#cf222e\">" +
           html_escape(title) + "</h2><p style=\"white-space:pre-line;line-height:1.5\">" + html_escape(msg) + "</p>" +
           (quit_btn ? "<button onclick=\"squinix.send({action:'quit'})\" style=\"margin-top:10px;padding:9px 20px;border-radius:8px;"
                       "border:1px solid #c9ced6;background:#fff;font-size:14px;cursor:pointer\">Quit</button>" : "") +
           "</div></body>";
}
static void on_scheme(WebKitURISchemeRequest* req, gpointer) {
    const char* raw = webkit_uri_scheme_request_get_path(req);
    std::string path = raw ? raw : "/";
    if (path == "/" || path == "/main.html" || path == "/index.html") {
        auto html = read_file(kHtmlPath);
        if (html) { size_t at = 0; while ((at = html->find("a[3]", at)) != std::string::npos) { html->replace(at, 4, "a[2]"); at += 4; } }
        finish_bytes(req, html ? *html : message_page("Squinix Installer", "UI file not found:\n" + (kHtmlPath.empty() ? kSrcDir + "/main.html" : kHtmlPath), true), "text/html; charset=utf-8");
    } else if (path == "/icon.svg") {
        if (!kIconPath.empty())
            if (auto s = read_file(kIconPath)) { finish_bytes(req, *s, "image/svg+xml"); return; }
        finish_bytes(req, "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><circle cx='32' cy='32' r='30' fill='#16a34a'/>"
                          "<text x='32' y='43' font-size='34' text-anchor='middle' fill='#fff' font-family='sans-serif'>S</text></svg>",
                     "image/svg+xml");
    } else if (starts_with(path, "/languages/")) {
        std::string code = path.substr(11);
        if (code.size() > 5 && code.compare(code.size() - 5, 5, ".json") == 0) code.resize(code.size() - 5);
        if (!matches(code, "[A-Za-z0-9_-]{1,16}")) { finish_404(req); return; }
        finish_bytes(req, lang_json(code), "application/json; charset=utf-8");
    } else {
        finish_404(req);
    }
}

static void start_install(json conf);

static void on_pkgs_ready(GObject* src, GAsyncResult* res, gpointer ud) {
    std::unique_ptr<json> conf((json*)ud);
    GError* err = nullptr;
    JSCValue* v = webkit_web_view_evaluate_javascript_finish(WEBKIT_WEB_VIEW(src), res, &err);
    std::string extra = jstr(*conf, "extra_pkgs");
    if (v) {
        if (jsc_value_is_string(v)) {
            char* s = jsc_value_to_string(v);
            json arr = json::parse(s, nullptr, false);
            g_free(s);
            if (arr.is_array()) for (auto& e : arr) if (e.is_string()) extra += " " + e.get<std::string>();
        }
        g_object_unref(v);
    }
    if (err) g_error_free(err);
    (*conf)["extra_pkgs"] = extra;
    Conf c;
    std::string e = parse_conf(*conf, c);
    if (!e.empty()) {
        emit_event("log", "ERROR: " + e);
        emit_event("install_done", false);
        G.installing = false;
        return;
    }
    start_worker(std::move(c));
}

static void start_install(json conf) {
    if (G.installing.exchange(true)) return;
    static const char* js =
        "(function(){try{return JSON.stringify([].concat(APPS,DRIVERS).filter(function(a){return a[2];})"
        ".map(function(a){return a[0];}));}catch(e){return '[]';}})()";
    webkit_web_view_evaluate_javascript(G.view, js, -1, nullptr, nullptr, nullptr, on_pkgs_ready, new json(std::move(conf)));
}

static void handle_action(const json& m) {
    std::string a = jstr(m, "action");
    if (a == "get_disks") async([] { emit_event("disks", list_disks()); });
    else if (a == "get_locales") async([] { emit_event("locales", list_locales()); });
    else if (a == "get_keymaps") async([] { emit_event("keymaps", list_keymaps()); });
    else if (a == "get_timezones") async([] { emit_event("timezones", list_timezones()); });
    else if (a == "net_ifaces") async([] { emit_event("net_ifaces", list_net_devices()); });
    else if (a == "check_net") async([] { emit_event("net_ok", check_connection()); });
    else if (a == "scan_wifi") async([] { emit_event("wifi_list", list_wifi()); });
    else if (a == "connect_wifi" || a == "connect_wired") {
        std::string ssid = jstr(m, "ssid"), pass = jstr(m, "pass"), iface = jstr(m, "iface");
        bool wifi = (a == "connect_wifi");
        async([=] {
            emit_event("net_ok", nullptr);
            bool ok = wifi ? wifi_connect(ssid, pass) : wired_connect(iface);
            if (ok) { std::this_thread::sleep_for(std::chrono::seconds(2)); emit_event("net_ifaces", list_net_devices()); }
            emit_event("net_ok", ok && check_connection());
        });
    } else if (a == "set_keymap") {
        std::string k = jstr(m, "keymap");
        if (!opt.simulate && matches(k, "[A-Za-z0-9_-]+")) async([k] { spawn_wait({"setxkbmap", k}, nullptr, true, nullptr); });
    } else if (a == "start_install") {
        if (m.contains("conf") && m["conf"].is_object()) start_install(m["conf"]);
    } else if (a == "quit") {
        if (!G.installing) g_main_loop_quit(G.loop);
    } else if (a == "reboot") {
        if (opt.simulate) { g_main_loop_quit(G.loop); return; }
        async([] {
            if (spawn_wait({"systemctl", "reboot"}, nullptr, true, nullptr) != 0) spawn_wait({"reboot"}, nullptr, true, nullptr);
        });
    }
}
static void on_message(WebKitUserContentManager*, JSCValue* value, gpointer) {
    if (!jsc_value_is_string(value)) return;
    char* s = jsc_value_to_string(value);
    json msg = json::parse(s, nullptr, false);
    g_free(s);
    if (msg.is_object()) handle_action(msg);
}

static void on_load_changed(WebKitWebView*, WebKitLoadEvent ev, gpointer) {
    if (ev != WEBKIT_LOAD_FINISHED) return;
    std::lock_guard<std::mutex> lk(G.qmu);
    G.page_ready = true;
    schedule_flush_locked();
}
static gboolean on_policy(WebKitWebView*, WebKitPolicyDecision* d, WebKitPolicyDecisionType type, gpointer) {
    if (type != WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION && type != WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION) return FALSE;
    auto* nd = WEBKIT_NAVIGATION_POLICY_DECISION(d);
    WebKitNavigationAction* act = webkit_navigation_policy_decision_get_navigation_action(nd);
    const char* uri = webkit_uri_request_get_uri(webkit_navigation_action_get_request(act));
    if (type == WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION || !uri || !g_str_has_prefix(uri, "squinix://") ) {
        if (!(uri && g_str_has_prefix(uri, "about:"))) { webkit_policy_decision_ignore(d); return TRUE; }
    }
    return FALSE;
}
#if SQUINIX_WPE_PLATFORM
static void on_title(GObject*, GParamSpec*, gpointer) {
    const char* t = webkit_web_view_get_title(G.view);
    WPEView* wv = webkit_web_view_get_wpe_view(G.view);
    if (t && *t && wv) if (WPEToplevel* tl = wpe_view_get_toplevel(wv)) wpe_toplevel_set_title(tl, t);
}
#endif
static void on_close(WebKitWebView*, gpointer) { if (!G.installing) g_main_loop_quit(G.loop); }
#if SQUINIX_WPE_PLATFORM
static void on_display_disconnected(WPEDisplay*, GError*, gpointer) { g_main_loop_quit(G.loop); }
#endif
#if SQX_USE_INTEGRATED
static void destroy_wpe_backend(gpointer p) {
    wpe_view_backend_destroy(static_cast<struct wpe_view_backend*>(p));
}
#endif

#if SQX_USE_FDO
// ---------------------------------------------------------------------------
// WPEBackend-fdo presenter: a minimal Wayland client (xdg-shell + EGL/GLES2)
// that shows the frames exported by WPE and forwards pointer/keyboard input.
// xdg-shell is declared by hand below so the installer stays a single .cpp
// with no wayland-scanner step.
// ---------------------------------------------------------------------------
namespace sqxw {

// ---- xdg-shell (v1 subset): interface tables --------------------------------
static const wl_interface* kNoTypes[4] = {nullptr, nullptr, nullptr, nullptr};
static wl_interface xdg_wm_base_if, xdg_surface_if, xdg_toplevel_if;

static const wl_interface* kTypesGetXdgSurface[2] = {&xdg_surface_if, &wl_surface_interface};
static const wl_interface* kTypesGetToplevel[1] = {&xdg_toplevel_if};
static const wl_interface* kTypesSetParent[1] = {&xdg_toplevel_if};
static const wl_interface* kTypesSetFullscreen[1] = {&wl_output_interface};

static const wl_message kWmBaseReq[] = {
    {"destroy", "", kNoTypes}, {"create_positioner", "n", kNoTypes},
    {"get_xdg_surface", "no", kTypesGetXdgSurface}, {"pong", "u", kNoTypes}};
static const wl_message kWmBaseEv[] = {{"ping", "u", kNoTypes}};
static const wl_message kXSurfaceReq[] = {
    {"destroy", "", kNoTypes}, {"get_toplevel", "n", kTypesGetToplevel}, {"get_popup", "n?oo", kNoTypes},
    {"set_window_geometry", "iiii", kNoTypes}, {"ack_configure", "u", kNoTypes}};
static const wl_message kXSurfaceEv[] = {{"configure", "u", kNoTypes}};
static const wl_message kToplevelReq[] = {
    {"destroy", "", kNoTypes}, {"set_parent", "?o", kTypesSetParent}, {"set_title", "s", kNoTypes},
    {"set_app_id", "s", kNoTypes}, {"show_window_menu", "ouii", kNoTypes}, {"move", "ou", kNoTypes},
    {"resize", "ouu", kNoTypes}, {"set_max_size", "ii", kNoTypes}, {"set_min_size", "ii", kNoTypes},
    {"set_maximized", "", kNoTypes}, {"unset_maximized", "", kNoTypes},
    {"set_fullscreen", "?o", kTypesSetFullscreen}, {"unset_fullscreen", "", kNoTypes},
    {"set_minimized", "", kNoTypes}};
static const wl_message kToplevelEv[] = {{"configure", "iia", kNoTypes}, {"close", "", kNoTypes}};

static void init_xdg_interfaces() {
    xdg_wm_base_if = {"xdg_wm_base", 1, 4, kWmBaseReq, 1, kWmBaseEv};
    xdg_surface_if = {"xdg_surface", 1, 5, kXSurfaceReq, 1, kXSurfaceEv};
    xdg_toplevel_if = {"xdg_toplevel", 1, 14, kToplevelReq, 2, kToplevelEv};
}

// Event listeners for the hand-declared xdg objects (same layout the generated
// xdg_*_listener structs would have).
struct XdgWmBaseListener { void (*ping)(void*, wl_proxy*, uint32_t); };
struct XdgSurfaceListener { void (*configure)(void*, wl_proxy*, uint32_t); };
struct XdgToplevelListener {
    void (*configure)(void*, wl_proxy*, int32_t, int32_t, wl_array*);
    void (*close)(void*, wl_proxy*);
};

// ---- state ------------------------------------------------------------------
struct Win {
    wl_display* dpy = nullptr;
    wl_registry* reg = nullptr;
    wl_compositor* comp = nullptr;
    wl_seat* seat = nullptr;
    wl_proxy* wm = nullptr;
    wl_surface* surf = nullptr;
    wl_proxy* xsurf = nullptr;
    wl_proxy* top = nullptr;
    wl_egl_window* egl_win = nullptr;
    wl_pointer* ptr = nullptr;
    wl_keyboard* kbd = nullptr;
    int w = 1280, h = 800;
    bool configured = false, fullscreen = true;

    EGLDisplay edpy = EGL_NO_DISPLAY;
    EGLContext ectx = EGL_NO_CONTEXT;
    EGLSurface esurf = EGL_NO_SURFACE;
    GLuint prog = 0, tex = 0;
    GLint loc_pos = -1, loc_uv = -1, loc_tex = -1, loc_swap = -1;
    PFNGLEGLIMAGETARGETTEXTURE2DOESPROC image_target = nullptr;

    wpe_view_backend_exportable_fdo* exportable = nullptr;
    wpe_fdo_egl_exported_image* cur_image = nullptr;

    xkb_context* xkb = nullptr;
    xkb_keymap* keymap = nullptr;
    xkb_state* xstate = nullptr;
    uint32_t mods = 0, btn_mask = 0;
    int px = 0, py = 0;
    int32_t rep_rate = 25, rep_delay = 600;
    uint32_t rep_key = 0;
    guint rep_src = 0;
};
static Win W;

static struct wpe_view_backend* backend_of() { return wpe_view_backend_exportable_fdo_get_view_backend(W.exportable); }
static uint32_t now_ms() { return (uint32_t)(g_get_monotonic_time() / 1000); }

// ---- GL ---------------------------------------------------------------------
static GLuint compile(GLenum type, const char* src) {
    GLuint s = glCreateShader(type);
    glShaderSource(s, 1, &src, nullptr);
    glCompileShader(s);
    GLint ok = 0;
    glGetShaderiv(s, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        char log[512] = {0};
        glGetShaderInfoLog(s, sizeof log - 1, nullptr, log);
        fprintf(stderr, "squinix-installer: shader error: %s\n", log);
        glDeleteShader(s);
        return 0;
    }
    return s;
}
static bool init_gl() {
    static const char* vs =
        "attribute vec2 pos; attribute vec2 uv; varying vec2 v;\n"
        "void main(){ gl_Position = vec4(pos, 0.0, 1.0); v = uv; }\n";
    static const char* fs =
        "precision mediump float; varying vec2 v; uniform sampler2D tex; uniform float swap_rb;\n"
        "void main(){ vec4 c = texture2D(tex, v); gl_FragColor = swap_rb > 0.5 ? vec4(c.b, c.g, c.r, 1.0) : vec4(c.rgb, 1.0); }\n";
    GLuint v = compile(GL_VERTEX_SHADER, vs), f = compile(GL_FRAGMENT_SHADER, fs);
    if (!v || !f) return false;
    W.prog = glCreateProgram();
    glAttachShader(W.prog, v);
    glAttachShader(W.prog, f);
    glLinkProgram(W.prog);
    GLint ok = 0;
    glGetProgramiv(W.prog, GL_LINK_STATUS, &ok);
    if (!ok) return false;
    glDeleteShader(v);
    glDeleteShader(f);
    W.loc_pos = glGetAttribLocation(W.prog, "pos");
    W.loc_uv = glGetAttribLocation(W.prog, "uv");
    W.loc_tex = glGetUniformLocation(W.prog, "tex");
    W.loc_swap = glGetUniformLocation(W.prog, "swap_rb");
    glGenTextures(1, &W.tex);
    glBindTexture(GL_TEXTURE_2D, W.tex);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    W.image_target = reinterpret_cast<PFNGLEGLIMAGETARGETTEXTURE2DOESPROC>(eglGetProcAddress("glEGLImageTargetTexture2DOES"));
    return W.image_target != nullptr;
}
static void present(bool swap_rb) {
    glViewport(0, 0, W.w, W.h);
    glClearColor(1.f, 1.f, 1.f, 1.f);
    glClear(GL_COLOR_BUFFER_BIT);
    glUseProgram(W.prog);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, W.tex);
    glUniform1i(W.loc_tex, 0);
    glUniform1f(W.loc_swap, swap_rb ? 1.f : 0.f);
    static const GLfloat quad[] = {-1.f, -1.f, 0.f, 1.f,  1.f, -1.f, 1.f, 1.f,  -1.f, 1.f, 0.f, 0.f,  1.f, 1.f, 1.f, 0.f};
    glVertexAttribPointer((GLuint)W.loc_pos, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(GLfloat), quad);
    glVertexAttribPointer((GLuint)W.loc_uv, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(GLfloat), quad + 2);
    glEnableVertexAttribArray((GLuint)W.loc_pos);
    glEnableVertexAttribArray((GLuint)W.loc_uv);
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    glDisableVertexAttribArray((GLuint)W.loc_pos);
    glDisableVertexAttribArray((GLuint)W.loc_uv);
    eglSwapBuffers(W.edpy, W.esurf);
}

// ---- frames exported by WPEBackend-fdo -------------------------------------
static void on_egl_image(void*, wpe_fdo_egl_exported_image* img) {
    glBindTexture(GL_TEXTURE_2D, W.tex);
    W.image_target(GL_TEXTURE_2D, (GLeglImageOES)wpe_fdo_egl_exported_image_get_egl_image(img));
    present(false);
    if (W.cur_image) wpe_view_backend_exportable_fdo_egl_dispatch_release_exported_image(W.exportable, W.cur_image);
    W.cur_image = img;
    wpe_view_backend_exportable_fdo_dispatch_frame_complete(W.exportable);
}
static void on_shm_buffer(void*, wpe_fdo_shm_exported_buffer* buf) {
    wl_shm_buffer* sb = wpe_fdo_shm_exported_buffer_get_shm_buffer(buf);
    int32_t bw = wl_shm_buffer_get_width(sb), bh = wl_shm_buffer_get_height(sb), stride = wl_shm_buffer_get_stride(sb);
    wl_shm_buffer_begin_access(sb);
    const uint8_t* data = static_cast<const uint8_t*>(wl_shm_buffer_get_data(sb));
    std::vector<uint8_t> packed;
    if (stride != bw * 4) {
        packed.resize((size_t)bw * 4 * bh);
        for (int32_t y = 0; y < bh; y++) memcpy(&packed[(size_t)y * bw * 4], data + (size_t)y * stride, (size_t)bw * 4);
        data = packed.data();
    }
    glBindTexture(GL_TEXTURE_2D, W.tex);
    glPixelStorei(GL_UNPACK_ALIGNMENT, 4);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, bw, bh, 0, GL_RGBA, GL_UNSIGNED_BYTE, data);
    wl_shm_buffer_end_access(sb);
    present(true);  // wl_shm ARGB8888 is B,G,R,A in memory
    wpe_view_backend_exportable_fdo_dispatch_release_shm_exported_buffer(W.exportable, buf);
    wpe_view_backend_exportable_fdo_dispatch_frame_complete(W.exportable);
}

// ---- xdg-shell events -------------------------------------------------------
static void apply_size(int w, int h) {
    if (w <= 0 || h <= 0 || (w == W.w && h == W.h)) return;
    W.w = w;
    W.h = h;
    if (W.egl_win) wl_egl_window_resize(W.egl_win, w, h, 0, 0);
    if (W.exportable) wpe_view_backend_dispatch_set_size(backend_of(), (uint32_t)w, (uint32_t)h);
}
static void wm_ping(void*, wl_proxy* wm, uint32_t serial) {
    wl_proxy_marshal_flags(wm, 3, nullptr, wl_proxy_get_version(wm), 0, serial);
}
static void xsurface_configure(void*, wl_proxy* xs, uint32_t serial) {
    wl_proxy_marshal_flags(xs, 4, nullptr, wl_proxy_get_version(xs), 0, serial);  // ack_configure
    W.configured = true;
}
static void top_configure(void*, wl_proxy*, int32_t w, int32_t h, wl_array*) { apply_size(w, h); }
static void top_close(void*, wl_proxy*) { if (!G.installing) g_main_loop_quit(G.loop); }

// ---- keyboard ---------------------------------------------------------------
static void send_key(uint32_t xkb_code, bool pressed, uint32_t time) {
    if (!W.xstate) return;
    wpe_input_keyboard_event ev{};
    ev.time = time;
    ev.key_code = xkb_state_key_get_one_sym(W.xstate, xkb_code);
    ev.hardware_key_code = xkb_code;
    ev.pressed = pressed;
    ev.modifiers = W.mods;
    wpe_view_backend_dispatch_keyboard_event(backend_of(), &ev);
}
static void stop_repeat() {
    if (W.rep_src) { g_source_remove(W.rep_src); W.rep_src = 0; }
    W.rep_key = 0;
}
static gboolean repeat_tick(gpointer) {
    if (W.rep_key) send_key(W.rep_key, true, now_ms());
    return G_SOURCE_CONTINUE;
}
static gboolean repeat_first(gpointer) {
    if (W.rep_key) send_key(W.rep_key, true, now_ms());
    W.rep_src = g_timeout_add((guint)std::max(1, 1000 / std::max(1, (int)W.rep_rate)), repeat_tick, nullptr);
    return G_SOURCE_REMOVE;
}
static void kb_keymap(void*, wl_keyboard*, uint32_t format, int32_t fd, uint32_t size) {
    if (format != WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1) { close(fd); return; }
    void* map = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return;
    xkb_keymap* km = xkb_keymap_new_from_string(W.xkb, static_cast<const char*>(map), XKB_KEYMAP_FORMAT_TEXT_V1, XKB_KEYMAP_COMPILE_NO_FLAGS);
    munmap(map, size);
    if (!km) return;
    if (W.xstate) xkb_state_unref(W.xstate);
    if (W.keymap) xkb_keymap_unref(W.keymap);
    W.keymap = km;
    W.xstate = xkb_state_new(km);
}
static void kb_enter(void*, wl_keyboard*, uint32_t, wl_surface*, wl_array*) {}
static void kb_leave(void*, wl_keyboard*, uint32_t, wl_surface*) { stop_repeat(); }
static void kb_key(void*, wl_keyboard*, uint32_t, uint32_t time, uint32_t key, uint32_t state) {
    uint32_t code = key + 8;  // evdev -> xkb keycode
    bool pressed = state == WL_KEYBOARD_KEY_STATE_PRESSED;
    send_key(code, pressed, time);
    if (pressed) {
        if (W.keymap && W.rep_rate > 0 && xkb_keymap_key_repeats(W.keymap, code)) {
            stop_repeat();
            W.rep_key = code;
            W.rep_src = g_timeout_add((guint)std::max(0, (int)W.rep_delay), repeat_first, nullptr);
        }
    } else if (W.rep_key == code) {
        stop_repeat();
    }
}
static void kb_modifiers(void*, wl_keyboard*, uint32_t, uint32_t dep, uint32_t lat, uint32_t lock, uint32_t grp) {
    if (!W.xstate) return;
    xkb_state_update_mask(W.xstate, dep, lat, lock, 0, 0, grp);
    uint32_t m = 0;
    auto on = [&](const char* name) { return xkb_state_mod_name_is_active(W.xstate, name, XKB_STATE_MODS_EFFECTIVE) > 0; };
    if (on(XKB_MOD_NAME_CTRL)) m |= wpe_input_keyboard_modifier_control;
    if (on(XKB_MOD_NAME_SHIFT)) m |= wpe_input_keyboard_modifier_shift;
    if (on(XKB_MOD_NAME_ALT)) m |= wpe_input_keyboard_modifier_alt;
    if (on(XKB_MOD_NAME_LOGO)) m |= wpe_input_keyboard_modifier_meta;
    W.mods = m;
}
static void kb_repeat_info(void*, wl_keyboard*, int32_t rate, int32_t delay) { W.rep_rate = rate; W.rep_delay = delay; }

// ---- pointer ----------------------------------------------------------------
static void send_pointer(wpe_input_pointer_event_type type, uint32_t time, uint32_t button, uint32_t state) {
    wpe_input_pointer_event ev{};
    ev.type = type;
    ev.time = time;
    ev.x = W.px;
    ev.y = W.py;
    ev.button = button;
    ev.state = state;
    ev.modifiers = W.mods | W.btn_mask;
    wpe_view_backend_dispatch_pointer_event(backend_of(), &ev);
}
static void ptr_enter(void*, wl_pointer*, uint32_t, wl_surface*, wl_fixed_t x, wl_fixed_t y) {
    W.px = wl_fixed_to_int(x);
    W.py = wl_fixed_to_int(y);
    send_pointer(wpe_input_pointer_event_type_motion, now_ms(), 0, 0);
}
static void ptr_leave(void*, wl_pointer*, uint32_t, wl_surface*) {}
static void ptr_motion(void*, wl_pointer*, uint32_t time, wl_fixed_t x, wl_fixed_t y) {
    W.px = wl_fixed_to_int(x);
    W.py = wl_fixed_to_int(y);
    send_pointer(wpe_input_pointer_event_type_motion, time, 0, 0);
}
static void ptr_button(void*, wl_pointer*, uint32_t, uint32_t time, uint32_t button, uint32_t state) {
    if (button < BTN_MOUSE) return;
    uint32_t idx = button - BTN_MOUSE;  // 0 left, 1 right, 2 middle
    bool down = state == WL_POINTER_BUTTON_STATE_PRESSED;
    if (idx < 5) {
        uint32_t bit = (uint32_t)wpe_input_pointer_modifier_button1 << idx;
        if (down) W.btn_mask |= bit; else W.btn_mask &= ~bit;
    }
    send_pointer(wpe_input_pointer_event_type_button, time, idx + 1, down ? 1 : 0);
}
static void ptr_axis(void*, wl_pointer*, uint32_t time, uint32_t axis, wl_fixed_t value) {
    if (value == 0) return;
    wpe_input_axis_event ev{};
    ev.type = wpe_input_axis_event_type_motion;
    ev.time = time;
    ev.x = W.px;
    ev.y = W.py;
    ev.axis = axis;
    ev.value = value > 0 ? -1 : 1;
    ev.modifiers = W.mods;
    wpe_view_backend_dispatch_axis_event(backend_of(), &ev);
}
static void ptr_frame(void*, wl_pointer*) {}
static void ptr_axis_source(void*, wl_pointer*, uint32_t) {}
static void ptr_axis_stop(void*, wl_pointer*, uint32_t, uint32_t) {}
static void ptr_axis_discrete(void*, wl_pointer*, uint32_t, int32_t) {}

static void seat_caps(void*, wl_seat* seat, uint32_t caps) {
    static wl_pointer_listener pl{};
    static wl_keyboard_listener kl{};
    pl.enter = ptr_enter; pl.leave = ptr_leave; pl.motion = ptr_motion; pl.button = ptr_button; pl.axis = ptr_axis;
    pl.frame = ptr_frame; pl.axis_source = ptr_axis_source; pl.axis_stop = ptr_axis_stop; pl.axis_discrete = ptr_axis_discrete;
    kl.keymap = kb_keymap; kl.enter = kb_enter; kl.leave = kb_leave; kl.key = kb_key; kl.modifiers = kb_modifiers;
    kl.repeat_info = kb_repeat_info;
    if ((caps & WL_SEAT_CAPABILITY_POINTER) && !W.ptr) {
        W.ptr = wl_seat_get_pointer(seat);
        wl_pointer_add_listener(W.ptr, &pl, nullptr);
    }
    if ((caps & WL_SEAT_CAPABILITY_KEYBOARD) && !W.kbd) {
        W.kbd = wl_seat_get_keyboard(seat);
        wl_keyboard_add_listener(W.kbd, &kl, nullptr);
    }
}
static void seat_name(void*, wl_seat*, const char*) {}

// ---- registry ---------------------------------------------------------------
static void reg_global(void*, wl_registry* reg, uint32_t name, const char* iface, uint32_t ver) {
    if (!strcmp(iface, "wl_compositor")) {
        W.comp = static_cast<wl_compositor*>(wl_registry_bind(reg, name, &wl_compositor_interface, std::min(ver, 4u)));
    } else if (!strcmp(iface, "wl_seat")) {
        W.seat = static_cast<wl_seat*>(wl_registry_bind(reg, name, &wl_seat_interface, std::min(ver, 5u)));
        static wl_seat_listener sl{};
        sl.capabilities = seat_caps;
        sl.name = seat_name;
        wl_seat_add_listener(W.seat, &sl, nullptr);
    } else if (!strcmp(iface, "xdg_wm_base")) {
        W.wm = static_cast<wl_proxy*>(wl_registry_bind(reg, name, &xdg_wm_base_if, 1));
        static XdgWmBaseListener wl{wm_ping};
        wl_proxy_add_listener(W.wm, reinterpret_cast<void (**)(void)>(&wl), nullptr);
    }
}
static void reg_remove(void*, wl_registry*, uint32_t) {}

// ---- wl_display -> GLib main loop ------------------------------------------
struct WlSource { GSource base; GPollFD pfd; };
static gboolean src_prepare(GSource*, gint* timeout) {
    *timeout = -1;
    wl_display_dispatch_pending(W.dpy);
    wl_display_flush(W.dpy);
    return FALSE;
}
static gboolean src_check(GSource* s) {
    return (reinterpret_cast<WlSource*>(s)->pfd.revents & (G_IO_IN | G_IO_ERR | G_IO_HUP)) != 0;
}
static gboolean src_dispatch(GSource* s, GSourceFunc, gpointer) {
    auto* ws = reinterpret_cast<WlSource*>(s);
    if (ws->pfd.revents & (G_IO_ERR | G_IO_HUP)) { g_main_loop_quit(G.loop); return G_SOURCE_REMOVE; }
    if ((ws->pfd.revents & G_IO_IN) && wl_display_dispatch(W.dpy) < 0) { g_main_loop_quit(G.loop); return G_SOURCE_REMOVE; }
    wl_display_flush(W.dpy);
    return G_SOURCE_CONTINUE;
}
static GSourceFuncs kSrcFuncs = {src_prepare, src_check, src_dispatch, nullptr, nullptr, nullptr};

// ---- setup ------------------------------------------------------------------
static EGLDisplay get_egl_display() {
    auto getPlatformDisplay = reinterpret_cast<PFNEGLGETPLATFORMDISPLAYEXTPROC>(eglGetProcAddress("eglGetPlatformDisplayEXT"));
    if (getPlatformDisplay) {
        EGLDisplay d = getPlatformDisplay(EGL_PLATFORM_WAYLAND_KHR, W.dpy, nullptr);
        if (d != EGL_NO_DISPLAY) return d;
    }
    return eglGetDisplay(reinterpret_cast<EGLNativeDisplayType>(W.dpy));
}
static bool fail(const char* msg) {
    fprintf(stderr, "squinix-installer: %s\n", msg);
    return false;
}

// Returns the wpe_view_backend, or nullptr (error already printed).
static struct wpe_view_backend* create(bool windowed) {
    W.fullscreen = !windowed;
    init_xdg_interfaces();
    W.dpy = wl_display_connect(nullptr);
    if (!W.dpy) { fail("could not connect to a Wayland compositor. Run the installer inside one (e.g. `cage -- squinix-installer`)."); return nullptr; }
    W.xkb = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
    W.reg = wl_display_get_registry(W.dpy);
    static wl_registry_listener rl{};
    rl.global = reg_global;
    rl.global_remove = reg_remove;
    wl_registry_add_listener(W.reg, &rl, nullptr);
    wl_display_roundtrip(W.dpy);
    wl_display_roundtrip(W.dpy);  // seat capabilities
    if (!W.comp || !W.wm) { fail("the Wayland compositor lacks wl_compositor or xdg_wm_base."); return nullptr; }

    W.edpy = get_egl_display();
    EGLint maj = 0, min = 0;
    if (W.edpy == EGL_NO_DISPLAY || !eglInitialize(W.edpy, &maj, &min)) { fail("EGL initialisation failed."); return nullptr; }
    eglBindAPI(EGL_OPENGL_ES_API);
    const EGLint cfgAttr[] = {EGL_SURFACE_TYPE, EGL_WINDOW_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
                              EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_NONE};
    EGLConfig cfg = nullptr;
    EGLint n = 0;
    if (!eglChooseConfig(W.edpy, cfgAttr, &cfg, 1, &n) || n < 1) { fail("no suitable EGL config."); return nullptr; }
    const EGLint ctxAttr[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
    W.ectx = eglCreateContext(W.edpy, cfg, EGL_NO_CONTEXT, ctxAttr);
    if (W.ectx == EGL_NO_CONTEXT) { fail("could not create a GLES2 context."); return nullptr; }

    W.surf = wl_compositor_create_surface(W.comp);
    W.xsurf = wl_proxy_marshal_flags(W.wm, 2, &xdg_surface_if, wl_proxy_get_version(W.wm), 0, nullptr, W.surf);
    static XdgSurfaceListener xsl{xsurface_configure};
    wl_proxy_add_listener(W.xsurf, reinterpret_cast<void (**)(void)>(&xsl), nullptr);
    W.top = wl_proxy_marshal_flags(W.xsurf, 1, &xdg_toplevel_if, wl_proxy_get_version(W.xsurf), 0, nullptr);
    static XdgToplevelListener tl{top_configure, top_close};
    wl_proxy_add_listener(W.top, reinterpret_cast<void (**)(void)>(&tl), nullptr);
    wl_proxy_marshal_flags(W.top, 2, nullptr, wl_proxy_get_version(W.top), 0, "Squinix Installer");  // set_title
    wl_proxy_marshal_flags(W.top, 3, nullptr, wl_proxy_get_version(W.top), 0, "squinix-installer");  // set_app_id
    if (W.fullscreen) wl_proxy_marshal_flags(W.top, 11, nullptr, wl_proxy_get_version(W.top), 0, nullptr);  // set_fullscreen
    wl_surface_commit(W.surf);
    for (int i = 0; i < 5 && !W.configured; i++) wl_display_roundtrip(W.dpy);

    W.egl_win = wl_egl_window_create(W.surf, W.w, W.h);
    W.esurf = eglCreateWindowSurface(W.edpy, cfg, reinterpret_cast<EGLNativeWindowType>(W.egl_win), nullptr);
    if (W.esurf == EGL_NO_SURFACE || !eglMakeCurrent(W.edpy, W.esurf, W.esurf, W.ectx)) { fail("could not create the EGL window surface."); return nullptr; }
    eglSwapInterval(W.edpy, 0);
    if (!init_gl()) { fail("GLES2 setup failed (GL_OES_EGL_image is required)."); return nullptr; }

    if (!wpe_fdo_initialize_for_egl_display(W.edpy)) { fail("wpe_fdo_initialize_for_egl_display() failed."); return nullptr; }
    static wpe_view_backend_exportable_fdo_egl_client client{};
    client.export_fdo_egl_image = on_egl_image;  // the non-deprecated one (takes wpe_fdo_egl_exported_image*)
    client.export_shm_buffer = on_shm_buffer;
    W.exportable = wpe_view_backend_exportable_fdo_egl_create(&client, nullptr, (uint32_t)W.w, (uint32_t)W.h);
    if (!W.exportable) { fail("could not create the WPE exportable view backend."); return nullptr; }
    struct wpe_view_backend* vb = backend_of();
    wpe_view_backend_add_activity_state(vb, wpe_view_activity_state_visible | wpe_view_activity_state_focused | wpe_view_activity_state_in_window);

    auto* src = reinterpret_cast<WlSource*>(g_source_new(&kSrcFuncs, sizeof(WlSource)));
    src->pfd.fd = wl_display_get_fd(W.dpy);
    src->pfd.events = G_IO_IN | G_IO_ERR | G_IO_HUP;
    g_source_add_poll(&src->base, &src->pfd);
    g_source_attach(&src->base, nullptr);
    g_source_unref(&src->base);
    return vb;
}
static void destroy_backend(gpointer) {
    stop_repeat();
    if (W.exportable) wpe_view_backend_exportable_fdo_destroy(W.exportable);
    W.exportable = nullptr;
}
static void set_title(const char* t) {
    if (W.top && t && *t) wl_proxy_marshal_flags(W.top, 2, nullptr, wl_proxy_get_version(W.top), 0, t);
}

}  // namespace sqxw

static void on_title_fdo(GObject*, GParamSpec*, gpointer) { sqxw::set_title(webkit_web_view_get_title(G.view)); }
#endif

static void usage() {
    puts("Usage: squinix-installer [--simulate] [--windowed] [--debug] [--software]\n"
         "  --simulate  fake disks/Wi-Fi and a fake install (no root needed)\n"
         "  --windowed  do not go fullscreen        --debug     console to stdout, no key/menu locking\n"
         "  --software  disable GPU acceleration\n"
#if SQX_USE_FDO
         "Built with the WPEBackend-fdo backend: run it inside a Wayland compositor (e.g. cage).");
#elif SQX_USE_INTEGRATED
         "Built with the libwpe default backend (set WPE_BACKEND_LIBRARY to choose another).");
#else
         "Built with the WPEPlatform API (Wayland or DRM/KMS).");
#endif
}

int main(int argc, char** argv) {
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--simulate") opt.simulate = true;
        else if (a == "--windowed") opt.windowed = true;
        else if (a == "--debug") opt.debug = true;
        else if (a == "--software") opt.software = true;
        else { usage(); return a == "--help" || a == "-h" ? 0 : 1; }
    }
    signal(SIGPIPE, SIG_IGN);
#if SQX_USE_FDO
    // Must run before WebKit starts: pick WPEBackend-fdo as the libwpe backend
    // (the soname is tried first because the unversioned .so needs -dev).
    if (!wpe_loader_init("libWPEBackend-fdo-1.0.so.1") && !wpe_loader_init("libWPEBackend-fdo-1.0.so")) {
        fprintf(stderr, "squinix-installer: could not load libWPEBackend-fdo-1.0 (install libwpebackend-fdo-1.0-1).\n");
        return 1;
    }
#endif
    if (opt.software) {
        setenv("LIBGL_ALWAYS_SOFTWARE", "1", 1);
        setenv("GALLIUM_DRIVER", "llvmpipe", 1);
        setenv("WEBKIT_DISABLE_COMPOSITING_MODE", "1", 1);
        setenv("WEBKIT_DISABLE_DMABUF_RENDERER", "1", 1);
    }
    g_set_prgname("squinix-installer");
    g_set_application_name("Squinix Installer");
    G.os_name = read_os_name();
    load_languages();
    detect_default_lang();

    std::string fatal;
    if (!opt.simulate) {
        if (geteuid() != 0) fatal = "The installer must run as root.";
        for (const char* t : {"debootstrap", "mkfs.xfs", "mkfs.ext4", "mkfs.vfat", "pvcreate", "vgcreate", "lvcreate", "parted",
                              "cryptsetup", "wipefs", "wget", "efibootmgr", "lsblk", "blkid", "chroot", "mount", "umount"})
            if (fatal.empty() && !which(t)) fatal = std::string("Missing tool: ") + t;
    }

    G.loop = g_main_loop_new(nullptr, FALSE);
    WebKitNetworkSession* session = webkit_network_session_new_ephemeral();
    WebKitWebContext* ctx = WEBKIT_WEB_CONTEXT(g_object_new(WEBKIT_TYPE_WEB_CONTEXT, nullptr));
    webkit_web_context_register_uri_scheme(ctx, "squinix", on_scheme, nullptr, nullptr);
    G_GNUC_BEGIN_IGNORE_DEPRECATIONS
    WebKitSecurityManager* sec = webkit_web_context_get_security_manager(ctx);
    webkit_security_manager_register_uri_scheme_as_secure(sec, "squinix");
    webkit_security_manager_register_uri_scheme_as_cors_enabled(sec, "squinix");
    G_GNUC_END_IGNORE_DEPRECATIONS

    WebKitUserContentManager* ucm = webkit_user_content_manager_new();
    json pre = {{"osName", G.os_name}, {"languages", lang_list()}, {"lang", G.default_lang}};
    std::string shim = replace_all(replace_all(kShimJs, "@@CONFIG@@", js_val(pre)), "@@DEBUG@@", opt.debug ? "true" : "false");
    WebKitUserScript* us = webkit_user_script_new(shim.c_str(), WEBKIT_USER_CONTENT_INJECT_TOP_FRAME, WEBKIT_USER_SCRIPT_INJECT_AT_DOCUMENT_START, nullptr, nullptr);
    webkit_user_content_manager_add_script(ucm, us);
    webkit_user_script_unref(us);
    WebKitUserStyleSheet* css = webkit_user_style_sheet_new(kPolishCss, WEBKIT_USER_CONTENT_INJECT_TOP_FRAME, WEBKIT_USER_STYLE_LEVEL_USER, nullptr, nullptr);
    webkit_user_content_manager_add_style_sheet(ucm, css);
    webkit_user_style_sheet_unref(css);
    webkit_user_content_manager_register_script_message_handler(ucm, "squinix", nullptr);
    g_signal_connect(ucm, "script-message-received::squinix", G_CALLBACK(on_message), nullptr);

    WebKitSettings* st = webkit_settings_new();
    webkit_settings_set_enable_developer_extras(st, opt.debug);
    webkit_settings_set_enable_write_console_messages_to_stdout(st, opt.debug);
    webkit_settings_set_enable_smooth_scrolling(st, TRUE);

#if SQUINIX_WPE_PLATFORM
    // WebKitWPE: the view must be created with an explicit WPEPlatform "display".
    // Creating it with neither "display" nor a libwpe "backend" makes WebKit take
    // the legacy code path with a NULL backend, which logs
    //   "webkit_web_view_backend_get_wpe_backend: assertion 'viewBackend' failed"
    // and then segfaults (this is what happens with libwpewebkit built without
    // ENABLE_WPE_PLATFORM, e.g. the stock Debian package).
    GObjectClass* viewClass = static_cast<GObjectClass*>(g_type_class_ref(WEBKIT_TYPE_WEB_VIEW));
    bool hasDisplayProp = viewClass && g_object_class_find_property(viewClass, "display") != nullptr;
    if (viewClass) g_type_class_unref(viewClass);
    if (!hasDisplayProp) {
        if (!fatal.empty()) fprintf(stderr, "squinix-installer: %s\n", fatal.c_str());
        fprintf(stderr,
            "squinix-installer: WPE WebKit %u.%u.%u has no WPEPlatform support.\n"
            "This installer needs WPE WebKit built with -DENABLE_WPE_PLATFORM=ON "
            "(default since WPE WebKit 2.54), or build it with "
            "-Dbackend=fdo (or -Dbackend=integrated) to use the legacy libwpe API.\n",
            webkit_get_major_version(), webkit_get_minor_version(), webkit_get_micro_version());
        return 1;
    }
    WPEDisplay* display = wpe_display_get_default();
    if (!display) {
        if (!fatal.empty()) fprintf(stderr, "squinix-installer: %s\n", fatal.c_str());
        fprintf(stderr, "squinix-installer: could not open a display (Wayland or DRM/KMS). "
                        "Run the installer inside a graphical session.\n");
        return 1;
    }
    G.view = WEBKIT_WEB_VIEW(g_object_new(WEBKIT_TYPE_WEB_VIEW, "display", display,
                                          "web-context", ctx, "network-session", session,
                                          "settings", st, "user-content-manager", ucm, nullptr));
#else
#if SQX_USE_FDO
    // Legacy libwpe + WPEBackend-fdo (-Dbackend=fdo), e.g. Debian trixie.
    // The installer presents the frames itself (see namespace sqxw).
    struct wpe_view_backend* wpeBackend = sqxw::create(opt.windowed);
    if (!wpeBackend) {
        if (!fatal.empty()) fprintf(stderr, "squinix-installer: %s\n", fatal.c_str());
        return 1;
    }
    WebKitWebViewBackend* backend = webkit_web_view_backend_new(wpeBackend, sqxw::destroy_backend, nullptr);
#else
    // Legacy libwpe, backend picked by the libwpe loader (-Dbackend=integrated):
    // libWPEBackend-default.so or the library named in $WPE_BACKEND_LIBRARY.
    struct wpe_view_backend* wpeBackend = wpe_view_backend_create();
    if (!wpeBackend) {
        if (!fatal.empty()) fprintf(stderr, "squinix-installer: %s\n", fatal.c_str());
        fprintf(stderr, "squinix-installer: could not create a WPE view backend "
                        "(install a libwpe backend such as WPEBackend-fdo or set WPE_BACKEND_LIBRARY).\n");
        return 1;
    }
    WebKitWebViewBackend* backend = webkit_web_view_backend_new(wpeBackend, destroy_wpe_backend, wpeBackend);
#endif
    G.view = WEBKIT_WEB_VIEW(g_object_new(WEBKIT_TYPE_WEB_VIEW, "backend", backend,
                                          "web-context", ctx, "network-session", session,
                                          "settings", st, "user-content-manager", ucm, nullptr));
#endif
    g_object_unref(st);
    if (!G.view) {
        fprintf(stderr, "squinix-installer: could not create the web view.\n");
        return 1;
    }

#if SQUINIX_WPE_PLATFORM
    if (WPEView* wv = webkit_web_view_get_wpe_view(G.view)) {
        g_signal_connect(wpe_view_get_display(wv), "disconnected", G_CALLBACK(on_display_disconnected), nullptr);
        if (WPEToplevel* tl = wpe_view_get_toplevel(wv)) {
            wpe_toplevel_set_title(tl, "Squinix Installer");
            if (opt.windowed) wpe_toplevel_resize(tl, 1280, 800);
            else wpe_toplevel_fullscreen(tl);
        }
    }
#endif
    g_signal_connect(G.view, "load-changed", G_CALLBACK(on_load_changed), nullptr);
    g_signal_connect(G.view, "decide-policy", G_CALLBACK(on_policy), nullptr);
#if SQUINIX_WPE_PLATFORM
    g_signal_connect(G.view, "notify::title", G_CALLBACK(on_title), nullptr);
#elif SQX_USE_FDO
    g_signal_connect(G.view, "notify::title", G_CALLBACK(on_title_fdo), nullptr);
#endif
    g_signal_connect(G.view, "close", G_CALLBACK(on_close), nullptr);

    if (!fatal.empty()) {
        std::string page = message_page("Squinix Installer", fatal, true);
        webkit_web_view_load_html(G.view, page.c_str(), "squinix://app/");
    } else {
        webkit_web_view_load_uri(G.view, kAppUri);
        async([] { apply_system_defaults(); });
    }
    g_main_loop_run(G.loop);
    g_object_unref(G.view);
    return 0;
}
