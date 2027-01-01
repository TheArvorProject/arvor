// The Arvor Project, 2026.
// Maintainer: Hludwig Grunwil (@hludwig-grunwil) Note: Compile it with GCC 16 or an compiler which supports C++26.
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cctype>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <expected>
#include <filesystem>
#include <format>
#include <fstream>
#include <future>
#include <initializer_list>
#include <iostream>
#include <map>
#include <memory>
#include <meta>
#include <mutex>
#include <optional>
#include <print>
#include <set>
#include <span>
#include <sstream>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <unistd.h>

#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#include <curl/curl.h>

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "Weld needs OpenSSL 3.5 or newer (SLH-DSA support)"
#endif

#include <apt-pkg/acquire.h>
#include <apt-pkg/acquire-item.h>
#include <apt-pkg/algorithms.h>
#include <apt-pkg/cachefile.h>
#include <apt-pkg/clean.h>
#include <apt-pkg/configuration.h>
#include <apt-pkg/debfile.h>
#include <apt-pkg/depcache.h>
#include <apt-pkg/error.h>
#include <apt-pkg/fileutl.h>
#include <apt-pkg/init.h>
#include <apt-pkg/install-progress.h>
#include <apt-pkg/packagemanager.h>
#include <apt-pkg/pkgsystem.h>
#include <apt-pkg/pkgrecords.h>
#include <apt-pkg/sourcelist.h>
#include <apt-pkg/tagfile.h>
#include <apt-pkg/update.h>
#include <apt-pkg/upgrade.h>
#include <apt-pkg/version.h>

#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif

#ifndef PR_SET_SECCOMP
#define PR_SET_SECCOMP 22
#endif

#ifndef SECCOMP_MODE_FILTER
#define SECCOMP_MODE_FILTER 2
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

#ifndef SECCOMP_RET_ERRNO
#define SECCOMP_RET_ERRNO 0x00050000U
#endif

#ifndef SECCOMP_RET_ALLOW
#define SECCOMP_RET_ALLOW 0x7fff0000U
#endif

#ifndef SECCOMP_RET_DATA
#define SECCOMP_RET_DATA 0x0000ffffU
#endif

#ifndef AUDIT_ARCH_X86_64
#define AUDIT_ARCH_X86_64 0xc000003e
#endif

#ifndef AUDIT_ARCH_AARCH64
#define AUDIT_ARCH_AARCH64 0xc00000b7
#endif

#ifndef AUDIT_ARCH_I386
#define AUDIT_ARCH_I386 0x40000003
#endif

#ifndef AUDIT_ARCH_ARM
#define AUDIT_ARCH_ARM 0x40000028
#endif

#ifndef AUDIT_ARCH_RISCV64
#define AUDIT_ARCH_RISCV64 0xc00000f3
#endif

#ifndef AUDIT_ARCH_PPC64LE
#define AUDIT_ARCH_PPC64LE 0xc0000015
#endif

#ifndef AUDIT_ARCH_S390X
#define AUDIT_ARCH_S390X 0xc0000016
#endif

#if defined(__x86_64__)
#define SECCOMP_TARGET_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define SECCOMP_TARGET_ARCH AUDIT_ARCH_AARCH64
#elif defined(__i386__)
#define SECCOMP_TARGET_ARCH AUDIT_ARCH_I386
#elif defined(__arm__)
#define SECCOMP_TARGET_ARCH AUDIT_ARCH_ARM
#elif defined(__riscv) && __riscv_xlen == 64
#define SECCOMP_TARGET_ARCH AUDIT_ARCH_RISCV64
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define SECCOMP_TARGET_ARCH AUDIT_ARCH_PPC64LE
#elif defined(__s390x__)
#define SECCOMP_TARGET_ARCH AUDIT_ARCH_S390X
#else
#define SECCOMP_TARGET_ARCH 0
#endif

#ifndef CLONE_NEWNS
#define CLONE_NEWNS 0x00020000
#endif
#ifndef CLONE_NEWUTS
#define CLONE_NEWUTS 0x04000000
#endif
#ifndef CLONE_NEWIPC
#define CLONE_NEWIPC 0x08000000
#endif

#ifndef _LINUX_CAPABILITY_VERSION_3
#define _LINUX_CAPABILITY_VERSION_3 0x20080522
#endif

#ifndef CAP_CHOWN
#define CAP_CHOWN 0
#endif
#ifndef CAP_DAC_OVERRIDE
#define CAP_DAC_OVERRIDE 1
#endif
#ifndef CAP_FOWNER
#define CAP_FOWNER 3
#endif
#ifndef CAP_FSETID
#define CAP_FSETID 4
#endif
#ifndef CAP_KILL
#define CAP_KILL 5
#endif
#ifndef CAP_SETGID
#define CAP_SETGID 6
#endif
#ifndef CAP_SETUID
#define CAP_SETUID 7
#endif
#ifndef CAP_SETPCAP
#define CAP_SETPCAP 8
#endif
#ifndef CAP_NET_BIND_SERVICE
#define CAP_NET_BIND_SERVICE 10
#endif
#ifndef CAP_NET_RAW
#define CAP_NET_RAW 13
#endif
#ifndef CAP_SYS_CHROOT
#define CAP_SYS_CHROOT 18
#endif
#ifndef CAP_MKNOD
#define CAP_MKNOD 27
#endif
#ifndef CAP_AUDIT_WRITE
#define CAP_AUDIT_WRITE 29
#endif
#ifndef CAP_SETFCAP
#define CAP_SETFCAP 31
#endif

namespace fs = std::filesystem;

namespace {

std::mutex g_cout_mutex;

class FdGuard {
public:
    FdGuard() = default;
    explicit FdGuard(int fd) noexcept : fd_(fd) {}
    FdGuard(const FdGuard&) = delete;
    FdGuard& operator=(const FdGuard&) = delete;
    FdGuard(FdGuard&& other) noexcept : fd_(other.release()) {}
    FdGuard& operator=(FdGuard&& other) noexcept {
        if (this != &other) reset(other.release());
        return *this;
    }
    ~FdGuard() { reset(); }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }
    explicit operator bool() const noexcept { return valid(); }
    [[nodiscard]] int release() noexcept {
        int fd = fd_;
        fd_ = -1;
        return fd;
    }
    void reset(int fd = -1) noexcept {
        if (fd_ >= 0) ::close(fd_);
        fd_ = fd;
    }

private:
    int fd_ = -1;
};

struct DirDeleter {
    void operator()(DIR* d) const noexcept { closedir(d); }
};
struct FileDeleter {
    void operator()(FILE* f) const noexcept { fclose(f); }
};
struct BioDeleter {
    void operator()(BIO* b) const noexcept { BIO_free_all(b); }
};
struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* c) const noexcept { EVP_MD_CTX_free(c); }
};
struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* k) const noexcept { EVP_PKEY_free(k); }
};
struct CurlDeleter {
    void operator()(CURL* c) const noexcept { curl_easy_cleanup(c); }
};

using DirPtr      = std::unique_ptr<DIR, DirDeleter>;
using FilePtr     = std::unique_ptr<FILE, FileDeleter>;
using BioPtr      = std::unique_ptr<BIO, BioDeleter>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;
using EvpPkeyPtr  = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using CurlPtr     = std::unique_ptr<CURL, CurlDeleter>;

class SignalBlockGuard {
public:
    explicit SignalBlockGuard(const sigset_t& block) {
        pthread_sigmask(SIG_BLOCK, &block, &old_mask_);
    }
    SignalBlockGuard(const SignalBlockGuard&) = delete;
    SignalBlockGuard& operator=(const SignalBlockGuard&) = delete;
    ~SignalBlockGuard() { pthread_sigmask(SIG_SETMASK, &old_mask_, nullptr); }

private:
    sigset_t old_mask_{};
};

}

namespace lang {

constexpr std::string_view kLanguagesDir = "/etc/weld/languages";
constexpr std::uint64_t kMaxLanguageFile = 4ULL * 1024 * 1024;

struct SvHash {
    using is_transparent = void;
    std::size_t operator()(std::string_view s) const noexcept {
        return std::hash<std::string_view>{}(s);
    }
};
struct SvEq {
    using is_transparent = void;
    bool operator()(std::string_view a, std::string_view b) const noexcept { return a == b; }
};
using MessageMap = std::unordered_map<std::string, std::string, SvHash, SvEq>;

struct JsonValue {
    enum class Kind { Null, Bool, Number, String, Array, Object };
    Kind kind = Kind::Null;
    bool boolean = false;
    std::string text;
    std::vector<JsonValue> items;
    std::vector<std::pair<std::string, JsonValue>> fields;
};

class JsonParser {
public:
    explicit JsonParser(std::string_view data) : data_(data) {}
    bool parse(JsonValue& out) {
        if (!value(out)) return false;
        skip_ws();
        return pos_ == data_.size();
    }
private:
    std::string_view data_;
    std::size_t pos_ = 0;
    int depth_ = 0;

    void skip_ws() {
        while (pos_ < data_.size()) {
            char c = data_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') ++pos_;
            else break;
        }
    }
    bool eat(char c) {
        if (pos_ < data_.size() && data_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }
    bool word(std::string_view w) {
        if (data_.substr(pos_, w.size()) == w) {
            pos_ += w.size();
            return true;
        }
        return false;
    }
    bool value(JsonValue& out) {
        if (depth_ > 24) return false;
        skip_ws();
        if (pos_ >= data_.size()) return false;
        char c = data_[pos_];
        if (c == '{') return object(out);
        if (c == '[') return array(out);
        if (c == '"') return string_value(out);
        if (word("true")) { out = {}; out.kind = JsonValue::Kind::Bool; out.boolean = true; return true; }
        if (word("false")) { out = {}; out.kind = JsonValue::Kind::Bool; return true; }
        if (word("null")) { out = {}; out.kind = JsonValue::Kind::Null; return true; }
        return number(out);
    }
    bool object(JsonValue& out) {
        if (!eat('{')) return false;
        ++depth_;
        out = {};
        out.kind = JsonValue::Kind::Object;
        bool ok = false;
        if (eat('}')) {
            ok = true;
        } else {
            while (true) {
                skip_ws();
                JsonValue key;
                if (!string_value(key)) break;
                skip_ws();
                if (!eat(':')) break;
                JsonValue val;
                if (!value(val)) break;
                out.fields.emplace_back(key.text, std::move(val));
                skip_ws();
                if (eat(',')) continue;
                ok = eat('}');
                break;
            }
        }
        --depth_;
        return ok;
    }
    bool array(JsonValue& out) {
        if (!eat('[')) return false;
        ++depth_;
        out = {};
        out.kind = JsonValue::Kind::Array;
        bool ok = false;
        if (eat(']')) {
            ok = true;
        } else {
            while (true) {
                JsonValue val;
                if (!value(val)) break;
                out.items.push_back(std::move(val));
                skip_ws();
                if (eat(',')) continue;
                ok = eat(']');
                break;
            }
        }
        --depth_;
        return ok;
    }
    bool string_value(JsonValue& out) {
        if (!eat('"')) return false;
        out = {};
        out.kind = JsonValue::Kind::String;
        std::string& s = out.text;
        while (pos_ < data_.size()) {
            char c = data_[pos_];
            if (c == '"') {
                ++pos_;
                return true;
            }
            if (static_cast<unsigned char>(c) < 0x20) return false;
            if (c != '\\') {
                s.push_back(c);
                ++pos_;
                continue;
            }
            ++pos_;
            if (pos_ >= data_.size()) return false;
            char e = data_[pos_++];
            switch (e) {
                case '"': s.push_back('"'); break;
                case '\\': s.push_back('\\'); break;
                case '/': s.push_back('/'); break;
                case 'b': s.push_back('\b'); break;
                case 'f': s.push_back('\f'); break;
                case 'n': s.push_back('\n'); break;
                case 'r': s.push_back('\r'); break;
                case 't': s.push_back('\t'); break;
                case 'u': {
                    std::uint32_t cp = 0;
                    if (!hex4(cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (pos_ + 1 >= data_.size() || data_[pos_] != '\\' || data_[pos_ + 1] != 'u') return false;
                        pos_ += 2;
                        std::uint32_t low = 0;
                        if (!hex4(low)) return false;
                        if (low < 0xDC00 || low > 0xDFFF) return false;
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        return false;
                    }
                    append_utf8(s, cp);
                    break;
                }
                default:
                    return false;
            }
        }
        return false;
    }
    bool number(JsonValue& out) {
        const std::size_t start = pos_;
        eat('-');
        const std::size_t int_begin = pos_;
        while (pos_ < data_.size() && std::isdigit(static_cast<unsigned char>(data_[pos_]))) ++pos_;
        if (pos_ == int_begin) return false;
        if (eat('.')) {
            const std::size_t frac_begin = pos_;
            while (pos_ < data_.size() && std::isdigit(static_cast<unsigned char>(data_[pos_]))) ++pos_;
            if (pos_ == frac_begin) return false;
        }
        if (eat('e') || eat('E')) {
            eat('+');
            eat('-');
            const std::size_t exp_begin = pos_;
            while (pos_ < data_.size() && std::isdigit(static_cast<unsigned char>(data_[pos_]))) ++pos_;
            if (pos_ == exp_begin) return false;
        }
        out = {};
        out.kind = JsonValue::Kind::Number;
        out.text = std::string{data_.substr(start, pos_ - start)};
        return true;
    }
    bool hex4(std::uint32_t& out) {
        if (pos_ + 4 > data_.size()) return false;
        std::uint32_t v = 0;
        for (std::size_t i = 0; i < 4; ++i) {
            char c = data_[pos_++];
            v <<= 4;
            if (c >= '0' && c <= '9') v += static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v += static_cast<std::uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v += static_cast<std::uint32_t>(c - 'A' + 10);
            else return false;
        }
        out = v;
        return true;
    }
    static void append_utf8(std::string& s, std::uint32_t cp) {
        if (cp < 0x80) {
            s.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            s.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            s.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            s.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            s.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            s.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            s.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            s.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            s.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            s.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
};

const JsonValue* find_field(const JsonValue& obj, std::string_view name) {
    if (obj.kind != JsonValue::Kind::Object) return nullptr;
    for (const auto& field : obj.fields) {
        if (field.first == name) return &field.second;
    }
    return nullptr;
}

std::string ascii_lower(std::string_view s) {
    std::string r;
    r.reserve(s.size());
    for (char c : s) {
        r.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return r;
}

std::vector<std::string> locale_candidates(std::string_view raw) {
    std::string s{raw};
    if (auto at = s.find('@'); at != std::string::npos) s.resize(at);
    std::string low = ascii_lower(s);
    std::vector<std::string> out;
    if (low.empty()) return out;
    out.push_back(low);
    std::string base = low;
    if (auto dot = base.find('.'); dot != std::string::npos) base.resize(dot);
    if (base != low) out.push_back(base);
    std::string only = base;
    if (auto us = only.find('_'); us != std::string::npos) only.resize(us);
    if (only != base) out.push_back(only);
    return out;
}

std::string locale_from_env() {
    for (const char* var : {"LC_ALL", "LC_MESSAGES", "LANG"}) {
        const char* v = std::getenv(var);
        if (v == nullptr) continue;
        std::string s{v};
        auto start = s.find_first_not_of(" \t");
        if (start == std::string::npos) continue;
        auto end = s.find_last_not_of(" \t");
        s = s.substr(start, end - start + 1);
        std::string low = ascii_lower(s);
        if (low == "c" || low == "posix" || low.starts_with("c.") || low.starts_with("posix.")) return {};
        return s;
    }
    return {};
}

struct LanguageCatalog {
    std::string name;
    MessageMap messages;
    std::set<std::string> matches;
};

bool read_language_file(const std::string& path, std::string& content) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    in.seekg(0, std::ios::end);
    std::streamoff size = in.tellg();
    if (size < 0 || static_cast<std::uint64_t>(size) > kMaxLanguageFile) return false;
    in.seekg(0, std::ios::beg);
    content.resize(static_cast<std::size_t>(size));
    if (size > 0) in.read(content.data(), size);
    return in.good() || in.gcount() == size;
}

std::size_t count_format_fields(std::string_view fmt) {
    std::size_t count = 0;
    int depth = 0;
    for (std::size_t i = 0; i < fmt.size(); ++i) {
        char c = fmt[i];
        if (c == '{') {
            if (i + 1 < fmt.size() && fmt[i + 1] == '{') { ++i; continue; }
            if (depth == 0) ++count;
            ++depth;
        } else if (c == '}') {
            if (i + 1 < fmt.size() && fmt[i + 1] == '}') { ++i; continue; }
            if (depth > 0) --depth;
        }
    }
    return count;
}

bool load_language_catalog(const std::string& dir_name, LanguageCatalog& out) {
    const std::string json_path = std::string{kLanguagesDir} + "/" + dir_name + "/" + dir_name + ".json";
    std::string content;
    if (!read_language_file(json_path, content)) return false;
    JsonValue root;
    if (!JsonParser{content}.parse(root) || root.kind != JsonValue::Kind::Object) return false;
    const JsonValue* locales = find_field(root, "locales");
    if (locales == nullptr || locales->kind != JsonValue::Kind::Array) return false;
    for (const JsonValue& item : locales->items) {
        if (item.kind != JsonValue::Kind::String || item.text.empty()) continue;
        for (const std::string& cand : locale_candidates(item.text)) out.matches.insert(cand);
    }
    if (out.matches.empty()) return false;
    for (const std::string& cand : locale_candidates(dir_name)) out.matches.insert(cand);
    out.name = dir_name;
    const JsonValue* messages = find_field(root, "messages");
    if (messages != nullptr && messages->kind == JsonValue::Kind::Object) {
        for (const auto& field : messages->fields) {
            if (field.second.kind != JsonValue::Kind::String) continue;
            if (field.first.empty() || field.second.text.empty()) continue;
            if (count_format_fields(field.first) != count_format_fields(field.second.text)) continue;
            out.messages.emplace(field.first, field.second.text);
        }
    }
    return true;
}

MessageMap load_selected_messages() {
    MessageMap selected;
    const std::string want = locale_from_env();
    if (want.empty()) return selected;
    const std::vector<std::string> request = locale_candidates(want);
    std::vector<LanguageCatalog> catalogs;
    DirPtr dir{opendir(std::string{kLanguagesDir}.c_str())};
    if (dir) {
        for (struct dirent* entry = readdir(dir.get()); entry != nullptr;
             entry = readdir(dir.get())) {
            std::string_view name = entry->d_name;
            if (name == "." || name == "..") continue;
            LanguageCatalog catalog;
            if (load_language_catalog(std::string{name}, catalog)) catalogs.push_back(std::move(catalog));
        }
        std::sort(catalogs.begin(), catalogs.end(),
                  [](const LanguageCatalog& a, const LanguageCatalog& b) { return a.name < b.name; });
    }
    for (const std::string& cand : request) {
        for (LanguageCatalog& catalog : catalogs) {
            if (catalog.matches.count(cand) != 0) return std::move(catalog.messages);
        }
    }
    return selected;
}

std::string_view translate(std::string_view key) {
    static const MessageMap messages = load_selected_messages();
    auto it = messages.find(key);
    if (it != messages.end()) return it->second;
    return key;
}

}

template <typename... Args>
void tprint(std::FILE* stream, std::format_string<Args...> fmt, const Args&... args) {
    const std::string_view key = fmt.get();
    const std::string_view msg = lang::translate(key);
    if (msg == key) {
        std::vprint_nonunicode(stream, key, std::make_format_args(args...));
        return;
    }
    try {
        std::vprint_nonunicode(stream, msg, std::make_format_args(args...));
    } catch (const std::format_error&) {
        std::vprint_nonunicode(stream, key, std::make_format_args(args...));
    }
}

template <typename... Args>
void tprint(std::format_string<Args...> fmt, const Args&... args) {
    tprint(stdout, fmt, args...);
}

template <typename... Args>
std::string tformat(std::format_string<Args...> fmt, const Args&... args) {
    const std::string_view key = fmt.get();
    const std::string_view msg = lang::translate(key);
    if (msg == key) return std::vformat(key, std::make_format_args(args...));
    try {
        return std::vformat(msg, std::make_format_args(args...));
    } catch (const std::format_error&) {
        return std::vformat(key, std::make_format_args(args...));
    }
}

template <typename... Args>
void safe_log(Args&&... args) {
    std::lock_guard<std::mutex> lock(g_cout_mutex);
    (std::cout << ... << std::forward<Args>(args));
    std::cout.flush();
}

void log_error(std::string_view msg) {
    std::lock_guard<std::mutex> lock(g_cout_mutex);
    tprint(stderr, "E: {}\n", lang::translate(msg));
}

void log_warning(std::string_view msg) {
    std::lock_guard<std::mutex> lock(g_cout_mutex);
    tprint(stderr, "W: {}\n", lang::translate(msg));
}

namespace {

constexpr std::string_view kWeldVersion = "7.0.0";
constexpr std::string_view kSnapLvName = "weld";
constexpr std::string_view kTreeRoot = "/.gslsm/weld";
constexpr std::string_view kGslsmBin = "/usr/bin/gslsm";
constexpr std::string_view kGslsmSnapshotsDir = "/.gslsm/snapshots";
constexpr std::string_view kGslsmMetaName = "meta";

constexpr std::string_view kWeldEtcDir = "/etc/weld";
constexpr std::string_view kWeldSourcesFile = "/etc/weld/sources.list";
constexpr std::string_view kWeldSourcesDir = "/etc/weld/sources.list.d";
constexpr std::string_view kWeldCacheDir = "/etc/weld/cache";
constexpr std::string_view kWeldTrustedKeysDir = "/etc/weld/trusted_keys";

constexpr std::string_view kWeldIndexFileName = "index.wrpl";

constexpr std::string_view kArvorUpdatesBaseUrl = "https://thearvorproject.github.io/updates/arvor";
constexpr std::string_view kArvorWeldRepoBaseUrl = "https://thearvorindex.github.io/repo-arvorlinux-";

constexpr std::size_t kWeldMinMemMb = 256;
constexpr std::size_t kWeldMaxMetadataSize = 8ULL * 1024 * 1024;
constexpr std::size_t kWeldMaxDownloadSize = 1024ULL * 1024 * 1024;

const std::string g_tree_root{kTreeRoot};
const std::string g_gslsm_bin{kGslsmBin};
const std::string g_gslsm_snapshots_dir{kGslsmSnapshotsDir};
const std::string g_weld_etc_dir{kWeldEtcDir};
const std::string g_weld_sources_file{kWeldSourcesFile};
const std::string g_weld_sources_dir{kWeldSourcesDir};
const std::string g_weld_cache_dir{kWeldCacheDir};
const std::string g_weld_trusted_keys_dir{kWeldTrustedKeysDir};

bool g_assume_yes = false;
bool g_force_reinstall = false;
bool g_simulate_mode = false;
bool g_on_reboot = false;
bool g_host_applied = false;
bool g_reboot_merge_pending = false;

std::atomic<bool> g_sandbox_active{false};
std::atomic<int> g_dpkg_lock_fd{-1};

std::string g_cached_root_dev;
std::string g_cached_vg_name;
std::string g_cached_snap_dev;
std::once_flag g_cleanup_once;

}

std::string weld_arch() {
#if defined(__x86_64__)
    return "amd64";
#elif defined(__aarch64__)
    return "arm64";
#elif defined(__i386__)
    return "i386";
#elif defined(__arm__)
    return "armhf";
#elif defined(__riscv) && __riscv_xlen == 64
    return "riscv64";
#elif defined(__powerpc64__)
    return "ppc64el";
#elif defined(__s390x__)
    return "s390x";
#else
    return "unknown";
#endif
}

std::string weld_version_str() {
    return tformat("Weld {} ({})", kWeldVersion, weld_arch());
}

std::string trim(std::string_view s) {
    constexpr std::string_view kWhitespace = " \n\r\t";
    auto start = s.find_first_not_of(kWhitespace);
    if (start == std::string_view::npos) return {};
    auto end = s.find_last_not_of(kWhitespace);
    std::string r{s.substr(start, end - start + 1)};
    return r;
}

std::string to_lower_copy(std::string_view s) {
    std::string r;
    r.reserve(s.size());
    std::ranges::transform(s, std::back_inserter(r),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return r;
}

std::span<const unsigned char> as_bytes(std::string_view s) {
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

std::string hex_encode(std::span<const unsigned char> data) {
    static constexpr std::string_view kHex = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (auto b : data) {
        out.push_back(kHex[(b >> 4) & 0xF]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

std::string format_bytes(std::uint64_t bytes) {
    if (bytes < 1024) return tformat("{} B", bytes);
    if (bytes < 1024ULL * 1024) {
        return tformat("{:.2f} KB", static_cast<double>(bytes) / 1024.0);
    }
    if (bytes < 1024ULL * 1024 * 1024) {
        return tformat("{:.2f} MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
    }
    return tformat("{:.2f} GB", static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
}

std::string strip_inline_comment(std::string_view line) {
    std::string result;
    result.reserve(line.size());
    bool in_string = false;
    char string_quote = '\0';
    char prev = ' ';
    for (std::size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (in_string) {
            result.push_back(c);
            if (c == string_quote) in_string = false;
        } else if (c == '"' || c == '\'') {
            in_string = true;
            string_quote = c;
            result.push_back(c);
        } else if (c == '#' && (i == 0 || prev == ' ' || prev == '\t')) {
            break;
        } else {
            result.push_back(c);
        }
        prev = c;
    }
    return result;
}

std::string strip_quotes(std::string_view value) {
    if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
        return std::string{value.substr(1, value.size() - 2)};
    }
    if (value.size() >= 2 && value.front() == '\'' && value.back() == '\'') {
        return std::string{value.substr(1, value.size() - 2)};
    }
    return std::string{value};
}

[[maybe_unused]]
bool path_is_directory(std::string_view path) {
    struct stat st{};
    return stat(std::string{path}.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool path_is_regular_file(std::string_view path) {
    struct stat st{};
    return stat(std::string{path}.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

std::string path_basename(std::string_view path) {
    auto pos = path.find_last_of('/');
    if (pos == std::string_view::npos) return std::string{path};
    return std::string{path.substr(pos + 1)};
}

bool is_valid_package_name(std::string_view name) {
    if (name.empty() || name.size() > 256) return false;
    if (name[0] == '-' || name[0] == '=' || name[0] == '/' || name[0] == ':') return false;
    if (name[0] == '.' && name.size() > 1 && name[1] == '.') return false;
    for (char c : name) {
        if (c == '=' || c == '/' || c == ':' || c == '\0' || c == '\n' || c == '\r' || c == ' ' || c == '\t') {
            return false;
        }
    }
    if (name.find("..") != std::string_view::npos) return false;
    return true;
}

struct PackageSpec {
    std::string name;
    std::string version;
    std::string arch;

    [[nodiscard]] bool has_version() const noexcept { return !version.empty(); }
    [[nodiscard]] std::string cache_lookup_name() const {
        if (arch.empty() || arch == "all" || arch == "any" || arch == "source") return name;
        return name + ":" + arch;
    }
    [[nodiscard]] std::string apt_argument() const {
        std::string q = cache_lookup_name();
        if (!version.empty()) q += "=" + version;
        return q;
    }
};

bool parse_package_spec(std::string_view raw, PackageSpec& out) {
    out = {};
    if (raw.empty() || raw.size() > 512) return false;
    if (raw.ends_with(".deb")) return false;
    auto eq = raw.find('=');
    if (eq == std::string_view::npos) {
        if (!is_valid_package_name(raw)) return false;
        out.name = std::string{raw};
        return true;
    }
    std::string_view name = raw.substr(0, eq);
    std::string_view rest = raw.substr(eq + 1);
    if (!is_valid_package_name(name)) return false;
    if (rest.empty() || rest.size() > 256) return false;
    for (char c : rest) {
        if (c == '=' || c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\0' || c == '/' || c == ':') return false;
    }
    out.name = std::string{name};
    static constexpr std::array<std::string_view, 12> kKnownArches = {
        "amd64", "arm64", "i386", "armhf", "armel", "riscv64",
        "ppc64el", "s390x", "x32", "all", "any", "source",
    };
    auto us = rest.rfind('_');
    if (us != std::string_view::npos && us > 0 && us + 1 < rest.size()) {
        std::string_view maybe_arch = rest.substr(us + 1);
        for (std::string_view a : kKnownArches) {
            if (a == maybe_arch) {
                out.version = std::string{rest.substr(0, us)};
                out.arch = std::string{maybe_arch};
                break;
            }
        }
    }
    if (out.version.empty()) out.version = std::string{rest};
    return true;
}

bool is_safe_argument(std::string_view arg) {
    if (arg.empty()) return false;
    if (arg.find('\0') != std::string_view::npos) return false;
    if (arg.find('\n') != std::string_view::npos) return false;
    if (arg.find('\r') != std::string_view::npos) return false;
    return true;
}

bool is_safe_device_path(std::string_view path) {
    if (path.empty()) return false;
    if (path[0] != '/') return false;
    if (path.find("..") != std::string_view::npos) return false;
    if (path.find('\0') != std::string_view::npos) return false;
    if (path.find('\n') != std::string_view::npos) return false;
    if (path.size() > 4096) return false;
    if (path.find(' ') != std::string_view::npos) return false;
    if (path.find(';') != std::string_view::npos) return false;
    if (path.find('|') != std::string_view::npos) return false;
    if (path.find('&') != std::string_view::npos) return false;
    if (path.find('$') != std::string_view::npos) return false;
    if (path.find('`') != std::string_view::npos) return false;
    if (path.find("()") != std::string_view::npos) return false;
    if (path.find('<') != std::string_view::npos) return false;
    if (path.find('>') != std::string_view::npos) return false;
    if (path.find('\\') != std::string_view::npos) return false;
    return true;
}

[[maybe_unused]]
std::string sanitize_filename(std::string_view raw) {
    auto pos_slash = raw.find_last_of('/');
    std::string base = (pos_slash == std::string_view::npos)
        ? std::string{raw}
        : std::string{raw.substr(pos_slash + 1)};
    auto start = base.find_first_not_of(" \n\r\t");
    std::string cleaned = (start == std::string::npos)
        ? std::string{}
        : base.substr(start, base.find_last_not_of(" \n\r\t") - start + 1);
    std::string safe;
    safe.reserve(cleaned.size());
    for (char c : cleaned) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' || c == '-') {
            safe.push_back(c);
        }
    }
    while (!safe.empty() && (safe.front() == '-' || safe.front() == '.')) {
        safe.erase(safe.begin());
    }
    if (safe == "." || safe == "..") safe = "safe_file";
    return safe.empty() ? "safe_file" : safe;
}

void sanitize_child_environment() {
    static constexpr std::array<const char*, 14> kDangerousEnv = {
        "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_BIND_NOW",
        "LD_PROFILE", "LD_SHOW_AUXV", "LD_TRACE_LOADED_OBJECTS",
        "LD_VERBOSE", "LD_WARN", "LDPATH", "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH", "PYTHONPATH", "PERL5OPT"
    };
    for (const char* var : kDangerousEnv) {
        unsetenv(var);
    }
    setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
    setenv("HOME", "/root", 1);
    setenv("LC_ALL", "C", 1);
    setenv("LANG", "C", 1);
}

int open_no_follow(const std::string& path, int flags, mode_t mode = 0) {
    auto parent_pos = path.find_last_of('/');
    std::string parent = (parent_pos == std::string::npos) ? "." : path.substr(0, parent_pos);
    std::string base = (parent_pos == std::string::npos) ? path : path.substr(parent_pos + 1);
    FdGuard parent_fd{open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (!parent_fd) return -1;
    return openat(parent_fd.get(), base.c_str(), flags | O_NOFOLLOW | O_CLOEXEC, mode);
}

std::vector<unsigned char> base64_decode_buf(std::string_view s) {
    constexpr std::size_t kMaxBase64Input = 65536;
    if (s.empty() || s.size() > kMaxBase64Input) return {};
    BioPtr b64{BIO_new(BIO_f_base64())};
    if (!b64) return {};
    BioPtr mem{BIO_new_mem_buf(s.data(), static_cast<int>(s.size()))};
    if (!mem) return {};
    BIO_push(b64.get(), mem.get());
    mem.release();
    BIO_set_flags(b64.get(), BIO_FLAGS_BASE64_NO_NL);
    std::vector<unsigned char> out(s.size());
    std::size_t total = 0;
    while (total < out.size()) {
        const int n = BIO_read(b64.get(), out.data() + total, static_cast<int>(out.size() - total));
        if (n <= 0) break;
        total += static_cast<std::size_t>(n);
    }
    out.resize(total);
    return out;
}

bool compute_blake2b512(std::span<const unsigned char> data, std::span<unsigned char, 64> out) {
    EvpMdCtxPtr ctx{EVP_MD_CTX_new()};
    if (!ctx) return false;
    const EVP_MD* md = EVP_blake2b512();
    if (md == nullptr) return false;
    if (EVP_DigestInit_ex(ctx.get(), md, nullptr) != 1) return false;
    if (EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1) return false;
    unsigned int out_len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), out.data(), &out_len) != 1 || out_len != 64) return false;
    return true;
}

bool verify_ed25519(std::span<const unsigned char> msg,
                    std::span<const unsigned char, 64> sig,
                    std::span<const unsigned char, 32> pubkey) {
    EvpPkeyPtr pkey{EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pubkey.data(), 32)};
    if (!pkey) return false;
    EvpMdCtxPtr ctx{EVP_MD_CTX_new()};
    if (!ctx) return false;
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) return false;
    return EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), msg.data(), msg.size()) == 1;
}

constexpr std::size_t kMinisignKeyIdSize = 8;
constexpr std::size_t kMinisignPubKeySize = 32;
constexpr std::size_t kEd25519SigSize = 64;
constexpr std::size_t kSlhDsaSigSize = 7856;
constexpr std::string_view kSlhDsaContext = "minisign";

enum class MinisignAlg { Ed25519, Ed25519Prehashed, SlhDsa };

struct MinisignPublicKey {
    bool slhdsa = false;
    std::array<unsigned char, kMinisignKeyIdSize> key_id{};
    std::array<unsigned char, kMinisignPubKeySize> pubkey{};
};

struct MinisignSignature {
    MinisignAlg alg = MinisignAlg::Ed25519Prehashed;
    std::array<unsigned char, kMinisignKeyIdSize> key_id{};
    std::vector<unsigned char> sig;
    std::string trusted_comment;
    std::array<unsigned char, kEd25519SigSize> global_sig{};

    [[nodiscard]] bool is_slhdsa() const noexcept { return alg == MinisignAlg::SlhDsa; }
};

bool parse_minisign_pub_blob(std::span<const unsigned char> blob, MinisignPublicKey& key) {
    if (blob.size() != 2 + kMinisignKeyIdSize + kMinisignPubKeySize) return false;
    if (blob[0] == 'E' && blob[1] == 'd') key.slhdsa = false;
    else if (blob[0] == 'S' && blob[1] == 'L') key.slhdsa = true;
    else return false;
    std::ranges::copy(blob.subspan(2, kMinisignKeyIdSize), key.key_id.begin());
    std::ranges::copy(blob.subspan(2 + kMinisignKeyIdSize, kMinisignPubKeySize), key.pubkey.begin());
    return true;
}

bool parse_minisign_sig_blob(std::span<const unsigned char> blob, MinisignSignature& sig) {
    if (blob.size() < 2 + kMinisignKeyIdSize) return false;
    if (blob[0] == 'E' && blob[1] == 'd') sig.alg = MinisignAlg::Ed25519;
    else if (blob[0] == 'E' && blob[1] == 'D') sig.alg = MinisignAlg::Ed25519Prehashed;
    else if (blob[0] == 'S' && blob[1] == 'L') sig.alg = MinisignAlg::SlhDsa;
    else return false;
    const std::size_t sig_size = sig.is_slhdsa() ? kSlhDsaSigSize : kEd25519SigSize;
    if (blob.size() != 2 + kMinisignKeyIdSize + sig_size) return false;
    std::ranges::copy(blob.subspan(2, kMinisignKeyIdSize), sig.key_id.begin());
    const auto body = blob.subspan(2 + kMinisignKeyIdSize, sig_size);
    sig.sig.assign(body.begin(), body.end());
    return true;
}

bool parse_minisign_pub_file(const std::string& content, MinisignPublicKey& key) {
    std::stringstream ss(content);
    std::string line;
    int line_num = 0;
    while (std::getline(ss, line)) {
        ++line_num;
        if (line_num != 2) continue;
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        auto blob = base64_decode_buf(line);
        return parse_minisign_pub_blob(blob, key);
    }
    return false;
}

bool parse_minisign_sig_file(const std::string& content, MinisignSignature& sig) {
    std::stringstream ss(content);
    std::string line;
    std::vector<std::string> lines;
    while (std::getline(ss, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        lines.push_back(line);
    }
    if (lines.size() < 3) return false;
    auto sig_blob = base64_decode_buf(lines[1]);
    if (!parse_minisign_sig_blob(sig_blob, sig)) return false;
    static constexpr std::string_view kTrustedPrefix = "trusted comment: ";
    if (!lines[2].starts_with(kTrustedPrefix)) return false;
    sig.trusted_comment = lines[2].substr(kTrustedPrefix.size());
    if (sig.is_slhdsa()) return true;
    if (lines.size() < 4) return false;
    auto global_blob = base64_decode_buf(lines[3]);
    if (global_blob.size() != kEd25519SigSize) return false;
    std::ranges::copy(global_blob, sig.global_sig.begin());
    return true;
}

bool compute_sha256_digest(std::span<const unsigned char> data, std::span<unsigned char, 32> out) {
    unsigned int out_len = 0;
    return EVP_Digest(data.data(), data.size(), out.data(), &out_len, EVP_sha256(), nullptr) == 1
        && out_len == out.size();
}

bool verify_slhdsa(std::span<const unsigned char> msg,
                   std::span<const unsigned char> sig,
                   std::span<const unsigned char, 32> pubkey) {
    EvpPkeyPtr pkey{EVP_PKEY_new_raw_public_key_ex(nullptr, "SLH-DSA-SHA2-128s", nullptr,
                                                   pubkey.data(), pubkey.size())};
    if (!pkey) return false;
    EvpMdCtxPtr ctx{EVP_MD_CTX_new()};
    if (!ctx) return false;
    std::string context{kSlhDsaContext};
    const std::array<OSSL_PARAM, 2> params = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                          context.data(), context.size()),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr,
                                pkey.get(), params.data()) != 1) {
        return false;
    }
    return EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), msg.data(), msg.size()) == 1;
}

bool verify_minisign_signature(const std::string& content, const MinisignSignature& sig,
                               const MinisignPublicKey& key) {
    if (sig.key_id != key.key_id || sig.is_slhdsa() != key.slhdsa) return false;
    const std::span<const unsigned char, 32> pubkey{key.pubkey};

    if (sig.is_slhdsa()) {
        std::array<unsigned char, 32> hash{};
        if (!compute_sha256_digest(as_bytes(content), std::span<unsigned char, 32>{hash})) return false;
        std::vector<unsigned char> signed_data(hash.begin(), hash.end());
        signed_data.insert(signed_data.end(), sig.trusted_comment.begin(), sig.trusted_comment.end());
        return verify_slhdsa(signed_data, sig.sig, pubkey);
    }

    if (sig.sig.size() != kEd25519SigSize) return false;
    const std::span<const unsigned char, 64> signature{sig.sig.data(), kEd25519SigSize};

    if (sig.alg == MinisignAlg::Ed25519) {
        if (!verify_ed25519(as_bytes(content), signature, pubkey)) return false;
    } else {
        std::array<unsigned char, 64> hash{};
        if (!compute_blake2b512(as_bytes(content), std::span<unsigned char, 64>{hash})) return false;
        if (!verify_ed25519(std::span<const unsigned char>{hash}, signature, pubkey)) return false;
    }

    std::vector<unsigned char> signed_comment(sig.sig.begin(), sig.sig.end());
    signed_comment.insert(signed_comment.end(), sig.trusted_comment.begin(), sig.trusted_comment.end());

    return verify_ed25519(std::span<const unsigned char>{signed_comment},
                          std::span<const unsigned char, 64>{sig.global_sig},
                          pubkey);
}

std::vector<MinisignPublicKey> load_trusted_minisign_keys() {
    std::vector<MinisignPublicKey> keys;
    DirPtr dir{opendir(g_weld_trusted_keys_dir.c_str())};
    if (!dir) return keys;
    for (struct dirent* entry = readdir(dir.get()); entry != nullptr;
         entry = readdir(dir.get())) {
        std::string_view name = entry->d_name;
        if (name.size() < 5 || !name.ends_with(".pub")) continue;
        std::string path = tformat("{}/{}", g_weld_trusted_keys_dir, name);
        std::ifstream in(path);
        if (!in) continue;
        std::stringstream buf;
        buf << in.rdbuf();
        MinisignPublicKey key;
        if (parse_minisign_pub_file(buf.str(), key)) keys.push_back(key);
    }
    return keys;
}

[[maybe_unused]]
std::expected<std::string, std::string>
verify_repo_metadata_signature(const std::string& metadata, const std::string& sig_content,
                               bool require_slhdsa = false) {
    MinisignSignature sig;
    if (!parse_minisign_sig_file(sig_content, sig) || (require_slhdsa && !sig.is_slhdsa())) {
        return std::unexpected(std::string{lang::translate("minisign signature is malformed")});
    }
    std::vector<MinisignPublicKey> keys = load_trusted_minisign_keys();
    if (keys.empty()) {
        return std::unexpected(
            tformat("no trusted minisign keys installed in {}", g_weld_trusted_keys_dir));
    }
    bool key_seen = false;
    for (const auto& key : keys) {
        if (key.key_id != sig.key_id || key.slhdsa != sig.is_slhdsa()) continue;
        key_seen = true;
        if (verify_minisign_signature(metadata, sig, key)) {
            return sig.trusted_comment;
        }
    }
    if (!key_seen) {
        return std::unexpected(tformat(
            "no trusted key matches the signature key id {}",
            hex_encode(std::span<const unsigned char>{sig.key_id})));
    }
    return std::unexpected(std::string{lang::translate("signature verification failed for matched trusted key")});
}

constexpr std::string_view kMinisigSuffix = ".minisig";
constexpr std::string_view kMinisig2Suffix = ".minisig2";
constexpr std::array<std::string_view, 2> kMinisignSuffixes = {kMinisigSuffix, kMinisig2Suffix};

struct VerifiedSignatureFile {
    std::string_view suffix;
    std::string content;
    std::string trusted_comment;
};

struct SignatureFailure {
    bool found = false;
    std::string reason;
};

template <typename Loader>
std::expected<VerifiedSignatureFile, SignatureFailure>
verify_signature_files(const std::string& data, Loader&& load) {
    SignatureFailure failure;
    auto attempt = [&](std::string_view suffix, const std::string& content,
                       bool require_slhdsa) -> std::optional<VerifiedSignatureFile> {
        if (content.empty()) return std::nullopt;
        auto verified = verify_repo_metadata_signature(data, content, require_slhdsa);
        if (verified) return VerifiedSignatureFile{suffix, content, std::move(*verified)};
        if (failure.found) failure.reason += "; ";
        failure.found = true;
        failure.reason += std::string{suffix} + ": " + verified.error();
        return std::nullopt;
    };

    const std::string primary = load(kMinisigSuffix);
    MinisignSignature parsed;
    const bool primary_is_slhdsa = parse_minisign_sig_file(primary, parsed) && parsed.is_slhdsa();

    if (primary_is_slhdsa) {
        if (auto result = attempt(kMinisigSuffix, primary, true)) return std::move(*result);
    }
    if (auto result = attempt(kMinisig2Suffix, load(kMinisig2Suffix), true)) return std::move(*result);
    if (!primary_is_slhdsa) {
        if (auto result = attempt(kMinisigSuffix, primary, false)) return std::move(*result);
    }
    return std::unexpected(std::move(failure));
}

std::string calculate_sha256(const std::string& file_path) {
    std::ifstream in(file_path, std::ios::binary);
    if (!in) return "";
    EvpMdCtxPtr ctx{EVP_MD_CTX_new()};
    if (!ctx) return "";
    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) return "";
    std::array<char, 65536> buf{};
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        std::streamsize got = in.gcount();
        if (got > 0) {
            if (EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(got)) != 1) {
                return "";
            }
        }
    }
    std::array<unsigned char, EVP_MAX_MD_SIZE> hash{};
    unsigned int hash_len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), hash.data(), &hash_len) != 1 || hash_len != 32) return "";
    return hex_encode(std::span<const unsigned char>{hash.data(), hash_len});
}

void close_fds_above(int lowest_fd) {
#ifdef SYS_close_range
    if (syscall(SYS_close_range, static_cast<unsigned int>(lowest_fd),
                static_cast<unsigned int>(-1), 0U) == 0) {
        return;
    }
#endif
    DirPtr dir{opendir("/proc/self/fd")};
    if (dir) {
        const int dir_fd = dirfd(dir.get());
        for (struct dirent* entry = readdir(dir.get()); entry != nullptr;
             entry = readdir(dir.get())) {
            const int fd = std::atoi(entry->d_name);
            if (fd >= lowest_fd && fd != dir_fd) close(fd);
        }
        return;
    }
    const long max_fd = sysconf(_SC_OPEN_MAX);
    const long cap = (max_fd < 0 || max_fd > 65536) ? 65536 : max_fd;
    for (long fd = lowest_fd; fd < cap; ++fd) close(static_cast<int>(fd));
}

bool wait_for_child(pid_t pid, int& status) {
    status = 0;
    while (true) {
        int rc = 0;
        pid_t ret = waitpid(pid, &rc, 0);
        if (ret == pid) {
            status = rc;
            return true;
        }
        if (ret == -1) {
            if (errno == EINTR) continue;
            status = -1;
            return false;
        }
        status = -1;
        return false;
    }
}

struct ArgzBuffer {
    std::vector<char> data;
    std::vector<char*> argv;
};

ArgzBuffer make_argv(std::initializer_list<std::string_view> args) {
    ArgzBuffer out;
    std::size_t total = 0;
    for (std::string_view a : args) total += a.size() + 1;
    out.data.resize(total);
    char* w = out.data.data();
    out.argv.reserve(args.size() + 1);
    for (std::string_view a : args) {
        if (!a.empty()) std::memcpy(w, a.data(), a.size());
        w[a.size()] = '\0';
        out.argv.push_back(w);
        w += a.size() + 1;
    }
    out.argv.push_back(nullptr);
    return out;
}

[[noreturn]]
void exec_abs_argv(const std::vector<char*>& argv_ptrs) {
    if (argv_ptrs.empty() || argv_ptrs.front() == nullptr) _exit(127);
    const char* binary = argv_ptrs.front();
    if (strchr(binary, '/') != nullptr) {
        execv(binary, argv_ptrs.data());
    } else {
        for (std::string_view dir : {"/usr/bin", "/bin", "/usr/sbin", "/sbin"}) {
            std::string fullpath = tformat("{}/{}", dir, binary);
            execv(fullpath.c_str(), argv_ptrs.data());
        }
    }
    _exit(127);
}

int exec_argv(std::initializer_list<std::string_view> args, int stdout_fd = -1, int stderr_fd = -1) {
    if (args.size() == 0) return 1;
    const ArgzBuffer argv = make_argv(args);
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        int devnull_r = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (devnull_r >= 0) {
            dup2(devnull_r, STDIN_FILENO);
            close(devnull_r);
        }
        if (stdout_fd >= 0 && stdout_fd != STDOUT_FILENO) dup2(stdout_fd, STDOUT_FILENO);
        if (stderr_fd >= 0 && stderr_fd != STDERR_FILENO) dup2(stderr_fd, STDERR_FILENO);
        if (stdout_fd > STDERR_FILENO) close(stdout_fd);
        if (stderr_fd > STDERR_FILENO && stderr_fd != stdout_fd) close(stderr_fd);
        close_fds_above(3);
        exec_abs_argv(argv.argv);
    }
    int status = 0;
    if (!wait_for_child(pid, status)) return 1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 1;
}

int exec_argv_devnull_out(std::initializer_list<std::string_view> args) {
    FdGuard devnull{open("/dev/null", O_WRONLY | O_CLOEXEC)};
    int rc = exec_argv(args, devnull.get(), devnull.get());
    return rc;
}

int exec_argv_devnull_out_checked(std::initializer_list<std::string_view> args) {
    if (args.size() == 0) return 1;
    for (const auto& a : args) {
        if (!is_safe_argument(a)) return 1;
    }
    return exec_argv_devnull_out(args);
}

std::string exec_argv_capture(std::initializer_list<std::string_view> args) {
    if (args.size() == 0) return {};
    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC) != 0) return {};
    const ArgzBuffer argv = make_argv(args);
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return {};
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);
        int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        int devnull_r = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (devnull_r >= 0) {
            dup2(devnull_r, STDIN_FILENO);
            close(devnull_r);
        }
        close_fds_above(3);
        exec_abs_argv(argv.argv);
    }
    close(pipefd[1]);
    FdGuard read_end{pipefd[0]};
    std::string result;
    std::array<char, 512> buf{};
    for (;;) {
        ssize_t n = read(read_end.get(), buf.data(), buf.size());
        if (n > 0) {
            result.append(buf.data(), static_cast<std::size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    int status = 0;
    wait_for_child(pid, status);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return result;
    return {};
}

bool read_text_file(const std::string& path, std::string& content,
                    std::uint64_t max_size = 64ULL * 1024 * 1024) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    in.seekg(0, std::ios::end);
    std::streamoff size = in.tellg();
    if (size < 0 || static_cast<std::uint64_t>(size) > max_size) return false;
    in.seekg(0, std::ios::beg);
    content.clear();
    if (size > 0) {
        content.resize(static_cast<std::size_t>(size));
        in.read(content.data(), size);
        if (in.gcount() != size) return false;
    }
    return true;
}

bool write_text_file(const std::string& path, const std::string& content) {
    std::string dir = path;
    auto slash = dir.find_last_of('/');
    if (slash != std::string::npos) dir = dir.substr(0, slash);
    else dir = ".";
    char tmpl[4096];
    int n = std::snprintf(tmpl, sizeof(tmpl), "%s/.weld_XXXXXX", dir.c_str());
    if (n < 0 || static_cast<std::size_t>(n) >= sizeof(tmpl)) return false;

    sigset_t block_mask;
    sigemptyset(&block_mask);
    sigaddset(&block_mask, SIGINT);
    sigaddset(&block_mask, SIGTERM);
    sigaddset(&block_mask, SIGQUIT);
    sigaddset(&block_mask, SIGHUP);
    SignalBlockGuard sig_guard{block_mask};

    FdGuard fd{mkstemp(tmpl)};
    if (!fd) return false;
    if (fchmod(fd.get(), 0600) != 0) {
        unlink(tmpl);
        return false;
    }
    bool write_ok = true;
    if (!content.empty()) {
        const char* data = content.data();
        std::size_t remaining = content.size();
        while (remaining > 0) {
            ssize_t written = write(fd.get(), data, remaining);
            if (written < 0) {
                if (errno == EINTR) continue;
                write_ok = false;
                break;
            }
            data += written;
            remaining -= static_cast<std::size_t>(written);
        }
    }
    if (write_ok && fsync(fd.get()) != 0) write_ok = false;
    if (close(fd.release()) != 0) write_ok = false;
    if (!write_ok) {
        unlink(tmpl);
        return false;
    }
    if (rename(tmpl, path.c_str()) != 0) {
        unlink(tmpl);
        return false;
    }
    return true;
}

class ChrootSeccompManager {
public:
    [[nodiscard]] static std::expected<void, std::string> apply_filter() {
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            return std::unexpected(tformat("failed to set PR_SET_NO_NEW_PRIVS: {}",
                                               std::strerror(errno)));
        }
        std::vector<sock_filter> filter;
        filter.reserve(512);
        filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
            static_cast<uint32_t>(offsetof(struct seccomp_data, arch))));
#if SECCOMP_TARGET_ARCH != 0
        filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SECCOMP_TARGET_ARCH, 1, 0));
        filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
#else
        filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
#endif
        filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
            static_cast<uint32_t>(offsetof(struct seccomp_data, nr))));

        static constexpr int kAllowedSyscalls[] = {
            __NR_read, __NR_write, __NR_readv, __NR_writev,
            __NR_pread64, __NR_pwrite64, __NR_preadv, __NR_pwritev,
#ifdef __NR_preadv2
            __NR_preadv2,
#endif
#ifdef __NR_pwritev2
            __NR_pwritev2,
#endif
#ifdef __NR_open
            __NR_open,
#endif
            __NR_openat,
#ifdef __NR_openat2
            __NR_openat2,
#endif
#ifdef __NR_creat
            __NR_creat,
#endif
#ifdef __NR_close
            __NR_close,
#endif
#ifdef __NR_close_range
            __NR_close_range,
#endif
            __NR_stat, __NR_fstat, __NR_lstat, __NR_newfstatat,
#ifdef __NR_statx
            __NR_statx,
#endif
            __NR_lseek,
            __NR_mmap, __NR_mprotect, __NR_munmap, __NR_brk,
#ifdef __NR_mremap
            __NR_mremap,
#endif
#ifdef __NR_madvise
            __NR_madvise,
#endif
#ifdef __NR_mlock
            __NR_mlock,
#endif
#ifdef __NR_munlock
            __NR_munlock,
#endif
#ifdef __NR_mlock2
            __NR_mlock2,
#endif
#ifdef __NR_mincore
            __NR_mincore,
#endif
#ifdef __NR_msync
            __NR_msync,
#endif
            __NR_getdents, __NR_getdents64,
            __NR_readlink, __NR_readlinkat,
            __NR_getcwd,
            __NR_chdir, __NR_fchdir,
            __NR_rename, __NR_renameat,
#ifdef __NR_renameat2
            __NR_renameat2,
#endif
            __NR_mkdir, __NR_mkdirat,
            __NR_rmdir,
            __NR_unlink, __NR_unlinkat,
            __NR_symlink, __NR_symlinkat,
            __NR_access, __NR_faccessat,
#ifdef __NR_faccessat2
            __NR_faccessat2,
#endif
            __NR_pipe, __NR_pipe2,
            __NR_dup, __NR_dup2, __NR_dup3,
            __NR_fcntl,
#ifdef __NR_fcntl64
            __NR_fcntl64,
#endif
            __NR_ioctl,
            __NR_socket, __NR_connect, __NR_sendto, __NR_recvfrom,
            __NR_getsockopt, __NR_setsockopt, __NR_getsockname, __NR_getpeername,
            __NR_shutdown,
#ifdef __NR_accept4
            __NR_accept4,
#endif
#ifdef __NR_listen
            __NR_listen,
#endif
            __NR_fork, __NR_vfork,
            __NR_clone,
#ifdef __NR_clone3
            __NR_clone3,
#endif
            __NR_wait4,
#ifdef __NR_waitid
            __NR_waitid,
#endif
            __NR_execve,
#ifdef __NR_execveat
            __NR_execveat,
#endif
            __NR_exit, __NR_exit_group,
            __NR_kill, __NR_tkill, __NR_tgkill,
            __NR_setpgid,
#ifdef __NR_setsid
            __NR_setsid,
#endif
            __NR_getppid,
            __NR_uname,
            __NR_getrlimit, __NR_setrlimit, __NR_prlimit64,
            __NR_clock_gettime,
#ifdef __NR_clock_gettime64
            __NR_clock_gettime64,
#endif
            __NR_gettimeofday,
            __NR_nanosleep,
#ifdef __NR_clock_nanosleep
            __NR_clock_nanosleep,
#endif
            __NR_fstatfs, __NR_statfs,
            __NR_getrandom,
            __NR_sysinfo,
#ifdef __NR_getentropy
            __NR_getentropy,
#endif
            __NR_getuid, __NR_geteuid, __NR_getgid, __NR_getegid,
            __NR_setuid, __NR_setgid, __NR_setresuid, __NR_setresgid,
            __NR_getresuid, __NR_getresgid, __NR_getpgid,
#ifdef __NR_getsid
            __NR_getsid,
#endif
            __NR_futex,
            __NR_set_tid_address, __NR_set_robust_list,
#ifdef __NR_get_robust_list
            __NR_get_robust_list,
#endif
#ifdef __NR_rseq
            __NR_rseq,
#endif
            __NR_rt_sigaction, __NR_rt_sigprocmask, __NR_rt_sigreturn,
            __NR_sigaltstack,
#ifdef __NR_restart_syscall
            __NR_restart_syscall,
#endif
            __NR_fchmod, __NR_fchmodat,
#ifdef __NR_fchmodat2
            __NR_fchmodat2,
#endif
            __NR_chmod, __NR_fchown, __NR_fchownat, __NR_chown, __NR_lchown,
            __NR_utimensat, __NR_utimes,
#ifdef __NR_futimesat
            __NR_futimesat,
#endif
#ifdef __NR_getpid
            __NR_getpid,
#endif
#ifdef __NR_gettid
            __NR_gettid,
#endif
#ifdef __NR_getpgrp
            __NR_getpgrp,
#endif
#ifdef __NR_getgroups
            __NR_getgroups,
#endif
#ifdef __NR_setgroups
            __NR_setgroups,
#endif
#ifdef __NR_setreuid
            __NR_setreuid,
#endif
#ifdef __NR_setregid
            __NR_setregid,
#endif
#ifdef __NR_setfsuid
            __NR_setfsuid,
#endif
#ifdef __NR_setfsgid
            __NR_setfsgid,
#endif
#ifdef __NR_link
            __NR_link,
#endif
#ifdef __NR_linkat
            __NR_linkat,
#endif
#ifdef __NR_mknod
            __NR_mknod,
#endif
#ifdef __NR_mknodat
            __NR_mknodat,
#endif
#ifdef __NR_flock
            __NR_flock,
#endif
#ifdef __NR_sendmsg
            __NR_sendmsg,
#endif
#ifdef __NR_recvmsg
            __NR_recvmsg,
#endif
#ifdef __NR_sendmmsg
            __NR_sendmmsg,
#endif
#ifdef __NR_recvmmsg
            __NR_recvmmsg,
#endif
#ifdef __NR_bind
            __NR_bind,
#endif
#ifdef __NR_accept
            __NR_accept,
#endif
#ifdef __NR_socketpair
            __NR_socketpair,
#endif
#ifdef __NR_select
            __NR_select,
#endif
#ifdef __NR_pause
            __NR_pause,
#endif
#ifdef __NR_rt_sigsuspend
            __NR_rt_sigsuspend,
#endif
#ifdef __NR_rt_sigtimedwait
            __NR_rt_sigtimedwait,
#endif
#ifdef __NR_rt_sigpending
            __NR_rt_sigpending,
#endif
#ifdef __NR_getrusage
            __NR_getrusage,
#endif
#ifdef __NR_times
            __NR_times,
#endif
#ifdef __NR_sched_getparam
            __NR_sched_getparam,
#endif
#ifdef __NR_sched_getscheduler
            __NR_sched_getscheduler,
#endif
#ifdef __NR_sched_get_priority_max
            __NR_sched_get_priority_max,
#endif
#ifdef __NR_sched_get_priority_min
            __NR_sched_get_priority_min,
#endif
#ifdef __NR_capget
            __NR_capget,
#endif
#ifdef __NR_copy_file_range
            __NR_copy_file_range,
#endif
#ifdef __NR_readahead
            __NR_readahead,
#endif
#ifdef __NR_utime
            __NR_utime,
#endif
#ifdef __NR_setxattr
            __NR_setxattr,
#endif
#ifdef __NR_lsetxattr
            __NR_lsetxattr,
#endif
#ifdef __NR_fsetxattr
            __NR_fsetxattr,
#endif
#ifdef __NR_removexattr
            __NR_removexattr,
#endif
#ifdef __NR_lremovexattr
            __NR_lremovexattr,
#endif
#ifdef __NR_fremovexattr
            __NR_fremovexattr,
#endif
#ifdef __NR_sendfile
            __NR_sendfile,
#endif
#ifdef __NR_memfd_create
            __NR_memfd_create,
#endif
#ifdef __NR_alarm
            __NR_alarm,
#endif
#ifdef __NR_getitimer
            __NR_getitimer,
#endif
#ifdef __NR_setitimer
            __NR_setitimer,
#endif
            __NR_umask,
            __NR_sched_yield, __NR_sched_getaffinity,
#ifdef __NR_sched_setaffinity
            __NR_sched_setaffinity,
#endif
            __NR_getxattr, __NR_lgetxattr, __NR_fgetxattr,
            __NR_listxattr, __NR_llistxattr, __NR_flistxattr,
            __NR_truncate, __NR_ftruncate,
#ifdef __NR_truncate64
            __NR_truncate64,
#endif
#ifdef __NR_ftruncate64
            __NR_ftruncate64,
#endif
#ifdef __NR_fadvise64
            __NR_fadvise64,
#endif
#ifdef __NR_arch_prctl
            __NR_arch_prctl,
#endif
#ifdef __NR_prctl
            __NR_prctl,
#endif
#ifdef __NR_getpriority
            __NR_getpriority,
#endif
#ifdef __NR_setpriority
            __NR_setpriority,
#endif
#ifdef __NR_clock_getres
            __NR_clock_getres,
#endif
#ifdef __NR_time
            __NR_time,
#endif
#ifdef __NR_get_mempolicy
            __NR_get_mempolicy,
#endif
#ifdef __NR_poll
            __NR_poll,
#endif
#ifdef __NR_ppoll
            __NR_ppoll,
#endif
#ifdef __NR_pselect6
            __NR_pselect6,
#endif
#ifdef __NR_epoll_create
            __NR_epoll_create,
#endif
#ifdef __NR_epoll_create1
            __NR_epoll_create1,
#endif
#ifdef __NR_epoll_ctl
            __NR_epoll_ctl,
#endif
#ifdef __NR_epoll_wait
            __NR_epoll_wait,
#endif
#ifdef __NR_epoll_pwait
            __NR_epoll_pwait,
#endif
#ifdef __NR_epoll_pwait2
            __NR_epoll_pwait2,
#endif
#ifdef __NR_eventfd
            __NR_eventfd,
#endif
#ifdef __NR_eventfd2
            __NR_eventfd2,
#endif
#ifdef __NR_timerfd_create
            __NR_timerfd_create,
#endif
#ifdef __NR_timerfd_settime
            __NR_timerfd_settime,
#endif
#ifdef __NR_timerfd_gettime
            __NR_timerfd_gettime,
#endif
#ifdef __NR_signalfd4
            __NR_signalfd4,
#endif
#ifdef __NR_signalfd
            __NR_signalfd,
#endif
#ifdef __NR_fsync
            __NR_fsync,
#endif
#ifdef __NR_fdatasync
            __NR_fdatasync,
#endif
#ifdef __NR_sync
            __NR_sync,
#endif
#ifdef __NR_syncfs
            __NR_syncfs,
#endif
#ifdef __NR_fallocate
            __NR_fallocate,
#endif
#ifdef __NR_sync_file_range
            __NR_sync_file_range,
#endif
#ifdef __NR_posix_fadvise64
            __NR_posix_fadvise64,
#endif
#ifdef __NR_getcpu
            __NR_getcpu,
#endif
        };

        for (int sys_nr : kAllowedSyscalls) {
            if (sys_nr < 0) continue;
            filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                static_cast<uint32_t>(sys_nr), 0, 1));
            filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        }

        filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)));

        if (filter.size() > BPF_MAXINSNS) {
            return std::unexpected(std::string{lang::translate("seccomp filter exceeds the kernel instruction limit")});
        }
        struct sock_fprog prog;
        prog.len = static_cast<unsigned short>(filter.size());
        prog.filter = filter.data();
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
            return std::unexpected(tformat("failed to load SECCOMP filter: {}",
                                               std::strerror(errno)));
        }
        return {};
    }
};

struct ConfigBackup {
    std::string apt_sources_orig;
    std::string weld_sources_orig;
    std::string apt_sources_new;
    std::string weld_sources_new;
    bool backed_up = false;
    bool has_new = false;

    void backup() {
        apt_sources_orig.clear();
        weld_sources_orig.clear();
        read_text_file("/etc/apt/sources.list", apt_sources_orig);
        read_text_file("/etc/weld/sources.list", weld_sources_orig);
        backed_up = true;
    }

    void set_new(std::string_view apt, std::string_view weld) {
        apt_sources_new = apt;
        weld_sources_new = weld;
        has_new = true;
    }

    void restore_orig() {
        if (!backed_up) return;
        if (!apt_sources_orig.empty()) write_text_file("/etc/apt/sources.list", apt_sources_orig);
        else unlink("/etc/apt/sources.list");
        if (!weld_sources_orig.empty()) write_text_file("/etc/weld/sources.list", weld_sources_orig);
        else unlink("/etc/weld/sources.list");
    }

    void commit() {
        backed_up = false;
        has_new = false;
    }

    void apply_new() {
        if (!has_new) return;
        if (!apt_sources_new.empty()) write_text_file("/etc/apt/sources.list", apt_sources_new);
        if (!weld_sources_new.empty()) write_text_file("/etc/weld/sources.list", weld_sources_new);
    }
};

ConfigBackup g_config_backup;

struct WeldSource {
    std::string base_url;
    std::string release;
};

struct WeldRepoMetadata {
    std::string base_url;
    std::string release;
    std::string name;
    std::string maintainer;
    std::string trusted_comment;
    std::map<std::string, std::pair<std::string, std::string>> packages;
    std::map<std::string, std::string> descriptions;
    std::vector<std::string> required_packages;
    std::map<std::string, std::string> replaces;
};

struct WeldPackageCandidate {
    bool found = false;
    std::string base_url;
    std::string release;
    std::string file_name;
    std::string version;
    std::string sha256;
    std::string actual_pkg_name;
    std::string original_query_name;
    std::string description;
    bool is_replacement = false;
};

struct AptPackageState {
    bool found = false;
    bool installed = false;
    std::string installed_version;
    std::string candidate_version;
};

struct InstallDecision {
    std::string package_name;
    std::string apt_argument;
    std::string selected_version;
    bool from_weld = false;
};

enum class PrecheckResult { Proceed, NoChanges, Failed };

bool perform_install_transaction(const std::vector<std::string>& pkgs, bool apply_host, bool is_upgrade = false);
bool perform_transaction(const std::string& action, const std::vector<std::string>& pkgs, bool apply_host);
bool run_libapt_transaction(const std::string& action, const std::vector<std::string>& targets,
                            int status_fd, bool quiet);
PrecheckResult precheck_transaction(const std::string& action, const std::vector<std::string>& pkgs, bool quiet);
std::vector<WeldRepoMetadata> load_cached_weld_metadata();
void release_system_locks();
bool check_system_locks(bool quiet = false);

bool gslsm_available() {
    return access(g_gslsm_bin.c_str(), X_OK) == 0;
}

// Mirrors the name rules enforced by gslsm (valid_snap_name): at most 64
// characters from [A-Za-z0-9.+_-] and no leading '-'.
bool is_valid_gslsm_snapshot_name(std::string_view name) {
    if (name.empty() || name.size() > 64) return false;
    if (name.front() == '-') return false;
    if (name == "." || name == "..") return false;
    for (char c : name) {
        if (std::isalnum(static_cast<unsigned char>(c))) continue;
        if (c == '.' || c == '_' || c == '+' || c == '-') continue;
        return false;
    }
    return true;
}

// Weld transaction snapshots are created through gslsm with the name
// "weld-<base>-<epoch>" so they are tracked with their origin volume,
// show up in 'gslsm list' and sort chronologically.
std::string make_gslsm_snapshot_name(const std::string& base) {
    return "weld-" + base + "-" + std::to_string(std::time(nullptr));
}

void show_help() {
    constexpr std::string_view kTitle = "\033[1;36m";
    constexpr std::string_view kHdr = "\033[1;97m";
    constexpr std::string_view kTx = "\033[38;5;114m";
    constexpr std::string_view kQx = "\033[38;5;179m";
    constexpr std::string_view kMx = "\033[38;5;117m";
    constexpr std::string_view kDim = "\033[2m";
    constexpr std::string_view kReset = "\033[0m";

    tprint("{}{}{}\n", kTitle, weld_version_str(), kReset);
    tprint("Usage: weld <command> [packages] [options]\n\n");

    tprint("{}Transaction Commands:{}\n", kHdr, kReset);
    tprint("  {}install{}       <pkgs...>   Install packages or local .deb archives\n", kTx, kReset);
    tprint("  {}reinstall{}     <pkgs...>   Reinstall packages even if already at the same version\n", kTx, kReset);
    tprint("  {}remove{}        <pkgs...>   Remove packages from the system\n", kTx, kReset);
    tprint("  {}purge{}         <pkgs...>   Remove packages along with their configuration files\n", kTx, kReset);
    tprint("  {}upgrade{}       <pkgs...>   Upgrade all packages, or only those specified\n", kTx, kReset);
    tprint("  {}full-upgrade{}              Upgrade all packages, installing or removing as needed\n", kTx, kReset);
    tprint("  {}dist-upgrade{}              Perform a full system release upgrade\n", kTx, kReset);
    tprint("  {}rollback{}                  Revert the last transaction using its pre-transaction snapshot\n\n", kTx, kReset);

    tprint("{}Query Commands:{}\n", kHdr, kReset);
    tprint("  {}search{}        <term>      Search the package index (supports -p <page>)\n", kQx, kReset);
    tprint("  {}info{}          <pkg>       Show package origin, version and SHA256\n", kQx, kReset);
    tprint("  {}why{}           <pkg>       Show why a package is installed (reverse dependencies)\n", kQx, kReset);
    tprint("  {}depends{}       <pkg>       List a package's direct dependencies\n", kQx, kReset);
    tprint("  {}list{}                      List all installed packages\n\n", kQx, kReset);

    tprint("{}Maintenance Commands:{}\n", kHdr, kReset);
    tprint("  {}sync{}                      Refresh repository metadata (APT + Weld)\n", kMx, kReset);
    tprint("  {}clean{}                     Clear the APT and Weld package caches\n", kMx, kReset);
    tprint("  {}autoclean{}                 Remove obsolete packages from the APT and Weld caches\n\n", kMx, kReset);

    tprint("{}Options:{}\n", kHdr, kReset);
    tprint("  {}-now{}                      Skip sandbox verification and apply directly to the host\n", kDim, kReset);
    tprint("  {}-on-reboot{}                Run in the sandbox and merge the changes into the host on the next reboot\n", kDim, kReset);
    tprint("  {}-s{}                        Show what would be done without changing anything\n", kDim, kReset);
    tprint("  {}-y{}                        Assume yes to all confirmation prompts\n", kDim, kReset);
    tprint("  {}-h{}                        Show this help message\n", kDim, kReset);
    tprint("  {}-v{}                        Show the Weld version\n", kDim, kReset);
}

std::string get_root_device() {
    std::string out = exec_argv_capture({"findmnt", "-n", "-o", "SOURCE", "/"});
    out = trim(out);
    auto bracket = out.find('[');
    if (bracket != std::string::npos) out = out.substr(0, bracket);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' ')) {
        out.pop_back();
    }
    if (out.empty()) return "";
    if (!is_safe_device_path(out)) return "";
    if (!out.starts_with("/dev/")) return "";
    return out;
}

std::string get_root_fstype() {
    std::string out = exec_argv_capture({"findmnt", "-n", "-o", "FSTYPE", "/"});
    return trim(out);
}

std::string get_vg_name(const std::string& lv_path) {
    std::string out = exec_argv_capture({"lvs", "--noheadings", "-o", "vg_name", lv_path});
    return trim(out);
}

bool is_lv_thin(const std::string& lv_path) {
    std::string out = exec_argv_capture({"lvs", "--noheadings", "-o", "segtype", lv_path});
    out = trim(out);
    return out.find("thin") != std::string::npos;
}

double get_vg_free_gb(const std::string& vg_name) {
    std::string out = exec_argv_capture({"vgs", "--noheadings", "-o", "vg_free", "--units", "g", vg_name});
    out = trim(out);
    auto g = out.find_first_of("gG");
    if (g != std::string::npos) out = out.substr(0, g);
    try {
        return std::stod(out);
    } catch (...) {
        return 0.0;
    }
}

void bind_safe_dev_node(const std::string& host_path, const std::string& chroot_path) {
    struct stat host_st{};
    if (stat(host_path.c_str(), &host_st) != 0 || !S_ISCHR(host_st.st_mode)) return;
    if (access(chroot_path.c_str(), F_OK) != 0) {
        FdGuard fd{open_no_follow(chroot_path, O_WRONLY | O_CREAT, 0666)};
    }
    exec_argv_devnull_out({"mount", "--bind", host_path, chroot_path});
}

void mount_fs() {
    std::error_code ec;
    fs::create_directories(g_tree_root + "/dev", ec);
    fs::create_directories(g_tree_root + "/dev/pts", ec);

    exec_argv_devnull_out({"mount", "-t", "devtmpfs", "-o", "nosuid,noexec,mode=755",
                           "devtmpfs", g_tree_root + "/dev"});
    bind_safe_dev_node("/dev/null",    g_tree_root + "/dev/null");
    bind_safe_dev_node("/dev/zero",    g_tree_root + "/dev/zero");
    bind_safe_dev_node("/dev/random",  g_tree_root + "/dev/random");
    bind_safe_dev_node("/dev/urandom", g_tree_root + "/dev/urandom");
    bind_safe_dev_node("/dev/full",    g_tree_root + "/dev/full");
    bind_safe_dev_node("/dev/tty",     g_tree_root + "/dev/tty");

    exec_argv_devnull_out({"mount", "-t", "devpts", "-o", "nosuid,noexec,mode=620,ptmxmode=666",
                           "devpts", g_tree_root + "/dev/pts"});
    exec_argv_devnull_out({"mount", "-t", "tmpfs", "-o", "nosuid,noexec,mode=755,size=512M",
                           "tmpfs", g_tree_root + "/dev/shm"});

    if (fs::exists("/dev/ptmx", ec)) {
        if (!fs::exists(g_tree_root + "/dev/ptmx", ec)) {
            mknod((g_tree_root + "/dev/ptmx").c_str(), S_IFCHR | 0666, 0);
        }
        exec_argv_devnull_out({"mount", "--bind", "/dev/ptmx", g_tree_root + "/dev/ptmx"});
    }

    exec_argv_devnull_out({"mount", "--bind", "/proc", g_tree_root + "/proc"});
    exec_argv_devnull_out({"mount", "-o", "remount,nosuid,nodev,hidepid=2", g_tree_root + "/proc"});
    exec_argv_devnull_out({"mount", "--bind", "/sys", g_tree_root + "/sys"});
    exec_argv_devnull_out({"mount", "-o", "remount,ro,nosuid,nodev,noexec", g_tree_root + "/sys"});

    exec_argv_devnull_out({"mount", "-t", "tmpfs", "tmpfs", g_tree_root + "/tmp",
                           "-o", "mode=1777,nosuid,nodev,noexec,size=2G"});
    exec_argv_devnull_out({"mount", "-t", "tmpfs", "tmpfs", g_tree_root + "/run",
                           "-o", "mode=755,nosuid,nodev,noexec,size=512M"});

    std::string resolv_target = g_tree_root + "/etc/resolv.conf";
    if (!fs::exists("/etc/resolv.conf")) return;
    if (!fs::exists(resolv_target, ec)) {
        std::ofstream touch(resolv_target);
    }
    exec_argv_devnull_out({"mount", "--bind", "/etc/resolv.conf", resolv_target});
}

void umount_fs() {
    exec_argv_devnull_out({"umount", "-R", "-l", g_tree_root});
}

void remove_sandbox_snapshot(const std::string& snap_dev) {
    if (snap_dev.empty() || !is_safe_device_path(snap_dev)) return;
    if (access(snap_dev.c_str(), F_OK) != 0) return;
    exec_argv_devnull_out_checked({"udevadm", "settle"});
    if (exec_argv_devnull_out_checked({"lvremove", "-f", snap_dev}) != 0) {
        log_warning(tformat(
            "could not remove sandbox snapshot {}. remove it manually with: lvremove -f {}",
            snap_dev, snap_dev));
    }
}

void restrict_capabilities() {
    struct weld_cap_header {
        uint32_t version;
        int pid;
    };
    struct weld_cap_data {
        uint32_t effective;
        uint32_t permitted;
        uint32_t inheritable;
    };
    weld_cap_header hdr{};
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    weld_cap_data data[2] = {};
    const uint32_t keep_mask =
        (1u << CAP_CHOWN) | (1u << CAP_DAC_OVERRIDE) | (1u << CAP_FOWNER) |
        (1u << CAP_FSETID) | (1u << CAP_KILL) | (1u << CAP_SETGID) |
        (1u << CAP_SETUID) | (1u << CAP_SETPCAP) | (1u << CAP_NET_BIND_SERVICE) |
        (1u << CAP_NET_RAW) | (1u << CAP_SYS_CHROOT) | (1u << CAP_MKNOD) |
        (1u << CAP_AUDIT_WRITE) | (1u << CAP_SETFCAP);
    data[0].effective = keep_mask;
    data[0].permitted = keep_mask;
    data[0].inheritable = 0;
    syscall(__NR_capset, &hdr, data);
}

long do_pivot_root(const char* new_root, const char* put_old) {
    if (new_root == nullptr || put_old == nullptr) return -1;
    return syscall(__NR_pivot_root, new_root, put_old);
}

bool check_system_memory(std::size_t min_mb) {
    std::ifstream f("/proc/meminfo");
    if (!f) return true;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.starts_with("MemAvailable:")) continue;
        std::istringstream iss(line.substr(13));
        unsigned long kb = 0;
        iss >> kb;
        unsigned long mb = kb / 1024;
        if (mb < min_mb) {
            log_warning(tformat("insufficient system memory. available: {} MB, minimum required: {} MB.", mb, min_mb));
            log_warning("transaction aborted to prevent system instability.");
            return false;
        }
        return true;
    }
    return true;
}

void apply_strict_resource_limits() {
    struct rlimit rl{};
    rl.rlim_cur = 4096;
    rl.rlim_max = 8192;
    setrlimit(RLIMIT_NOFILE, &rl);
    rl.rlim_cur = 8192;
    rl.rlim_max = 16384;
    setrlimit(RLIMIT_NPROC, &rl);
    rl.rlim_cur = 16ULL * 1024 * 1024 * 1024;
    rl.rlim_max = 32ULL * 1024 * 1024 * 1024;
    setrlimit(RLIMIT_FSIZE, &rl);
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    setrlimit(RLIMIT_CORE, &rl);
}

bool create_snapshot(const std::string& name) {
    if (name.empty() || name.find('/') != std::string::npos) return false;
    if (gslsm_available()) {
        const std::string snap_name = make_gslsm_snapshot_name(name);
        if (is_valid_gslsm_snapshot_name(snap_name)) {
            if (exec_argv_devnull_out_checked({g_gslsm_bin, "snapshot", snap_name}) == 0) return true;
            log_warning(tformat("gslsm could not create snapshot {}; falling back to raw LVM.", snap_name));
        }
    }
    std::string root_dev = get_root_device();
    std::string vg_name = get_vg_name(root_dev);
    if (!root_dev.empty() && !vg_name.empty() && is_safe_device_path(root_dev)) {
        std::string snap_name = name + "_" + std::to_string(std::time(nullptr));
        if (is_lv_thin(root_dev)) {
            return exec_argv_devnull_out_checked({"lvcreate", "-s", "-k", "n", "--name", snap_name, root_dev}) == 0;
        }
        return exec_argv_devnull_out_checked({"lvcreate", "-s", "--name", snap_name, "-k", "n", root_dev}) == 0;
    }
    return false;
}

bool manage_sandbox(std::string_view action) {
    if (action != "create" && action != "delete" && action != "merge") return false;

    std::string root_dev = get_root_device();
    std::string vg_name = get_vg_name(root_dev);
    g_cached_root_dev = root_dev;
    g_cached_vg_name = vg_name;

    const std::string snap_lv_name{kSnapLvName};
    std::string snap_dev = vg_name.empty()
        ? std::string{}
        : tformat("/dev/{}/{}", vg_name, snap_lv_name);
    g_cached_snap_dev = snap_dev;

    if (action == "merge") {
        umount_fs();
        if (root_dev.empty() || vg_name.empty() || !is_safe_device_path(root_dev)) {
            log_error("unable to determine the root LVM device or volume group.");
            return false;
        }
        if (access(snap_dev.c_str(), F_OK) != 0) {
            log_error(tformat("sandbox snapshot {} was not found.", snap_dev));
            return false;
        }
        if (exec_argv_devnull_out_checked({"lvconvert", "--merge", snap_dev}) != 0) {
            log_error(tformat("failed to schedule the merge of the sandbox snapshot {}.", snap_dev));
            return false;
        }
        g_sandbox_active.store(false);
        g_cached_snap_dev.clear();
        return true;
    }

    if (action == "create") {
        if (!snap_dev.empty() && access(snap_dev.c_str(), F_OK) == 0) {
            std::string snap_attrs = trim(exec_argv_capture(
                {"lvs", "--noheadings", "-o", "lv_attr", snap_dev}));
            if (snap_attrs.find('S') != std::string::npos) {
                log_error("a sandbox merge is already scheduled for the next reboot; "
                          "reboot the system before starting a new transaction.");
                return false;
            }
        }
        if (!root_dev.empty()) {
            std::string root_attrs = trim(exec_argv_capture(
                {"lvs", "--noheadings", "-o", "lv_attr", root_dev}));
            if (root_attrs.find('O') != std::string::npos) {
                log_error("a sandbox merge is already scheduled for the next reboot; "
                          "reboot the system before starting a new transaction.");
                return false;
            }
        }
        umount_fs();
        remove_sandbox_snapshot(snap_dev);
        exec_argv_devnull_out_checked({"mkdir", "-p", "/.gslsm"});

        if (root_dev.empty() || vg_name.empty() || !is_safe_device_path(root_dev)) {
            log_error("unable to determine the root LVM device or volume group.");
            return false;
        }

        const bool thin = is_lv_thin(root_dev);
        int rc;
        if (thin) {
            rc = exec_argv_devnull_out_checked({"lvcreate", "-s", "-k", "n", "--name", snap_lv_name, root_dev});
        } else {
            log_warning("root logical volume is not thin-provisioned.");
            log_warning("falling back to thick snapshot. free VG space will be consumed.");
            double free_gb = get_vg_free_gb(vg_name);
            if (free_gb < 1.0) {
                log_error(tformat(
                    "insufficient free space in volume group: 1 GB required, {:.2f} GB available.", free_gb));
                return false;
            }
            std::string snap_size = "1G";
            if (free_gb >= 10.0) snap_size = "5G";
            else if (free_gb >= 5.0) snap_size = "3G";
            else if (free_gb >= 2.0) snap_size = "1.5G";
            rc = exec_argv_devnull_out_checked({"lvcreate", "-L", snap_size, "-s", "--name", snap_lv_name, root_dev});
        }
        if (rc != 0) {
            log_error(tformat("LVM snapshot of {} failed (exit code {}).", root_dev, rc));
            return false;
        }

        exec_argv_devnull_out_checked({"lvchange", "-ay", "--ignoreactivationskip", snap_dev});
        exec_argv_devnull_out_checked({"udevadm", "settle"});

        struct stat dev_st{};
        bool dev_ready = false;
        for (int attempt = 0; attempt < 50; ++attempt) {
            if (stat(snap_dev.c_str(), &dev_st) == 0 && S_ISBLK(dev_st.st_mode)) {
                dev_ready = true;
                break;
            }
            usleep(100000);
        }
        if (!dev_ready) {
            log_error(tformat("snapshot device {} did not become available in time.", snap_dev));
            exec_argv_devnull_out_checked({"lvremove", "-f", snap_dev});
            return false;
        }
        exec_argv_devnull_out_checked({"mkdir", "-p", g_tree_root});
        exec_argv_devnull_out_checked({"udevadm", "settle"});
        std::string fstype = trim(exec_argv_capture({"blkid", "-s", "TYPE", "-o", "value", snap_dev}));
        if (fstype.empty()) fstype = get_root_fstype();

        int mount_rc;
        if (fstype == "xfs") {
            mount_rc = exec_argv_devnull_out_checked({"mount", "-t", "xfs", "-o", "nouuid", snap_dev, g_tree_root});
        } else if (fstype == "ext4" || fstype == "ext3" || fstype == "ext2") {
            mount_rc = exec_argv_devnull_out_checked({"mount", "-t", fstype, snap_dev, g_tree_root});
            if (mount_rc != 0 && thin) {
                exec_argv_devnull_out_checked({"umount", "-l", g_tree_root});
                exec_argv_devnull_out_checked({"udevadm", "settle"});
                usleep(200000);
                mount_rc = exec_argv_devnull_out_checked({"mount", "-t", fstype, snap_dev, g_tree_root});
            }
        } else if (!fstype.empty() && fstype.find(',') == std::string::npos) {
            mount_rc = exec_argv_devnull_out_checked({"mount", "-t", fstype, snap_dev, g_tree_root});
        } else {
            mount_rc = exec_argv_devnull_out_checked({"mount", snap_dev, g_tree_root});
        }
        if (mount_rc != 0) {
            log_error(tformat("unable to mount snapshot at {} (exit code {}).", g_tree_root, mount_rc));
            exec_argv_devnull_out_checked({"lvremove", "-f", snap_dev});
            return false;
        }

        struct stat st{};
        if (stat(g_tree_root.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
            log_error(tformat("sandbox root {} was not created.", g_tree_root));
            return false;
        }
        exec_argv_devnull_out_checked({"mkdir", "-p", g_tree_root + "/tmp"});
        exec_argv_devnull_out_checked({"chmod", "1777", g_tree_root + "/tmp"});
        g_sandbox_active.store(true);
        return true;
    }

    umount_fs();
    remove_sandbox_snapshot(snap_dev);
    g_sandbox_active.store(false);
    return true;
}

struct DpkgLockHolder {
    bool busy = false;
    pid_t pid = 0;
    std::string name;
};

DpkgLockHolder find_dpkg_db_lock_holder() {
    DpkgLockHolder holder;
    FdGuard fd{open("/var/lib/dpkg/lock", O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (!fd) return holder;
    struct flock fl{};
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;
    if (fcntl(fd.get(), F_GETLK, &fl) == 0 && fl.l_type != F_UNLCK) {
        holder.busy = true;
        holder.pid = fl.l_pid;
        std::string comm;
        if (holder.pid > 0 && read_text_file(tformat("/proc/{}/comm", holder.pid), comm)) {
            holder.name = trim(comm);
        }
    }
    return holder;
}

bool report_dpkg_db_lock_busy() {
    DpkgLockHolder holder = find_dpkg_db_lock_holder();
    if (!holder.busy) return false;
    std::string who = holder.name.empty() ? std::string{"another process"} : holder.name;
    if (holder.pid > 0) who += tformat(" (pid {})", holder.pid);
    log_error(tformat("the dpkg database lock (/var/lib/dpkg/lock) is held by {}.", who));
    tprint(stderr, "Wait for it to finish, or stop it first (e.g. sudo systemctl stop packagekit).\n");
    return true;
}

void cleanup_sandbox_on_exit() {
    std::call_once(g_cleanup_once, [] {
        if (g_sandbox_active.exchange(false)) {
            umount_fs();
            std::string vg_name = !g_cached_vg_name.empty()
                ? g_cached_vg_name
                : get_vg_name(get_root_device());
            std::string snap_dev = g_cached_snap_dev;
            if (snap_dev.empty() && !vg_name.empty()) {
                snap_dev = tformat("/dev/{}/{}", vg_name, kSnapLvName);
            }
            remove_sandbox_snapshot(snap_dev);
            g_cached_snap_dev.clear();
        }
        g_config_backup.restore_orig();
        release_system_locks();
    });
}

namespace {

void write_signal_msg(int sig) {
    static constexpr std::string_view kPrefix = "E: terminating on signal ";
    char buf[64];
    std::size_t pos = 0;
    if (kPrefix.size() <= sizeof(buf)) {
        std::memcpy(buf, kPrefix.data(), kPrefix.size());
        pos = kPrefix.size();
    }
    if (sig < 0) sig = 0;
    char digits[8];
    int len = 0;
    int s = sig;
    do {
        digits[len++] = static_cast<char>('0' + (s % 10));
        s /= 10;
    } while (s > 0 && len < 7);
    while (len > 0 && pos < sizeof(buf)) buf[pos++] = digits[--len];
    if (pos < sizeof(buf)) buf[pos++] = '\n';
    ssize_t written = write(STDERR_FILENO, buf, pos);
    (void)written;
}

}

void handle_termination_signal(int sig) {
    write_signal_msg(sig);
    struct sigaction sa{};
    sa.sa_handler = SIG_DFL;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(sig, &sa, nullptr);
    raise(sig);
    _exit(128 + sig);
}

void setup_safety_handlers() {
    atexit(cleanup_sandbox_on_exit);
    struct sigaction sa{};
    sa.sa_handler = handle_termination_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGQUIT, &sa, nullptr);
    sigaction(SIGHUP, &sa, nullptr);
}

std::string get_latest_snapshot(const std::string& prefix) {
    DirPtr dir{opendir(g_gslsm_snapshots_dir.c_str())};
    if (!dir) return {};
    std::vector<std::string> matches;
    for (struct dirent* entry = readdir(dir.get()); entry != nullptr;
         entry = readdir(dir.get())) {
        std::string name = entry->d_name;
        if (!name.starts_with(prefix)) continue;
        // gslsm keeps one metadata file per snapshot; skip anything else.
        const std::string meta = g_gslsm_snapshots_dir + "/" + name + "/"
                                 + std::string{kGslsmMetaName};
        if (!path_is_regular_file(meta)) continue;
        matches.push_back(std::move(name));
    }
    if (matches.empty()) return {};
    std::ranges::sort(matches);
    return matches.back();
}

bool rollback_snapshot_by_name(const std::string& snap_name) {
    if (!is_safe_argument(snap_name)) {
        log_error("refusing to roll back a snapshot with an unsafe name.");
        return false;
    }
    if (!gslsm_available()) {
        log_error(tformat("gslsm is required for rollback but was not found at {}.", g_gslsm_bin));
        return false;
    }
    // gslsm prints its own progress and the "Reboot Required" note.
    if (exec_argv({g_gslsm_bin, "rollback", snap_name}) != 0) {
        log_error(tformat("gslsm failed to roll back snapshot {}.", snap_name));
        return false;
    }
    return true;
}

void do_rollback(const std::string& prefix) {
    std::string root_snap = get_latest_snapshot("weld-" + prefix + "-");
    if (root_snap.empty()) {
        log_error(tformat("no snapshot with prefix 'weld-{}-' found in {}.",
                          prefix, g_gslsm_snapshots_dir));
        return;
    }
    tprint("Rolling back to snapshot: {}\n", root_snap);
    rollback_snapshot_by_name(root_snap);
}

std::string render_sync_progress(int percentage, const std::string& label) {
    if (percentage < 0) percentage = 0;
    if (percentage > 100) percentage = 100;
    const int total_width = 60;
    std::string prefix = label + " ";
    std::string pct = tformat("{}%", percentage);
    while (pct.size() < 4) pct = " " + pct;
    int bar_width = total_width - static_cast<int>(prefix.size()) - static_cast<int>(pct.size()) - 1;
    if (bar_width < 1) bar_width = 1;
    const int filled = (percentage * bar_width) / 100;
    std::string bar;
    bar.reserve(static_cast<std::size_t>(bar_width));
    for (int i = 0; i < filled; ++i) bar += '-';
    for (int i = filled; i < bar_width; ++i) bar += ' ';
    return tformat("\r{}{} {}", prefix, bar, pct);
}

int terminal_width() {
    struct winsize ws{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) {
        return static_cast<int>(ws.ws_col);
    }
    const char* cols = std::getenv("COLUMNS");
    if (cols != nullptr) {
        int v = std::atoi(cols);
        if (v > 0) return v;
    }
    return 80;
}

bool terminal_is_utf8() {
    for (const char* var : {"LC_ALL", "LC_CTYPE", "LANG"}) {
        const char* v = std::getenv(var);
        if (v == nullptr || *v == '\0') continue;
        if (to_lower_copy(v).find("utf") != std::string::npos) return true;
    }
    return false;
}

int terminal_height() {
    struct winsize ws{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0) {
        return static_cast<int>(ws.ws_row);
    }
    return 24;
}

std::string apt_size_str(double size) {
    if (size < 0) size = -size;
    static constexpr std::string_view kUnits[] = {"", "k", "M", "G", "T", "P", "E", "Z", "Y"};
    int unit = 0;
    while (unit < 8) {
        if (size < 100 && unit != 0) return tformat("{:.1f} {}", size, kUnits[unit]);
        if (size < 10000) return tformat("{:.0f} {}", size, kUnits[unit]);
        size /= 1000.0;
        ++unit;
    }
    return tformat("{:.1f} {}", size, kUnits[8]);
}

std::string apt_time_str(std::uint64_t sec) {
    if (sec > 60ull * 60 * 24) {
        return tformat("{}d {}h {}min {}s", sec / 60 / 60 / 24, (sec / 60 / 60) % 24,
                           (sec / 60) % 60, sec % 60);
    }
    if (sec > 60ull * 60) {
        return tformat("{}h {}min {}s", sec / 60 / 60, (sec / 60) % 60, sec % 60);
    }
    if (sec > 60) {
        return tformat("{}min {}s", sec / 60, sec % 60);
    }
    return tformat("{}s", sec);
}

std::string render_error_line(std::string_view msg) {
    if (isatty(STDOUT_FILENO) != 1) return tformat("E: {}", msg);
    return tformat("\033[1;31mE:\033[0m {}", msg);
}

class CompactSpinner {
public:
    CompactSpinner(std::string label, std::string dots, bool keep_frame)
        : label_(std::move(label)), dots_(std::move(dots)), keep_frame_(keep_frame) {
        tty_ = (isatty(STDOUT_FILENO) == 1);
        utf8_ = terminal_is_utf8();
        if (tty_) {
            thread_ = std::jthread([this](std::stop_token st) { animate(st); });
        }
    }
    CompactSpinner(const CompactSpinner&) = delete;
    CompactSpinner& operator=(const CompactSpinner&) = delete;

    ~CompactSpinner() {
        finish(false);
    }

    void set_percent(int pct) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (pct > percent_) percent_ = pct;
    }

    // A package inside the sandbox wants to ask something on the host.
    void set_pending(bool pending) {
        std::lock_guard<std::mutex> lock(mtx_);
        pending_ = pending;
    }

    // Stop the animation and clear the line while a question is on screen.
    void begin_prompt() {
        std::lock_guard<std::mutex> lock(mtx_);
        prompting_ = true;
        if (tty_) {
            std::cout << "\r\033[K" << std::flush;
        }
    }

    void end_prompt() {
        std::lock_guard<std::mutex> lock(mtx_);
        prompting_ = false;
    }

    void finish(bool ok) {
        bool expected = false;
        if (!finished_.compare_exchange_strong(expected, true)) return;
        if (thread_.joinable()) {
            thread_.request_stop();
            thread_.join();
        }
        constexpr std::string_view kFrameColor = "\033[38;5;117m";
        constexpr std::string_view kOkColor = "\033[38;5;114m";
        constexpr std::string_view kErrColor = "\033[1;31m";
        constexpr std::string_view kReset = "\033[0m";

        std::string prefix;
        if (tty_ && keep_frame_) {
            prefix = tformat("\r{}{}{} ", kFrameColor, current_frame_glyph(), kReset);
        } else if (tty_) {
            prefix = "\r";
        }
        std::string status = ok
            ? tformat("{}{}{}", kOkColor, lang::translate("OK"), kReset)
            : tformat("{}{}{}", kErrColor, lang::translate("FAILED"), kReset);
        std::string line = prefix + label_ + dots_ + status;
        if (tty_) line += "\033[K";
        line += "\n";
        std::cout << line << std::flush;
    }

private:
    void animate(std::stop_token st) {
        constexpr std::string_view kFrameColor = "\033[38;5;117m";
        constexpr std::string_view kPctColor = "\033[38;5;250m";
        constexpr std::string_view kReset = "\033[0m";
        while (!st.stop_requested()) {
            {
                std::lock_guard<std::mutex> lock(mtx_);
                if (finished_.load()) break;
                if (!prompting_) {
                    std::string line = tformat("\r{}{}{} {}", kFrameColor, current_frame_glyph(), kReset, label_);
                    if (pending_) {
                        line += tformat(" {}{}{}{}", kPctColor, dots_, lang::translate("PENDING"), kReset);
                    } else if (percent_ > 0) {
                        line += tformat(" {}{}%{}", kPctColor, percent_, kReset);
                    }
                    std::cout << line << std::flush;
                    ++frame_;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(80));
        }
    }

    std::string current_frame_glyph() {
        static constexpr std::array<std::string_view, 10> kBraille = {
            "\xE2\xA0\x8B", "\xE2\xA0\x99", "\xE2\xA0\xB9", "\xE2\xA0\xB8", "\xE2\xA0\xBC",
            "\xE2\xA0\xB4", "\xE2\xA0\xA6", "\xE2\xA0\xA7", "\xE2\xA0\x87", "\xE2\xA0\x8F",
        };
        static constexpr std::array<std::string_view, 4> kAscii = {"|", "/", "-", "\\"};
        if (utf8_) {
            return std::string{kBraille[frame_ % kBraille.size()]};
        }
        return std::string{kAscii[frame_ % kAscii.size()]};
    }

    std::string label_;
    std::string dots_;
    bool keep_frame_ = true;
    bool tty_ = false;
    bool utf8_ = false;
    int percent_ = 0;
    bool pending_ = false;
    bool prompting_ = false;
    std::size_t frame_ = 0;
    std::atomic<bool> finished_{false};
    std::mutex mtx_;
    std::jthread thread_;
};

// ---------------------------------------------------------------------------
// Debconf passthrough agent (Weld 6.5.0).
//
// The transaction child runs dpkg with DEBIAN_FRONTEND=passthrough and
// DEBCONF_READFD/DEBCONF_WRITEFD bound to fd 4, a socketpair back to Weld.
// Debconf's FrontEnd::Passthrough relays its protocol (CAPB, TITLE, DATA,
// SETTITLE, SET, SUBST, INPUT, GO, GET, PROGRESS) over that socketpair; Weld
// acts as the UI agent: it shows each question on the host terminal, marks
// the spinner as PENDING while an answer is missing, and relays the answer
// back so the maintainer script continues. Answers live in
// /etc/weld/cache/debconf-answers so a question asked once does not need to
// be asked again.
// ---------------------------------------------------------------------------

struct DebconfQuestion {
    std::string type;
    std::string description;
    std::string extended_description;
    std::string choices;
    std::string value;
};

struct DebconfAnswerCache {
    std::map<std::string, std::string> entries;

    fs::path file_path() const {
        return fs::path(std::string{kWeldCacheDir}) / "debconf-answers";
    }

    void load() {
        std::ifstream in(file_path());
        if (!in) return;
        std::string line;
        while (std::getline(in, line)) {
            const auto tab = line.find('\t');
            if (tab == std::string::npos || tab == 0) continue;
            entries[line.substr(0, tab)] = line.substr(tab + 1);
        }
    }

    void save() {
        std::error_code ec;
        fs::create_directories(std::string{kWeldCacheDir}, ec);
        if (ec) return;
        std::ofstream out(file_path(), std::ios::trunc);
        if (!out) return;
        for (const auto& entry : entries) {
            if (entry.second.find('\n') != std::string::npos) continue;
            out << entry.first << '\t' << entry.second << '\n';
        }
    }
};

std::string debconf_unescape(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\\' && i + 1 < text.size() && text[i + 1] == 'n') {
            out.push_back('\n');
            ++i;
        } else {
            out.push_back(text[i]);
        }
    }
    return out;
}

bool is_debconf_yes(std::string_view low) {
    return low == "y" || low == "yes" || low == "true" || low == "1"
        || low == "s" || low == "si" || low == "sim" || low == "oui"
        || low == "ja" || low == "hai" || low == "да" || low == "हाँ" || low == "हो";
}

bool is_debconf_no(std::string_view low) {
    return low == "n" || low == "no" || low == "false" || low == "0"
        || low == "nao" || low == "não" || low == "non" || low == "nein"
        || low == "nie" || low == "ne" || low == "nej" || low == "нет"
        || low == "नहीं" || low == "नाइ" || low == "いいえ";
}

struct WeldDebconfAgent {
    int fd = -1;
    bool assume_yes = false;
    bool broken = false;
    std::string current_package;
    CompactSpinner* spinner = nullptr;

    std::vector<std::string> pending_inputs;
    std::map<std::string, DebconfQuestion> questions;
    std::map<std::string, std::string> answers;
    DebconfAnswerCache cache;

    static std::string join_tail(const std::vector<std::string>& tok, std::size_t index) {
        std::string out;
        for (std::size_t i = index; i < tok.size(); ++i) {
            if (i > index) out.push_back(' ');
            out += tok[i];
        }
        return out;
    }

    bool send_line(const std::string& line) {
        if (broken || fd < 0) return false;
        std::string out = line;
        out.push_back('\n');
        std::size_t off = 0;
        while (off < out.size()) {
            const ssize_t n = ::write(fd, out.data() + off, out.size() - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                broken = true;
                return false;
            }
            off += static_cast<std::size_t>(n);
        }
        return true;
    }

    void reply(const std::string& value) {
        send_line(value.empty() ? std::string{"0"} : "0 " + value);
    }

    void print_indented(const std::string& text) {
        std::istringstream in(text);
        std::string line;
        while (std::getline(in, line)) tprint("  {}\n", line);
    }

    std::string prompt_question(const DebconfQuestion& q) {
        if (q.type == "boolean") {
            const bool default_true = q.value.empty() || q.value == "true";
            if (default_true) tprint("  [Y/n] ");
            else tprint("  [y/N] ");
            std::cout.flush();
            std::string line;
            if (!std::getline(std::cin, line)) return default_true ? "true" : "false";
            const std::string low = to_lower_copy(trim(line));
            if (low.empty()) return default_true ? "true" : "false";
            if (is_debconf_yes(low)) return "true";
            if (is_debconf_no(low)) return "false";
            return default_true ? "true" : "false";
        }
        if (q.type == "select" && !q.choices.empty()) {
            tprint("  {}\n", q.choices);
        }
        tprint("  Answer: ");
        std::cout.flush();
        std::string line;
        if (!std::getline(std::cin, line)) return q.value;
        const std::string answer = trim(line);
        if (answer.empty()) return q.value;
        return answer;
    }

    void handle_go() {
        constexpr std::string_view kYellow = "\033[1;33m";
        constexpr std::string_view kDim = "\033[2m";
        constexpr std::string_view kReset = "\033[0m";
        if (pending_inputs.empty()) {
            send_line("0");
            return;
        }
        if (spinner) spinner->begin_prompt();
        tprint("\n");
        tprint("{}The following package asked:{}\n", kYellow, kReset);
        for (const std::string& tag : pending_inputs) {
            const DebconfQuestion& q = questions[tag];
            if (!current_package.empty()) {
                tprint("  {}{}{}\n", kDim, current_package, kReset);
                current_package.clear();
            }
            const std::string desc = q.description.empty() ? tag : q.description;
            print_indented(desc);
            if (!q.extended_description.empty() && q.extended_description != q.description) {
                print_indented(q.extended_description);
            }
            std::string answer;
            const auto cached = (q.type == "password")
                ? cache.entries.end()
                : cache.entries.find(tag);
            if (cached != cache.entries.end() && !cached->second.empty()) {
                answer = cached->second;
                tprint("{}  host answer: {}{}\n", kYellow, answer, kReset);
            } else if (assume_yes) {
                answer = q.value;
                if (answer.empty() && q.type == "boolean") answer = "true";
                tprint("  {}\n", answer);
            } else {
                answer = prompt_question(q);
            }
            answers[tag] = answer;
            if (q.type != "password" && !answer.empty()) cache.entries[tag] = answer;
        }
        cache.save();
        pending_inputs.clear();
        // Answered: the spinner leaves the PENDING state and goes back to
        // percent/OK while the transaction keeps running.
        if (spinner) spinner->set_pending(false);
        if (spinner) spinner->end_prompt();
        send_line("0");
    }

    void handle_line(const std::string& raw) {
        const std::string line = trim(raw);
        if (line.empty()) return;
        if (line.rfind("pmstatus:", 0) == 0 || line.rfind("dlstatus:", 0) == 0) return;
        std::vector<std::string> tok;
        {
            std::istringstream in(line);
            std::string word;
            while (in >> word) tok.push_back(std::move(word));
        }
        if (tok.empty()) return;
        const std::string& cmd = tok[0];
        if (cmd == "CAPB" || cmd == "TITLE" || cmd == "SETTITLE" || cmd == "SUBST") {
            reply("");
        } else if (cmd == "DATA") {
            if (tok.size() >= 4) {
                DebconfQuestion& q = questions[tok[1]];
                const std::string value = debconf_unescape(join_tail(tok, 3));
                if (tok[2] == "type") q.type = value;
                else if (tok[2] == "description") q.description = value;
                else if (tok[2] == "extended_description") q.extended_description = value;
                else if (tok[2] == "choices") q.choices = value;
            }
            reply("");
        } else if (cmd == "SET") {
            if (tok.size() >= 3) questions[tok[1]].value = join_tail(tok, 2);
            reply("");
        } else if (cmd == "INPUT") {
            if (tok.size() >= 3) {
                if (spinner) spinner->set_pending(true);
                pending_inputs.push_back(tok[2]);
            }
            reply("true");
        } else if (cmd == "GO") {
            handle_go();
        } else if (cmd == "GET") {
            std::string value;
            if (tok.size() >= 2) {
                const auto it = answers.find(tok[1]);
                if (it != answers.end()) value = it->second;
                else value = questions[tok[1]].value;
            }
            reply(value);
        } else {
            reply("");
        }
    }

    void run() {
        if (fd < 0) return;
        cache.load();
        std::string buffer;
        std::array<char, 4096> buf{};
        for (;;) {
            const ssize_t n = ::read(fd, buf.data(), buf.size());
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            buffer.append(buf.data(), static_cast<std::size_t>(n));
            std::size_t nl = buffer.find('\n');
            while (nl != std::string::npos) {
                const std::string line = buffer.substr(0, nl);
                buffer.erase(0, nl + 1);
                handle_line(line);
                if (broken) return;
                nl = buffer.find('\n');
            }
        }
    }
};

// Seeds the debconf priority override database shown to every transaction.
// Written fresh each run so "seen" flags from earlier runs never suppress a
// question; recurring answers come back through the agent's host cache.
void ensure_debconf_priority_override() {
    std::error_code ec;
    fs::create_directories(std::string{kWeldCacheDir}, ec);
    if (ec) return;
    std::ofstream out(fs::path(std::string{kWeldCacheDir}) / "debconf-priority.dat", std::ios::trunc);
    if (!out) return;
    out << "Name: debconf/priority\nValue: low\n";
}

class WeldAcquireStatus final : public pkgAcquireStatus {
    int fd_;
    bool show_host_;
    std::string label_;
    int last_shown_ = -1;
public:
    WeldAcquireStatus(int fd, bool show_host, std::string label = std::string{lang::translate("packages")})
        : fd_(fd), show_host_(show_host), label_(std::move(label)) {}
    bool MediaChange(std::string, std::string) override { return false; }
    bool Pulse(pkgAcquire* owner) override {
        pkgAcquireStatus::Pulse(owner);
        int pct = static_cast<int>(Percent);
        if (fd_ >= 0) {
            std::string line = tformat("dlstatus:0:{}:Downloading\n", Percent);
            ssize_t written = write(fd_, line.c_str(), line.size());
            (void)written;
        } else if (show_host_ && pct != last_shown_) {
            std::cout << render_sync_progress(pct, label_) << std::flush;
            last_shown_ = pct;
        }
        return true;
    }
    void Stop() override {
        pkgAcquireStatus::Stop();
        if (fd_ < 0 && show_host_) std::cout << "\n";
    }
};

class FetchLineDisplay {
public:
    enum class ItemOutcome { Done, Hit, Err };

    explicit FetchLineDisplay(std::string label)
        : label_(std::move(label)), tty_(isatty(STDOUT_FILENO) == 1) {}

    void set_status(int percentage) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (!tty_) return;
        if (percentage < 0) percentage = 0;
        if (percentage > 100) percentage = 100;
        if (percentage == last_pct_) return;
        last_pct_ = percentage;
        render_status_locked();
    }

    void begin_item(const void* key, const std::string& desc, std::uint64_t expected_bytes) {
        std::lock_guard<std::mutex> lock(mtx_);
        auto it = std::ranges::find_if(slots_, [&](const Slot& s) { return s.key == key; });
        if (it != slots_.end()) {
            it->expected = expected_bytes;
            if (tty_) {
                int distance = status_row_ - it->row;
                move_to_locked(distance);
                std::cout << "\033[K" << make_fetch_line(it->desc, it->expected) << std::flush;
                move_back_locked(distance);
                render_status_locked();
            }
            return;
        }
        if (tty_) {
            int max_slots = terminal_height() - 2;
            if (max_slots < 1) max_slots = 1;
            if (static_cast<int>(slots_.size()) >= max_slots) return;
        }
        Slot slot;
        slot.key = key;
        slot.desc = desc;
        slot.expected = expected_bytes;
        slot.row = status_row_;
        slots_.push_back(slot);
        ++status_row_;
        if (!tty_) return;
        std::cout << "\r\033[K" << make_fetch_line(slot.desc, slot.expected) << "\033[K\n" << std::flush;
        render_status_locked();
    }

    void finish_item(const void* key, const std::string& desc, ItemOutcome outcome,
                     std::uint64_t got_bytes) {
        std::lock_guard<std::mutex> lock(mtx_);
        std::string outcome_str = outcome_text(outcome);
        auto it = std::ranges::find_if(slots_, [&](const Slot& s) { return s.key == key; });
        if (it != slots_.end()) {
            std::uint64_t size = got_bytes > 0 ? got_bytes : it->expected;
            std::string line = make_fetch_line(it->desc, size) + " .. " + outcome_str;
            if (tty_) {
                int distance = status_row_ - it->row;
                move_to_locked(distance);
                std::cout << "\033[K" << line << std::flush;
                move_back_locked(distance);
                render_status_locked();
            } else {
                std::cout << line << "\n" << std::flush;
            }
            return;
        }
        std::string line = make_fetch_line(desc, got_bytes) + " .. " + outcome_str;
        if (tty_) {
            std::cout << "\r\033[K" << line << "\n" << std::flush;
            ++status_row_;
            render_status_locked();
        } else {
            std::cout << line << "\n" << std::flush;
        }
    }

    void print_message(const std::string& line) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (!tty_) {
            std::cout << line << "\n" << std::flush;
            return;
        }
        int width = terminal_width();
        if (width < 20) width = 20;
        for (const std::string& part : wrap_plain_lines(line, static_cast<std::size_t>(width - 1))) {
            std::cout << "\r\033[K" << part << "\n" << std::flush;
            ++status_row_;
        }
        render_status_locked();
    }

    void finish() {
        std::lock_guard<std::mutex> lock(mtx_);
        if (!tty_) return;
        std::cout << "\r\033[K" << std::flush;
    }

private:
    struct Slot {
        const void* key = nullptr;
        std::string desc;
        std::uint64_t expected = 0;
        int row = 0;
    };

    void move_to_locked(int distance) {
        if (distance > 0) std::cout << "\r\033[" << distance << "F";
    }

    void move_back_locked(int distance) {
        if (distance > 0) std::cout << "\r\033[" << distance << "E";
    }

    void render_status_locked() {
        std::cout << "\033[33m"
                  << render_sync_progress(last_pct_ < 0 ? 0 : last_pct_, label_)
                  << "\033[0m\033[K" << std::flush;
    }

    std::string truncate_desc(const std::string& desc) const {
        if (!tty_) return desc;
        std::size_t budget = static_cast<std::size_t>(terminal_width());
        if (budget < 60) budget = 60;
        budget -= 40;
        if (desc.size() <= budget) return desc;
        return desc.substr(0, budget - 3) + "...";
    }

    static std::vector<std::string> wrap_plain_lines(const std::string& line, std::size_t limit) {
        std::vector<std::string> out;
        std::size_t start = 0;
        std::size_t cols = 0;
        bool in_escape = false;
        for (std::size_t i = 0; i < line.size(); ++i) {
            char c = line[i];
            if (in_escape) {
                if (c == 'm') in_escape = false;
                continue;
            }
            if (c == '\033') {
                in_escape = true;
                continue;
            }
            if (cols == limit) {
                out.push_back(line.substr(start, i - start));
                start = i;
                cols = 0;
            }
            ++cols;
        }
        out.push_back(line.substr(start));
        return out;
    }

    std::string make_fetch_line(const std::string& desc, std::uint64_t size) const {
        std::string trimmed = truncate_desc(desc);
        std::string size_part;
        if (size > 0) {
            size_part = tformat(" [{}B]", apt_size_str(static_cast<double>(size)));
        }
        if (!tty_) return tformat("Fetching: {}{}", trimmed, size_part);
        return tformat("\033[1;36mFetching:\033[0m {}\033[2m{}\033[0m", trimmed, size_part);
    }

    std::string outcome_text(ItemOutcome outcome) const {
        if (!tty_) {
            switch (outcome) {
                case ItemOutcome::Done: return std::string{lang::translate("Done")};
                case ItemOutcome::Hit: return std::string{lang::translate("Hit")};
                case ItemOutcome::Err: return std::string{lang::translate("Err")};
            }
            return {};
        }
        switch (outcome) {
            case ItemOutcome::Done: return "\033[1;32m" + std::string{lang::translate("Done")} + "\033[0m";
            case ItemOutcome::Hit: return "\033[1;34m" + std::string{lang::translate("Hit")} + "\033[0m";
            case ItemOutcome::Err: return "\033[1;31m" + std::string{lang::translate("Err")} + "\033[0m";
        }
        return {};
    }

    std::string label_;
    bool tty_ = false;
    int last_pct_ = -1;
    int status_row_ = 0;
    std::vector<Slot> slots_;
    std::mutex mtx_;
};

class WeldSyncStatus final : public pkgAcquireStatus {
    FetchLineDisplay display_;
public:
    explicit WeldSyncStatus(std::string label) : display_(std::move(label)) {}
    bool MediaChange(std::string, std::string) override { return false; }
    void Fetch(pkgAcquire::ItemDesc& itm) override {
        if (itm.Owner->Complete) return;
        display_.begin_item(itm.Owner, itm.Description,
                            static_cast<std::uint64_t>(itm.Owner->FileSize));
        Update = true;
    }
    void IMSHit(pkgAcquire::ItemDesc& itm) override {
        display_.finish_item(itm.Owner, itm.Description, FetchLineDisplay::ItemOutcome::Hit, 0);
        Update = true;
    }
    void Done(pkgAcquire::ItemDesc& itm) override {
        if (!itm.Owner->Complete) return;
        display_.finish_item(itm.Owner, itm.Description, FetchLineDisplay::ItemOutcome::Done,
                             static_cast<std::uint64_t>(itm.Owner->FileSize));
        Update = true;
    }
    void Fail(pkgAcquire::ItemDesc& itm) override {
        display_.finish_item(itm.Owner, itm.Description, FetchLineDisplay::ItemOutcome::Err, 0);
        Update = true;
    }
    bool Pulse(pkgAcquire* owner) override {
        pkgAcquireStatus::Pulse(owner);
        display_.set_status(static_cast<int>(Percent));
        return true;
    }
    void Stop() override {
        pkgAcquireStatus::Stop();
        display_.finish();
    }
    std::uint64_t fetched_bytes() const { return FetchedBytes; }
};

std::string local_deb_package_name(const std::string& path) {
    FileFd fd;
    if (!fd.Open(path, FileFd::ReadOnly)) return "";
    debDebFile deb(fd);
    debDebFile::MemControlExtract extract;
    if (!extract.Read(deb)) return "";
    return extract.Section.FindS("Package");
}

bool register_local_debs(pkgSourceList* src_list, const std::vector<std::string>& targets,
                         std::map<std::string, std::string>& local_pkg_names, bool quiet) {
    for (const auto& t : targets) {
        if (!t.ends_with(".deb")) continue;
        std::string pkg_name = local_deb_package_name(t);
        if (pkg_name.empty()) {
            if (!quiet) log_error(tformat("could not determine package name for {}", t));
            _error->DumpErrors();
            return false;
        }
        if (!src_list->AddVolatileFile(t)) {
            if (!quiet) log_error(tformat("failed to register local package {}", t));
            _error->DumpErrors();
            return false;
        }
        local_pkg_names[t] = pkg_name;
    }
    return true;
}

bool run_libapt_transaction(const std::string& action, const std::vector<std::string>& targets,
                            int status_fd, bool quiet) {
    if (status_fd >= 0) _config->Set("APT::Status-Fd", status_fd);
    _config->Set("Dpkg::Use-Pty", "false");
    _config->Set("APT::Sandbox::User", "root");

    pkgCacheFile cache_file;
    pkgSourceList* src_list = cache_file.GetSourceList();
    if (src_list == nullptr) {
        _error->DumpErrors();
        return false;
    }

    std::map<std::string, std::string> local_pkg_names;
    if (!register_local_debs(src_list, targets, local_pkg_names, quiet)) return false;

    pkgCache* cache = cache_file.GetPkgCache();
    pkgDepCache* dep_cache = cache_file.GetDepCache();
    if (cache == nullptr || dep_cache == nullptr) {
        _error->DumpErrors();
        return false;
    }

    pkgProblemResolver fixer(dep_cache);

    if (action == "install") {
        for (const auto& t : targets) {
            std::string pkg_name;
            PackageSpec spec;
            bool is_spec = false;
            if (t.ends_with(".deb")) {
                pkg_name = local_pkg_names[t];
            } else if (parse_package_spec(t, spec)) {
                is_spec = true;
                pkg_name = spec.cache_lookup_name();
            } else {
                pkg_name = t;
            }
            pkgCache::PkgIterator pkg = cache->FindPkg(pkg_name);
            if (pkg.end()) {
                if (!quiet) log_error(tformat("package {} not found", pkg_name));
                return false;
            }
            if (is_spec && spec.has_version()) {
                bool matched = false;
                for (pkgCache::VerIterator v = pkg.VersionList(); !v.end(); ++v) {
                    if (spec.version == v.VerStr()) {
                        dep_cache->SetCandidateVersion(v);
                        matched = true;
                        break;
                    }
                }
                if (!matched) {
                    if (!quiet) log_error(tformat("version {} is not available for package {}",
                                                      spec.version, spec.name));
                    return false;
                }
            }
            fixer.Clear(pkg);
            fixer.Protect(pkg);
            dep_cache->MarkInstall(pkg, true);
            const pkgDepCache::StateCache& mark_state = (*dep_cache)[pkg];
            if (mark_state.Install()) {
                if (g_force_reinstall) dep_cache->SetReInstall(pkg, true);
            } else if (g_force_reinstall && pkg->CurrentVer != 0) {
                dep_cache->SetReInstall(pkg, true);
            } else {
                if (!quiet) log_error(tformat("unable to mark {} for installation", pkg_name));
                _error->DumpErrors();
                return false;
            }
        }
    } else if (action == "remove" || action == "purge") {
        bool purge = (action == "purge");
        for (const auto& pkg_target : targets) {
            PackageSpec spec;
            std::string pkg_name = parse_package_spec(pkg_target, spec) ? spec.name : pkg_target;
            pkgCache::PkgIterator pkg = cache->FindPkg(pkg_name);
            if (pkg.end()) continue;
            fixer.Clear(pkg);
            fixer.Protect(pkg);
            dep_cache->MarkDelete(pkg, purge);
        }
    } else if (action == "upgrade") {
        if (!APT::Upgrade::Upgrade(*dep_cache,
                APT::Upgrade::FORBID_REMOVE_PACKAGES | APT::Upgrade::FORBID_INSTALL_NEW_PACKAGES)) {
            _error->DumpErrors();
            return false;
        }
    } else if (action == "dist-upgrade") {
        if (!APT::Upgrade::Upgrade(*dep_cache, APT::Upgrade::ALLOW_EVERYTHING)) {
            _error->DumpErrors();
            return false;
        }
    } else {
        if (!quiet) log_error(tformat("unknown transaction: {}", action));
        return false;
    }

    if (!fixer.Resolve(true) || _error->PendingError()) {
        if (!quiet) log_error("unable to resolve dependencies for this transaction");
        _error->DumpErrors();
        return false;
    }

    std::unique_ptr<pkgPackageManager> pm(_system->CreatePM(dep_cache));
    if (!pm) {
        _error->DumpErrors();
        return false;
    }

    pkgAcquire fetcher;
    pkgRecords recs(*cache);

    if (!pm->GetArchives(&fetcher, src_list, &recs) || _error->PendingError()) {
        _error->DumpErrors();
        return false;
    }

    if (!quiet && status_fd < 0) {
        unsigned long long need = fetcher.FetchNeeded();
        if (need > 0) {
            if (need < 1024ULL * 1024) {
                tprint("Downloading packages ({} KB)...\n", need / 1024);
            } else {
                tprint("Downloading packages ({} MB)...\n", need / 1024 / 1024);
            }
        }
    }

    WeldAcquireStatus acquire_status(status_fd, !quiet && status_fd < 0);
    fetcher.SetLog(&acquire_status);
    if (fetcher.Run() == pkgAcquire::Failed) {
        _error->DumpErrors();
        return false;
    }
    {
        bool fetch_failed = false;
        for (pkgAcquire::ItemIterator it = fetcher.ItemsBegin(); it != fetcher.ItemsEnd(); ++it) {
            if ((*it)->Status == pkgAcquire::Item::StatDone && (*it)->Complete) continue;
            fetch_failed = true;
            std::string reason = (*it)->ErrorText.empty()
                ? std::string{"download did not complete"}
                : (*it)->ErrorText;
            _error->Error("Failed to fetch %s: %s", (*it)->DescURI().c_str(), reason.c_str());
        }
        if (fetch_failed) {
            _error->DumpErrors();
            return false;
        }
    }

    std::unique_ptr<APT::Progress::PackageManager> pm_progress;
    if (status_fd >= 0) {
        pm_progress = std::make_unique<APT::Progress::PackageManagerProgressFd>(status_fd);
    } else {
        pm_progress = std::make_unique<APT::Progress::PackageManager>();
    }

    pkgPackageManager::OrderResult result = pm->DoInstall(pm_progress.get());
    if (result != pkgPackageManager::Completed) {
        _error->DumpErrors();
        return false;
    }
    return true;
}

#ifdef allow_weld_repositories
std::string normalize_weld_base_url(const std::string& raw_url) {
    std::string url = trim(raw_url);
    if (!url.starts_with("http://") && !url.starts_with("https://")) {
        url = "https://" + url;
    }
    while (!url.empty() && url.back() == '/') url.pop_back();
    return url;
}

bool parse_weld_source_line(const std::string& raw_line, WeldSource& source) {
    std::string line = trim(raw_line);
    if (line.empty() || line[0] == '#') return false;
    std::istringstream iss(line);
    std::string type, base_url, release;
    if (!(iss >> type >> base_url >> release)) return false;
    if (type != "deb") return false;
    base_url = normalize_weld_base_url(base_url);
    release = trim(release);
    if (base_url.empty() || release.empty()) return false;
    source.base_url = base_url;
    source.release = release;
    return true;
}

void load_weld_sources_from_file(const std::string& path, std::vector<WeldSource>& sources) {
    std::ifstream in(path);
    if (!in) return;
    std::string line;
    while (std::getline(in, line)) {
        WeldSource source;
        if (parse_weld_source_line(line, source)) sources.push_back(std::move(source));
    }
}
#endif

std::vector<WeldSource> load_weld_sources() {
#ifndef allow_weld_repositories
    return {};
#else
    std::vector<WeldSource> sources;
    if (path_is_regular_file(g_weld_sources_file)) {
        load_weld_sources_from_file(g_weld_sources_file, sources);
    }
    if (path_is_directory(g_weld_sources_dir)) {
        DirPtr dir{opendir(g_weld_sources_dir.c_str())};
        if (dir) {
            std::vector<std::string> files;
            for (struct dirent* entry = readdir(dir.get()); entry != nullptr;
                 entry = readdir(dir.get())) {
                std::string name = entry->d_name;
                if (name == "." || name == "..") continue;
                std::string path = g_weld_sources_dir + "/" + name;
                if (path_is_regular_file(path)) files.push_back(std::move(path));
            }
            std::ranges::sort(files);
            for (const auto& path : files) load_weld_sources_from_file(path, sources);
        }
    }
    return sources;
#endif
}

struct TempIndexInfo {
    std::string maintainer;
    std::string repository_name;
};

struct TempIndexPkg {
    std::string sha256;
    std::string deb;
    std::string description;
    std::string replaces;
    std::string required;
};

template <typename T>
constexpr void set_record_field(T& record, std::string_view key, std::string_view value) {
    template for (constexpr auto member : std::define_static_array(
                     std::meta::nonstatic_data_members_of(^^T, std::meta::access_context::current()))) {
        if (key == std::meta::identifier_of(member)) {
            record.[:member:] = std::string{value};
            break;
        }
    }
}

bool is_truthy_flag_value(std::string_view value) {
    const std::string v = to_lower_copy(trim(value));
    return v == "true" || v == "yes" || v == "on" || v == "1";
}

bool parse_weld_repo_metadata_wrpl(const std::string& text, WeldRepoMetadata& metadata, std::string& error_out) {
    metadata.packages.clear();
    metadata.required_packages.clear();
    metadata.replaces.clear();
    metadata.descriptions.clear();
    metadata.name.clear();
    metadata.maintainer.clear();

    bool started = false;
    bool finished = false;
    bool seen_index_group = false;
    bool in_group = false;
    bool group_is_index = false;

    TempIndexInfo pending_index;
    TempIndexPkg pending_pkg;
    std::string pending_pkg_name;

    auto reset_pending = [&]() {
        in_group = false;
        group_is_index = false;
        pending_index = TempIndexInfo{};
        pending_pkg = TempIndexPkg{};
        pending_pkg_name.clear();
    };

    auto flush_group = [&]() -> bool {
        if (!in_group) return true;
        if (group_is_index) {
            if (!pending_index.maintainer.empty()) metadata.maintainer = pending_index.maintainer;
            if (!pending_index.repository_name.empty()) metadata.name = pending_index.repository_name;
            seen_index_group = true;
        } else {
            if (pending_pkg_name.empty()) {
                reset_pending();
                return true;
            }
            if (pending_pkg.sha256.empty()) {
                error_out = tformat("package group '{}' missing required field: sha256", pending_pkg_name);
                return false;
            }
            if (pending_pkg.deb.empty()) {
                error_out = tformat("package group '{}' missing required field: deb", pending_pkg_name);
                return false;
            }
            metadata.packages[pending_pkg_name] = {pending_pkg.deb, pending_pkg.sha256};
            metadata.descriptions[pending_pkg_name] = pending_pkg.description;
            if (!pending_pkg.replaces.empty()) metadata.replaces[pending_pkg.replaces] = pending_pkg_name;
            if (is_truthy_flag_value(pending_pkg.required)) {
                metadata.required_packages.push_back(pending_pkg_name);
            }
        }
        reset_pending();
        return true;
    };

    std::stringstream ss(text);
    std::string raw_line;
    while (std::getline(ss, raw_line)) {
        std::string line = strip_inline_comment(raw_line);
        std::string trimmed = trim(line);
        if (trimmed.empty()) continue;

        if (!started) {
            if (trimmed == "index.start") started = true;
            continue;
        }
        if (finished) continue;

        if (trimmed == "index.end") {
            if (!flush_group()) return false;
            finished = true;
            continue;
        }
        if (trimmed == "{" || trimmed == "}") {
            if (!flush_group()) return false;
            continue;
        }
        if (trimmed.starts_with("group")
            && (trimmed.size() == 5 || trimmed[5] == ' ' || trimmed[5] == '\t')) {
            if (!flush_group()) return false;
            std::string group_name = trim(trimmed.substr(5));
            if (group_name.empty()) {
                error_out = "group declaration is missing its name";
                return false;
            }
            if (group_name.size() > 256 || group_name.find("..") != std::string::npos) {
                error_out = tformat("invalid group name '{}'", group_name);
                return false;
            }
            in_group = true;
            group_is_index = (group_name == "index");
            pending_pkg_name = group_name;
            continue;
        }

        if (!in_group) continue;

        auto colon = trimmed.find(':');
        if (colon == std::string::npos) continue;

        std::string key = trim(trimmed.substr(0, colon));
        std::string value = strip_quotes(trim(trimmed.substr(colon + 1)));

        if (group_is_index) {
            set_record_field(pending_index, key, value);
        } else {
            set_record_field(pending_pkg, key, value);
        }
    }

    if (!started) {
        error_out = "missing index.start marker";
        return false;
    }
    if (!finished) {
        error_out = "missing index.end marker";
        return false;
    }
    if (!flush_group()) return false;
    if (!seen_index_group) {
        error_out = "missing 'group index' repository information block";
        return false;
    }
    if (metadata.maintainer.empty()) {
        error_out = "group index missing required field: maintainer";
        return false;
    }
    if (metadata.name.empty()) {
        error_out = "group index missing required field: repository_name";
        return false;
    }
    return true;
}

struct CurlStringCtx {
    std::string* dest;
    std::size_t max_size;
    bool overflow = false;
};

std::size_t curl_string_write_cb(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) {
    std::size_t total = size * nmemb;
    auto* ctx = static_cast<CurlStringCtx*>(userdata);
    if (ctx->dest->size() + total > ctx->max_size) {
        ctx->overflow = true;
        return 0;
    }
    ctx->dest->append(ptr, total);
    return total;
}

void curl_apply_common_security(CURL* curl) {
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
}

void curl_apply_user_agent(CURL* curl, const std::string& user_agent) {
    const std::string ua = user_agent.empty() ? tformat("Weld/{}", kWeldVersion) : user_agent;
    curl_easy_setopt(curl, CURLOPT_USERAGENT, ua.c_str());
}

std::string curl_fetch_string(const std::string& url, const std::string& user_agent = "",
                              long timeout_sec = 30, std::size_t max_size = kWeldMaxMetadataSize) {
    std::string norm_url = trim(url);
    if (norm_url.empty() || !norm_url.starts_with("https://") || norm_url.size() > 4096) {
        return {};
    }
    CurlPtr curl{curl_easy_init()};
    if (!curl) return {};

    std::string response;
    CurlStringCtx ctx{&response, max_size, false};
    curl_easy_setopt(curl.get(), CURLOPT_URL, norm_url.c_str());
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, curl_string_write_cb);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &ctx);
    curl_apply_common_security(curl.get());
    curl_easy_setopt(curl.get(), CURLOPT_MAXREDIRS, 3L);
    curl_easy_setopt(curl.get(), CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT, timeout_sec);
    curl_easy_setopt(curl.get(), CURLOPT_PIPEWAIT, 0L);
    curl_apply_user_agent(curl.get(), user_agent);

    CURLcode res = curl_easy_perform(curl.get());
    long response_code = 0;
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &response_code);
    if (res != CURLE_OK || response_code != 200 || ctx.overflow) return {};
    return response;
}

struct CurlFileCtx {
    FILE* fp;
    std::uint64_t written = 0;
    std::uint64_t max_size = 0;
    bool overflow = false;
};

std::size_t curl_file_write_cb(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) {
    auto* ctx = static_cast<CurlFileCtx*>(userdata);
    std::size_t total = size * nmemb;
    if (ctx->written + total > ctx->max_size) {
        ctx->overflow = true;
        return 0;
    }
    if (std::fwrite(ptr, 1, total, ctx->fp) != total) return 0;
    ctx->written += total;
    return total;
}

bool curl_download_file(const std::string& url, const std::string& dest_path,
                        const std::string& user_agent = "",
                        std::uint64_t max_size = kWeldMaxDownloadSize) {
    if (url.empty() || dest_path.empty() || !url.starts_with("https://")) return false;

    FilePtr fp{std::fopen(dest_path.c_str(), "wb")};
    if (!fp) return false;
    CurlPtr curl{curl_easy_init()};
    if (!curl) return false;

    CurlFileCtx ctx{fp.get(), 0, max_size, false};
    curl_easy_setopt(curl.get(), CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, curl_file_write_cb);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &ctx);
    curl_apply_common_security(curl.get());
    curl_easy_setopt(curl.get(), CURLOPT_MAXREDIRS, 5L);
    curl_easy_setopt(curl.get(), CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT, 600L);
    curl_apply_user_agent(curl.get(), user_agent);

    CURLcode res = curl_easy_perform(curl.get());
    long response_code = 0;
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &response_code);
    fp.reset();
    if (res != CURLE_OK || response_code != 200 || ctx.overflow) {
        unlink(dest_path.c_str());
        return false;
    }
    return true;
}

struct SyncTotals {
    std::uint64_t bytes = 0;
};

bool sync_weld_metadata(SyncTotals* totals = nullptr) {
#ifndef allow_weld_repositories
    (void)totals;
    return true;
#else
    std::vector<WeldSource> sources = load_weld_sources();
    if (sources.empty()) return true;

    exec_argv_devnull_out({"mkdir", "-p", g_weld_etc_dir});
    exec_argv_devnull_out({"mkdir", "-p", g_weld_trusted_keys_dir});

    std::vector<MinisignPublicKey> trusted_keys = load_trusted_minisign_keys();
    if (trusted_keys.empty()) {
        log_error(tformat("no trusted minisign keys found in {}", g_weld_trusted_keys_dir));
        log_error("to enable Weld repositories, install a valid '*.pub' keyring and run 'weld sync' again.");
        return false;
    }

    FetchLineDisplay display(std::string{lang::translate("Syncing Repositories")});
    std::atomic<int> completed(0);
    std::atomic<std::uint64_t> fetched_bytes(0);
    const int total = static_cast<int>(sources.size());
    display.set_status(0);

    std::vector<std::future<bool>> futures;
    futures.reserve(sources.size());

    for (const auto& source : sources) {
        futures.push_back(std::async(std::launch::async,
                                     [source, &display, &completed, &fetched_bytes, total]() -> bool {
            const std::string meta_url = source.base_url + "/releases/" + source.release
                + "/" + std::string{kWeldIndexFileName};
            const std::string repo_desc = source.base_url + " " + source.release;

            auto report_progress = [&display, &completed, total] {
                int done = completed.fetch_add(1) + 1;
                display.set_status((done * 100) / total);
            };

            display.begin_item(&source, repo_desc, 0);

            std::string metadata = curl_fetch_string(meta_url);
            if (metadata.empty()) {
                display.finish_item(&source, repo_desc, FetchLineDisplay::ItemOutcome::Err, 0);
                display.print_message(render_error_line(
                    "Failed to fetch repository metadata from " + meta_url + "."));
                report_progress();
                return false;
            }

            auto verified = verify_signature_files(metadata, [&meta_url](std::string_view suffix) {
                return curl_fetch_string(meta_url + std::string{suffix});
            });
            if (!verified) {
                display.finish_item(&source, repo_desc, FetchLineDisplay::ItemOutcome::Err,
                                    metadata.size());
                display.print_message(render_error_line(
                    "The repository (" + source.base_url
                    + ") could not have its minisign signature verified. Skipping."));
                if (verified.error().found) {
                    display.print_message(render_error_line(verified.error().reason));
                }
                report_progress();
                return false;
            }
            const std::string& signature = verified->content;

            std::string safe_release = sanitize_filename(source.release);
            std::string release_dir = g_weld_etc_dir + "/" + safe_release;
            const std::string index_path = release_dir + "/" + std::string{kWeldIndexFileName};
            if (exec_argv_devnull_out({"mkdir", "-p", release_dir}) != 0
                || !write_text_file(index_path, metadata)
                || !write_text_file(index_path + std::string{verified->suffix}, signature)) {
                display.finish_item(&source, repo_desc, FetchLineDisplay::ItemOutcome::Err,
                                    metadata.size() + signature.size());
                display.print_message(render_error_line(
                    "Failed to store repository metadata for " + source.base_url + "."));
                report_progress();
                return false;
            }

            for (std::string_view suffix : kMinisignSuffixes) {
                if (suffix != verified->suffix) unlink((index_path + std::string{suffix}).c_str());
            }

            display.finish_item(&source, repo_desc, FetchLineDisplay::ItemOutcome::Done,
                                metadata.size() + signature.size());
            fetched_bytes.fetch_add(metadata.size() + signature.size());
            report_progress();
            return true;
        }));
    }

    bool ok = true;
    for (auto& fut : futures) {
        if (!fut.get()) ok = false;
    }
    display.set_status(100);
    display.finish();
    if (totals != nullptr) totals->bytes = fetched_bytes.load();
    return ok;
#endif
}

bool clean_apt_archives_cache() {
    std::string archives = _config->FindDir("Dir::Cache::archives");
    if (archives.empty()) archives = "/var/cache/apt/archives/";
    if (!archives.empty() && archives.back() != '/') archives += "/";

    std::error_code ec;
    if (!fs::exists(archives, ec)) {
        tprint("APT archives directory does not exist: {}\n", archives);
        return true;
    }

    bool removed_any = false;
    std::uint64_t bytes_freed = 0;

    for (const auto& entry : fs::directory_iterator(archives, ec)) {
        if (ec) {
            tprint("E: Failed to read APT archives directory: {}\n", archives);
            return false;
        }
        std::string name = entry.path().filename().string();
        if (name == "partial" || name == "lock") continue;

        std::error_code fec;
        if (!entry.is_regular_file(fec)) continue;

        std::uint64_t sz = entry.file_size(fec);
        std::error_code rm_ec;
        fs::remove(entry.path(), rm_ec);
        if (!rm_ec) {
            bytes_freed += sz;
            removed_any = true;
        }
    }

    if (removed_any) {
        tprint("APT archives cleaned: {} ({} freed)\n", archives, format_bytes(bytes_freed));
    } else {
        tprint("APT archives already clean: {}\n", archives);
    }
    return true;
}

bool clean_weld_cache_only() {
#ifndef allow_weld_repositories
    return true;
#else
    std::error_code ec;
    std::string cache_dir = g_weld_cache_dir;
    if (!fs::exists(cache_dir, ec)) {
        if (!fs::create_directories(cache_dir, ec)) {
            log_error(tformat("failed to create Weld cache directory: {}", cache_dir));
            return false;
        }
        tprint("Weld cache is already clean.\n");
        return true;
    }
    bool removed_any = false;
    for (const auto& entry : fs::directory_iterator(cache_dir, ec)) {
        if (ec) {
            log_error(tformat("failed to read Weld cache directory: {}", cache_dir));
            return false;
        }
        fs::remove_all(entry.path(), ec);
        if (ec) {
            log_error(tformat("failed to remove: {}", entry.path().string()));
            return false;
        }
        removed_any = true;
    }
    if (!fs::exists(cache_dir, ec) && !fs::create_directories(cache_dir, ec)) {
        log_error(tformat("failed to recreate Weld cache directory: {}", cache_dir));
        return false;
    }
    if (removed_any) {
        tprint("Weld cache cleaned: {}\n", cache_dir);
    } else {
        tprint("Weld cache is already clean.\n");
    }
    return true;
#endif
}

bool clean_weld_cache() {
    bool apt_ok = clean_apt_archives_cache();
    bool weld_ok = clean_weld_cache_only();
    return apt_ok && weld_ok;
}

class WeldArchiveCleaner final : public pkgArchiveCleaner {
public:
    std::size_t removed_count = 0;
    std::uint64_t bytes_freed = 0;
protected:
    void Erase(int const dirfd, char const* const File,
               std::string const& Pkg, std::string const& Ver,
               struct stat const& St) override {
        (void)Pkg;
        (void)Ver;
        bytes_freed += static_cast<std::uint64_t>(St.st_size);
        if (unlinkat(dirfd, File, 0) == 0) ++removed_count;
    }
};

bool autoclean_apt_archives_cache() {
    pkgCacheFile cache_file;
    pkgCache* cache = cache_file.GetPkgCache();
    if (cache == nullptr) {
        _error->DumpErrors();
        log_error("unable to open APT package cache for autoclean");
        return false;
    }

    std::string archives = _config->FindDir("Dir::Cache::archives");
    if (archives.empty()) archives = "/var/cache/apt/archives/";
    if (!archives.empty() && archives.back() != '/') archives += "/";

    std::error_code ec;
    if (!fs::exists(archives, ec)) {
        tprint("APT archives directory does not exist: {}\n", archives);
        return true;
    }
    if (!fs::exists(archives + "partial", ec)) {
        tprint("W: APT archives partial directory missing, skipping APT autoclean: {}partial/\n", archives);
        return true;
    }

    WeldArchiveCleaner cleaner;
    if (!cleaner.Go(archives, *cache)) {
        _error->DumpErrors();
        log_error(tformat("APT autoclean encountered errors while cleaning: {}", archives));
        return false;
    }
    _error->DumpErrors();

    if (cleaner.removed_count > 0) {
        tprint("APT autoclean removed {} obsolete .deb file(s) ({} freed)\n",
                   cleaner.removed_count, format_bytes(cleaner.bytes_freed));
    } else {
        tprint("APT archives: no obsolete packages found.\n");
    }
    return true;
}

bool autoclean_weld_cache_only() {
#ifndef allow_weld_repositories
    return true;
#else
    std::error_code ec;
    std::string cache_dir = g_weld_cache_dir;
    if (!fs::exists(cache_dir, ec)) {
        tprint("Weld cache directory does not exist: {}\n", cache_dir);
        return true;
    }

    std::vector<WeldRepoMetadata> repos = load_cached_weld_metadata();
    std::set<std::string> valid_filenames;
    for (const auto& repo : repos) {
        for (const auto& entry : repo.packages) {
            valid_filenames.insert(path_basename(entry.second.first));
        }
    }

    bool removed_any = false;
    std::uint64_t bytes_freed = 0;

    for (const auto& rel_entry : fs::directory_iterator(cache_dir, ec)) {
        if (!rel_entry.is_directory()) continue;
        for (const auto& file_entry : fs::directory_iterator(rel_entry.path(), ec)) {
            if (!file_entry.is_regular_file()) continue;
            std::string filename = file_entry.path().filename().string();
            if (!valid_filenames.contains(filename)) {
                std::uint64_t sz = file_entry.file_size(ec);
                if (!ec) bytes_freed += sz;
                fs::remove(file_entry.path(), ec);
                if (!ec) {
                    tprint("Weld autoclean removed stale package: {}\n", filename);
                    removed_any = true;
                }
            }
        }
    }

    if (removed_any) {
        tprint("Weld autoclean finished. Space freed: {}\n", format_bytes(bytes_freed));
    } else {
        tprint("Weld cache is already clean. No obsolete packages found.\n");
    }
    return true;
#endif
}

bool autoclean_weld_cache() {
    bool apt_ok = autoclean_apt_archives_cache();
    bool weld_ok = autoclean_weld_cache_only();
    return apt_ok && weld_ok;
}

void print_install_already_present_message(const std::string& pkg_name, bool is_upgrade) {
    if (is_upgrade) {
        tprint("{} is already up to date.\n", pkg_name);
        return;
    }
    tprint("{} is already installed. To upgrade it, run weld upgrade {}\n", pkg_name, pkg_name);
    tprint("or weld upgrade with no arguments to upgrade all packages.\n");
    tprint("For large transactions, -now skips the sandbox verification step.\n");
}

std::vector<WeldRepoMetadata> load_cached_weld_metadata() {
#ifndef allow_weld_repositories
    return {};
#else
    std::vector<WeldRepoMetadata> repos;
    std::vector<WeldSource> sources = load_weld_sources();
    std::vector<MinisignPublicKey> trusted_keys = load_trusted_minisign_keys();
    if (trusted_keys.empty()) return repos;

    for (const auto& source : sources) {
        std::string path = g_weld_etc_dir + "/" + sanitize_filename(source.release) + "/" + std::string{kWeldIndexFileName};
        std::string content;
        if (!read_text_file(path, content)) continue;

        auto verified = verify_signature_files(content, [&path](std::string_view suffix) {
            std::string sig_content;
            if (!read_text_file(path + std::string{suffix}, sig_content)) return std::string{};
            return sig_content;
        });
        if (!verified) {
            if (!verified.error().found) {
                log_error(tformat("repository {} is missing its minisign signature file. refusing to load.",
                                      source.base_url));
            } else {
                log_error(tformat("cached signature for {} is invalid: {}. refusing to load.",
                                      source.base_url, verified.error().reason));
            }
            continue;
        }

        WeldRepoMetadata metadata;
        metadata.base_url = source.base_url;
        metadata.release = source.release;
        metadata.trusted_comment = std::move(verified->trusted_comment);
        std::string parse_err;
        if (!parse_weld_repo_metadata_wrpl(content, metadata, parse_err)) {
            log_error(tformat("metadata for {} is malformed: {}. refusing to load.",
                                  source.base_url, parse_err));
            continue;
        }
        if (metadata.release.empty()) metadata.release = source.release;
        repos.push_back(std::move(metadata));
    }
    return repos;
#endif
}

int compare_versions(const std::string& a, const std::string& b) {
    if (a.empty() && b.empty()) return 0;
    if (a.empty()) return -1;
    if (b.empty()) return 1;
    if (_system != nullptr && _system->VS != nullptr) {
        return _system->VS->CmpVersion(a.c_str(), b.c_str());
    }
    if (a == b) return 0;
    return a < b ? -1 : 1;
}

std::string extract_weld_version(const std::string& pkg_name, const std::string& file_name) {
    std::string base = path_basename(trim(file_name));
    if (!base.ends_with(".deb")) return "";
    std::string stem = base.substr(0, base.size() - 4);
    std::string rest;
    if (stem.starts_with(pkg_name + "_")) {
        rest = stem.substr(pkg_name.size() + 1);
    } else if (stem.starts_with(pkg_name + "-")) {
        rest = stem.substr(pkg_name.size() + 1);
    } else {
        return "";
    }
    auto split = rest.find_last_of('_');
    if (split != std::string::npos && split > 0) return rest.substr(0, split);
    split = rest.find_last_of('-');
    if (split != std::string::npos && split > 0) return rest.substr(0, split);
    return rest;
}

AptPackageState get_apt_package_state(pkgCacheFile& cache_file, const std::string& pkg_name) {
    AptPackageState state;
    pkgCache* cache = cache_file.GetPkgCache();
    pkgDepCache* dep_cache = cache_file.GetDepCache();
    if (cache == nullptr || dep_cache == nullptr) return state;
    pkgCache::PkgIterator pkg = cache->FindPkg(pkg_name);
    if (pkg.end()) return state;
    state.found = true;
    if (pkg->CurrentVer != 0) {
        state.installed = true;
        state.installed_version = pkg.CurrentVer().VerStr();
    }
    pkgCache::VerIterator cand = dep_cache->GetCandidateVersion(pkg);
    if (!cand.end()) state.candidate_version = cand.VerStr();
    return state;
}

WeldPackageCandidate find_best_weld_candidate(const std::vector<WeldRepoMetadata>& repos,
                                              const std::string& pkg_name) {
    WeldPackageCandidate best;
    for (const auto& repo : repos) {
        auto it = repo.packages.find(pkg_name);
        if (it == repo.packages.end()) continue;
        WeldPackageCandidate candidate;
        candidate.found = true;
        candidate.base_url = repo.base_url;
        candidate.release = repo.release;
        candidate.file_name = it->second.first;
        candidate.sha256 = it->second.second;
        candidate.actual_pkg_name = pkg_name;
        candidate.original_query_name = pkg_name;
        candidate.is_replacement = false;
        candidate.description = repo.descriptions.contains(pkg_name) ? repo.descriptions.at(pkg_name) : "";
        candidate.version = extract_weld_version(pkg_name, candidate.file_name);
        if (!best.found || compare_versions(candidate.version, best.version) > 0) {
            best = std::move(candidate);
        }
    }
    if (best.found) return best;

    for (const auto& repo : repos) {
        auto rep_it = repo.replaces.find(pkg_name);
        if (rep_it == repo.replaces.end()) continue;

        std::string target_weld_pkg = rep_it->second;
        auto it = repo.packages.find(target_weld_pkg);
        if (it == repo.packages.end()) continue;

        WeldPackageCandidate candidate;
        candidate.found = true;
        candidate.base_url = repo.base_url;
        candidate.release = repo.release;
        candidate.file_name = it->second.first;
        candidate.sha256 = it->second.second;
        candidate.actual_pkg_name = target_weld_pkg;
        candidate.original_query_name = pkg_name;
        candidate.is_replacement = true;
        candidate.description = repo.descriptions.contains(target_weld_pkg) ? repo.descriptions.at(target_weld_pkg) : "";
        candidate.version = extract_weld_version(target_weld_pkg, candidate.file_name);
        if (!best.found || compare_versions(candidate.version, best.version) > 0) {
            best = std::move(candidate);
        }
    }
    return best;
}

std::string build_weld_download_url(const WeldPackageCandidate& candidate) {
    std::string file_name = trim(candidate.file_name);
    while (!file_name.empty() && file_name.front() == '/') file_name.erase(file_name.begin());
    for (std::size_t pos = 0; (pos = file_name.find("..", pos)) != std::string::npos;) {
        file_name.erase(pos, 2);
    }
    while (!file_name.empty() && file_name.front() == '/') file_name.erase(file_name.begin());
    return tformat("{}/releases/{}/{}", candidate.base_url, candidate.release, file_name);
}

bool should_use_weld_candidate(const WeldPackageCandidate& weld_candidate,
                               const AptPackageState& apt_state,
                               const PackageSpec& spec, bool force_reinstall) {
    if (!weld_candidate.found) return false;
    if (spec.has_version()) {
        return compare_versions(weld_candidate.version, spec.version) == 0;
    }
    if (force_reinstall) return true;
    if (weld_candidate.is_replacement) return true;
    if (!apt_state.found || apt_state.candidate_version.empty()) return true;
    return compare_versions(weld_candidate.version, apt_state.candidate_version) > 0;
}

bool cache_weld_package(const WeldPackageCandidate& candidate, std::string& local_path) {
#ifndef allow_weld_repositories
    (void)candidate;
    (void)local_path;
    return false;
#else
    std::string safe_release = sanitize_filename(candidate.release);
    std::string safe_file = sanitize_filename(candidate.file_name);
    if (safe_release.empty() || safe_file.empty()) return false;
    std::string release_dir = g_weld_cache_dir + "/" + safe_release;
    if (exec_argv_devnull_out({"mkdir", "-p", release_dir}) != 0) return false;
    local_path = release_dir + "/" + safe_file;
    if (path_is_regular_file(local_path) && !candidate.sha256.empty()
        && calculate_sha256(local_path) == candidate.sha256) {
        return true;
    }
    std::string url = build_weld_download_url(candidate);
    if (!url.starts_with("https://")) return false;
    return curl_download_file(url, local_path);
#endif
}

struct PendingWeldDownload {
    std::string pkg_name;
    WeldPackageCandidate candidate;
    std::string local_path;
    bool success = false;
    std::string error_msg;
};

bool download_weld_packages(std::vector<PendingWeldDownload>& pending_weld_downloads,
                            std::vector<InstallDecision>& decisions, bool quiet) {
    if (pending_weld_downloads.empty()) return true;

    const std::size_t num_threads = std::min<std::size_t>(4, pending_weld_downloads.size());
    std::vector<std::jthread> workers;
    std::atomic<std::size_t> current_index(0);

    for (std::size_t t = 0; t < num_threads; ++t) {
        workers.emplace_back([&] {
            while (true) {
                std::size_t idx = current_index.fetch_add(1);
                if (idx >= pending_weld_downloads.size()) break;
                auto& pending = pending_weld_downloads[idx];
                if (!cache_weld_package(pending.candidate, pending.local_path)) {
                    pending.error_msg = tformat(
                        "E: Failed to download {} from the Weld repository.\n", pending.pkg_name);
                    continue;
                }

                if (pending.candidate.sha256.empty()) {
                    pending.error_msg = tformat(
                        "E: SHA256 checksum is missing in metadata for package {}.\n"
                        "E: Refusing to install unverified package.\n", pending.pkg_name);
                    std::error_code rm_ec;
                    fs::remove(pending.local_path, rm_ec);
                    continue;
                }

                std::string local_hash = calculate_sha256(pending.local_path);
                if (local_hash != pending.candidate.sha256) {
                    pending.error_msg = tformat(
                        "E: SHA256 checksum mismatch for {}.\n"
                        "E: Expected: {}\n"
                        "E: Got:      {}\n"
                        "E: Aborting installation of this package.\n",
                        pending.pkg_name, pending.candidate.sha256, local_hash);
                    std::error_code rm_ec;
                    fs::remove(pending.local_path, rm_ec);
                    continue;
                }

                pending.success = true;
            }
        });
    }
    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }

    bool ok = true;
    for (const auto& pending : pending_weld_downloads) {
        if (!pending.success) {
            if (!quiet) safe_log(pending.error_msg, "\n");
            ok = false;
        } else {
            InstallDecision decision;
            decision.package_name = pending.candidate.actual_pkg_name.empty()
                ? pending.pkg_name
                : pending.candidate.actual_pkg_name;
            decision.apt_argument = pending.local_path;
            decision.selected_version = pending.candidate.version;
            decision.from_weld = true;
            decisions.push_back(std::move(decision));
        }
    }
    return ok;
}

bool resolve_install_decisions(const std::vector<std::string>& pkgs, std::vector<InstallDecision>& decisions,
                               bool quiet, bool is_upgrade) {
    if (pkgs.empty()) {
        if (!quiet) log_error("no packages were specified.");
        return false;
    }
    pkgCacheFile cache_file;
    std::vector<WeldRepoMetadata> repos = load_cached_weld_metadata();
    bool had_error = false;
    std::vector<PendingWeldDownload> pending_weld_downloads;

    for (const auto& pkg_target : pkgs) {
        if (pkg_target.ends_with(".deb")) {
            if (pkg_target.find("..") != std::string::npos || pkg_target.find('\0') != std::string::npos) {
                if (!quiet) log_error(tformat("suspicious path traversal in: {}", pkg_target));
                had_error = true;
                continue;
            }
            FdGuard probe_fd{open_no_follow(pkg_target, O_RDONLY)};
            if (!probe_fd) {
                if (!quiet) log_error(tformat("unable to locate local package file: {}", pkg_target));
                had_error = true;
                continue;
            }
            struct stat st{};
            bool is_regular = (fstat(probe_fd.get(), &st) == 0 && S_ISREG(st.st_mode));
            if (!is_regular) {
                if (!quiet) log_error(tformat("local package is not a regular file: {}", pkg_target));
                had_error = true;
                continue;
            }
            std::error_code ec;
            fs::path abs_path = fs::absolute(pkg_target, ec);
            if (!ec) abs_path = fs::weakly_canonical(abs_path, ec);
            std::string resolved_path = ec ? pkg_target : abs_path.string();

            InstallDecision decision;
            decision.package_name = resolved_path;
            decision.apt_argument = resolved_path;
            decision.selected_version = "";
            decision.from_weld = false;
            decisions.push_back(std::move(decision));
            continue;
        }

        PackageSpec spec;
        const std::string pkg_name = parse_package_spec(pkg_target, spec) ? spec.name : pkg_target;
        AptPackageState apt_state = get_apt_package_state(cache_file, pkg_name);
        WeldPackageCandidate weld_candidate = find_best_weld_candidate(repos, pkg_name);

        if (!apt_state.found && !weld_candidate.found) {
            if (!quiet) log_error(tformat("unable to locate package {}", pkg_name));
            had_error = true;
            continue;
        }

        bool use_weld = should_use_weld_candidate(weld_candidate, apt_state, spec, g_force_reinstall);

        if (use_weld) {
            AptPackageState target_apt_state = (weld_candidate.is_replacement)
                ? get_apt_package_state(cache_file, weld_candidate.actual_pkg_name)
                : apt_state;
            if (target_apt_state.installed && !g_force_reinstall
                && compare_versions(target_apt_state.installed_version, weld_candidate.version) >= 0) {
                if (!quiet) print_install_already_present_message(weld_candidate.actual_pkg_name, is_upgrade);
                continue;
            }
            if (g_force_reinstall && target_apt_state.installed
                && compare_versions(weld_candidate.version, target_apt_state.installed_version) != 0) {
                if (!quiet) {
                    log_error(tformat(
                        "cannot reinstall {}: version {} is installed, but the Weld repository only offers {}.",
                        weld_candidate.actual_pkg_name,
                        target_apt_state.installed_version,
                        weld_candidate.version));
                    log_error("a reinstall must not change the installed version; use 'weld install' to install a different one.");
                }
                had_error = true;
                continue;
            }
            pending_weld_downloads.push_back({pkg_name, std::move(weld_candidate), "", false, ""});
            continue;
        }

        if (!apt_state.found || apt_state.candidate_version.empty()) {
            if (!quiet) log_error(tformat("unable to locate package {}", pkg_name));
            had_error = true;
            continue;
        }

        if (apt_state.installed && !g_force_reinstall) {
            const std::string& target_version = spec.has_version() ? spec.version : apt_state.candidate_version;
            if (compare_versions(apt_state.installed_version, target_version) >= 0) {
                if (!quiet) print_install_already_present_message(pkg_name, is_upgrade);
                continue;
            }
        }

        InstallDecision decision;
        decision.package_name = pkg_name;
        decision.apt_argument = spec.has_version() ? spec.apt_argument() : pkg_name;
        decision.selected_version = spec.has_version() ? spec.version : apt_state.candidate_version;
        decision.from_weld = false;
        decisions.push_back(std::move(decision));
    }

    if (!download_weld_packages(pending_weld_downloads, decisions, quiet)) {
        had_error = true;
    }
    return !had_error;
}

struct ZtsloUpdate {
    std::string version;
    std::string description;
    std::string repository_number;
    std::string weld_repository;
    std::string debian_repository;
};

bool parse_ztslo_update(const std::string& text, ZtsloUpdate& out, std::string& error_out) {
    out = ZtsloUpdate{};

    constexpr std::string_view kDefinePrefix = "define variable";

    bool started = false;
    bool finished = false;

    std::stringstream ss(text);
    std::string raw_line;
    while (std::getline(ss, raw_line)) {
        std::string line = strip_inline_comment(raw_line);
        std::string trimmed = trim(line);
        if (trimmed.empty()) continue;

        if (trimmed == "ztslo.start") {
            if (started) {
                error_out = "duplicate ztslo.start marker";
                return false;
            }
            started = true;
            continue;
        }
        if (trimmed == "ztslo.end") {
            if (!started) {
                error_out = "ztslo.end without a matching ztslo.start";
                return false;
            }
            if (finished) {
                error_out = "duplicate ztslo.end marker";
                return false;
            }
            finished = true;
            continue;
        }
        if (!started || finished) continue;
        if (trimmed == "}" || trimmed == "{") continue;
        if (!trimmed.starts_with(kDefinePrefix)) continue;

        std::istringstream body(trim(trimmed.substr(kDefinePrefix.size())));
        std::string name;
        std::string as_token;
        if (!(body >> name >> as_token) || as_token != "as") {
            error_out = tformat("malformed define statement: {}", trimmed);
            return false;
        }
        std::string value_part;
        std::getline(body, value_part);
        std::string value = strip_quotes(trim(value_part));
        if (value.empty()) {
            error_out = tformat("define statement for {} has an empty value", name);
            return false;
        }

        if (name == "VERSION") out.version = value;
        else if (name == "DESCRIPTION") out.description = value;
        else if (name == "REPOSITORY_NUMBER") out.repository_number = value;
        else if (name == "WELD_REPOSITORY") out.weld_repository = value;
        else if (name == "DEBIAN_REPOSITORY") out.debian_repository += value + "\n";
    }

    if (!started) {
        error_out = "missing ztslo.start marker";
        return false;
    }
    if (!finished) {
        error_out = "missing ztslo.end marker";
        return false;
    }
    if (out.version.empty()) {
        error_out = "missing required variable: VERSION";
        return false;
    }
    if (out.repository_number.empty()) {
        error_out = "missing required variable: REPOSITORY_NUMBER";
        return false;
    }
    if (out.weld_repository.empty()) {
        error_out = "missing required variable: WELD_REPOSITORY";
        return false;
    }
    if (out.debian_repository.empty()) {
        error_out = "missing required variable: DEBIAN_REPOSITORY";
        return false;
    }
    return true;
}

bool valid_ztslo_repository_number(std::string_view value) {
    if (value.empty() || value.size() > 8) return false;
    return std::ranges::all_of(value, [](unsigned char c) {
        return std::isdigit(c) != 0;
    });
}

bool valid_ztslo_repository_codename(std::string_view value) {
    if (value.empty() || value.size() > 64) return false;
    if (value.front() == '-' || value.front() == '.') return false;
    for (char c : value) {
        unsigned char u = static_cast<unsigned char>(c);
        if (std::isalnum(u) == 0 && c != '-' && c != '.' && c != '_') return false;
    }
    return true;
}

std::string normalize_ztslo_debian_sources(const std::string& raw, std::string& error_out) {
    std::vector<std::string> lines;
    std::stringstream ss(raw);
    std::string raw_line;
    while (std::getline(ss, raw_line)) {
        std::string line = strip_inline_comment(raw_line);
        std::string trimmed = trim(line);
        if (trimmed.empty()) continue;
        if (trimmed.size() > 2048) {
            error_out = "a DEBIAN_REPOSITORY line is too long";
            return {};
        }
        for (char c : trimmed) {
            if (std::iscntrl(static_cast<unsigned char>(c)) != 0) {
                error_out = "a DEBIAN_REPOSITORY line contains control characters";
                return {};
            }
        }
        std::istringstream ls(trimmed);
        std::string type;
        ls >> type;
        if (type != "deb" && type != "deb-src") {
            error_out = tformat("unsupported sources line (expected 'deb ...'): {}", trimmed);
            return {};
        }
        lines.push_back(trimmed);
    }
    if (lines.empty()) {
        error_out = "DEBIAN_REPOSITORY contains no valid 'deb' source line";
        return {};
    }
    std::string out;
    for (const auto& l : lines) {
        out += l;
        out += '\n';
    }
    return out;
}

int compare_arvor_versions(const std::string& a, const std::string& b) {
    auto parse = [](std::string_view s) -> std::pair<int, int> {
        int major = 0, minor = 0;
        auto dot = s.find('.');
        if (dot == std::string_view::npos) {
            try { major = std::stoi(std::string{s}); } catch (...) {}
        } else {
            try { major = std::stoi(std::string{s.substr(0, dot)}); } catch (...) {}
            try { minor = std::stoi(std::string{s.substr(dot + 1)}); } catch (...) {}
        }
        return {major, minor};
    };
    auto pa = parse(a);
    auto pb = parse(b);
    if (pa.first != pb.first) return pa.first < pb.first ? -1 : 1;
    if (pa.second != pb.second) return pa.second < pb.second ? -1 : 1;
    return 0;
}

void print_successful_install() {
    constexpr std::string_view kGreen = "\033[38;5;114m";
    constexpr std::string_view kReset = "\033[0m";
    tprint("{}Transaction completed successfully.{}\n", kGreen, kReset);
}

std::expected<std::string, std::string> read_arvor_version_from_os_release() {
    std::string content;
    if (!read_text_file("/etc/os-release", content)) {
        return std::unexpected(std::string{"cannot read /etc/os-release"});
    }
    std::istringstream ss(content);
    std::string line;
    while (std::getline(ss, line)) {
        if (!line.starts_with("VERSION_ID")) continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) break;
        std::string value = strip_quotes(trim(line.substr(eq + 1)));
        if (value.empty()) break;
        return value;
    }
    return std::unexpected(std::string{"/etc/os-release has no VERSION_ID"});
}

void do_nflinux_upgrade(bool apply_host, const std::string& arv_version) {
#ifdef nflinux
    const std::string ztslo_url = tformat("{}/update.ztslo", kArvorUpdatesBaseUrl);

    std::string ztslo = curl_fetch_string(ztslo_url);
    if (ztslo.empty()) {
        log_error(tformat("failed to download the release update file {}", ztslo_url));
        return;
    }
    auto verified = verify_signature_files(ztslo, [&ztslo_url](std::string_view suffix) {
        return curl_fetch_string(ztslo_url + std::string{suffix});
    });
    if (!verified) {
        if (!verified.error().found) {
            log_error(tformat("{} is missing its minisign signature ({}).", ztslo_url,
                                  ztslo_url + ".minisig / .minisig2"));
            log_error("minisign verification is mandatory; refusing to continue.");
        } else {
            log_error(tformat("refusing to upgrade: update.ztslo signature could not be verified: {}",
                                  verified.error().reason));
        }
        return;
    }

    ZtsloUpdate upd;
    std::string parse_err;
    if (!parse_ztslo_update(ztslo, upd, parse_err)) {
        log_error(tformat("update.ztslo is malformed: {}", parse_err));
        return;
    }

    const int cmp = compare_arvor_versions(arv_version, upd.version);
    if (cmp > 0) {
        tprint("You are running a development build of Arvor Linux, or the remote release server may be outdated.\n");
        tprint("Local version: {} | Remote version: {}\n", arv_version, upd.version);
        tprint("No upgradeable release was found for your channel.\n");
        return;
    }
    if (cmp == 0) {
        tprint("Arvor Linux is already up to date (version {}).\n", arv_version);
        return;
    }

    tprint("Arvor Linux local version: {}\n", arv_version);
    tprint("A newer release ({}) is available.\n", upd.version);
    if (!upd.description.empty()) tprint("{}\n", upd.description);
    tprint("Proceed with upgrade? [Y/n] ");
    std::cout.flush();
    if (!g_assume_yes) {
        std::string answer;
        std::getline(std::cin, answer);
        if (!answer.empty() && answer != "y" && answer != "Y") {
            tprint("Upgrade cancelled.\n");
            return;
        }
    } else {
        tprint("\n");
    }

    if (!valid_ztslo_repository_number(upd.repository_number)) {
        log_error("update.ztslo declares an invalid REPOSITORY_NUMBER; refusing to continue.");
        return;
    }
    if (!valid_ztslo_repository_codename(upd.weld_repository)) {
        log_error("update.ztslo declares an invalid WELD_REPOSITORY codename; refusing to continue.");
        return;
    }
    std::string deb_err;
    std::string apt_sources = normalize_ztslo_debian_sources(upd.debian_repository, deb_err);
    if (apt_sources.empty()) {
        log_error(tformat("update.ztslo declares an invalid DEBIAN_REPOSITORY: {}", deb_err));
        return;
    }

    const std::string weld_base_url = tformat("{}{}", kArvorWeldRepoBaseUrl, upd.repository_number);
    const std::string weld_sources = tformat("deb {} {}\n", weld_base_url, upd.weld_repository);

    g_config_backup.backup();

    g_config_backup.set_new("", weld_sources);
    g_config_backup.apply_new();

    tprint("Syncing repository {} (variant {})...\n", weld_base_url, upd.weld_repository);
    if (!sync_weld_metadata()) {
        log_error("failed to synchronize the new Weld repository; aborting the upgrade.");
        g_config_backup.restore_orig();
        return;
    }

    {
        std::vector<WeldRepoMetadata> repos = load_cached_weld_metadata();
        if (!repos.empty()) {
            std::vector<std::string> weld_upgrade_names;
            pkgCacheFile cache_file;
            for (const auto& repo : repos) {
                for (const auto& entry : repo.packages) {
                    const std::string& pkg_name = entry.first;
                    AptPackageState st = get_apt_package_state(cache_file, pkg_name);
                    if (!st.installed) continue;
                    WeldPackageCandidate cand = find_best_weld_candidate(repos, pkg_name);
                    if (!cand.found) continue;
                    if (compare_versions(cand.version, st.installed_version) <= 0) continue;
                    weld_upgrade_names.push_back(pkg_name);
                }
                for (const auto& req : repo.required_packages) {
                    AptPackageState st = get_apt_package_state(cache_file, req);
                    if (!st.installed) weld_upgrade_names.push_back(req);
                }
            }
            std::ranges::sort(weld_upgrade_names);
            auto last = std::ranges::unique(weld_upgrade_names);
            weld_upgrade_names.erase(last.begin(), weld_upgrade_names.end());
            if (!weld_upgrade_names.empty()) {
                tprint("Upgrading applications from the Weld repository first...\n");
                if (!perform_install_transaction(weld_upgrade_names, apply_host, true)) {
                    log_error("the Weld repository application upgrade did not complete; aborting the release upgrade.");
                    g_config_backup.restore_orig();
                    return;
                }
                if (g_reboot_merge_pending) {
                    log_error("a sandbox merge is already scheduled for the next reboot; reboot the system and run the release upgrade again.");
                    g_config_backup.restore_orig();
                    return;
                }
            } else {
                tprint("Weld repository applications are already up to date.\n");
            }
        } else {
            tprint("W: no Weld repositories are configured; skipping the Weld application upgrade phase.\n");
        }
    }

    g_config_backup.set_new(apt_sources, weld_sources);
    g_config_backup.apply_new();

    tprint("Refreshing package indexes for release {}...\n", upd.version);
    {
        pkgCacheFile cache_file;
        pkgSourceList* src_list = cache_file.GetSourceList();
        if (src_list == nullptr) {
            _error->DumpErrors();
            log_error("unable to read the APT source list; aborting the upgrade.");
            g_config_backup.restore_orig();
            return;
        }
        WeldSyncStatus status(std::string{lang::translate("Syncing Repositories")});
        if (!ListUpdate(status, *src_list)) {
            _error->DumpErrors();
            log_error("failed to refresh the package indexes for the new release; aborting the upgrade.");
            g_config_backup.restore_orig();
            return;
        }
    }

    tprint("Performing the Arvor Linux release upgrade to {}...\n", upd.version);
    g_host_applied = false;
    if (!perform_transaction("dist-upgrade", std::vector<std::string>(), apply_host)) {
        log_error("the Arvor Linux release upgrade did not complete; aborting.");
        return;
    }
    if (g_host_applied) g_config_backup.commit();
#else
    (void)apply_host;
    (void)arv_version;
#endif
}

void bind_mount_local_deb_dirs(const std::vector<std::string>& targets) {
    std::set<std::string> parents;
    for (const auto& t : targets) {
        if (!t.ends_with(".deb")) continue;
        fs::path parent = fs::path(t).parent_path();
        if (!parent.empty()) parents.insert(parent.string());
    }
    for (const auto& parent : parents) {
        std::string target = g_tree_root + parent;
        std::error_code ec;
        fs::create_directories(target, ec);
        if (ec) continue;
        exec_argv_devnull_out({"mount", "--bind", parent, target});
    }
}

struct PlannedPackageChange {
    std::string name;
    std::string version;
    std::string arch;
};

enum class PlanOutcome { Proceed, NoChanges, Failed };

void print_wrapped_package_list(const std::vector<PlannedPackageChange>& items, std::string_view color) {
    constexpr std::string_view kReset = "\033[0m";
    const int width = terminal_width();
    int column = 0;
    for (const auto& item : items) {
        std::string token = item.name;
        if (!item.arch.empty()) token += ":" + item.arch;
        if (!item.version.empty()) token += " (" + item.version + ")";
        if (column > 0 && column + 2 + static_cast<int>(token.size()) > width) {
            tprint("\n");
            column = 0;
        }
        if (column > 0) {
            tprint("  ");
            column += 2;
        }
        tprint("{}{}{}", color, token, kReset);
        column += static_cast<int>(token.size());
    }
    tprint("\n");
}

PlanOutcome compute_transaction_plan(const std::string& action, const std::vector<std::string>& targets,
                                     std::vector<PlannedPackageChange>& installs,
                                     std::vector<PlannedPackageChange>& removals) {
    installs.clear();
    removals.clear();

    CompactSpinner list_spin(std::string{lang::translate("Getting Package list")}, " ... ", false);
    pkgCacheFile cache_file;
    pkgSourceList* src_list = cache_file.GetSourceList();
    if (src_list == nullptr) {
        list_spin.finish(false);
        _error->DumpErrors();
        return PlanOutcome::Failed;
    }
    std::map<std::string, std::string> local_pkg_names;
    if (!register_local_debs(src_list, targets, local_pkg_names, true)) {
        list_spin.finish(false);
        return PlanOutcome::Failed;
    }
    pkgCache* cache = cache_file.GetPkgCache();
    if (cache == nullptr) {
        list_spin.finish(false);
        _error->DumpErrors();
        return PlanOutcome::Failed;
    }
    list_spin.finish(true);

    CompactSpinner tree_spin(std::string{lang::translate("Building Dependency Tree")}, "...... ", false);
    pkgDepCache* dep_cache = cache_file.GetDepCache();
    if (dep_cache == nullptr) {
        tree_spin.finish(false);
        _error->DumpErrors();
        return PlanOutcome::Failed;
    }

    pkgProblemResolver fixer(dep_cache);

    if (action == "install") {
        for (const auto& t : targets) {
            std::string pkg_name;
            PackageSpec spec;
            bool is_spec = false;
            if (t.ends_with(".deb")) {
                pkg_name = local_pkg_names[t];
            } else if (parse_package_spec(t, spec)) {
                is_spec = true;
                pkg_name = spec.cache_lookup_name();
            } else {
                pkg_name = t;
            }
            pkgCache::PkgIterator pkg = cache->FindPkg(pkg_name);
            if (pkg.end()) {
                tree_spin.finish(false);
                log_error(tformat("package {} not found", pkg_name));
                return PlanOutcome::Failed;
            }
            if (is_spec && spec.has_version()) {
                bool matched = false;
                for (pkgCache::VerIterator v = pkg.VersionList(); !v.end(); ++v) {
                    if (spec.version == v.VerStr()) {
                        dep_cache->SetCandidateVersion(v);
                        matched = true;
                        break;
                    }
                }
                if (!matched) {
                    tree_spin.finish(false);
                    log_error(tformat("version {} is not available for package {}",
                                          spec.version, spec.name));
                    return PlanOutcome::Failed;
                }
            }
            fixer.Clear(pkg);
            fixer.Protect(pkg);
            dep_cache->MarkInstall(pkg, true);
            if (g_force_reinstall) dep_cache->SetReInstall(pkg, true);
        }
    } else if (action == "remove" || action == "purge") {
        const bool purge = (action == "purge");
        for (const auto& t : targets) {
            PackageSpec spec;
            std::string pkg_name = parse_package_spec(t, spec) ? spec.name : t;
            pkgCache::PkgIterator pkg = cache->FindPkg(pkg_name);
            if (pkg.end()) {
                tree_spin.finish(false);
                log_error(tformat("package {} not found", pkg_name));
                return PlanOutcome::Failed;
            }
            fixer.Clear(pkg);
            fixer.Protect(pkg);
            dep_cache->MarkDelete(pkg, purge);
        }
    } else if (action == "upgrade") {
        if (!APT::Upgrade::Upgrade(*dep_cache,
                APT::Upgrade::FORBID_REMOVE_PACKAGES | APT::Upgrade::FORBID_INSTALL_NEW_PACKAGES)) {
            tree_spin.finish(false);
            _error->DumpErrors();
            return PlanOutcome::Failed;
        }
    } else if (action == "dist-upgrade") {
        if (!APT::Upgrade::Upgrade(*dep_cache, APT::Upgrade::ALLOW_EVERYTHING)) {
            tree_spin.finish(false);
            _error->DumpErrors();
            return PlanOutcome::Failed;
        }
    } else {
        tree_spin.finish(false);
        log_error(tformat("unknown transaction: {}", action));
        return PlanOutcome::Failed;
    }

    if (!fixer.Resolve(true) || _error->PendingError()) {
        tree_spin.finish(false);
        _error->DumpErrors();
        log_error("unable to resolve dependencies for this transaction");
        return PlanOutcome::Failed;
    }
    tree_spin.finish(true);

    for (pkgCache::PkgIterator p = cache->PkgBegin(); !p.end(); ++p) {
        if (p.Name() == nullptr) continue;
        pkgDepCache::StateCache& state = (*dep_cache)[p];
        if (state.Delete()) {
            PlannedPackageChange ch;
            ch.name = p.Name();
            ch.arch = p.Arch();
            ch.version = (p->CurrentVer != 0) ? p.CurrentVer().VerStr() : "";
            removals.push_back(std::move(ch));
        } else if (state.NewInstall() || state.Upgrade() || state.Downgrade()
                   || state.ReInstall()) {
            PlannedPackageChange ch;
            ch.name = p.Name();
            ch.arch = p.Arch();
            pkgCache::VerIterator cand = dep_cache->GetCandidateVersion(p);
            if (!cand.end()) ch.version = cand.VerStr();
            else if (p->CurrentVer != 0) ch.version = p.CurrentVer().VerStr();
            installs.push_back(std::move(ch));
        }
    }

    if (installs.empty() && removals.empty()) return PlanOutcome::NoChanges;
    return PlanOutcome::Proceed;
}

bool confirm_transaction_plan(const std::string& action,
                              const std::vector<PlannedPackageChange>& installs,
                              const std::vector<PlannedPackageChange>& removals) {
    constexpr std::string_view kYellow = "\033[1;33m";
    constexpr std::string_view kGreen = "\033[38;5;114m";
    constexpr std::string_view kRed = "\033[1;31m";
    constexpr std::string_view kReset = "\033[0m";

    const bool is_removal_action = (action == "remove" || action == "purge");

    const std::vector<PlannedPackageChange>& main_set = is_removal_action ? removals : installs;
    if (!main_set.empty()) {
        // Full sentences (not "will be {}") so each language can inflect the verb correctly.
        if (is_removal_action) {
            tprint("{}The following packages will be removed:{}\n", kYellow, kReset);
        } else if (action == "upgrade" || action == "dist-upgrade") {
            tprint("{}The following packages will be upgraded:{}\n", kYellow, kReset);
        } else if (g_force_reinstall) {
            tprint("{}The following packages will be reinstalled:{}\n", kYellow, kReset);
        } else {
            tprint("{}The following packages will be installed:{}\n", kYellow, kReset);
        }
        print_wrapped_package_list(main_set, kGreen);
    }
    if (!is_removal_action && !removals.empty()) {
        tprint("{}The following packages will be removed:{}\n", kYellow, kReset);
        print_wrapped_package_list(removals, kRed);
    }
    tprint("\n");

    if (g_assume_yes) {
        tprint("Proceed? (y/n) y\n");
        return true;
    }
    tprint("Proceed? (y/n) ");
    std::cout.flush();
    std::string answer;
    std::getline(std::cin, answer);
    const std::string low = to_lower_copy(trim(answer));
    if (low == "y" || low == "yes") return true;
    tprint("Transaction aborted by user.\n");
    return false;
}

// ---------------------------------------------------------------------------
// Weld 7: kernel boot artifact sync.
// When a transaction generates kernel images (vmlinuz-*, initrd.img-*,
// System.map-*, config-*), stage them to the host boot partition and refresh
// the host bootloader, so the new kernel is bootable after the sandbox merge.
// ---------------------------------------------------------------------------

struct KernelBootFiles {
    std::string vmlinuz;
    std::string initrd;
    std::string sysmap;
    std::string config;
};

struct StagedBootFile {
    std::string dst;
    std::string backup;  // hidden pre-copy; empty when dst did not exist yet
};

using KernelBootMap = std::map<std::string, KernelBootFiles>;

KernelBootMap scan_boot_dir(const std::string& boot_dir) {
    KernelBootMap out;
    std::error_code ec;
    constexpr std::string_view kImagePrefix = "vmlinuz-";
    for (fs::directory_iterator it{boot_dir, ec}, end; it != end; it.increment(ec)) {
        if (ec) break;
        const std::string fname = it->path().filename().string();
        if (!fname.starts_with(kImagePrefix)) continue;
        const std::string version = fname.substr(kImagePrefix.size());
        if (version.empty()) continue;
        if (!it->is_regular_file(ec) || ec) continue;
        KernelBootFiles files;
        files.vmlinuz = it->path().string();
        const fs::path base = it->path().parent_path();
        const auto probe = [&base, &version](std::string_view stem) -> std::string {
            const fs::path p = base / (std::string(stem) + version);
            std::error_code probe_ec;
            if (fs::is_regular_file(p, probe_ec) && !probe_ec) return p.string();
            return {};
        };
        files.initrd = probe("initrd.img-");
        files.sysmap = probe("System.map-");
        files.config = probe("config-");
        out.emplace(version, std::move(files));
    }
    return out;
}

bool boot_file_matches(const fs::path& src, const fs::path& dst) {
    std::error_code ec;
    if (!fs::exists(dst, ec) || ec) return false;
    const auto src_size = fs::file_size(src, ec);
    if (ec) return false;
    const auto dst_size = fs::file_size(dst, ec);
    if (ec) return false;
    if (src_size != dst_size) return false;
    const auto src_time = fs::last_write_time(src, ec);
    if (ec) return false;
    const auto dst_time = fs::last_write_time(dst, ec);
    if (ec) return false;
    return src_time == dst_time;
}

bool stage_boot_file(const fs::path& src, const fs::path& dst,
                     std::vector<StagedBootFile>& staged) {
    std::error_code ec;
    StagedBootFile record;
    record.dst = dst.string();
    if (fs::exists(dst, ec)) {
        // Hidden backup name: ".weld-pre." never matches the vmlinuz-* /
        // initrd.img-* globs that update-grub and friends scan /boot with.
        const fs::path backup = dst.parent_path()
            / (".weld-pre." + dst.filename().string());
        ec.clear();
        fs::copy_file(dst, backup, fs::copy_options::overwrite_existing, ec);
        if (ec) {
            log_warning(tformat("could not back up {} before staging the kernel boot files.", dst.string()));
            return false;
        }
        record.backup = backup.string();
    }
    ec.clear();
    fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
    if (ec) {
        log_warning(tformat("could not stage {} to {}.", src.string(), dst.string()));
        if (!record.backup.empty()) {
            std::error_code rm_ec;
            fs::remove(record.backup, rm_ec);
        }
        return false;
    }
    staged.push_back(std::move(record));
    return true;
}

void undo_staged_boot_files(const std::vector<StagedBootFile>& staged) {
    for (const auto& item : staged) {
        std::error_code ec;
        if (item.backup.empty()) {
            fs::remove(item.dst, ec);
        } else {
            fs::rename(item.backup, item.dst, ec);
        }
    }
}

void cleanup_staged_boot_backups(const std::vector<StagedBootFile>& staged) {
    for (const auto& item : staged) {
        if (item.backup.empty()) continue;
        std::error_code ec;
        fs::remove(item.backup, ec);
    }
}

void refresh_host_bootloaders(const std::vector<std::string>& versions) {
    if (versions.empty()) return;
    std::string joined;
    for (const auto& v : versions) {
        if (!joined.empty()) joined += ", ";
        joined += v;
    }
    tprint("N: Refreshing the bootloader configuration for kernel(s): {}.\n", joined);
    std::error_code ec;
    if (fs::exists("/usr/sbin/update-grub", ec)) {
        if (exec_argv_devnull_out_checked({"/usr/sbin/update-grub"}) != 0) {
            log_warning("update-grub failed; the new kernel may not appear in the boot menu.");
        }
    } else if (fs::exists("/usr/sbin/grub-mkconfig", ec)
               && fs::is_directory("/boot/grub", ec)) {
        if (exec_argv_devnull_out_checked(
                {"/usr/sbin/grub-mkconfig", "-o", "/boot/grub/grub.cfg"}) != 0) {
            log_warning("grub-mkconfig failed; the new kernel may not appear in the boot menu.");
        }
    }
    if (fs::exists("/usr/bin/bootctl", ec)) {
        (void)exec_argv_devnull_out_checked({"/usr/bin/bootctl", "update"});
        if (fs::exists("/usr/bin/kernel-install", ec)) {
            if (exec_argv_devnull_out_checked({"/usr/bin/kernel-install", "add-all"}) != 0) {
                log_warning("kernel-install add-all reported failures; boot entries may "
                            "be incomplete until the next reboot completes the merge.");
            }
        }
    }
    std::error_code refind_ec;
    if (fs::exists("/usr/bin/refind-mkdefault", refind_ec)) {
        (void)exec_argv_devnull_out_checked({"/usr/bin/refind-mkdefault"});
    } else if (fs::exists("/usr/sbin/refind-mkdefault", refind_ec)) {
        (void)exec_argv_devnull_out_checked({"/usr/sbin/refind-mkdefault"});
    }
}

void stage_sandbox_kernels_for_host(std::vector<StagedBootFile>& staged_files,
                                    std::vector<std::string>& staged_versions) {
    const KernelBootMap sandbox_kernels = scan_boot_dir(g_tree_root + "/boot");
    if (sandbox_kernels.empty()) return;
    const KernelBootMap host_kernels = scan_boot_dir("/boot");

    const auto stage_one = [&](const std::string& version, KernelBootFiles files) {
        tprint("N: Staging kernel {} boot files to the host boot partition.\n", version);
        std::vector<StagedBootFile> local;
        bool ok = stage_boot_file(files.vmlinuz, "/boot/vmlinuz-" + version, local);
        if (ok && !files.initrd.empty()) {
            ok = stage_boot_file(files.initrd, "/boot/initrd.img-" + version, local);
        }
        if (ok && !files.sysmap.empty()) {
            ok = stage_boot_file(files.sysmap, "/boot/System.map-" + version, local);
        }
        if (ok && !files.config.empty()) {
            ok = stage_boot_file(files.config, "/boot/config-" + version, local);
        }
        if (!ok) {
            undo_staged_boot_files(local);
            return;
        }
        for (auto& item : local) staged_files.push_back(std::move(item));
        staged_versions.push_back(version);
    };

    for (const auto& [version, files] : sandbox_kernels) {
        const auto host_it = host_kernels.find(version);
        if (host_it != host_kernels.end()
            && boot_file_matches(files.vmlinuz, host_it->second.vmlinuz)) {
            continue;  // identical kernel image already present on the host
        }
        KernelBootFiles usable = files;
        if (usable.initrd.empty()) {
            // The sandbox initramfs is what the merge-reboot actually boots,
            // so never stage a kernel without one. The new modules live inside
            // the sandbox until the merge, so generate it there.
            const std::string sandbox_modules = g_tree_root + "/lib/modules/" + version;
            std::error_code mod_ec;
            if (!fs::exists(sandbox_modules, mod_ec) || mod_ec) {
                log_warning(tformat("kernel {} has no initramfs; it was not staged "
                                    "to the host boot partition.", version));
                continue;
            }
            tprint("N: Generating an initramfs for kernel {} inside the sandbox...\n", version);
            bool generated = exec_argv_devnull_out_checked(
                {"chroot", g_tree_root, "/usr/sbin/update-initramfs", "-c", "-k", version}) == 0;
            if (!generated) {
                generated = exec_argv_devnull_out_checked(
                    {"chroot", g_tree_root, "/usr/bin/dracut", "--kver", version, "--force"}) == 0;
            }
            std::error_code probe_ec;
            const fs::path fresh(g_tree_root + "/boot/initrd.img-" + version);
            if (generated && fs::is_regular_file(fresh, probe_ec) && !probe_ec) {
                usable.initrd = fresh.string();
            } else {
                log_warning(tformat("kernel {} has no initramfs; it was not staged "
                                    "to the host boot partition.", version));
                continue;
            }
        }
        stage_one(version, usable);
    }
}

void sync_host_boot_artifacts(const KernelBootMap& before) {
    const KernelBootMap after = scan_boot_dir("/boot");
    std::vector<std::string> touched;
    for (const auto& [version, files] : after) {
        const auto pre_it = before.find(version);
        if (pre_it == before.end()
            || !boot_file_matches(files.vmlinuz, pre_it->second.vmlinuz)) {
            touched.push_back(version);
        }
    }
    if (touched.empty()) return;
    for (const auto& version : touched) {
        const auto it = after.find(version);
        if (it == after.end() || !it->second.initrd.empty()) continue;
        // Host path: the modules already landed on the host, so the initramfs
        // can be generated right here (dpkg hooks may have skipped it, e.g.
        // when dracut replaces initramfs-tools).
        std::error_code ec;
        if (fs::exists("/lib/modules/" + version, ec) && !ec) {
            tprint("N: Generating an initramfs for kernel {}...\n", version);
            bool generated = exec_argv_devnull_out_checked(
                {"/usr/sbin/update-initramfs", "-c", "-k", version}) == 0;
            if (!generated) {
                generated = exec_argv_devnull_out_checked(
                    {"/usr/bin/dracut", "--kver", version, "--force"}) == 0;
            }
            if (!generated) {
                log_warning(tformat("could not generate an initramfs for kernel {}.", version));
            }
        } else {
            log_warning(tformat("kernel {} has no initramfs and no host modules; "
                                "generate one after the next reboot.", version));
        }
    }
    refresh_host_bootloaders(touched);
}

bool perform_transaction_argv(const std::string& action, const std::vector<std::string>& targets, bool apply_host) {
    g_reboot_merge_pending = false;
    if (!check_system_memory(kWeldMinMemMb)) return false;
    ensure_debconf_priority_override();

    std::vector<PlannedPackageChange> plan_installs;
    std::vector<PlannedPackageChange> plan_removals;
    switch (compute_transaction_plan(action, targets, plan_installs, plan_removals)) {
        case PlanOutcome::Failed:
            return false;
        case PlanOutcome::NoChanges:
            g_host_applied = true;
            tprint("No changes to apply. Your system is up to date.\n");
            return true;
        case PlanOutcome::Proceed:
            break;
    }
    if (!confirm_transaction_plan(action, plan_installs, plan_removals)) return false;

    if (!apply_host) {
        if (!manage_sandbox("create")) {
            log_error("aborting transaction: sandbox could not be created.");
            return false;
        }
        mount_fs();
        bind_mount_local_deb_dirs(targets);

        int apt_pipe[2] = {-1, -1};
        bool have_pipe = (pipe(apt_pipe) == 0);
        FdGuard apt_read{have_pipe ? apt_pipe[0] : -1};
        FdGuard apt_write{have_pipe ? apt_pipe[1] : -1};
        int err_pipe[2] = {-1, -1};
        bool have_err = (pipe2(err_pipe, O_CLOEXEC) == 0);
        FdGuard err_read{have_err ? err_pipe[0] : -1};
        FdGuard err_write{have_err ? err_pipe[1] : -1};

        // Debconf passthrough channel: the maintainer scripts' frontend talks
        // the debconf protocol back to us over this socketpair (fd 4).
        int dc_sv[2] = {-1, -1};
        const bool have_dc = (socketpair(AF_UNIX, SOCK_STREAM, 0, dc_sv) == 0);
        FdGuard dc_parent{have_dc ? dc_sv[0] : -1};
        FdGuard dc_child{have_dc ? dc_sv[1] : -1};

        std::cout.flush();
        std::cerr.flush();
        pid_t pid = fork();
        if (pid == 0) {
            if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
                if (have_err) {
                    static constexpr std::string_view kMsg = "prctl NO_NEW_PRIVS failed\n";
                    ssize_t written = write(err_pipe[1], kMsg.data(), kMsg.size());
                    (void)written;
                }
                _exit(1);
            }
            if (unshare(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC) != 0) {
                if (have_err) {
                    static constexpr std::string_view kMsg = "unshare namespace failed\n";
                    ssize_t written = write(err_pipe[1], kMsg.data(), kMsg.size());
                    (void)written;
                }
                _exit(1);
            }

            std::string put_old_path = std::string(g_tree_root) + "/.old_root";
            bool pivoted = false;
            if (mkdir(put_old_path.c_str(), 0755) == 0) {
                FdGuard verify_fd{open_no_follow(put_old_path, O_RDONLY | O_DIRECTORY)};
                if (verify_fd) {
                    if (mount("", g_tree_root.c_str(), "", MS_PRIVATE | MS_REC, nullptr) == 0) {
                        if (do_pivot_root(g_tree_root.c_str(), put_old_path.c_str()) == 0) {
                            pivoted = true;
                        }
                    }
                }
            }

            if (pivoted) {
                if (chdir("/") != 0) {
                    if (have_err) {
                        static constexpr std::string_view kMsg = "chdir(\"/\") failed after pivot_root\n";
                        ssize_t written = write(err_pipe[1], kMsg.data(), kMsg.size());
                        (void)written;
                    }
                    _exit(1);
                }
                umount2("/.old_root", MNT_DETACH);
                rmdir("/.old_root");
            } else {
                rmdir(put_old_path.c_str());
                if (chroot(g_tree_root.c_str()) != 0 || chdir("/") != 0) {
                    if (have_err) {
                        static constexpr std::string_view kMsg = "pivot_root and chroot fallback both failed\n";
                        ssize_t written = write(err_pipe[1], kMsg.data(), kMsg.size());
                        (void)written;
                    }
                    _exit(1);
                }
            }

            apply_strict_resource_limits();
            restrict_capabilities();

            if (auto seccomp = ChrootSeccompManager::apply_filter(); !seccomp) {
                if (have_err) {
                    std::string msg = tformat("E: SECCOMP initialization failed: {}\n", seccomp.error());
                    ssize_t written = write(err_pipe[1], msg.data(), msg.size());
                    (void)written;
                }
                _exit(1);
            }

            int devnull_r = open("/dev/null", O_RDONLY);
            if (devnull_r >= 0) {
                dup2(devnull_r, STDIN_FILENO);
                close(devnull_r);
            }
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, STDOUT_FILENO);
                close(devnull);
            }

            if (have_err) {
                close(err_pipe[0]);
                if (err_pipe[1] != STDERR_FILENO) {
                    dup2(err_pipe[1], STDERR_FILENO);
                    close(err_pipe[1]);
                }
            } else {
                int dn2 = open("/dev/null", O_WRONLY);
                if (dn2 >= 0) {
                    dup2(dn2, STDERR_FILENO);
                    close(dn2);
                }
            }

            int status_fd = -1;
            if (have_pipe) {
                close(apt_pipe[0]);
                if (apt_pipe[1] != 3) {
                    dup2(apt_pipe[1], 3);
                    close(apt_pipe[1]);
                }
                status_fd = 3;
            }

            if (have_dc) {
                close(dc_sv[0]);
                if (dc_sv[1] != 4) {
                    dup2(dc_sv[1], 4);
                    close(dc_sv[1]);
                }
            }

            close_fds_above(5);

            sanitize_child_environment();
            if (have_dc) {
                setenv("DEBIAN_FRONTEND", "passthrough", 1);
                setenv("DEBCONF_READFD", "4", 1);
                setenv("DEBCONF_WRITEFD", "4", 1);
                const std::string dc_override = std::string(kWeldCacheDir) + "/debconf-priority.dat";
                if (fs::exists(dc_override)) setenv("DEBCONF_DB_OVERRIDE", tformat("File{{{}}}", dc_override).c_str(), 1);
            } else {
                setenv("DEBIAN_FRONTEND", "noninteractive", 1);
            }
            bool ok = run_libapt_transaction(action, targets, status_fd, true);
            std::cout.flush();
            std::cerr.flush();
            _exit(ok ? 0 : 1);

        } else if (pid > 0) {
            apt_write.reset();
            err_write.reset();
            dc_child.reset();

            CompactSpinner sandbox_spin(std::string{lang::translate("Testing in a separate environment")}, " ... ", true);

            WeldDebconfAgent debconf_agent;
            debconf_agent.assume_yes = g_assume_yes;
            debconf_agent.spinner = &sandbox_spin;
            if (have_dc) debconf_agent.fd = dc_parent.release();
            std::jthread debconf_thread([&debconf_agent] { debconf_agent.run(); });

            std::atomic<int> apt_percent(-1);
            std::string child_stderr_output;

            std::jthread stderr_reader([&child_stderr_output, rfd = err_read.release()] {
                if (rfd < 0) return;
                std::array<char, 256> buf{};
                for (;;) {
                    ssize_t n = read(rfd, buf.data(), buf.size());
                    if (n > 0) {
                        child_stderr_output.append(buf.data(), static_cast<std::size_t>(n));
                        continue;
                    }
                    if (n < 0 && errno == EINTR) continue;
                    break;
                }
                close(rfd);
            });

            std::jthread reader_thread([&apt_percent, &sandbox_spin, &debconf_agent, rfd = apt_read.release()] {
                if (rfd < 0) return;
                FilePtr f{fdopen(rfd, "r")};
                if (!f) {
                    close(rfd);
                    return;
                }
                std::array<char, 512> line{};
                int last_shown = -1;
                while (fgets(line.data(), static_cast<int>(line.size()), f.get()) != nullptr) {
                    std::string s(line.data());
                    bool is_pm = (s.size() > 9 && s.substr(0, 9) == "pmstatus:");
                    bool is_dl = (!is_pm && s.size() > 9 && s.substr(0, 9) == "dlstatus:");
                    if (!is_pm && !is_dl) continue;
                    if (is_pm) {
                        const auto pkg_c1 = s.find(':');
                        const auto pkg_c2 = s.find(':', pkg_c1 + 1);
                        if (pkg_c1 != std::string::npos && pkg_c2 != std::string::npos) {
                            debconf_agent.current_package = s.substr(pkg_c1 + 1, pkg_c2 - pkg_c1 - 1);
                        }
                    }
                    auto c1 = s.find(':');
                    if (c1 == std::string::npos) continue;
                    auto c2 = s.find(':', c1 + 1);
                    if (c2 == std::string::npos) continue;
                    auto c3 = s.find(':', c2 + 1);
                    if (c3 == std::string::npos) continue;
                    std::string pct_str = s.substr(c2 + 1, c3 - c2 - 1);
                    try {
                        int pct = static_cast<int>(std::stod(pct_str));
                        if (pct > apt_percent.load()) apt_percent.store(pct);
                        int current = apt_percent.load();
                        if (current != last_shown) {
                            sandbox_spin.set_percent(current);
                            last_shown = current;
                        }
                    } catch (...) {}
                }
            });

            int status = 0;
            bool waited = wait_for_child(pid, status);

            reader_thread.join();
            stderr_reader.join();
            debconf_thread.join();

            if (waited && WIFEXITED(status) && WEXITSTATUS(status) == 0 && g_on_reboot) {
                std::vector<StagedBootFile> staged_boot_files;
                std::vector<std::string> staged_boot_versions;
                stage_sandbox_kernels_for_host(staged_boot_files, staged_boot_versions);
                if (!manage_sandbox("merge")) {
                    undo_staged_boot_files(staged_boot_files);
                    sandbox_spin.finish(false);
                    g_config_backup.restore_orig();
                    tprint("\n\033[1;31mE:\033[0m Sandbox merge failed.\n");
                    return false;
                }
                g_reboot_merge_pending = true;
                cleanup_staged_boot_backups(staged_boot_files);
                refresh_host_bootloaders(staged_boot_versions);
            } else {
                manage_sandbox("delete");
            }

            if (!waited) {
                sandbox_spin.finish(false);
                g_config_backup.restore_orig();
                tprint("\n\033[1;31mE:\033[0m Sandbox verification interrupted.\n");
                return false;
            }
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                sandbox_spin.finish(false);
                g_config_backup.restore_orig();
                tprint("\n\033[1;31mE:\033[0m Sandbox verification failed.\n");
                if (!child_stderr_output.empty()) {
                    tprint("---- sandbox error output ----\n{}", child_stderr_output);
                    if (child_stderr_output.back() != '\n') tprint("\n");
                    tprint("------------------------------\n");
                }
                return false;
            }

            sandbox_spin.finish(true);
            if (g_on_reboot) {
                g_host_applied = true;
                const bool use_color = isatty(STDOUT_FILENO) == 1;
                const char* note_prefix = use_color ? "\033[1mN:\033[0m " : "N: ";
                tprint("{}The transaction was applied to the sandbox and will be merged "
                          "into the host on the next reboot.\n", note_prefix);
                return true;
            }
        } else {
            tprint("\033[1;31mE:\033[0m Unable to fork process for sandbox verification.\n");
            return false;
        }
    }

    if (report_dpkg_db_lock_busy()) {
        g_config_backup.restore_orig();
        tprint("Transaction aborted. Nothing was changed on the host.\n");
        return false;
    }
    g_config_backup.restore_orig();
    const KernelBootMap host_boot_before = scan_boot_dir("/boot");
    bool snapshot_created = create_snapshot("apt-pre");
    g_config_backup.apply_new();

    std::string kver = trim(exec_argv_capture({"uname", "-r"}));
    if (!kver.empty()) {
        std::string src = "/lib/modules/" + kver;
        std::string dst = "/var/tmp/.arvor_kmodules_" + kver;
        std::error_code ec;
        if (fs::exists(src, ec) && !fs::exists(dst, ec)) {
            exec_argv_devnull_out({"cp", "-a", src, dst});
        }
    }

    std::cout.flush();
    std::cerr.flush();

    int host_pipe[2] = {-1, -1};
    bool have_host_pipe = (pipe(host_pipe) == 0);
    FdGuard host_read{have_host_pipe ? host_pipe[0] : -1};
    FdGuard host_write{have_host_pipe ? host_pipe[1] : -1};
    int host_err[2] = {-1, -1};
    bool have_host_err = (pipe2(host_err, O_CLOEXEC) == 0);
    FdGuard host_err_read{have_host_err ? host_err[0] : -1};
    FdGuard host_err_write{have_host_err ? host_err[1] : -1};

    // Debconf passthrough channel, same as the sandbox path.
    int host_dc[2] = {-1, -1};
    const bool have_dc = (socketpair(AF_UNIX, SOCK_STREAM, 0, host_dc) == 0);
    FdGuard host_dc_parent{have_dc ? host_dc[0] : -1};
    FdGuard host_dc_child{have_dc ? host_dc[1] : -1};

    release_system_locks();

    pid_t host_pid = fork();
    if (host_pid == 0) {
        int devnull_r = open("/dev/null", O_RDONLY);
        if (devnull_r >= 0) {
            dup2(devnull_r, STDIN_FILENO);
            close(devnull_r);
        }
        int devnull_w = open("/dev/null", O_WRONLY);
        if (devnull_w >= 0) {
            dup2(devnull_w, STDOUT_FILENO);
            close(devnull_w);
        }
        if (have_host_err) {
            close(host_err[0]);
            dup2(host_err[1], STDERR_FILENO);
            if (host_err[1] != STDERR_FILENO) close(host_err[1]);
        } else {
            int dn2 = open("/dev/null", O_WRONLY);
            if (dn2 >= 0) {
                dup2(dn2, STDERR_FILENO);
                close(dn2);
            }
        }

        int status_fd = -1;
        if (have_host_pipe) {
            close(host_pipe[0]);
            if (host_pipe[1] != 3) {
                dup2(host_pipe[1], 3);
                close(host_pipe[1]);
            }
            status_fd = 3;
        }

        if (have_dc) {
            close(host_dc[0]);
            if (host_dc[1] != 4) {
                dup2(host_dc[1], 4);
                close(host_dc[1]);
            }
        }

        close_fds_above(5);
        sanitize_child_environment();
        if (have_dc) {
            setenv("DEBIAN_FRONTEND", "passthrough", 1);
            setenv("DEBCONF_READFD", "4", 1);
            setenv("DEBCONF_WRITEFD", "4", 1);
            const std::string dc_override = std::string(kWeldCacheDir) + "/debconf-priority.dat";
            if (fs::exists(dc_override)) setenv("DEBCONF_DB_OVERRIDE", tformat("File{{{}}}", dc_override).c_str(), 1);
        } else {
            setenv("DEBIAN_FRONTEND", "noninteractive", 1);
        }
        bool ok = run_libapt_transaction(action, targets, status_fd, true);
        std::cout.flush();
        std::cerr.flush();
        _exit(ok ? 0 : 1);
    }

    int host_status = 0;
    bool host_ok = false;
    std::unique_ptr<CompactSpinner> apply_spin;
    if (host_pid > 0) {
        host_write.reset();
        host_err_write.reset();
        host_dc_child.reset();
        std::string host_verb = std::string{lang::translate("Installing")};
        if (action == "remove") {
            host_verb = std::string{lang::translate("Removing")};
        } else if (action == "purge") {
            host_verb = std::string{lang::translate("Purging")};
        } else if (action == "upgrade" || action == "dist-upgrade") {
            host_verb = std::string{lang::translate("Upgrading")};
        } else if (g_force_reinstall) {
            host_verb = std::string{lang::translate("Reinstalling")};
        }
        apply_spin = std::make_unique<CompactSpinner>(tformat("{} in the Host Environment", host_verb),
                                                       " .... ", true);

        WeldDebconfAgent host_debconf_agent;
        host_debconf_agent.assume_yes = g_assume_yes;
        host_debconf_agent.spinner = apply_spin.get();
        if (have_dc) host_debconf_agent.fd = host_dc_parent.release();
        std::jthread host_debconf_thread([&host_debconf_agent] { host_debconf_agent.run(); });

        std::atomic<int> host_percent(-1);
        std::string host_stderr_output;

        std::jthread host_err_reader([&host_stderr_output, rfd = host_err_read.release()] {
            if (rfd < 0) return;
            std::array<char, 256> buf{};
            for (;;) {
                ssize_t n = read(rfd, buf.data(), buf.size());
                if (n > 0) {
                    host_stderr_output.append(buf.data(), static_cast<std::size_t>(n));
                    continue;
                }
                if (n < 0 && errno == EINTR) continue;
                break;
            }
            close(rfd);
        });

        std::jthread host_reader([&host_percent, &apply_spin, &host_debconf_agent, rfd = host_read.release()] {
            if (rfd < 0) return;
            FilePtr f{fdopen(rfd, "r")};
            if (!f) {
                close(rfd);
                return;
            }
            std::array<char, 512> line{};
            int last_shown = -1;
            while (fgets(line.data(), static_cast<int>(line.size()), f.get()) != nullptr) {
                std::string s(line.data());
                bool is_pm = (s.size() > 9 && s.substr(0, 9) == "pmstatus:");
                bool is_dl = (!is_pm && s.size() > 9 && s.substr(0, 9) == "dlstatus:");
                if (!is_pm && !is_dl) continue;
                if (is_pm) {
                    const auto pkg_c1 = s.find(':');
                    const auto pkg_c2 = s.find(':', pkg_c1 + 1);
                    if (pkg_c1 != std::string::npos && pkg_c2 != std::string::npos) {
                        host_debconf_agent.current_package = s.substr(pkg_c1 + 1, pkg_c2 - pkg_c1 - 1);
                    }
                }
                auto c1 = s.find(':');
                if (c1 == std::string::npos) continue;
                auto c2 = s.find(':', c1 + 1);
                if (c2 == std::string::npos) continue;
                auto c3 = s.find(':', c2 + 1);
                if (c3 == std::string::npos) continue;
                std::string pct_str = s.substr(c2 + 1, c3 - c2 - 1);
                try {
                    int pct = static_cast<int>(std::stod(pct_str));
                    if (pct > host_percent.load()) host_percent.store(pct);
                    int current = host_percent.load();
                    if (current != last_shown) {
                        if (apply_spin) apply_spin->set_percent(current);
                        last_shown = current;
                    }
                } catch (...) {}
            }
        });

        wait_for_child(host_pid, host_status);
        host_reader.join();
        host_err_reader.join();
        host_debconf_thread.join();
        host_ok = WIFEXITED(host_status) && WEXITSTATUS(host_status) == 0;
        if (!host_ok) {
            if (apply_spin) apply_spin->finish(false);
            if (!host_stderr_output.empty()) {
                tprint("\n---- host transaction error output ----\n{}", host_stderr_output);
                if (host_stderr_output.back() != '\n') tprint("\n");
                tprint("---------------------------------------\n");
            }
        }
    }
    check_system_locks(true);

    if (host_ok) {
        g_host_applied = true;
        if (apply_spin) apply_spin->finish(true);
        create_snapshot("apt-post");
        sync_host_boot_artifacts(host_boot_before);
        print_successful_install();
    } else {
        tprint("\n\033[1;31mE:\033[0m Host transaction failed. Rolling back to previous snapshot...\n");
        g_config_backup.restore_orig();
        if (snapshot_created) do_rollback("apt-pre");
    }
    return host_ok;
}

bool perform_transaction(const std::string& action, const std::vector<std::string>& pkgs, bool apply_host) {
    const bool quiet_precheck = (action == "upgrade" || action == "dist-upgrade");
    PrecheckResult precheck = precheck_transaction(action, pkgs, quiet_precheck);
    if (precheck == PrecheckResult::Failed) return false;
    if (precheck == PrecheckResult::NoChanges
        && action != "upgrade" && action != "dist-upgrade") {
        return true;
    }
    return perform_transaction_argv(action, pkgs, apply_host);
}

bool perform_install_transaction(const std::vector<std::string>& pkgs, bool apply_host, bool is_upgrade) {
    std::vector<InstallDecision> decisions;
    if (!resolve_install_decisions(pkgs, decisions, false, is_upgrade)) return false;
    if (decisions.empty()) return true;
    std::vector<std::string> args;
    args.reserve(decisions.size());
    for (const auto& decision : decisions) args.push_back(decision.apt_argument);
    return perform_transaction_argv("install", args, apply_host);
}

void perform_global_upgrade(bool apply_host) {
    pkgCacheFile cache_file;
    pkgCache* cache = cache_file.GetPkgCache();
    if (cache == nullptr) return;

    std::vector<WeldRepoMetadata> repos = load_cached_weld_metadata();
    std::vector<std::string> weld_upgrade_args;

    auto get_installed_version = [&](const std::string& pkg_name) -> std::string {
        AptPackageState s = get_apt_package_state(cache_file, pkg_name);
        return s.installed ? s.installed_version : "";
    };

    auto try_queue_weld_upgrade = [&](const std::string& pkg_name, const std::string& installed_version) {
        WeldPackageCandidate candidate = find_best_weld_candidate(repos, pkg_name);
        if (!candidate.found) return;
        if (!installed_version.empty() && compare_versions(candidate.version, installed_version) <= 0) return;
        std::string local_path;
        if (!cache_weld_package(candidate, local_path)) return;
        if (candidate.sha256.empty()) {
            std::error_code rm_ec;
            fs::remove(local_path, rm_ec);
            tprint("W: No SHA256 checksum found in metadata for {}, skipping.\n", pkg_name);
            return;
        }
        std::string h = calculate_sha256(local_path);
        if (h != candidate.sha256) {
            std::error_code rm_ec;
            fs::remove(local_path, rm_ec);
            tprint("E: Checksum mismatch for {}, skipping.\n", pkg_name);
            return;
        }
        tprint("Queuing weld upgrade: {}", pkg_name);
        if (!installed_version.empty()) tprint(" ({} -> {})", installed_version, candidate.version);
        else tprint(" ({})", candidate.version);
        tprint("\n");
        weld_upgrade_args.push_back(std::move(local_path));
    };

    std::set<std::string> handled_pkgs;
    for (const auto& repo : repos) {
        if (repo.required_packages.empty()) continue;
        std::string already_installed_req;
        for (const auto& req : repo.required_packages) {
            if (!get_installed_version(req).empty()) {
                already_installed_req = req;
                break;
            }
        }
        if (!already_installed_req.empty()) {
            std::string iv = get_installed_version(already_installed_req);
            try_queue_weld_upgrade(already_installed_req, iv);
            handled_pkgs.insert(already_installed_req);
        } else {
            for (const auto& req : repo.required_packages) {
                std::string iv = get_installed_version(req);
                WeldPackageCandidate c = find_best_weld_candidate(repos, req);
                if (!iv.empty()) {
                    if (c.found && compare_versions(c.version, iv) > 0) {
                        tprint("Upgrading required package: {} ({} -> {})\n", req, iv, c.version);
                        try_queue_weld_upgrade(req, iv);
                        handled_pkgs.insert(req);
                    }
                    continue;
                }
                if (c.found) {
                    tprint("Installing required package: {}\n", req);
                    perform_install_transaction({req}, apply_host);
                    handled_pkgs.insert(req);
                } else {
                    AptPackageState apt_state = get_apt_package_state(cache_file, req);
                    if (apt_state.found) {
                        tprint("Installing required package: {}\n", req);
                        perform_install_transaction({req}, apply_host);
                        handled_pkgs.insert(req);
                    } else {
                        log_warning(tformat("required package {} not found in any repo, skipping.", req));
                    }
                }
            }
        }
    }

    for (pkgCache::PkgIterator pkg = cache->PkgBegin(); !pkg.end(); ++pkg) {
        if (pkg->CurrentVer == 0) continue;
        std::string pkg_name = pkg.Name();
        if (handled_pkgs.contains(pkg_name)) continue;
        AptPackageState apt_state = get_apt_package_state(cache_file, pkg_name);
        try_queue_weld_upgrade(pkg_name, apt_state.installed_version);
    }

    if (!weld_upgrade_args.empty()) {
        tprint("Upgrading Weld packages first...\n");
        if (!perform_transaction_argv("install", weld_upgrade_args, apply_host)) {
            log_error("the Weld repository package upgrade did not complete; aborting the upgrade.");
            return;
        }
        if (g_reboot_merge_pending) {
            log_error("a sandbox merge is already scheduled for the next reboot; "
                      "reboot the system before upgrading.");
            return;
        }
    }

    tprint("Proceeding with standard apt upgrade...\n");
    perform_transaction("upgrade", std::vector<std::string>(), apply_host);
}

void perform_upgrade_transaction(const std::vector<std::string>& pkgs, bool apply_host) {
    if (pkgs.empty()) {
        perform_global_upgrade(apply_host);
        return;
    }
    perform_install_transaction(pkgs, apply_host, true);
}

PrecheckResult precheck_transaction(const std::string& action, const std::vector<std::string>& pkgs, bool quiet) {
    if (action == "upgrade" || action == "dist-upgrade") {
        pkgCacheFile probe_cache_file;
        pkgCache* probe_cache = probe_cache_file.GetPkgCache();
        pkgDepCache* probe_dep_cache = probe_cache_file.GetDepCache();
        if (probe_cache == nullptr || probe_dep_cache == nullptr) {
            return PrecheckResult::Proceed;
        }

        bool upgrade_ok = (action == "upgrade")
            ? APT::Upgrade::Upgrade(*probe_dep_cache,
                  APT::Upgrade::FORBID_REMOVE_PACKAGES | APT::Upgrade::FORBID_INSTALL_NEW_PACKAGES)
            : APT::Upgrade::Upgrade(*probe_dep_cache, APT::Upgrade::ALLOW_EVERYTHING);

        if (!upgrade_ok) {
            _error->DumpErrors();
            return PrecheckResult::Proceed;
        }

        if (probe_dep_cache->InstCount() == 0 && probe_dep_cache->DelCount() == 0) {
            if (!quiet) tprint("No packages to upgrade. Your system is up to date.\n");
            return PrecheckResult::NoChanges;
        }
        return PrecheckResult::Proceed;
    }

    if (action != "install" && action != "remove" && action != "purge") {
        return PrecheckResult::Proceed;
    }

    if (pkgs.empty()) {
        if (!quiet) log_error("no packages were specified.");
        return PrecheckResult::Failed;
    }

    pkgCacheFile cache_file;
    pkgCache* cache = cache_file.GetPkgCache();
    pkgDepCache* dep_cache = cache_file.GetDepCache();

    if (cache == nullptr || dep_cache == nullptr) {
        return PrecheckResult::Proceed;
    }

    bool has_changes = false;

    for (const auto& pkg_target : pkgs) {
        PackageSpec spec;
        bool is_spec = parse_package_spec(pkg_target, spec);
        std::string pkg_name = is_spec ? spec.name : pkg_target;
        pkgCache::PkgIterator pkg = cache->FindPkg(is_spec ? spec.cache_lookup_name() : pkg_target);
        if (pkg.end()) {
            if (!quiet) log_error(tformat("package {} not found", pkg_name));
            return PrecheckResult::Failed;
        }

        if (action == "install") {
            if (is_spec && spec.has_version()) {
                bool available = false;
                for (pkgCache::VerIterator v = pkg.VersionList(); !v.end(); ++v) {
                    if (v.VerStr() == spec.version) { available = true; break; }
                }
                if (!available) {
                    if (!quiet) log_error(tformat("version {} is not available for package {}",
                                                      spec.version, spec.name));
                    return PrecheckResult::Failed;
                }
                has_changes = true;
                continue;
            }
            pkgCache::VerIterator cand = dep_cache->GetCandidateVersion(pkg);
            if (pkg->CurrentVer != 0 && (cand.end() || cand == pkg.CurrentVer())) {
                if (!quiet) tprint("{} is already the newest version.\n", pkg_name);
                continue;
            }
            has_changes = true;
            continue;
        }

        if (pkg->CurrentVer == 0) {
            if (!quiet) tprint("W: package {} is not installed.\n", pkg_name);
            continue;
        }
        has_changes = true;
    }

    return has_changes ? PrecheckResult::Proceed : PrecheckResult::NoChanges;
}

int run_search(const std::vector<std::string>& terms, int page) {
    if (terms.empty()) {
        tprint("Usage: weld search <term> [-p <page>]\n");
        return 1;
    }
    if (page < 1) page = 1;
    std::string term = to_lower_copy(terms[0]);
    const int page_size = 30;
    const int offset = (page - 1) * page_size;

    pkgCacheFile cache_file;
    pkgCache* cache = cache_file.GetPkgCache();
    if (cache == nullptr) {
        _error->DumpErrors();
        return 1;
    }

    int matches = 0;
    int shown = 0;

    for (pkgCache::PkgIterator pkg = cache->PkgBegin(); !pkg.end(); ++pkg) {
        std::string name = pkg.Name();
        if (to_lower_copy(name).find(term) == std::string::npos) continue;
        int index = matches;
        ++matches;
        if (index < offset || shown >= page_size) continue;
        pkgCache::VerIterator ver = pkg.VersionList();
        std::string version = ver.end() ? "" : ver.VerStr();
        tprint("{}", name);
        if (!version.empty()) tprint(" ({})", version);
        tprint("\n");
        ++shown;
    }

    std::vector<WeldRepoMetadata> repos = load_cached_weld_metadata();
    for (const auto& repo : repos) {
        for (const auto& entry : repo.packages) {
            const std::string& pkg_name = entry.first;
            if (to_lower_copy(pkg_name).find(term) == std::string::npos) continue;
            int index = matches;
            ++matches;
            if (index < offset || shown >= page_size) continue;
            std::string version = extract_weld_version(pkg_name, entry.second.first);
            tprint("{} - Provided by Weld repository {}", pkg_name, repo.base_url);
            if (!version.empty()) tprint(", version {}", version);
            tprint(".\n");
            ++shown;
        }
    }

    if (matches == 0) {
        tprint("No packages found matching \"{}\".\n", terms[0]);
        return 0;
    }
    if (shown == 0) {
        tprint("Page {} is empty. This search has {} results.\n", page, matches);
        return 0;
    }
    int total_pages = (matches + page_size - 1) / page_size;
    tprint("Page {} of {} ({} total results).", page, total_pages, matches);
    if (page < total_pages) tprint(" Use -p {} to see more.", page + 1);
    tprint("\n");
    return 0;
}

int show_package_info(const std::string& pkg_name) {
    if (pkg_name.empty()) {
        tprint("Usage: weld info <package_name>\n");
        return 1;
    }

    pkgCacheFile cache_file;
    std::vector<WeldRepoMetadata> repos = load_cached_weld_metadata();
    AptPackageState apt_state = get_apt_package_state(cache_file, pkg_name);
    WeldPackageCandidate weld_cand = find_best_weld_candidate(repos, pkg_name);

    if (!apt_state.found && !weld_cand.found) {
        log_error(tformat("package '{}' not found in any configured repository.", pkg_name));
        return 1;
    }

    constexpr std::string_view kCyanBold = "\033[1;36m";
    constexpr std::string_view kGreen = "\033[1;32m";
    constexpr std::string_view kDim = "\033[2m";
    constexpr std::string_view kReset = "\033[0m";

    tprint("{}Package Information: {}{}\n", kCyanBold, pkg_name, kReset);
    tprint("----------------------------------------\n");

    if (apt_state.installed) {
        tprint("Installed:    {}yes ({}){}\n", kGreen, apt_state.installed_version, kReset);
    } else {
        tprint("Installed:    no\n");
    }

    if (pkgCache* arch_cache = cache_file.GetPkgCache(); arch_cache != nullptr) {
        pkgCache::PkgIterator info_pkg = arch_cache->FindPkg(pkg_name);
        if (!info_pkg.end()) tprint("Architecture: {}\n", info_pkg.Arch());
    }

    if (weld_cand.found) {
        tprint("Source:       {} ({})\n", weld_cand.base_url, weld_cand.release);
        tprint("Version:      {}\n", weld_cand.version);
        tprint("SHA256:       {}\n", weld_cand.sha256.empty() ? "None" : weld_cand.sha256);
        if (!weld_cand.description.empty()) {
            tprint("Description: {}\n", weld_cand.description);
        }
        for (const auto& repo : repos) {
            if (repo.base_url == weld_cand.base_url && repo.release == weld_cand.release) {
                if (!repo.name.empty()) tprint("Repo Name:   {}\n", repo.name);
                if (!repo.maintainer.empty()) tprint("Maintainer:  {}\n", repo.maintainer);
                if (!repo.trusted_comment.empty()) {
                    tprint("Signature:   {}verified{} ({})\n", kDim, kReset, repo.trusted_comment);
                }
                break;
            }
        }
    } else if (apt_state.found && !apt_state.candidate_version.empty()) {
        tprint("Version:      {}\n", apt_state.candidate_version);
    }
    return 0;
}

int list_installed_packages() {
    pkgCacheFile cache_file;
    pkgCache* cache = cache_file.GetPkgCache();
    if (cache == nullptr) return 1;

    int count = 0;
    for (pkgCache::PkgIterator pkg = cache->PkgBegin(); !pkg.end(); ++pkg) {
        if (pkg->CurrentVer != 0) {
            tprint("{}:{} ({})\n", pkg.Name(), pkg.Arch(), pkg.CurrentVer().VerStr());
            ++count;
        }
    }
    tprint("\nTotal installed packages: {}\n", count);
    return 0;
}

int show_package_why(const std::string& pkg_name) {
    if (pkg_name.empty()) {
        tprint("Usage: weld why <package_name>\n");
        return 1;
    }
    pkgCacheFile cache_file;
    pkgCache* cache = cache_file.GetPkgCache();
    if (cache == nullptr) return 1;

    pkgCache::PkgIterator target_pkg = cache->FindPkg(pkg_name);
    if (target_pkg.end()) {
        log_error(tformat("package '{}' not found.", pkg_name));
        return 1;
    }

    if (target_pkg->CurrentVer == 0) {
        tprint("W: package '{}' is not currently installed.\n", pkg_name);
    }

    constexpr std::string_view kCyanBold = "\033[1;36m";
    constexpr std::string_view kGreen = "\033[1;32m";
    constexpr std::string_view kGray = "\033[38;2;148;163;184m";
    constexpr std::string_view kReset = "\033[0m";

    tprint("{}Dependency Tree (Why is '{}' required?):{}\n", kCyanBold, pkg_name, kReset);
    tprint("--------------------------------------------------------\n");

    int rev_count = 0;
    std::set<std::string> seen_parents;

    for (pkgCache::DepIterator dep = target_pkg.RevDependsList(); !dep.end(); ++dep) {
        if (dep->Type != pkgCache::Dep::Depends && dep->Type != pkgCache::Dep::PreDepends) continue;
        pkgCache::PkgIterator parent = dep.ParentPkg();
        if (parent->CurrentVer != 0) {
            std::string pname = parent.Name();
            if (seen_parents.insert(pname).second) {
                std::cout << "  " << kGreen << "- " << pname << kReset
                          << " (" << parent.CurrentVer().VerStr() << ")"
                          << kGray << " [requires " << dep.DepType() << ": " << pkg_name << "]"
                          << kReset << "\n";
                ++rev_count;
            }
        }
    }

    if (rev_count == 0) {
        tprint("  {}No installed packages depend on '{}'. It was likely installed manually or as a top-level requirement.{}\n",
                   kGray, pkg_name, kReset);
    } else if (rev_count == 1) {
        tprint("\nRequired by 1 currently installed package.\n");
    } else {
        tprint("\nRequired by {} currently installed packages.\n", rev_count);
    }
    return 0;
}

int show_package_depends(const std::string& pkg_name) {
    if (pkg_name.empty()) {
        tprint("Usage: weld depends <package_name>\n");
        return 1;
    }
    pkgCacheFile cache_file;
    pkgCache* cache = cache_file.GetPkgCache();
    if (cache == nullptr) return 1;

    pkgCache::PkgIterator target_pkg = cache->FindPkg(pkg_name);
    if (target_pkg.end()) {
        log_error(tformat("package '{}' not found.", pkg_name));
        return 1;
    }

    pkgCache::VerIterator ver = target_pkg->CurrentVer != 0 ? target_pkg.CurrentVer() : target_pkg.VersionList();
    if (ver.end()) {
        log_error(tformat("no versions available for package '{}'.", pkg_name));
        return 1;
    }

    constexpr std::string_view kCyanBold = "\033[1;36m";
    constexpr std::string_view kGreen = "\033[1;32m";
    constexpr std::string_view kYellow = "\033[1;33m";
    constexpr std::string_view kReset = "\033[0m";

    tprint("{}Direct Dependencies for '{}' ({}){}\n", kCyanBold, pkg_name, ver.VerStr(), kReset);
    tprint("--------------------------------------------------------\n");

    for (pkgCache::DepIterator dep = ver.DependsList(); !dep.end(); ++dep) {
        std::string type_name = dep.DepType();
        std::string target_name = dep.TargetPkg().Name();
        std::string_view color = (type_name == "Depends" || type_name == "PreDepends") ? kGreen : kYellow;
        tprint("  {}{}: {}{}", color, type_name, kReset, target_name);
        if (dep.TargetVer() != nullptr) tprint(" ({} {})", dep.CompType(), dep.TargetVer());
        tprint("\n");
    }
    return 0;
}

bool check_system_locks(bool quiet) {
    FdGuard fd{open("/var/lib/dpkg/lock-frontend", O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0640)};
    if (!fd) {
        if (!quiet) log_error("cannot open /var/lib/dpkg/lock-frontend");
        return false;
    }
    struct flock fl{};
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;
    if (fcntl(fd.get(), F_SETLK, &fl) == -1) {
        if (!quiet) {
            log_error("dpkg lock (/var/lib/dpkg/lock-frontend) is currently held by another process.");
            tprint(stderr, "Please wait for the background package operation to complete.\n");
        }
        return false;
    }
    if (!quiet && report_dpkg_db_lock_busy()) {
        return false;
    }
    int old_fd = g_dpkg_lock_fd.exchange(fd.release());
    if (old_fd >= 0) close(old_fd);
    return true;
}

void release_system_locks() {
    int fd = g_dpkg_lock_fd.exchange(-1);
    if (fd >= 0) {
        struct flock fl{};
        fl.l_type = F_UNLCK;
        fl.l_whence = SEEK_SET;
        fl.l_start = 0;
        fl.l_len = 0;
        fcntl(fd, F_SETLK, &fl);
        close(fd);
    }
}

void do_transaction_rollback() {
    tprint("Querying available recovery snapshots for rollback...\n");
    std::string latest_snap = get_latest_snapshot("weld-apt-pre-");
    if (latest_snap.empty()) {
        latest_snap = get_latest_snapshot("root-auto");
    }
    if (latest_snap.empty()) {
        log_error(tformat("no automatic pre-transaction snapshots found in {}.", g_gslsm_snapshots_dir));
        tprint("Hint: You can use 'arvorctl rollback b' to restore to the last boot snapshot.\n");
        return;
    }
    tprint("Found latest pre-transaction snapshot: \033[1;32m{}\033[0m\n", latest_snap);
    tprint("Are you sure you want to rollback to this snapshot? [Y/n] ");
    std::string confirm;
    std::getline(std::cin, confirm);
    if (confirm.empty() || confirm == "y" || confirm == "Y") {
        rollback_snapshot_by_name(latest_snap);
    } else {
        tprint("Rollback cancelled.\n");
    }
}

void report_upgradeable_packages() {
    pkgCacheFile cache_file;
    pkgCache* cache = cache_file.GetPkgCache();
    pkgDepCache* dep_cache = cache_file.GetDepCache();
    if (cache == nullptr || dep_cache == nullptr) return;

    long count = 0;
    for (pkgCache::PkgIterator pkg = cache->PkgBegin(); !pkg.end(); ++pkg) {
        if (pkg->CurrentVer == 0) continue;
        pkgCache::VerIterator cand = dep_cache->GetCandidateVersion(pkg);
        if (cand.end() || cand == pkg.CurrentVer()) continue;
        ++count;
    }
    if (count <= 0) return;
    const bool use_color = isatty(STDOUT_FILENO) == 1;
    const char* prefix = use_color ? "\033[1;33mW:\033[0m " : "W: ";
    if (count == 1) tprint("{}1 package needs to be updated; run weld upgrade to update it.\n", prefix);
    else tprint("{}{} packages need to be updated; run weld upgrade to update them.\n", prefix, count);
}

bool is_gpg_signature_error(const std::string& msg) {
    std::string lower = to_lower_copy(msg);
    return lower.find("signature verification failed") != std::string::npos
        || lower.find("is not signed") != std::string::npos
        || lower.find("no longer signed") != std::string::npos
        || lower.find("invalid signature was encountered") != std::string::npos
        || lower.find("signatures were invalid") != std::string::npos
        || lower.find("couldn't be verified") != std::string::npos
        || lower.find("isn't valid, got 'nodata'") != std::string::npos;
}

std::string extract_repo_url(const std::string& msg) {
    std::size_t pos = msg.find("http");
    if (pos == std::string::npos) return {};
    std::size_t end = msg.find_first_of(" \t\n'\"", pos);
    std::string url = msg.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
    for (std::string_view marker : {"/dists/", "/pool/"}) {
        std::size_t cut = url.find(marker);
        if (cut != std::string::npos) url.resize(cut);
    }
    return url;
}

void drain_acq_errors() {
    const bool use_color = isatty(STDOUT_FILENO) == 1;
    const char* err_prefix = use_color ? "\033[1;31mE:\033[0m " : "E: ";
    const char* warn_prefix = use_color ? "\033[1;33mW:\033[0m " : "W: ";
    while (!_error->empty(GlobalError::NOTICE)) {
        std::string msg;
        bool is_err = _error->PopMessage(msg);
        if (is_gpg_signature_error(msg)) {
            std::string url = extract_repo_url(msg);
            if (!url.empty()) {
                tprint("{}The repository ({}) could not have its GPG signature verified. Skipping.\n",
                           err_prefix, url);
                continue;
            }
        }
        tprint("{}{}\n", is_err ? err_prefix : warn_prefix, msg);
    }
    _error->MergeWithStack();
}

void print_fetch_summary(std::chrono::steady_clock::time_point start, std::uint64_t total_bytes) {
    if (total_bytes == 0) return;
    double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::uint64_t cps = seconds < 0.01
        ? 0
        : static_cast<std::uint64_t>(total_bytes / seconds);
    std::uint64_t elapsed = static_cast<std::uint64_t>(seconds + 0.5);
    const bool use_color = isatty(STDOUT_FILENO) == 1;
    const char* label = use_color ? "\033[1;36mFetched\033[0m " : "Fetched ";
    tprint("{}{}B in {} ({}B/s)\n", label, apt_size_str(static_cast<double>(total_bytes)),
               apt_time_str(elapsed), apt_size_str(static_cast<double>(cps)));
}

void simulate_transaction(const std::string& action, const std::vector<std::string>& pkgs) {
    pkgCacheFile cache_file;
    pkgCache* cache = cache_file.GetPkgCache();
    pkgDepCache* dep_cache = cache_file.GetDepCache();
    if (cache == nullptr || dep_cache == nullptr) {
        _error->DumpErrors();
        log_error("unable to open package cache.");
        return;
    }

    std::vector<WeldRepoMetadata> repos = load_cached_weld_metadata();
    std::vector<std::string> extra_lines;
    bool had_error = false;

    if (action == "upgrade" || action == "dist-upgrade") {
        bool ok = (action == "upgrade")
            ? APT::Upgrade::Upgrade(*dep_cache, APT::Upgrade::FORBID_REMOVE_PACKAGES | APT::Upgrade::FORBID_INSTALL_NEW_PACKAGES)
            : APT::Upgrade::Upgrade(*dep_cache, APT::Upgrade::ALLOW_EVERYTHING);
        if (!ok) {
            _error->DumpErrors();
            log_error("unable to resolve upgrade.");
            had_error = true;
        }
    } else if (action == "install") {
        pkgProblemResolver fixer(dep_cache);
        for (const auto& pkg_name : pkgs) {
            if (pkg_name.ends_with(".deb")) {
                if (!path_is_regular_file(pkg_name)) {
                    log_error(tformat("unable to locate local package file: {}", pkg_name));
                    had_error = true;
                    continue;
                }
                extra_lines.push_back("Inst " + pkg_name + " (local .deb file)");
                continue;
            }

            AptPackageState apt_state = get_apt_package_state(cache_file, pkg_name);
            WeldPackageCandidate weld_candidate = find_best_weld_candidate(repos, pkg_name);

            if (!apt_state.found && !weld_candidate.found) {
                log_error(tformat("unable to locate package {}", pkg_name));
                had_error = true;
                continue;
            }

            bool use_weld = should_use_weld_candidate(weld_candidate, apt_state, PackageSpec{}, g_force_reinstall);

            if (use_weld) {
                AptPackageState target_apt_state = (weld_candidate.is_replacement)
                    ? get_apt_package_state(cache_file, weld_candidate.actual_pkg_name)
                    : apt_state;
                if (target_apt_state.installed && !g_force_reinstall
                    && compare_versions(target_apt_state.installed_version, weld_candidate.version) >= 0) {
                    extra_lines.push_back(weld_candidate.actual_pkg_name + " is already up to date ("
                        + weld_candidate.version + ") via Weld.");
                    continue;
                }
                if (g_force_reinstall && target_apt_state.installed
                    && compare_versions(weld_candidate.version, target_apt_state.installed_version) != 0) {
                    log_error(tformat(
                        "cannot reinstall {}: version {} is installed, but the Weld repository only offers {}.",
                        weld_candidate.actual_pkg_name,
                        target_apt_state.installed_version,
                        weld_candidate.version));
                    had_error = true;
                    continue;
                }
                std::string line = "Inst " + weld_candidate.actual_pkg_name + " (";
                if (target_apt_state.installed) line += target_apt_state.installed_version + " => ";
                line += weld_candidate.version + ") from Weld repository " + weld_candidate.base_url;
                extra_lines.push_back(std::move(line));
                continue;
            }

            if (!apt_state.found || apt_state.candidate_version.empty()) {
                log_error(tformat("unable to locate package {}", pkg_name));
                had_error = true;
                continue;
            }

            if (apt_state.installed && !g_force_reinstall
                && compare_versions(apt_state.installed_version, apt_state.candidate_version) >= 0) {
                extra_lines.push_back(pkg_name + " is already the newest version ("
                    + apt_state.installed_version + ").");
                continue;
            }

            pkgCache::PkgIterator pkg = cache->FindPkg(pkg_name);
            fixer.Clear(pkg);
            fixer.Protect(pkg);
            dep_cache->MarkInstall(pkg, true);
            if (g_force_reinstall) dep_cache->SetReInstall(pkg, true);
        }
        if (!fixer.Resolve(true) || _error->PendingError()) {
            log_error("unable to resolve dependencies for this simulation.");
            _error->DumpErrors();
            had_error = true;
        }
    } else if (action == "remove" || action == "purge") {
        bool purge = (action == "purge");
        pkgProblemResolver fixer(dep_cache);
        for (const auto& pkg_name : pkgs) {
            pkgCache::PkgIterator pkg = cache->FindPkg(pkg_name);
            if (pkg.end()) {
                log_error(tformat("unable to locate package {}", pkg_name));
                had_error = true;
                continue;
            }
            fixer.Clear(pkg);
            fixer.Protect(pkg);
            dep_cache->MarkDelete(pkg, purge);
        }
        if (!fixer.Resolve(true) || _error->PendingError()) {
            log_error("unable to resolve dependencies for this simulation.");
            _error->DumpErrors();
            had_error = true;
        }
    }

    for (const auto& l : extra_lines) tprint("{}\n", l);

    bool any = !extra_lines.empty();
    for (pkgCache::PkgIterator p = cache->PkgBegin(); !p.end(); ++p) {
        pkgDepCache::StateCache& state = (*dep_cache)[p];
        if (state.NewInstall() || state.Upgrade() || state.Downgrade() || state.ReInstall()) {
            std::string old_ver = (p->CurrentVer != 0) ? p.CurrentVer().VerStr() : "";
            pkgCache::VerIterator cand = dep_cache->GetCandidateVersion(p);
            std::string new_ver = cand.end() ? "" : cand.VerStr();
            tprint("Inst {}", p.Name());
            if (!old_ver.empty() && old_ver == new_ver) tprint(" (reinstall {})", new_ver);
            else if (!old_ver.empty()) tprint(" ({} => {})", old_ver, new_ver);
            else if (!new_ver.empty()) tprint(" ({})", new_ver);
            tprint("\n");
            any = true;
        } else if (state.Delete()) {
            tprint("Remv {}\n", p.Name());
            any = true;
        }
    }

    if (!any && !had_error) tprint("No changes would be made.\n");
    tprint("Simulation only - no packages were actually changed, downloaded, or installed.\n");
}

struct CliOptions {
    bool help = false;
    bool version = false;
    bool debug_acquire = false;
    bool apply_host = false;
    bool on_reboot = false;
    bool assume_yes = false;
    bool reinstall = false;
    bool simulate = false;
    int search_page = 1;
};

struct CliAlias {
    std::string_view flag;
    std::string_view member;
};

constexpr std::array<CliAlias, 12> kCliAliases{{
    {"-h", "help"},
    {"-v", "version"},
    {"--v", "version"},
    {"--vb", "debug_acquire"},
    {"-now", "apply_host"},
    {"-on-reboot", "on_reboot"},
    {"-y", "assume_yes"},
    {"--yes", "assume_yes"},
    {"-s", "simulate"},
    {"--dry-run", "simulate"},
    {"--just-print", "simulate"},
    {"-p", "search_page"},
}};

template <typename T>
constexpr bool cli_option_expects_value(std::string_view member) {
    template for (constexpr auto m : std::define_static_array(
                     std::meta::nonstatic_data_members_of(^^T, std::meta::access_context::current()))) {
        if (member == std::meta::identifier_of(m)) {
            constexpr auto field_type = std::meta::type_of(m);
            using field_t = [:field_type:];
            return std::is_same_v<field_t, int>;
        }
    }
    return false;
}

template <typename T>
bool apply_cli_option(T& opts, std::string_view member, std::string_view value, bool has_value) {
    template for (constexpr auto m : std::define_static_array(
                     std::meta::nonstatic_data_members_of(^^T, std::meta::access_context::current()))) {
        if (member == std::meta::identifier_of(m)) {
            constexpr auto field_type = std::meta::type_of(m);
            using field_t = [:field_type:];
            if constexpr (std::is_same_v<field_t, bool>) {
                opts.[:m:] = true;
            } else if constexpr (std::is_same_v<field_t, int>) {
                if (!has_value) return false;
                try {
                    opts.[:m:] = std::stoi(std::string{value});
                } catch (...) {
                    opts.[:m:] = 1;
                }
            } else {
                return false;
            }
            return true;
        }
    }
    return false;
}

std::string cli_member_name(std::string_view long_flag_body) {
    std::string name{long_flag_body};
    std::ranges::replace(name, '-', '_');
    return name;
}

const CliAlias* find_cli_alias(std::string_view flag) {
    for (const CliAlias& alias : kCliAliases) {
        if (alias.flag == flag) return &alias;
    }
    return nullptr;
}

consteval bool cli_aliases_resolve_to_members() {
    bool all = true;
    for (const CliAlias& alias : kCliAliases) {
        bool found = false;
        template for (constexpr auto m : std::define_static_array(
                         std::meta::nonstatic_data_members_of(
                             ^^CliOptions, std::meta::access_context::current()))) {
            if (alias.member == std::meta::identifier_of(m)) found = true;
        }
        all = all && found;
    }
    return all;
}

static_assert(cli_aliases_resolve_to_members());

int main(int argc, char** argv) {
    setup_safety_handlers();

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        log_error("failed to initialize libcurl.");
        return 1;
    }
    if (!pkgInitConfig(*_config)) {
        log_error("failed to initialize the APT configuration.");
        return 1;
    }
    if (!pkgInitSystem(*_config, _system)) {
        log_error("failed to initialize the APT package system.");
        return 1;
    }

    std::string command;
    std::vector<std::string> pkgs;
    CliOptions cli_options;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        std::string member;
        std::string value;
        bool has_value = false;

        if (const CliAlias* alias = find_cli_alias(arg)) {
            member = std::string{alias->member};
        } else if (arg.starts_with("--")) {
            std::string_view body = std::string_view{arg}.substr(2);
            if (auto eq = body.find('='); eq != std::string_view::npos) {
                value = std::string{body.substr(eq + 1)};
                has_value = true;
                body = body.substr(0, eq);
            }
            member = cli_member_name(body);
        }

        if (!member.empty() && cli_option_expects_value<CliOptions>(member) && !has_value) {
            if (i + 1 < argc) {
                value = argv[++i];
                has_value = true;
            } else {
                member.clear();
            }
        }

        if (!member.empty() && apply_cli_option(cli_options, member, value, has_value)) {
            if (cli_options.help) {
                show_help();
                return 0;
            }
            if (cli_options.version) {
                tprint("{}\n", weld_version_str());
                return 0;
            }
            continue;
        }

        if (!arg.empty() && arg[0] != '-') {
            if (command.empty()) {
                command = arg;
            } else {
                PackageSpec spec;
                if (!arg.ends_with(".deb") && !parse_package_spec(arg, spec)) {
                    log_error(tformat("invalid package name: {}", arg));
                    return 1;
                }
                pkgs.push_back(std::move(arg));
            }
        }
    }

    if (cli_options.debug_acquire) _config->Set("Debug::pkgAcquire", "true");
    g_assume_yes = cli_options.assume_yes;
    g_force_reinstall = cli_options.reinstall;
    g_simulate_mode = cli_options.simulate;
    g_on_reboot = cli_options.on_reboot;
    bool apply_host = cli_options.apply_host;
    if (apply_host && g_on_reboot) {
        log_error("the -now and -on-reboot options cannot be used together.");
        return 1;
    }
    int search_page = cli_options.search_page;

    if (command.empty()) {
        show_help();
        return 0;
    }

    if (command == "why") {
        if (pkgs.empty()) {
            tprint("Usage: weld why <package_name>\n");
            return 1;
        }
        return show_package_why(pkgs[0]);
    }
    if (command == "depends" || command == "deps") {
        if (pkgs.empty()) {
            tprint("Usage: weld depends <package_name>\n");
            return 1;
        }
        return show_package_depends(pkgs[0]);
    }
    if (command == "info" || command == "show") {
        if (pkgs.empty()) {
            tprint("Usage: weld info <package_name>\n");
            return 1;
        }
        return show_package_info(pkgs[0]);
    }
    if (command == "list" || command == "list-installed") {
        return list_installed_packages();
    }
    if (command == "search") {
        return run_search(pkgs, search_page);
    }

    if (g_simulate_mode) {
        if (command == "reinstall") {
            if (pkgs.empty()) {
                tprint("Usage: weld reinstall <package_name>...\n");
                return 1;
            }
            g_force_reinstall = true;
            simulate_transaction("install", pkgs);
            return 0;
        }
        if (command == "install") {
            simulate_transaction("install", pkgs);
            return 0;
        }
        if (command == "upgrade") {
            if (pkgs.empty()) simulate_transaction("upgrade", pkgs);
            else simulate_transaction("install", pkgs);
            return 0;
        }
        if (command == "full-upgrade") {
            simulate_transaction("dist-upgrade", {});
            return 0;
        }
        if (command == "dist-upgrade") {
            simulate_transaction("dist-upgrade", pkgs);
            return 0;
        }
        if (command == "remove" || command == "purge") {
            simulate_transaction(command, pkgs);
            return 0;
        }
    }

    if (geteuid() != 0) {
        log_error("root privileges required.");
        return 1;
    }

    if (!check_system_locks()) return 1;

    if (command == "sync") {
        const auto sync_start = std::chrono::steady_clock::now();
        bool apt_ok = false;
        std::uint64_t apt_bytes = 0;
        {
            pkgCacheFile cache_file;
            pkgSourceList* src_list = cache_file.GetSourceList();
            if (src_list != nullptr) {
                WeldSyncStatus status(std::string{lang::translate("Syncing Repositories")});
                _error->PushToStack();
                apt_ok = ListUpdate(status, *src_list);
                apt_bytes = status.fetched_bytes();
                drain_acq_errors();
            } else {
                _error->DumpErrors();
            }
        }
        SyncTotals weld_totals;
        bool weld_ok = sync_weld_metadata(&weld_totals);
        if (apt_ok && weld_ok) {
            print_fetch_summary(sync_start, apt_bytes + weld_totals.bytes);
            report_upgradeable_packages();
            return 0;
        }
        return 1;
    } else if (command == "clean") {
        return clean_weld_cache() ? 0 : 1;
    } else if (command == "autoclean") {
        return autoclean_weld_cache() ? 0 : 1;
    } else if (command == "rollback") {
        do_transaction_rollback();
    } else if (command == "full-upgrade") {
        // full-upgrade on the configured sources, without the Arvor release check.
        perform_transaction("dist-upgrade", std::vector<std::string>(), apply_host);
    } else if (command == "dist-upgrade") {
#ifdef nflinux
        auto arv_version = read_arvor_version_from_os_release();
        if (!arv_version) {
            log_error(tformat("cannot determine the Arvor Linux version ({}).", arv_version.error()));
            return 1;
        }
        do_nflinux_upgrade(apply_host, *arv_version);
#else
        perform_transaction("dist-upgrade", pkgs, apply_host);
#endif
    } else if (command == "reinstall") {
        if (pkgs.empty()) {
            tprint("Usage: weld reinstall <package_name>...\n");
            return 1;
        }
        g_force_reinstall = true;
        perform_install_transaction(pkgs, apply_host);
    } else if (command == "install") {
        perform_install_transaction(pkgs, apply_host);
    } else if (command == "upgrade") {
        perform_upgrade_transaction(pkgs, apply_host);
    } else if (command == "remove" || command == "purge") {
        perform_transaction(command, pkgs, apply_host);
    } else {
        log_error(tformat("unknown command: {}", command));
        show_help();
        return 1;
    }

    curl_global_cleanup();
    release_system_locks();
    return 0;
}
