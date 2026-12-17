#define _GNU_SOURCE

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define GSLSM_VERSION "0.1.0"
#define DEFAULT_STATE_DIR "/.gslsm"
#define META_NAME "meta"
#define MAX_SNAP_NAME 64
#define MAX_LVM_NAME 126
#define MAX_ANCESTORS 256
#define MAX_MOUNTS 512
#define MAX_FIELD 1024
#define CAPTURE_BUFSZ (256 * 1024)
#define EXEC_FAILED 254
#define POOL_MIN_FREE_PCT 10.0

typedef struct {
    char name[MAX_SNAP_NAME + 2];
    char mount[MAX_FIELD];
    char source[MAX_FIELD];
    char vg[MAX_LVM_NAME + 2];
    char lv[MAX_LVM_NAME + 2];
    char path[MAX_FIELD];
    char snap[MAX_FIELD];
    char created[64];
} meta_t;

typedef struct {
    int major;
    int minor;
    char mount[MAX_FIELD];
} mount_entry_t;

static void errf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("gslsm: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static void *xmalloc(size_t n) {
    void *p = malloc(n);
    if (!p) {
        errf("out of memory");
        exit(1);
    }
    return p;
}

static void *xrealloc(void *p, size_t n) {
    void *q = realloc(p, n);
    if (!q) {
        errf("out of memory");
        exit(1);
    }
    return q;
}

static const char *state_root(void) {
#ifdef GSLSM_TESTING
    const char *e = getenv("GSLSM_TEST_STATE_DIR");
    if (e && *e)
        return e;
#endif
    return DEFAULT_STATE_DIR;
}

static const char *mountinfo_path(void) {
#ifdef GSLSM_TESTING
    const char *e = getenv("GSLSM_TEST_MOUNTINFO");
    if (e && *e)
        return e;
#endif
    return "/proc/self/mountinfo";
}

static const char *sysfs_root(void) {
#ifdef GSLSM_TESTING
    const char *e = getenv("GSLSM_TEST_SYSFS");
    if (e && *e)
        return e;
#endif
    return "/sys";
}

static void trim(char *s) {
    size_t n = strlen(s);
    size_t i = 0;
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r'))
        s[--n] = 0;
    while (s[i] == ' ' || s[i] == '\t' || s[i] == '\r')
        i++;
    if (i > 0)
        memmove(s, s + i, n - i + 1);
}

static void unescape(char *s) {
    char *w = s;
    char *r = s;
    while (*r) {
        if (r[0] == '\\' && r[1] >= '0' && r[1] <= '7' &&
            r[2] >= '0' && r[2] <= '7' && r[3] >= '0' && r[3] <= '7') {
            *w++ = (char)((r[1] - '0') * 64 + (r[2] - '0') * 8 + (r[3] - '0'));
            r += 4;
        } else {
            *w++ = *r++;
        }
    }
    *w = 0;
}

static const char *ci_strstr(const char *hay, const char *needle) {
    size_t i;
    if (!*needle)
        return hay;
    for (; *hay; hay++) {
        for (i = 0; needle[i] && hay[i] &&
             tolower((unsigned char)needle[i]) == tolower((unsigned char)hay[i]); i++)
            ;
        if (!needle[i])
            return hay;
    }
    return NULL;
}

static void dm_escape(const char *in, char *out, size_t outsz) {
    size_t i;
    size_t o = 0;
    for (i = 0; in[i] && o + 2 < outsz; i++) {
        if (in[i] == '-') {
            out[o++] = '-';
            out[o++] = '-';
        } else {
            out[o++] = in[i];
        }
    }
    out[o] = 0;
}

static int run_cmd(char *const argv[]) {
    char tmpl[] = "/tmp/gslsm.XXXXXX";
    pid_t pid;
    int st;
    int tfd;
    int nfd;
    int clean;
    tfd = mkstemp(tmpl);
    if (tfd < 0)
        tfd = -1;
    pid = fork();
    if (pid < 0) {
        errf("fork failed: %s", strerror(errno));
        if (tfd >= 0) {
            close(tfd);
            unlink(tmpl);
        }
        return -1;
    }
    if (pid == 0) {
        nfd = open("/dev/null", O_RDONLY);
        if (nfd >= 0) {
            dup2(nfd, STDIN_FILENO);
            close(nfd);
        }
        if (tfd >= 0) {
            if (dup2(tfd, STDOUT_FILENO) < 0 || dup2(tfd, STDERR_FILENO) < 0)
                _exit(EXEC_FAILED);
            close(tfd);
        }
        execvp(argv[0], argv);
        errf("failed to execute %s: %s", argv[0], strerror(errno));
        _exit(EXEC_FAILED);
    }
    if (tfd >= 0)
        close(tfd);
    if (waitpid(pid, &st, 0) < 0) {
        errf("waitpid failed: %s", strerror(errno));
        if (tfd >= 0)
            unlink(tmpl);
        return -1;
    }
    clean = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    if (!clean && tfd >= 0) {
        FILE *f = fopen(tmpl, "r");
        if (f) {
            char buf[4096];
            size_t n;
            while ((n = fread(buf, 1, sizeof buf, f)) > 0)
                fwrite(buf, 1, n, stderr);
            fclose(f);
        }
    }
    if (tfd >= 0)
        unlink(tmpl);
    if (WIFEXITED(st))
        return WEXITSTATUS(st);
    return -1;
}

static int run_capture(char *const argv[], char *buf, size_t bufsz) {
    int pfd[2];
    pid_t pid;
    size_t off = 0;
    ssize_t n;
    int st;
    if (bufsz == 0)
        return -1;
    if (pipe(pfd) != 0) {
        errf("pipe failed: %s", strerror(errno));
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        errf("fork failed: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        int nfd;
        close(pfd[0]);
        if (pfd[1] != STDOUT_FILENO) {
            dup2(pfd[1], STDOUT_FILENO);
            close(pfd[1]);
        }
        nfd = open("/dev/null", O_WRONLY);
        if (nfd >= 0) {
            dup2(nfd, STDERR_FILENO);
            close(nfd);
        }
        execvp(argv[0], argv);
        errf("failed to execute %s: %s", argv[0], strerror(errno));
        _exit(EXEC_FAILED);
    }
    close(pfd[1]);
    for (;;) {
        if (off < bufsz - 1) {
            n = read(pfd[0], buf + off, bufsz - 1 - off);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (n == 0)
                break;
            off += (size_t)n;
        } else {
            char scratch[4096];
            n = read(pfd[0], scratch, sizeof scratch);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (n == 0)
                break;
        }
    }
    buf[off < bufsz ? off : bufsz - 1] = 0;
    close(pfd[0]);
    if (waitpid(pid, &st, 0) < 0) {
        errf("waitpid failed: %s", strerror(errno));
        return -1;
    }
    if (WIFEXITED(st))
        return WEXITSTATUS(st);
    return -1;
}

static int lv_attr(const char *vglv, char *out) {
    char buf[512];
    char *p;
    int rc;
    char *av[] = { "lvs", "--noheadings", "-o", "lv_attr", (char *)vglv, NULL };
    rc = run_capture(av, buf, sizeof buf);
    if (rc != 0)
        return rc;
    p = buf;
    while (*p == ' ' || *p == '\t')
        p++;
    p[strcspn(p, "\r\n")] = 0;
    if (!*p)
        return -1;
    *out = *p;
    return 0;
}

static int lv_exists(const char *vglv) {
    char buf[512];
    char *av[] = { "lvs", "--noheadings", "-o", "lv_name", (char *)vglv, NULL };
    int rc = run_capture(av, buf, sizeof buf);
    if (rc == 0)
        return buf[0] ? 1 : 0;
    if (rc == EXEC_FAILED || rc < 0)
        return -1;
    return 0;
}

static int pool_lv_of(const char *vglv, char *pool, size_t poolsz) {
    char buf[MAX_FIELD];
    char *av[] = { "lvs", "--noheadings", "-o", "pool_lv", (char *)vglv, NULL };
    int rc = run_capture(av, buf, sizeof buf);
    if (rc != 0)
        return rc;
    buf[strcspn(buf, "\r\n")] = 0;
    trim(buf);
    if (poolsz == 0)
        return -1;
    snprintf(pool, poolsz, "%.*s", (int)(poolsz - 1), buf);
    return 0;
}

static int pool_used_pct(const char *vglv, double *out) {
    char buf[MAX_FIELD];
    char *av[] = { "lvs", "--noheadings", "-o", "data_percent", (char *)vglv, NULL };
    char *p;
    int rc = run_capture(av, buf, sizeof buf);
    if (rc != 0)
        return rc;
    buf[strcspn(buf, "\r\n")] = 0;
    trim(buf);
    if (!buf[0]) {
        *out = 0.0;
        return 0;
    }
    for (p = buf; *p; p++) {
        if (*p == ',')
            *p = '.';
    }
    for (p = buf; *p; p++) {
        if (!isdigit((unsigned char)*p) && *p != '.')
            return -1;
    }
    *out = strtod(buf, NULL);
    return 0;
}

static int parse_mountinfo(mount_entry_t *out, int max) {
    FILE *f;
    char *line = NULL;
    size_t cap = 0;
    int n = 0;
    f = fopen(mountinfo_path(), "r");
    if (!f)
        return -1;
    while (n < max && getline(&line, &cap, f) != -1) {
        char *save = NULL;
        char *majmin = NULL;
        char *mp = NULL;
        char *tok;
        int idx = 0;
        int maj, min;
        for (tok = strtok_r(line, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
            if (idx == 2) {
                majmin = tok;
            } else if (idx == 4) {
                mp = tok;
                break;
            }
            idx++;
        }
        if (!majmin || !mp)
            continue;
        if (sscanf(majmin, "%d:%d", &maj, &min) != 2)
            continue;
        unescape(mp);
        snprintf(out[n].mount, sizeof out[n].mount, "%s", mp);
        out[n].major = maj;
        out[n].minor = min;
        n++;
    }
    free(line);
    fclose(f);
    return n;
}

static int anc_contains(int (*dev)[2], const int *depth, int count, int maj, int mn, int *depth_out) {
    int i;
    for (i = 0; i < count; i++) {
        if (dev[i][0] == maj && dev[i][1] == mn) {
            if (depth_out)
                *depth_out = depth[i];
            return i;
        }
    }
    return -1;
}

static int collect_ancestors(int maj, int mn, int (*dev)[2], int *depth) {
    int count = 0;
    int head = 0;
    dev[0][0] = maj;
    dev[0][1] = mn;
    depth[0] = 0;
    count = 1;
    while (head < count && count < MAX_ANCESTORS) {
        char p[MAX_FIELD];
        DIR *d;
        struct dirent *de;
        if (depth[head] >= 8) {
            head++;
            continue;
        }
        snprintf(p, sizeof p, "%s/dev/block/%d:%d/slaves", sysfs_root(), dev[head][0], dev[head][1]);
        d = opendir(p);
        if (!d) {
            head++;
            continue;
        }
        while ((de = readdir(d)) && count < MAX_ANCESTORS) {
            char dp[MAX_FIELD];
            FILE *f;
            char buf[64];
            int cmaj, cmin;
            if (de->d_name[0] == '.')
                continue;
            snprintf(dp, sizeof dp, "%s/class/block/%s/dev", sysfs_root(), de->d_name);
            f = fopen(dp, "r");
            if (!f)
                continue;
            cmaj = cmin = -1;
            if (fgets(buf, sizeof buf, f) && sscanf(buf, "%d:%d", &cmaj, &cmin) == 2 &&
                cmaj >= 0 && cmin >= 0) {
                if (anc_contains(dev, depth, count, cmaj, cmin, NULL) < 0) {
                    dev[count][0] = cmaj;
                    dev[count][1] = cmin;
                    depth[count] = depth[head] + 1;
                    count++;
                }
            }
            fclose(f);
        }
        closedir(d);
        head++;
    }
    return count;
}

static int find_root_lv(char *vg, size_t vgsz, char *lv, size_t lvsz) {
    mount_entry_t *mnts = xmalloc(sizeof(mount_entry_t) * MAX_MOUNTS);
    int (*anc)[2] = xmalloc(sizeof(int[2]) * MAX_ANCESTORS);
    int *dep = xmalloc(sizeof(int) * MAX_ANCESTORS);
    char *buf = xmalloc(CAPTURE_BUFSZ);
    char bvg[MAX_LVM_NAME + 2] = "";
    char blv[MAX_LVM_NAME + 2] = "";
    int best = -1;
    int ret = 1;
    int nm;
    int na;
    int rmaj = -1;
    int rmin = -1;
    int i;
    char *av[] = { "lvs", "--noheadings", "--separator", ":", "-o", "vg_name,lv_name,lv_path", NULL };

    nm = parse_mountinfo(mnts, MAX_MOUNTS);
    if (nm <= 0) {
        errf("unable to read mount information");
        goto done;
    }
    for (i = 0; i < nm; i++) {
        if (!strcmp(mnts[i].mount, "/")) {
            rmaj = mnts[i].major;
            rmin = mnts[i].minor;
        }
    }
    if (rmaj < 0) {
        errf("unable to determine the root filesystem device");
        goto done;
    }
    na = collect_ancestors(rmaj, rmin, anc, dep);
    if (run_capture(av, buf, CAPTURE_BUFSZ) != 0) {
        errf("unable to list logical volumes (is LVM installed?)");
        goto done;
    }
    {
        char *save = NULL;
        char *ln;
        for (ln = strtok_r(buf, "\n", &save); ln; ln = strtok_r(NULL, "\n", &save)) {
            char *c1;
            char *c2;
            char *vgn;
            char *lvn;
            char *pth;
            struct stat st;
            int d;
            while (*ln == ' ' || *ln == '\t')
                ln++;
            c1 = strchr(ln, ':');
            c2 = c1 ? strchr(c1 + 1, ':') : NULL;
            if (!c1 || !c2)
                continue;
            *c1 = 0;
            *c2 = 0;
            vgn = ln;
            lvn = c1 + 1;
            pth = c2 + 1;
            trim(vgn);
            trim(lvn);
            trim(pth);
            if (!*vgn || !*lvn || !*pth)
                continue;
            if (stat(pth, &st) != 0 || !S_ISBLK(st.st_mode))
                continue;
            if (anc_contains(anc, dep, na, major(st.st_rdev), minor(st.st_rdev), &d) >= 0) {
                if (best < 0 || d < best) {
                    best = d;
                    snprintf(bvg, sizeof bvg, "%s", vgn);
                    snprintf(blv, sizeof blv, "%s", lvn);
                }
            }
        }
    }
    if (best < 0) {
        errf("root filesystem is not on an LVM logical volume");
        goto done;
    }
    snprintf(vg, vgsz, "%s", bvg);
    snprintf(lv, lvsz, "%s", blv);
    ret = 0;
done:
    free(mnts);
    free(anc);
    free(dep);
    free(buf);
    return ret;
}

static void find_mount_of(const char *vg, const char *lv, char *out, size_t outsz) {
    char path[MAX_FIELD];
    mount_entry_t *mnts;
    struct stat st;
    int nm;
    int dmaj;
    int dmin;
    int pass;
    int i;
    out[0] = 0;
    snprintf(path, sizeof path, "/dev/%s/%s", vg, lv);
    if (stat(path, &st) != 0 || !S_ISBLK(st.st_mode))
        return;
    dmaj = major(st.st_rdev);
    dmin = minor(st.st_rdev);
    mnts = xmalloc(sizeof(mount_entry_t) * MAX_MOUNTS);
    nm = parse_mountinfo(mnts, MAX_MOUNTS);
    if (nm <= 0) {
        free(mnts);
        return;
    }
    for (pass = 0; pass < 2 && !out[0]; pass++) {
        for (i = 0; i < nm; i++) {
            if (mnts[i].major != dmaj || mnts[i].minor != dmin)
                continue;
            if (pass == 0 && strcmp(mnts[i].mount, "/"))
                continue;
            snprintf(out, outsz, "%s", mnts[i].mount);
            break;
        }
    }
    free(mnts);
}

static int snap_dir(char *out, size_t outsz, const char *name) {
    return snprintf(out, outsz, "%s/snapshots/%s", state_root(), name);
}

static int meta_path(char *out, size_t outsz, const char *name) {
    return snprintf(out, outsz, "%s/snapshots/%s/%s", state_root(), name, META_NAME);
}

static int valid_lvm_name(const char *s) {
    const char *p;
    if (!s || !*s)
        return 0;
    if (s[0] == '-')
        return 0;
    if (!strcmp(s, ".") || !strcmp(s, ".."))
        return 0;
    if (strlen(s) > (size_t)MAX_LVM_NAME)
        return 0;
    for (p = s; *p; p++) {
        if (!isalnum((unsigned char)*p) && *p != '.' && *p != '_' && *p != '+' && *p != '-')
            return 0;
    }
    return 1;
}

static int valid_snap_name(const char *s) {
    const char *p;
    if (!s || !*s)
        return 0;
    if (s[0] == '-')
        return 0;
    if (!strcmp(s, ".") || !strcmp(s, ".."))
        return 0;
    if (strlen(s) > (size_t)MAX_SNAP_NAME)
        return 0;
    for (p = s; *p; p++) {
        if (!isalnum((unsigned char)*p) && *p != '.' && *p != '_' && *p != '+' && *p != '-')
            return 0;
    }
    return 1;
}

static int parse_vglv(const char *arg, char *vg, size_t vgsz, char *lv, size_t lvsz) {
    const char *slash;
    size_t vl;
    slash = strchr(arg, '/');
    if (!slash || slash == arg || slash[1] == 0) {
        errf("invalid volume '%s': expected vg/lv", arg);
        return -1;
    }
    if (strchr(slash + 1, '/')) {
        errf("invalid volume '%s': expected vg/lv", arg);
        return -1;
    }
    vl = (size_t)(slash - arg);
    if (vl >= vgsz || strlen(slash + 1) >= lvsz) {
        errf("volume name too long in '%s'", arg);
        return -1;
    }
    memcpy(vg, arg, vl);
    vg[vl] = 0;
    snprintf(lv, lvsz, "%s", slash + 1);
    if (!valid_lvm_name(vg) || !valid_lvm_name(lv)) {
        errf("invalid characters in volume '%s'", arg);
        return -1;
    }
    return 0;
}

static int parse_snap_device(const char *dev, char *vg, size_t vgsz, char *lv, size_t lvsz) {
    const char *rest;
    const char *slash;
    size_t vl;
    if (!dev || strncmp(dev, "/dev/", 5) != 0)
        return -1;
    rest = dev + 5;
    slash = strrchr(rest, '/');
    if (!slash || slash == rest || slash[1] == 0)
        return -1;
    vl = (size_t)(slash - rest);
    if (vl >= vgsz || strlen(slash + 1) >= lvsz)
        return -1;
    memcpy(vg, rest, vl);
    vg[vl] = 0;
    snprintf(lv, lvsz, "%s", slash + 1);
    if (!valid_lvm_name(vg) || !valid_lvm_name(lv))
        return -1;
    return 0;
}

static void now_utc(char *out, size_t outsz) {
    time_t t = time(NULL);
    struct tm tm;
    if (!gmtime_r(&t, &tm)) {
        snprintf(out, outsz, "unknown");
        return;
    }
    if (strftime(out, outsz, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
        snprintf(out, outsz, "unknown");
}

static int meta_load_file(const char *path, meta_t *m) {
    FILE *f;
    char *line = NULL;
    size_t cap = 0;
    f = fopen(path, "r");
    if (!f)
        return -1;
    memset(m, 0, sizeof *m);
    while (getline(&line, &cap, f) != -1) {
        char *eq;
        line[strcspn(line, "\r\n")] = 0;
        eq = strchr(line, '=');
        if (!eq)
            continue;
        *eq = 0;
        if (!strcmp(line, "name"))
            snprintf(m->name, sizeof m->name, "%s", eq + 1);
        else if (!strcmp(line, "mount"))
            snprintf(m->mount, sizeof m->mount, "%s", eq + 1);
        else if (!strcmp(line, "source"))
            snprintf(m->source, sizeof m->source, "%s", eq + 1);
        else if (!strcmp(line, "vg"))
            snprintf(m->vg, sizeof m->vg, "%s", eq + 1);
        else if (!strcmp(line, "lv"))
            snprintf(m->lv, sizeof m->lv, "%s", eq + 1);
        else if (!strcmp(line, "path"))
            snprintf(m->path, sizeof m->path, "%s", eq + 1);
        else if (!strcmp(line, "snap"))
            snprintf(m->snap, sizeof m->snap, "%s", eq + 1);
        else if (!strcmp(line, "created"))
            snprintf(m->created, sizeof m->created, "%s", eq + 1);
    }
    free(line);
    fclose(f);
    if (!m->name[0])
        return -1;
    return 0;
}

static int meta_load(const char *name, meta_t *m) {
    char path[MAX_FIELD];
    if (meta_path(path, sizeof path, name) >= (int)sizeof path)
        return -1;
    return meta_load_file(path, m);
}

static int meta_save(const char *dir, const meta_t *m) {
    char tmp[MAX_FIELD + 64];
    char final[MAX_FIELD + 64];
    FILE *f;
    int ok = 1;
    snprintf(tmp, sizeof tmp, "%s/%s.tmp", dir, META_NAME);
    snprintf(final, sizeof final, "%s/%s", dir, META_NAME);
    f = fopen(tmp, "w");
    if (!f) {
        errf("cannot create %s: %s", tmp, strerror(errno));
        return -1;
    }
    ok &= 0 < fprintf(f, "name=%s\n", m->name);
    ok &= 0 < fprintf(f, "mount=%s\n", m->mount);
    ok &= 0 < fprintf(f, "source=%s\n", m->source);
    ok &= 0 < fprintf(f, "vg=%s\n", m->vg);
    ok &= 0 < fprintf(f, "lv=%s\n", m->lv);
    ok &= 0 < fprintf(f, "path=%s\n", m->path);
    ok &= 0 < fprintf(f, "snap=%s\n", m->snap);
    ok &= 0 < fprintf(f, "created=%s\n", m->created);
    ok &= fclose(f) == 0;
    if (!ok) {
        errf("write error on %s: %s", tmp, strerror(errno));
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, final) != 0) {
        errf("cannot rename %s: %s", tmp, strerror(errno));
        unlink(tmp);
        return -1;
    }
    return 0;
}

static void remove_snapshot_dir(const char *name) {
    char mp[MAX_FIELD];
    char dp[MAX_FIELD];
    if (meta_path(mp, sizeof mp, name) >= (int)sizeof mp)
        return;
    if (snap_dir(dp, sizeof dp, name) >= (int)sizeof dp)
        return;
    if (unlink(mp) != 0 && errno != ENOENT)
        errf("warning: cannot remove %s: %s", mp, strerror(errno));
    if (rmdir(dp) != 0 && errno != ENOENT)
        errf("warning: cannot remove %s: %s", dp, strerror(errno));
}

static int ensure_state_dirs(void) {
    char p[MAX_FIELD];
    snprintf(p, sizeof p, "%s", state_root());
    if (mkdir(p, 0755) != 0 && errno != EEXIST) {
        errf("cannot create %s: %s", p, strerror(errno));
        return -1;
    }
    snprintf(p, sizeof p, "%s/snapshots", state_root());
    if (mkdir(p, 0755) != 0 && errno != EEXIST) {
        errf("cannot create %s: %s", p, strerror(errno));
        return -1;
    }
    return 0;
}

static int meta_cmp(const void *a, const void *b) {
    const meta_t *ma = a;
    const meta_t *mb = b;
    return strcmp(ma->name, mb->name);
}

static int collect_snapshots(meta_t **out, int *count) {
    char sdir[MAX_FIELD];
    DIR *d;
    struct dirent *de;
    meta_t *arr = NULL;
    int n = 0;
    int cap = 0;
    *out = NULL;
    *count = 0;
    snprintf(sdir, sizeof sdir, "%s/snapshots", state_root());
    d = opendir(sdir);
    if (!d) {
        if (errno != ENOENT)
            errf("cannot open %s: %s", sdir, strerror(errno));
        return errno == ENOENT ? 0 : -1;
    }
    while ((de = readdir(d))) {
        char mp[MAX_FIELD + 300];
        struct stat st;
        if (de->d_name[0] == '.')
            continue;
        snprintf(mp, sizeof mp, "%s/%s/%s", sdir, de->d_name, META_NAME);
        if (stat(mp, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            arr = xrealloc(arr, sizeof(meta_t) * (size_t)cap);
        }
        if (meta_load_file(mp, &arr[n]) == 0)
            n++;
        else
            errf("skipping %s: cannot read metadata", de->d_name);
    }
    closedir(d);
    if (n > 1)
        qsort(arr, (size_t)n, sizeof(meta_t), meta_cmp);
    *out = arr;
    *count = n;
    return 0;
}

static void print_table(const meta_t *v, int n) {
    int w_name = 4;
    int w_vol = 5;
    int w_mnt = 5;
    int w_src = 6;
    int w_snap = 8;
    int i;
    for (i = 0; i < n; i++) {
        char vol[MAX_FIELD];
        const char *mnt = v[i].mount[0] ? v[i].mount : "-";
        int a;
        snprintf(vol, sizeof vol, "%s/%s", v[i].vg, v[i].lv);
        a = (int)strlen(v[i].name);
        if (a > w_name)
            w_name = a;
        a = (int)strlen(vol);
        if (a > w_vol)
            w_vol = a;
        a = (int)strlen(mnt);
        if (a > w_mnt)
            w_mnt = a;
        a = (int)strlen(v[i].source);
        if (a > w_src)
            w_src = a;
        a = (int)strlen(v[i].snap);
        if (a > w_snap)
            w_snap = a;
    }
    if (w_name > 32)
        w_name = 32;
    if (w_vol > 36)
        w_vol = 36;
    if (w_mnt > 24)
        w_mnt = 24;
    if (w_src > 34)
        w_src = 34;
    if (w_snap > 40)
        w_snap = 40;
    printf("%-*s  %-*s  %-*s  %-*s  %s\n", w_name, "NAME", w_vol, "VG/LV", w_mnt, "MOUNT", w_src, "SOURCE", "SNAPSHOT");
    for (i = 0; i < n; i++) {
        char vol[MAX_FIELD];
        const char *mnt = v[i].mount[0] ? v[i].mount : "-";
        snprintf(vol, sizeof vol, "%s/%s", v[i].vg, v[i].lv);
        printf("%-*s  %-*s  %-*s  %-*s  %s\n", w_name, v[i].name, w_vol, vol, w_mnt, mnt, w_src, v[i].source, v[i].snap);
    }
}

static int meta_matches(const meta_t *m, const char *term) {
    char vol[MAX_FIELD];
    snprintf(vol, sizeof vol, "%s/%s", m->vg, m->lv);
    return ci_strstr(m->name, term) != NULL ||
           ci_strstr(m->vg, term) != NULL ||
           ci_strstr(m->lv, term) != NULL ||
           ci_strstr(vol, term) != NULL ||
           ci_strstr(m->mount, term) != NULL ||
           ci_strstr(m->source, term) != NULL ||
           ci_strstr(m->snap, term) != NULL;
}

static int cmd_list(void) {
    meta_t *v = NULL;
    int n = 0;
    if (collect_snapshots(&v, &n) != 0)
        return 1;
    if (n == 0) {
        printf("No snapshots found.\n");
        free(v);
        return 0;
    }
    print_table(v, n);
    printf("\nTotal: %d snapshot%s\n", n, n == 1 ? "" : "s");
    free(v);
    return 0;
}

static int cmd_search(const char *term) {
    meta_t *v = NULL;
    int n = 0;
    int w = 0;
    int i;
    if (!term || !*term) {
        errf("search requires a term");
        return 2;
    }
    if (collect_snapshots(&v, &n) != 0)
        return 1;
    for (i = 0; i < n; i++) {
        if (meta_matches(&v[i], term))
            v[w++] = v[i];
    }
    if (w == 0) {
        printf("No snapshots match '%s'.\n", term);
        free(v);
        return 1;
    }
    print_table(v, w);
    printf("\nFound %d match%s for '%s'\n", w, w == 1 ? "" : "es", term);
    free(v);
    return 0;
}

static void meta_age_key(const meta_t *m, char *out, size_t outsz) {
    char p[MAX_FIELD];
    struct stat st;
    struct tm tm;
    time_t t;
    if (m->created[0] && strcmp(m->created, "unknown") != 0) {
        snprintf(out, outsz, "%s", m->created);
        return;
    }
    if (meta_path(p, sizeof p, m->name) < (int)sizeof p && stat(p, &st) == 0) {
        t = st.st_mtime;
        if (gmtime_r(&t, &tm) && strftime(out, outsz, "%Y-%m-%dT%H:%M:%SZ", &tm) > 0)
            return;
    }
    snprintf(out, outsz, "9999-12-31T23:59:59Z");
}

static int find_oldest_in_pool(const char *vgpool, char *nameout, size_t namesz) {
    meta_t *v = NULL;
    int n = 0;
    int i;
    int found = 0;
    char best[MAX_SNAP_NAME + 2] = "";
    char bestkey[64] = "";
    if (collect_snapshots(&v, &n) != 0) {
        free(v);
        return -1;
    }
    for (i = 0; i < n; i++) {
        char pool[MAX_LVM_NAME + 2];
        char vglv[MAX_FIELD];
        char cand[MAX_FIELD];
        char key[64];
        if (!v[i].vg[0] || !v[i].lv[0])
            continue;
        snprintf(vglv, sizeof vglv, "%s/%s", v[i].vg, v[i].lv);
        if (pool_lv_of(vglv, pool, sizeof pool) != 0 || !pool[0])
            continue;
        snprintf(cand, sizeof cand, "%s/%s", v[i].vg, pool);
        if (strcmp(cand, vgpool) != 0)
            continue;
        meta_age_key(&v[i], key, sizeof key);
        if (!found || strcmp(key, bestkey) < 0) {
            snprintf(bestkey, sizeof bestkey, "%s", key);
            snprintf(best, sizeof best, "%s", v[i].name);
            found = 1;
        }
    }
    free(v);
    if (!found)
        return -1;
    snprintf(nameout, namesz, "%s", best);
    return 0;
}

static int auto_delete_snapshot(const char *name) {
    meta_t m;
    if (meta_load(name, &m) != 0)
        return -1;
    if (m.snap[0]) {
        char svg[MAX_LVM_NAME + 2];
        char slv[MAX_LVM_NAME + 2];
        char snapvglv[MAX_FIELD];
        int ex;
        if (parse_snap_device(m.snap, svg, sizeof svg, slv, sizeof slv) == 0) {
            snprintf(snapvglv, sizeof snapvglv, "%s/%s", svg, slv);
            ex = lv_exists(snapvglv);
            if (ex < 0)
                return -1;
            if (ex > 0) {
                char *av[] = { "lvremove", "-y", m.snap, NULL };
                if (run_cmd(av) != 0)
                    return -1;
            }
        }
    }
    remove_snapshot_dir(name);
    return 0;
}

static int drain_thin_pool(const char *vg, const char *pool) {
    char vglv[MAX_FIELD];
    double used = 0.0;
    double free_pct;
    int warned = 0;
    int removed_any = 0;
    int guard = 4096;
    snprintf(vglv, sizeof vglv, "%s/%s", vg, pool);
    for (;;) {
        if (pool_used_pct(vglv, &used) != 0) {
            errf("unable to read usage of thin pool %s", vglv);
            return -1;
        }
        free_pct = 100.0 - used;
        if (free_pct > POOL_MIN_FREE_PCT) {
            if (removed_any)
                printf("W: thin pool %s now has %.1f%% free\n", vglv, free_pct);
            return 0;
        }
        if (!warned) {
            printf("W: thin pool %s is below %.0f%% free (%.1f%% free)\n", vglv, POOL_MIN_FREE_PCT, free_pct);
            warned = 1;
        }
        {
            char oldest[MAX_SNAP_NAME + 2];
            if (find_oldest_in_pool(vglv, oldest, sizeof oldest) != 0) {
                errf("thin pool %s is full (%.1f%% free) and no snapshots are left to delete", vglv, free_pct);
                return -1;
            }
            printf("W: auto-deleting oldest snapshot '%s'\n", oldest);
            if (auto_delete_snapshot(oldest) != 0) {
                errf("auto-delete of '%s' failed", oldest);
                return -1;
            }
            removed_any = 1;
        }
        if (--guard <= 0) {
            errf("auto-delete made no progress on thin pool %s", vglv);
            return -1;
        }
    }
}

static int cmd_pool(void) {
    char *buf;
    char *av[] = { "lvs", "--noheadings", "--separator", ":", "-o", "vg_name,lv_name,lv_size,data_percent,lv_attr", NULL };
    char *save = NULL;
    char *ln;
    int rc;
    int shown = 0;
    buf = xmalloc(CAPTURE_BUFSZ);
    rc = run_capture(av, buf, CAPTURE_BUFSZ);
    if (rc != 0) {
        if (rc == EXEC_FAILED)
            errf("LVM tools are not available");
        else
            errf("unable to list thin pools (lvs exited with %d)", rc);
        free(buf);
        return 1;
    }
    printf("%-28s %-12s %-8s %-8s\n", "POOL", "SIZE", "USED", "FREE");
    for (ln = strtok_r(buf, "\n", &save); ln; ln = strtok_r(NULL, "\n", &save)) {
        char *save2 = NULL;
        char *fvg;
        char *fname;
        char *fsize;
        char *fpct;
        char *fattr;
        double used = -1.0;
        double free_pct;
        char pool[MAX_FIELD];
        char useds[24];
        char frees[24];
        while (*ln == ' ' || *ln == '\t')
            ln++;
        fvg = strtok_r(ln, ":", &save2);
        fname = strtok_r(NULL, ":", &save2);
        fsize = strtok_r(NULL, ":", &save2);
        fpct = strtok_r(NULL, ":", &save2);
        fattr = strtok_r(NULL, ":", &save2);
        if (!fvg || !fname || !fattr)
            continue;
        trim(fvg);
        trim(fname);
        if (fsize)
            trim(fsize);
        if (fpct)
            trim(fpct);
        if (*fattr != 't')
            continue;
        snprintf(pool, sizeof pool, "%s/%s", fvg, fname);
        if (fpct && *fpct) {
            char *c;
            char *end = NULL;
            for (c = fpct; *c; c++)
                if (*c == ',')
                    *c = '.';
            used = strtod(fpct, &end);
            if (end == fpct || *end)
                used = -1.0;
        }
        if (used >= 0.0) {
            free_pct = 100.0 - used;
            snprintf(useds, sizeof useds, "%.1f%%", used);
            snprintf(frees, sizeof frees, "%.1f%%", free_pct);
        } else {
            free_pct = -1.0;
            snprintf(useds, sizeof useds, "-");
            snprintf(frees, sizeof frees, "-");
        }
        printf("%-28s %-12s %-8s %-8s\n", pool, fsize ? fsize : "-", useds, frees);
        shown++;
        if (free_pct >= 0.0 && free_pct <= POOL_MIN_FREE_PCT)
            printf("W: thin pool %s is below %.0f%% free (%.1f%% free)\n", pool, POOL_MIN_FREE_PCT, free_pct);
    }
    free(buf);
    if (shown == 0)
        printf("No thin pools found.\n");
    return 0;
}

static int cmd_snapshot(const char *name, const char *vglv_arg) {
    char vg[MAX_LVM_NAME + 2] = "";
    char lv[MAX_LVM_NAME + 2] = "";
    char vglv[MAX_FIELD];
    char snaplv[MAX_SNAP_NAME + MAX_LVM_NAME + 4];
    char snapvglv[MAX_FIELD];
    char sdir[MAX_FIELD];
    char evg[MAX_LVM_NAME * 2 + 4];
    char elv[MAX_LVM_NAME * 2 + 4];
    meta_t m;
    struct stat st;
    char attr = 0;
    int rc;

    if (!valid_snap_name(name)) {
        errf("invalid snapshot name '%s'", name);
        return 2;
    }
    if (snap_dir(sdir, sizeof sdir, name) >= (int)sizeof sdir) {
        errf("state path too long");
        return 1;
    }
    if (stat(sdir, &st) == 0) {
        errf("snapshot '%s' already exists", name);
        return 1;
    }
    if (vglv_arg) {
        if (parse_vglv(vglv_arg, vg, sizeof vg, lv, sizeof lv) != 0)
            return 2;
    } else {
        if (find_root_lv(vg, sizeof vg, lv, sizeof lv) != 0)
            return 1;
        printf("No volume given, using root volume %s/%s\n", vg, lv);
    }
    snprintf(vglv, sizeof vglv, "%s/%s", vg, lv);
    rc = lv_attr(vglv, &attr);
    if (rc == EXEC_FAILED) {
        errf("LVM tools are not available");
        return 1;
    }
    if (rc < 0) {
        errf("unable to read attributes of %s", vglv);
        return 1;
    }
    if (rc != 0) {
        errf("unable to inspect %s (lvs exited with %d)", vglv, rc);
        return 1;
    }
    if (attr != 'V') {
        errf("%s is not a thin volume (attribute '%c')", vglv, attr);
        return 1;
    }
    snprintf(snaplv, sizeof snaplv, "%s-%s", lv, name);
    if (strlen(snaplv) > (size_t)MAX_LVM_NAME) {
        errf("snapshot volume name '%s' is too long", snaplv);
        return 1;
    }
    snprintf(snapvglv, sizeof snapvglv, "%s/%s", vg, snaplv);
    rc = lv_exists(snapvglv);
    if (rc < 0) {
        errf("LVM tools are not available");
        return 1;
    }
    if (rc > 0) {
        errf("logical volume %s already exists", snapvglv);
        return 1;
    }
    {
        char pool[MAX_LVM_NAME + 2];
        int prc = pool_lv_of(vglv, pool, sizeof pool);
        if (prc == EXEC_FAILED) {
            errf("LVM tools are not available");
            return 1;
        }
        if (prc != 0) {
            errf("unable to determine the thin pool of %s", vglv);
            return 1;
        }
        if (!pool[0]) {
            errf("%s has no thin pool", vglv);
            return 1;
        }
        if (drain_thin_pool(vg, pool) != 0)
            return 1;
    }
    {
        char *av[] = { "lvcreate", "-s", "-y", "-n", snaplv, vglv, NULL };
        if (run_cmd(av) != 0) {
            errf("lvcreate failed");
            return 1;
        }
    }
    if (ensure_state_dirs() != 0)
        goto cleanup_lv;
    if (mkdir(sdir, 0755) != 0) {
        errf("cannot create %s: %s", sdir, strerror(errno));
        goto cleanup_lv;
    }
    memset(&m, 0, sizeof m);
    snprintf(m.name, sizeof m.name, "%s", name);
    find_mount_of(vg, lv, m.mount, sizeof m.mount);
    dm_escape(vg, evg, sizeof evg);
    dm_escape(lv, elv, sizeof elv);
    snprintf(m.source, sizeof m.source, "/dev/mapper/%s-%s", evg, elv);
    snprintf(m.vg, sizeof m.vg, "%s", vg);
    snprintf(m.lv, sizeof m.lv, "%s", lv);
    snprintf(m.path, sizeof m.path, "/dev/%s/%s", vg, lv);
    snprintf(m.snap, sizeof m.snap, "/dev/%s/%s", vg, snaplv);
    now_utc(m.created, sizeof m.created);
    if (meta_save(sdir, &m) != 0) {
        errf("failed to write metadata for '%s'", name);
        goto cleanup_lv;
    }
    printf("Snapshot '%s' created\n", name);
    printf("  origin: %s (%s)\n", vglv, m.mount[0] ? m.mount : "not mounted");
    printf("  device: %s\n", m.snap);
    return 0;
cleanup_lv:
    {
        char fullpath[MAX_FIELD + 16];
        char *rm[4];
        snprintf(fullpath, sizeof fullpath, "/dev/%s", snapvglv);
        rm[0] = "lvremove";
        rm[1] = "-y";
        rm[2] = fullpath;
        rm[3] = NULL;
        if (run_cmd(rm) != 0)
            errf("warning: cleanup failed for %s; remove it manually", fullpath);
    }
    rmdir(sdir);
    return 1;
}

static int cmd_rollback(const char *name) {
    meta_t m;
    char svg[MAX_LVM_NAME + 2];
    char slv[MAX_LVM_NAME + 2];
    char snapvglv[MAX_FIELD];
    int ex;

    if (!valid_snap_name(name)) {
        errf("invalid snapshot name '%s'", name);
        return 2;
    }
    if (meta_load(name, &m) != 0) {
        errf("snapshot '%s' not found", name);
        return 1;
    }
    if (parse_snap_device(m.snap, svg, sizeof svg, slv, sizeof slv) != 0) {
        errf("invalid snapshot device '%s' in metadata of '%s'", m.snap, name);
        return 1;
    }
    snprintf(snapvglv, sizeof snapvglv, "%s/%s", svg, slv);
    ex = lv_exists(snapvglv);
    if (ex < 0) {
        errf("LVM tools are not available");
        return 1;
    }
    if (ex == 0) {
        errf("snapshot volume %s does not exist (already merged or deleted?)", m.snap);
        return 1;
    }
    {
        char *av[] = { "lvconvert", "-y", "--mergethin", m.snap, NULL };
        if (run_cmd(av) != 0) {
            errf("rollback of '%s' failed", name);
            if (!strcmp(m.mount, "/")) {
                errf("hint: the origin is the root volume; roll back from a rescue environment");
            } else if (m.mount[0]) {
                if (m.vg[0] && m.lv[0])
                    errf("hint: unmount %s and run 'lvchange -an %s/%s', then retry", m.mount, m.vg, m.lv);
                else
                    errf("hint: unmount and deactivate the origin volume, then retry");
            }
            return 1;
        }
    }
    remove_snapshot_dir(name);
    printf("W: Rollback Merged. Reboot Required.\n");
    return 0;
}

static int cmd_delete(const char *name) {
    meta_t m;
    char svg[MAX_LVM_NAME + 2];
    char slv[MAX_LVM_NAME + 2];
    char snapvglv[MAX_FIELD];
    int ex;

    if (!valid_snap_name(name)) {
        errf("invalid snapshot name '%s'", name);
        return 2;
    }
    if (meta_load(name, &m) != 0) {
        errf("snapshot '%s' not found", name);
        return 1;
    }
    if (m.snap[0]) {
        if (parse_snap_device(m.snap, svg, sizeof svg, slv, sizeof slv) == 0) {
            snprintf(snapvglv, sizeof snapvglv, "%s/%s", svg, slv);
            ex = lv_exists(snapvglv);
            if (ex < 0) {
                errf("LVM tools are not available");
                return 1;
            }
            if (ex > 0) {
                char *av[] = { "lvremove", "-y", m.snap, NULL };
                if (run_cmd(av) != 0) {
                    errf("lvremove failed; metadata kept");
                    return 1;
                }
            } else {
                printf("Warning: snapshot volume %s does not exist; removing metadata only\n", m.snap);
            }
        } else {
            printf("Warning: unusable snapshot device '%s' in metadata; removing metadata only\n", m.snap);
        }
    } else {
        printf("Warning: no snapshot device in metadata; removing metadata only\n");
    }
    remove_snapshot_dir(name);
    printf("Snapshot '%s' deleted\n", name);
    return 0;
}

static void print_version(void) {
    const char *arch = "unknown";
    char buf[128];
    struct utsname u;
    if (uname(&u) == 0) {
        if (!strcmp(u.machine, "x86_64"))
            arch = "amd64";
        else if (!strcmp(u.machine, "aarch64"))
            arch = "arm64";
        else if (!strcmp(u.machine, "i386") || !strcmp(u.machine, "i486") ||
                 !strcmp(u.machine, "i586") || !strcmp(u.machine, "i686"))
            arch = "x86";
        else if (!strcmp(u.machine, "armv7l") || !strcmp(u.machine, "armv6l"))
            arch = "arm";
        else if (!strcmp(u.machine, "riscv64"))
            arch = "riscv64";
        else if (!strcmp(u.machine, "ppc64le"))
            arch = "ppc64le";
        else if (!strcmp(u.machine, "s390x"))
            arch = "s390x";
        else
            arch = u.machine;
    }
    snprintf(buf, sizeof buf, "%s", arch);
    printf("gslsm %s (%s)\n", GSLSM_VERSION, buf);
}

static void print_help(void) {
    printf(
"gslsm %s - LVM thin snapshot manager\n"
"\n"
"Usage:\n"
"  gslsm snapshot <name> [vg/lv]\n"
"  gslsm rollback <name>\n"
"  gslsm delete <name>\n"
"  gslsm list\n"
"  gslsm search <term>\n"
"  gslsm pool\n"
"  gslsm -v | --version\n"
"  gslsm -h | --help\n"
"\n"
"Commands:\n"
"  snapshot <name> [vg/lv]  Create a thin snapshot named <name>. Without\n"
"                           vg/lv, the logical volume mounted at / is used.\n"
"  rollback <name>          Merge the snapshot back into its origin volume.\n"
"                           The origin must be inactive: unmount it and run\n"
"                           'lvchange -an' on it first (for the root volume,\n"
"                           roll back from a rescue environment).\n"
"  delete <name>            Remove the snapshot volume and its metadata.\n"
"  list                     List all snapshots.\n"
"  search <term>            Search snapshots by name, volume, mount point\n"
"                           or device.\n"
"  pool                     Show thin pool usage and free space.\n"
"  -v, --version            Print version and architecture.\n"
"  -h, --help               Print this help.\n"
"\n"
"Examples:\n"
"  gslsm snapshot pre-update\n"
"  gslsm snapshot dbcopy vg0/data\n"
"  gslsm rollback pre-update\n"
"  gslsm delete dbcopy\n"
"  gslsm list\n"
"  gslsm search pre\n"
"\n"
"Snapshot metadata is stored in %s/snapshots/<name>/%s.\n"
"Snapshot creation requires more than 10%% free space in the thin pool;\n"
"below that, oldest snapshots are auto-deleted to reclaim space.\n"
"Requires LVM (lvs, lvcreate, lvconvert, lvremove) and thin volumes.\n",
        GSLSM_VERSION, DEFAULT_STATE_DIR, META_NAME);
}

int main(int argc, char **argv) {
    const char *cmd;
    if (argc < 2) {
        errf("missing command");
        fprintf(stderr, "Try 'gslsm help' for usage.\n");
        return 2;
    }
    cmd = argv[1];
    if (!strcmp(cmd, "-v") || !strcmp(cmd, "--version")) {
        if (argc != 2) {
            errf("version takes no arguments");
            return 2;
        }
        print_version();
        return 0;
    }
    if (!strcmp(cmd, "-h") || !strcmp(cmd, "--help") || !strcmp(cmd, "help")) {
        if (argc != 2) {
            errf("help takes no arguments");
            return 2;
        }
        print_help();
        return 0;
    }
    if (!strcmp(cmd, "snapshot")) {
        if (argc < 3) {
            errf("snapshot requires a name");
            return 2;
        }
        if (argc > 4) {
            errf("too many arguments for snapshot");
            return 2;
        }
        return cmd_snapshot(argv[2], argc == 4 ? argv[3] : NULL);
    }
    if (!strcmp(cmd, "rollback")) {
        if (argc != 3) {
            errf("rollback requires exactly one name");
            return 2;
        }
        return cmd_rollback(argv[2]);
    }
    if (!strcmp(cmd, "delete")) {
        if (argc != 3) {
            errf("delete requires exactly one name");
            return 2;
        }
        return cmd_delete(argv[2]);
    }
    if (!strcmp(cmd, "list")) {
        if (argc != 2) {
            errf("list takes no arguments");
            return 2;
        }
        return cmd_list();
    }
    if (!strcmp(cmd, "search")) {
        if (argc != 3) {
            errf("search requires exactly one term");
            return 2;
        }
        return cmd_search(argv[2]);
    }
    if (!strcmp(cmd, "pool")) {
        if (argc != 2) {
            errf("pool takes no arguments");
            return 2;
        }
        return cmd_pool();
    }
    errf("unknown command '%s'", cmd);
    fprintf(stderr, "Try 'gslsm help' for usage.\n");
    return 2;
}
