/*
 * clsprobe.c —— 按类名在目标进程的匿名读写段里定位实例，并打印字段。
 *
 * 用法:
 *   clsprobe <pid> <类名> [字段起始偏移(hex)] [字段数]
 *   例: clsprobe 1234 SomeClassName 40 12
 *
 * 原理（三步）：
 *   A. 在 rw 匿名段里搜 UTF-16 类名 → 得到名字字符区地址
 *   B. 反查 klass：某地址 X 满足 *(X+0x10) == 名字对象地址
 *   C. 扫堆：某地址 O 满足 *O == klass → O 即实例
 *
 * 注意：
 *   · 类名可能搜不到（加密元数据 / 尚未解析 / 尚未创建）
 *     这种情况请改用数据特征扫描（见 mempat.c）
 *   · PTRACE_SEIZE，不停止目标进程
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/ptrace.h>
#include <sys/wait.h>

#define MASK 0x00FFFFFFFFFFFFFFULL
#define CHUNK (1 << 20)

typedef struct { uint64_t lo, hi; } rng_t;
static rng_t g_rng[8192];
static int g_rng_n;
static int g_fd;
static pid_t g_pid;

static void load_segs(void)
{
    char path[64], line[1024];
    FILE *f;
    snprintf(path, sizeof path, "/proc/%d/maps", g_pid);
    f = fopen(path, "r");
    if (!f) return;
    g_rng_n = 0;
    while (fgets(line, sizeof line, f) && g_rng_n < 8192) {
        unsigned long long s = 0, e = 0;
        char perms[8] = {0}, name[512] = {0};
        if (sscanf(line, "%llx-%llx %7s %*s %*s %*s %511[^\n]", &s, &e, perms, name) < 3) continue;
        if (strncmp(perms, "rw", 2) != 0) continue;
        if (strchr(perms, 'x')) continue;
        if (name[0] && strncmp(name, "[anon", 5) != 0) continue;
        if ((e - s) > (256ULL << 20)) continue;
        g_rng[g_rng_n].lo = s;
        g_rng[g_rng_n].hi = e;
        g_rng_n++;
    }
    fclose(f);
}

static int rd(uint64_t a, void *o, size_t n)
{
    return (pread(g_fd, o, n, (off_t)a) == (ssize_t)n) ? 0 : -1;
}

static uint64_t find_name_utf16(const char *nm)
{
    size_t len = strlen(nm), i;
    unsigned char *pat = malloc(len * 2);
    unsigned char *buf = malloc(CHUNK);
    uint64_t found = 0;

    for (i = 0; i < len; i++) { pat[i * 2] = (unsigned char)nm[i]; pat[i * 2 + 1] = 0; }
    for (i = 0; i < (size_t)g_rng_n && !found; i++) {
        uint64_t a;
        for (a = g_rng[i].lo; a < g_rng[i].hi; a += CHUNK) {
            size_t want = (size_t)((g_rng[i].hi - a) < CHUNK ? (g_rng[i].hi - a) : CHUNK);
            ssize_t got = pread(g_fd, buf, want, (off_t)a);
            unsigned char *hit;
            if (got <= 0) break;
            hit = memmem(buf, (size_t)got, pat, len * 2);
            if (hit) { found = a + (uint64_t)(hit - buf); break; }
        }
    }
    free(buf);
    free(pat);
    return found;
}

static uint64_t find_klass(uint64_t str_char)
{
    uint64_t str_obj = str_char - 0x14;      /* Il2CppString: chars at +0x14 */
    uint64_t buf[CHUNK / 8];
    size_t i;

    for (i = 0; i < (size_t)g_rng_n; i++) {
        uint64_t a;
        for (a = g_rng[i].lo; a + 8 <= g_rng[i].hi; a += CHUNK) {
            size_t want = (size_t)((g_rng[i].hi - a) < CHUNK ? (g_rng[i].hi - a) : CHUNK);
            ssize_t got = pread(g_fd, buf, want, (off_t)a);
            size_t n, k;
            if (got <= 0) break;
            n = (size_t)got / 8;
            for (k = 0; k < n; k++) {
                if ((buf[k] & MASK) == str_obj) {
                    uint64_t cand = a + k * 8 - 0x10;
                    uint64_t chk = 0;
                    if (rd(cand + 0x10, &chk, 8) == 0 && (chk & MASK) == str_obj) return cand;
                }
            }
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    uint64_t name_addr, klass, objs[64];
    uint32_t foff = 0x40;
    int fcnt = 12, n = 0, i, st;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) { fprintf(stderr, "用法: %s <pid> <类名> [字段偏移hex] [字段数]\n", argv[0]); return 1; }
    g_pid = (pid_t)atoi(argv[1]);
    if (argc > 3) foff = (uint32_t)strtoul(argv[3], NULL, 16);
    if (argc > 4) fcnt = atoi(argv[4]);

    if (ptrace(PTRACE_SEIZE, g_pid, 0, 0) < 0) {
        fprintf(stderr, "SEIZE 失败: %s（回退 ATTACH）\n", strerror(errno));
        if (ptrace(PTRACE_ATTACH, g_pid, 0, 0) < 0) return 2;
        waitpid(g_pid, &st, 0);
    }
    {
        char p[64];
        snprintf(p, sizeof p, "/proc/%d/mem", g_pid);
        g_fd = open(p, O_RDONLY);
        if (g_fd < 0) { fprintf(stderr, "mem: %s\n", strerror(errno)); ptrace(PTRACE_DETACH, g_pid, 0, 0); return 3; }
    }
    load_segs();
    printf("[i] 匿名 rw 段 %d 个\n", g_rng_n);

    name_addr = find_name_utf16(argv[2]);
    printf("[A] 类名字符区 0x%llx\n", (unsigned long long)name_addr);
    if (!name_addr) { printf("[!] 类名未找到（可能未创建/未解析）\n"); close(g_fd); ptrace(PTRACE_DETACH, g_pid, 0, 0); return 4; }

    klass = find_klass(name_addr);
    printf("[B] klass 0x%llx\n", (unsigned long long)klass);
    if (!klass) { close(g_fd); ptrace(PTRACE_DETACH, g_pid, 0, 0); return 5; }

    {
        uint64_t buf[CHUNK / 8];
        size_t s;
        for (s = 0; s < (size_t)g_rng_n && n < 64; s++) {
            uint64_t a;
            for (a = g_rng[s].lo; a + 8 <= g_rng[s].hi && n < 64; a += CHUNK) {
                size_t want = (size_t)((g_rng[s].hi - a) < CHUNK ? (g_rng[s].hi - a) : CHUNK);
                ssize_t got = pread(g_fd, buf, want, (off_t)a);
                size_t cnt, k;
                if (got <= 0) break;
                cnt = (size_t)got / 8;
                for (k = 0; k < cnt && n < 64; k++)
                    if ((buf[k] & MASK) == klass) objs[n++] = a + k * 8;
            }
        }
    }
    printf("[C] 实例 %d 个\n", n);
    for (i = 0; i < n; i++) {
        int j;
        printf("  #%d obj=0x%llx\n", i, (unsigned long long)objs[i]);
        for (j = 0; j < fcnt; j++) {
            uint64_t v = 0;
            uint32_t off = foff + (uint32_t)j * 8;
            if (rd(objs[i] + off, &v, 8) != 0) continue;
            printf("      +%03x = 0x%llx (%llu)\n", off,
                   (unsigned long long)v, (unsigned long long)v);
        }
    }

    close(g_fd);
    ptrace(PTRACE_DETACH, g_pid, 0, 0);
    return 0;
}
