/*
 * mempat.c —— 在目标的匿名可读写段里搜「一个 8 字节整数模式」，并读候选对象附近字段。
 *
 * 设计目的：当目标对象的类名不可靠（加密 / 按需解析 / 尚未创建）时，
 *           改用「相邻整数字段」作为搜索键。
 *
 * 用法:
 *   mempat <pid> <lo32> [hi_max] [--dump offset:count]
 *
 *   例：对象布局为
 *        +0x98 u32 id     (等于 lo32)
 *        +0x9c u32 sub    (0 或 < hi_max)
 *      则一次 8 字节读取即可同时校验两个字段。
 *
 *   --dump 98:8   表示命中后，从候选地址 -0x98 起打印 8 个 u32（自行指定回推偏移与数量）
 *
 * 特点：
 *   · PTRACE_SEIZE —— 不停止目标进程，不会让在线服务掉线
 *   · 只扫匿名 rw 段，跳过代码段与超大段，通常 < 5 秒
 *   · 只读，不做任何修改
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

#define CHUNK (1 << 20)

typedef struct { uint64_t lo, hi; } rng_t;
static rng_t g_rng[4096];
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
    while (fgets(line, sizeof line, f) && g_rng_n < 4096) {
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

static int in_seg(uint64_t addr, size_t n)
{
    int i;
    for (i = 0; i < g_rng_n; i++)
        if (addr >= g_rng[i].lo && addr + n <= g_rng[i].hi) return 1;
    return 0;
}

int main(int argc, char **argv)
{
    uint32_t want_lo = 0, hi_max = 0;
    int dump_back = -1, dump_cnt = 0;
    int a, found = 0;
    uint8_t *buf;
    int st;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) {
        fprintf(stderr,
          "用法: %s <pid> <lo32> [hi_max] [--dump 回推偏移(hex):字段数]\n"
          "  例: %s 1234 159 100000 --dump 98:8\n", argv[0], argv[0]);
        return 1;
    }
    g_pid = (pid_t)atoi(argv[1]);
    want_lo = (uint32_t)strtoul(argv[2], NULL, 0);
    for (a = 3; a < argc; a++) {
        if (!strcmp(argv[a], "--dump") && a + 1 < argc) {
            char *p = argv[++a];
            char *c = strchr(p, ':');
            if (c) { *c = 0; dump_back = (int)strtol(p, NULL, 16); dump_cnt = atoi(c + 1); }
        } else {
            hi_max = (uint32_t)strtoul(argv[a], NULL, 0);
        }
    }

    if (ptrace(PTRACE_SEIZE, g_pid, 0, 0) < 0) {
        fprintf(stderr, "SEIZE 失败: %s（回退 ATTACH，注意这可能让在线服务掉线）\n", strerror(errno));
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

    buf = malloc(CHUNK);
    for (a = 0; a < g_rng_n; a++) {
        uint64_t off = g_rng[a].lo;
        while (off < g_rng[a].hi) {
            size_t want = (size_t)((g_rng[a].hi - off) < CHUNK ? (g_rng[a].hi - off) : CHUNK);
            ssize_t n = pread(g_fd, buf, want, (off_t)off);
            size_t i;
            if (n <= 0) { off += 4096; continue; }
            for (i = 0; i + 8 <= (size_t)n; i += 4) {
                uint64_t v;
                uint32_t lo, hi;
                memcpy(&v, buf + i, 8);
                lo = (uint32_t)v;
                hi = (uint32_t)(v >> 32);
                if (lo != want_lo) continue;
                if (hi_max && hi > hi_max) continue;

                printf("[HIT] value@0x%llx  lo=%u hi=%u\n",
                       (unsigned long long)(off + i), lo, hi);

                if (dump_back >= 0 && dump_cnt > 0) {
                    uint64_t cand = off + i - (uint64_t)dump_back;
                    int k;
                    printf("       base=0x%llx:", (unsigned long long)cand);
                    for (k = 0; k < dump_cnt; k++) {
                        int32_t w = 0;
                        uint64_t at = cand + (uint64_t)k * 4;
                        if (!in_seg(at, 4)) break;
                        if (pread(g_fd, &w, 4, (off_t)at) != 4) break;
                        printf(" %+d", w);
                    }
                    printf("\n");
                }
                found++;
                if (found >= 200) goto done;
            }
            off += (n > 7) ? (uint64_t)(n - 7) : (uint64_t)n;
        }
    }
done:
    printf("[i] 命中 %d 个\n", found);
    free(buf);
    close(g_fd);
    ptrace(PTRACE_DETACH, g_pid, 0, 0);
    return 0;
}
