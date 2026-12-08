/*
 * trampoline_scan.c —— 扫描进程内某个模块的所有可执行段，
 *                      找出「跳出模块」的跳转指令，并报告目标归属。
 *
 * 用途：发现进程里的 inline hook（包括自己的调试桩和第三方注入的 trampoline）。
 * 不做任何修改，只读。
 *
 * 用法:
 *   trampoline_scan <pid> <模块名子串>
 *   例: trampoline_scan 1234 libtarget.so
 *
 * 输出:
 *   [X16] rva=0x... target=0x... ANON|FILE:xxx|UNMAPPED
 *   [X17] ...
 *   [B  ] ...
 *
 * 说明：
 *   · 同时匹配 ldr x16 / ldr x17 两种模板 —— 只扫一种会漏掉一半实现习惯
 *   · ANON 通常意味着注入载荷自己的 trampoline
 *   · 建议先在「未注入」状态跑一次做基线，再对比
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

typedef struct { uint64_t lo, hi; char perms[8]; char name[256]; } seg_t;
static seg_t g_seg[4096];
static int g_seg_n;
static int g_fd;

static void load_maps(pid_t pid)
{
    char path[64], line[1024];
    FILE *f;
    snprintf(path, sizeof path, "/proc/%d/maps", pid);
    f = fopen(path, "r");
    if (!f) return;
    g_seg_n = 0;
    while (fgets(line, sizeof line, f) && g_seg_n < 4096) {
        unsigned long long s = 0, e = 0;
        char perms[8] = {0}, name[512] = {0};
        if (sscanf(line, "%llx-%llx %7s %*s %*s %*s %511[^\n]", &s, &e, perms, name) < 3) continue;
        g_seg[g_seg_n].lo = s;
        g_seg[g_seg_n].hi = e;
        snprintf(g_seg[g_seg_n].perms, sizeof g_seg[g_seg_n].perms, "%s", perms);
        snprintf(g_seg[g_seg_n].name, sizeof g_seg[g_seg_n].name, "%s", name);
        g_seg_n++;
    }
    fclose(f);
}

static const char *classify(uint64_t addr, char *out, size_t cap)
{
    int i;
    for (i = 0; i < g_seg_n; i++) {
        if (addr >= g_seg[i].lo && addr < g_seg[i].hi) {
            if (g_seg[i].name[0]) {
                snprintf(out, cap, "FILE:%s", g_seg[i].name);
                return out;
            }
            snprintf(out, cap, "ANON");
            return out;
        }
    }
    snprintf(out, cap, "UNMAPPED");
    return out;
}

int main(int argc, char **argv)
{
    pid_t pid;
    const char *mod;
    uint8_t *buf;
    int i, attached = 0, st;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) { fprintf(stderr, "用法: %s <pid> <模块名子串>\n", argv[0]); return 1; }
    pid = (pid_t)atoi(argv[1]);
    mod = argv[2];

    /* 优先 SEIZE：不停止目标进程（避免在线服务心跳中断） */
    if (ptrace(PTRACE_SEIZE, pid, 0, 0) == 0) {
        attached = 1;
    } else if (ptrace(PTRACE_ATTACH, pid, 0, 0) == 0) {
        waitpid(pid, &st, 0);
        attached = 2;
    } else {
        fprintf(stderr, "无法附着: %s\n", strerror(errno));
        return 2;
    }

    {
        char p[64];
        snprintf(p, sizeof p, "/proc/%d/mem", pid);
        g_fd = open(p, O_RDONLY);
        if (g_fd < 0) {
            fprintf(stderr, "打开 mem 失败: %s\n", strerror(errno));
            ptrace(PTRACE_DETACH, pid, 0, 0);
            return 3;
        }
    }
    load_maps(pid);
    printf("[i] 映射 %d 段，模块过滤=\"%s\"\n", g_seg_n, mod);

    buf = malloc(1 << 20);
    for (i = 0; i < g_seg_n; i++) {
        uint64_t base, off;
        uint64_t mod_base = 0;

        if (!strstr(g_seg[i].name, mod)) continue;
        if (!strchr(g_seg[i].perms, 'x')) continue;

        /* 该段所属模块的加载基址（取同名前缀的最小地址段） */
        {
            int j;
            for (j = 0; j < g_seg_n; j++)
                if (strstr(g_seg[j].name, mod)) { mod_base = g_seg[j].lo; break; }
        }

        base = g_seg[i].lo;
        for (off = 0; off + 16 <= g_seg[i].hi - base; off += 4) {
            uint32_t ins[4] = {0};
            ssize_t got = pread(g_fd, ins, 16, (off_t)(base + off));
            uint32_t t;
            uint64_t target = 0;
            const char *kind = NULL;

            if (got < 16) break;
            t = ins[0];

            if (t == 0x58000050u && ins[1] == 0xD61F0200u) {          /* ldr x16; br x16 */
                memcpy(&target, &ins[2], 4);
                memcpy((char *)&target + 4, &ins[3], 4);
                kind = "X16";
            } else if (t == 0x58000051u && ins[1] == 0xD61F0220u) {   /* ldr x17; br x17 */
                memcpy(&target, &ins[2], 4);
                memcpy((char *)&target + 4, &ins[3], 4);
                kind = "X17";
            } else if ((t & 0xFC000000u) == 0x14000000u) {            /* b  */
                int32_t imm = (int32_t)(t & 0x03FFFFFFu);
                if (imm & 0x02000000) imm |= (int32_t)0xFC000000u;
                target = base + off + (uint64_t)((int64_t)imm << 2);
                kind = "B  ";
            } else if ((t & 0xFC000000u) == 0x94000000u) {            /* bl */
                int32_t imm = (int32_t)(t & 0x03FFFFFFu);
                if (imm & 0x02000000) imm |= (int32_t)0xFC000000u;
                target = base + off + (uint64_t)((int64_t)imm << 2);
                kind = "BL ";
            }

            if (kind) {
                char cls[300];
                classify(target, cls, sizeof cls);
                printf("[%s] rva=0x%llx target=0x%llx %s\n", kind,
                       (unsigned long long)(base + off - mod_base),
                       (unsigned long long)target, cls);
            }
        }
    }

    free(buf);
    close(g_fd);
    ptrace(PTRACE_DETACH, pid, 0, 0);
    (void)attached;
    return 0;
}
