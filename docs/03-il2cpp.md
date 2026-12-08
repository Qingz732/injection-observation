# 03 · 从 IL2CPP 元数据里安全地取函数入口

## 3.1 背景

Unity 的 IL2CPP 后端把 C# 编译成 C++ 再编译成机器码。
运行时提供了 `il2cpp_*` 系列导出函数用于反射。

要在**不修改进程**的前提下定位某个托管方法的机器码地址，
需要理解三件事：怎么找类、怎么迭代方法、怎么取地址并验证。

## 3.2 找类

```c
// 通过 domain → assemblies → image → class_from_name
void *dom   = il2cpp_domain_get();
void **asms = il2cpp_domain_get_assemblies(dom, &count);
for (i = 0; i < count; i++) {
    void *img = il2cpp_assembly_get_image(asms[i]);
    void *k   = il2cpp_class_from_name(img, "Namespace", "ClassName");
    if (k) break;
}
```

注意：`namespace` 不确定时，先用空串试一次，再试推测的命名空间。

## 3.3 迭代方法：这是迭代器，不是数组

**这是本仓库作者踩过的坑**：

```c
// ❌ 错误写法：把第二个参数当成"返回数量"
size_t n = 0;
MethodInfo **arr = class_get_methods(klass, &n);   // 读到垃圾值

// ✅ 正确写法：它是迭代器，返回单个 MethodInfo*，由它自己推进
void *iter = NULL, *mi;
while ((mi = class_get_methods(klass, &iter)) != NULL) { ... }
```

错误写法在本机会读出 `n = 12970367435332086088` 这种明显不合理的数——
**当返回值大到不可能是数量时，先怀疑调用约定，而不是数据。**

## 3.4 取函数入口：`dump.cs` 的 RVA 是错的

用 Il2CppDumper 生成的 `dump.cs` 里，每个方法上方有：

```
// RVA: 0x6f78cf4 VA: 0x78e6c78cf4
```

**这个 RVA 不能用来定位函数入口。** 实测按 `module_base + RVA` 跳过去会落在函数中间，
表现为：挂上去立刻崩、或行为完全不对。

正确做法是取 `MethodInfo` 的首字段：

```c
#define MASK 0x00FFFFFFFFFFFFFFULL   /* 指针高位带 tag，需要掩掉 */

uint64_t mp = 0;
pread(mem_fd, &mp, 8, (off_t)((uintptr_t)mi & MASK));
mp &= MASK;                     /* methodPointer */
```

## 3.5 序言校验：不校验就别挂

不同编译器版本、不同重载会生成不同的函数体，但入口形态有限。
挂之前校验首条指令，可以把"取错地址"挡在崩溃之前：

```c
uint32_t ins0 = 0;
pread(mem_fd, &ins0, 4, (off_t)mp);

int ok =
    ((ins0 & 0xFFC00000u) == 0xA9800000u) ||   /* stp x29,x30,[sp,#-imm]! */
    ((ins0 & 0xFF800000u) == 0xD1000000u) ||   /* sub sp,sp,#imm          */
    ((ins0 & 0x7F800000u) == 0x6B000000u) ||   /* cmp ...                 */
    ((ins0 & 0xFFE0FFE0u) == 0x2A0003E0u);     /* orr wX,wzr,wY  (mov)    */
```

**掩码写错会误判**：作者第一版用 `0xFFC003FF` 去比 `0xA9800000`，
于是 `0xa9bd7bfd`（合法的 `stp x29,x30,[sp,#-0x30]!`）被判为"不是函数入口"，
所有目标都被跳过。修掩码为 `0xFFC00000` 后立刻正常。

> 判据要"卡在机制上"，不要卡在实现细节上——这和 02 章的寄存器模板是同一个教训。

## 3.6 读取托管字符串

```c
// Il2CppString 布局（本机实测）
//   +0x00  klass*
//   +0x10  int32 length
//   +0x14  UTF-16 chars
```

读之前必须做两件事，否则会崩在 `strstr` 里（我们崩过一次，栈顶是 `__strchr_aarch64`）：

1. 指针是否落在某个可读映射内（解析 `/proc/self/maps` 做白名单）
2. length 是否在合理范围（0 < len < 512）

## 3.7 类名是"最不可靠的锚点"

**实测**：在目标模块的 22 个 `r--` 文件段里搜一个确定已加载的类名，两种编码都搜不到。

原因：元数据可能加密、按需解密；运行时的类名对象是**堆上创建的字符串**。
此外，未被访问过的类，其名字指针可能尚未填充。

**结论：优先用数据特征定位对象，而不是用名字。**

```c
// 例：一个对象的两个相邻字段是 (u32 heroId, u32 skinId)
// 在内存里就是一个 8 字节值：低 32 = heroId，高 32 = skinId
uint64_t v; memcpy(&v, p, 8);
if ((uint32_t)v == want_hero && (uint32_t)(v >> 32) < 100000) { /* 候选 */ }
```

数据特征不依赖符号、不依赖解密时机、扫起来也快得多。
