# UAR Composite — CVE-2026-143466 + CVE-2026-143204

## 中文

### 项目说明

本目录把 CVE-2026-143466 和 CVE-2026-143204 组织成一条两阶段流程：阶段一通过 `IPV6_ADDRFORM` 的 `pinet6` 悬空指针把权限状态推到 `fsuid=0`；阶段二在拿到堆指针与 KASLR 偏移后，把伪造凭据对象铺进 `msg_msg` 正文并依赖残留引用完成替换。

两个阶段的堆布局、线程状态和文件描述符互不复用，阶段之间只共享 KASLR 偏移与阶段完成标志。

### 文件

- `uar_composite_lpe.c`：手写的单文件实现，唯一入口。
- `combo_target.h`：对象布局、字段偏移、符号基址与 SELinux 参数；目标相关值均为占位符。

### 构建

面向 AArch64 Android NDK：

```sh
$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang \
  -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -no-pie \
  -I. uar_composite_lpe.c -o uarcombo -pthread
```

本机 AArch64 clang 18 下已完成完整链接，零警告。

### 阶段衔接

阶段一结束标志是 `fsuid=0` 可读 root 独有路径。阶段二在此之前完成泄露：先尝试 boot_id 路径，失败则回退到 pipe_buffer ops 扫描。两阶段都使用纯数据写，不经过任何内核函数指针。

阶段一的收尾不依赖第二阶段，命中后立即写 `/sys/kernel/uevent_helper` 并触发 `lo` uevent，由内核上下文产出 setuid 文件。

### 验证范围

链接与静态检查已完成；helper 分支可端到端执行。占位符未填时主链在泄露阶段明确退出。目标内核上的竞态命中、偏移正确性和阶段衔接需要按实际设备填入参数后自行验证。

## English

### Project description

This directory combines CVE-2026-143466 and CVE-2026-143204 into one two-stage flow. Stage one drives the privilege state to `fsuid=0` through the dangling `pinet6` pointer left by `IPV6_ADDRFORM`. Stage two, once kernel heap pointers and the KASLR offset are known, lays a forged credential object into `msg_msg` bodies and relies on a residual reference to complete the swap.

The two stages do not share heap layout, thread state, or file descriptors; they exchange only the KASLR offset and a stage-completion flag.

### Files

- `uar_composite_lpe.c`: hand-written single-file implementation with the only entry point.
- `combo_target.h`: object layout, field offsets, symbol bases, and SELinux parameters; target-specific values are placeholders.

### Build

Targets the AArch64 Android NDK:

```sh
$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang \
  -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -no-pie \
  -I. uar_composite_lpe.c -o uarcombo -pthread
```

A complete link is confirmed under AArch64 clang 18 on this host with zero warnings.

### Stage handoff

Stage one completes when `fsuid=0` can read a root-only path. Stage two performs its leak beforehand: it tries the boot_id path first and falls back to pipe_buffer ops scanning. Both stages use plain data writes and make no indirect kernel calls.

Stage one's finish does not depend on stage two. On a hit it writes `/sys/kernel/uevent_helper` and triggers a uevent on `lo`, letting the kernel context produce the setuid file.

### Verification scope

Linking and static checks are complete; the helper branch runs end to end. With placeholders unfilled, the main chain exits explicitly at the leak stage. Race hits, offset correctness, and the stage handoff on a target kernel require filling in parameters for that specific device.
