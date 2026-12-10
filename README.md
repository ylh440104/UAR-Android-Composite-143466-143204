# UAR Composite — CVE-2026-143466 + CVE-2026-143204

## 中文

### 项目说明

本目录是两个 UAR 实验性移植草稿的组合尝试：143466 的 `IPV6_ADDRFORM` / `pinet6` 生命周期问题，以及 143204 的 TCP 角色切换 / OOO 队列问题。组合代码试图先运行阶段一，再把控制流交给阶段二。

两个子程序各自包含独立的状态、线程与资源管理。

### 文件

- `uar_composite_lpe.c`：组合入口草稿。
- `stage466.inc`：从 143466 源码整理出的阶段一代码。
- `stage204.inc`：从 143204 源码整理出的阶段二代码。
- `ic_uar466_target.h`、`ic_uar204_target.h`：两阶段的目标参数，包含占位符。

### 编译环境

目标为 AArch64 Android NDK，示例编译配置：

```sh
$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang \
  -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -no-pie \
  -I. uar_composite_lpe.c -o uar-composite -pthread
```

### 目标参数

两个 target 头中的占位符分别涉及 TCP/IPv6 socket、`pinet6`、`sk_buff`、`msg_msg`、cred、SELinux 安全数据及内核符号。它们必须与目标内核的同一构建匹配；不能跨设备或跨版本直接套用。

### SELinux 与阶段衔接

阶段二包含访问 `attr/current`、写 `enforce` 与构造 security 指针的分支。

## English

### Project status

This directory is an experimental composition of two UAR port drafts: the `IPV6_ADDRFORM` / `pinet6` lifetime issue in 143466 and the TCP role-transition / OOO-queue issue in 143204. The combined entry point attempts to run stage one and then transfer control to stage two.

The component programs have independent state, threads, and resource management.

### Files

- `uar_composite_lpe.c`: combined entry-point draft.
- `stage466.inc`: stage-one code derived from the 143466 source.
- `stage204.inc`: stage-two code derived from the 143204 source.
- `ic_uar466_target.h`, `ic_uar204_target.h`: target parameters for both stages, including placeholders.

### Build environment

The target toolchain is the AArch64 Android NDK. Example build configuration:

```sh
$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang \
  -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -no-pie \
  -I. uar_composite_lpe.c -o uar-composite -pthread
```

### Target parameters

Placeholders in both target headers cover TCP/IPv6 socket structures, `pinet6`, `sk_buff`, `msg_msg`, cred, SELinux security data, and kernel symbols. Values must match the same target kernel build; they must not be reused across devices or versions without verification.

### SELinux and stage handoff

The stage-two code contains branches involving `attr/current`, `enforce`, and security pointers.