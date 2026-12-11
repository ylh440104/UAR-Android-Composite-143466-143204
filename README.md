# UAR Composite — CVE-2026-143466 + CVE-2026-143204 (Android ARM64)

两个 TCP/IP 栈漏洞串成一条流程。阶段一用 `IPV6_ADDRFORM` 的 `pinet6` 悬空引用把权限状态推到 `fsuid=0`；阶段二用 TCP 接收路径的角色竞态把伪造凭据对象送进 slab。两段的落点都是数据写，没有函数指针调用。

手写单文件，没有生成器。

## 为什么串起来

单靠阶段一，写原语只写 NULL，能清零字段但不能置位。阶段二能把整块伪造结构送进 slab，可以同时给 ID 和 capability 赋值。

两段共享的只有 KASLR 偏移和一个阶段完成标志。堆布局、线程池、fd 表各自独立，互不复用。

## 阶段一：IPV6_ADDRFORM

```
socket(AF_INET6) + IPV6_V6ONLY=0 + listen
        │
        ├─ connect(AF_UNSPEC)  ────────► 角色切换，pinet6 引用保留
        ├─ 子 socket 继承 sk  ─────────► pinet6 与 sk 生命周期脱钩
        └─ IPV6_ADDRFORM  ─────────────► np->pktoptions = NULL  ← 内核侧数据写

tcp6_sock slab 空出 → cred 分配复用该页 → NULL 落进凭据字段
```

`tcp6_sock` 2560 字节，slab 页 32768 字节，每页 12 个对象。`cred` 同档位时页内位置按固定步长对齐，即 `CM_TCP6_PINFO_DELTA`。

## 阶段二：TCP OOO 队列

```
thread A: tcp_v6_rcv
  ├─ 判 TCP_LISTEN  ─────────────► 结论写入栈帧
  ├─ tcp_filter()   ─────────────► 慢速 cBPF 拉长窗口
  └─ tcp_check_req() ────────────► 使用过期结论

thread B: connect(AF_UNSPEC) ────► 窗口内改写 icsk_af_ops / pinet6

后果：OOO 树节点 purge 后回 slab，父 socket 的 ooo_last_skb 悬空
```

悬空后 `msg_msg` 正文重分配进同一页，伪造对象落在正文的 `CM_FAKE_OBJECT_OFFSET` 处。

## KASLR

```
优先  boot_id 路径
      /proc/sys/kernel/random/boot_id → 16 字节 → 8 字节内核指针
      减去 nfulnl_logger 镜像偏移 → _stext
      校验：按 CM_KASLR_ALIGN 对齐，落在 CM_KASLR_MAX_SLIDE 内

回退  pipe_buffer ops 路径
      抢占页上的 pipe_buffer 条目 ops 字段
      读回值减去 CM_STOCK_ANON_PIPE_BUF_OPS
```

两条路径任一成功即进入阶段二。

## 收尾

阶段一命中即可独立完成收尾，不等阶段二：

```
fsuid=0 后写 /sys/kernel/uevent_helper（属 root、0644，DAC 按 owner 匹配）
        │
        ▼  写入 "|<自身绝对路径>"
/sys/class/net/lo/uevent 写 "add"
        │
        ▼
内核以自身上下文调用 helper
        │
        ▼
helper 读自身 → 写 <自身路径>.real → chmod 04711 → chown 0:0
        │
        ▼
主进程轮询 .real，属主 root 且权限匹配 → execve
```

阶段二额外提供 `CM_STOCK_SECURITY` 指向的合法 blob 与 sid 改写，用于阶段一单独无法置位的字段。

## 文件

| 文件 | 说明 |
|---|---|
| `uar_composite_lpe.c` | 单文件实现，唯一入口 |
| `combo_target.h` | 目标参数，全部为剥离后的占位值 |

## 构建

```sh
$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang \
  -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -no-pie \
  -I. uar_composite_lpe.c -o uarcombo -pthread
```

本机 AArch64 clang 18 同参数构建：71424 字节，零警告。

## 需要填入的参数

全部位于 `combo_target.h`。数值已剥离，符号名与语义保持不变。

### 符号基址

| 宏 | 含义 |
|---|---|
| `CM_STOCK_NFULNL_LOGGER` | `nfulnl_logger` 链接地址 |
| `CM_NFULNL_LOGGER_IMAGE_OFF` | 该符号相对 `_stext` 的镜像偏移 |
| `CM_STOCK_ANON_PIPE_BUF_OPS` | `anon_pipe_buf_ops` 链接地址 |
| `CM_STOCK_COMMIT_CREDS` | `commit_creds` 链接地址 |
| `CM_STOCK_ROOT_USER` | `root_user` 链接地址 |
| `CM_STOCK_INIT_USER_NS` | `init_user_ns` 链接地址 |
| `CM_STOCK_INIT_UCOUNTS` | `init_ucounts` 链接地址 |
| `CM_STOCK_INIT_GROUPS` | `init_groups` 链接地址 |
| `CM_STOCK_SECURITY` | init 凭据 security blob 链接地址 |

### TCP 构造几何

| 宏 | 含义 |
|---|---|
| `CM_OFF_TCP6_PINET6` | `tcp6_sock` 内 `ipv6_pinfo` 指针偏移 |
| `CM_OFF_IPV6_PINFO_PKTOPTIONS` | `ipv6_pinfo` 内 `pktoptions` 偏移 |
| `CM_TCPV6_OBJECT_BYTES` | `sizeof(struct tcp6_sock)` |
| `CM_TCPV6_OBJECTS_PER_SLAB` | 每 slab 页对象数 |
| `CM_CRED_OBJECT_BYTES` | `sizeof(struct cred)` |

### sk_buff 布局

| 宏 | 含义 |
|---|---|
| `CM_OFF_SKB_DESTRUCTOR` | `skb->destructor` |
| `CM_OFF_SKB_SK` | `skb->sk` |
| `CM_OFF_SKB_HEAD` / `DATA` / `TRUESIZE` / `USERS` | 数据与记账字段 |
| `CM_SKB_FCLONE_BYTES` | fclone 记账大小 |

### 凭据字段

| 宏 | 含义 |
|---|---|
| `CM_OFF_CRED_USAGE` | `cred->usage` |
| `CM_OFF_CRED_UID` / `GID` / `EUID` / `EGID` | 四组 ID |
| `CM_OFF_CRED_FSUID` / `FSGID` | 文件系统 ID |
| `CM_OFF_CRED_CAP_INH` / `PRM` / `EFF` / `BSET` | capability 四组 |
| `CM_OFF_CRED_SECURITY` | `cred->security` |
| `CM_OFF_CRED_USER` / `USER_NS` / `UCOUNTS` / `GROUP_INFO` | 归属结构指针 |
| `CM_SIZEOF_CRED` | `sizeof(struct cred)` |

### SELinux

| 宏 | 含义 |
|---|---|
| `CM_OFF_SELINUX_SID` / `OSID` | blob 内 sid 字段 |
| `CM_SELINUX_SID_KERNEL` | 内核域 sid 数值 |

### 消息布局

| 宏 | 含义 |
|---|---|
| `CM_MSG_MSG_HEADER` | `msg_msg` 结构头长度 |
| `CM_MSG_MSG_TYPE_OFFSET` | `mtype` 在 `msg_msg` 内的偏移 |
| `CM_FAKE_OBJECT_OFFSET` | 伪造对象在正文内的起始位置 |

`CM_KERNEL_TAG` / `CM_KASLR_ALIGN` / `CM_KASLR_MAX_SLIDE` / `CM_CAP_FULLSET` 是 AArch64 通用值。`CM_TEXT_BASE` 是内核 `_stext` 的基址常量，随镜像变动需要核对。

## 参数获取

符号地址取自目标设备的内核映像或 `kallsyms`；结构偏移取自匹配版本的 `BTF` 或 `pahole` 输出。不同内核构建不复用同一组值。

## 返回值

| 码 | 含义 |
|---|---|
| 0 | 成功进入 shell |
| 1 | 初始化失败 |
| 2 | 阶段一未命中 |
| 3 | 阶段一命中但收尾未完成 |
| 127 | 占位符未填，泄露阶段提前退出 |

## English

Two TCP/IP stack bugs chained into one flow. Stage one drives the privilege state to `fsuid=0` through the dangling `pinet6` reference left by `IPV6_ADDRFORM`. Stage two uses a role race in the TCP receive path to place a forged credential object into slab. Both land as data writes; no function-pointer call is involved.

Single hand-written file, no generator.

### Why chain them

Stage one alone writes only NULL — enough to clear fields, not to set them. Stage two places a full forged structure into slab, which allows writing IDs and capabilities together.

The two stages share only the KASLR offset and a stage-completion flag. Heap layout, thread pools, and fd tables stay independent and are never reused across stages.

### Stage one: IPV6_ADDRFORM

```
socket(AF_INET6) + IPV6_V6ONLY=0 + listen
        │
        ├─ connect(AF_UNSPEC)  ────────► role switch, pinet6 kept
        ├─ child socket inherits sk ───► pinet6 decoupled from sk lifetime
        └─ IPV6_ADDRFORM  ─────────────► np->pktoptions = NULL  ← kernel-side data write

tcp6_sock slab freed → cred allocation reuses the page → NULL lands in credential fields
```

`tcp6_sock` is 2560 bytes over 32768-byte slab pages, 12 objects per page. With `cred` in the same class the in-page positions align at a fixed stride — `CM_TCP6_PINFO_DELTA`.

### Stage two: TCP OOO queue

```
thread A: tcp_v6_rcv
  ├─ sees TCP_LISTEN  ───────────► verdict captured on the stack
  ├─ tcp_filter()     ───────────► slow cBPF widens the window
  └─ tcp_check_req()  ───────────► uses the stale verdict

thread B: connect(AF_UNSPEC) ────► rewrites icsk_af_ops / pinet6 in the window

Result: OOO tree nodes purge back to slab, the parent ooo_last_skb dangles
```

After that `msg_msg` bodies reallocate into the same page, with the forged object at `CM_FAKE_OBJECT_OFFSET` inside the body.

### KASLR

```
first   boot_id path
        /proc/sys/kernel/random/boot_id → 16 bytes → 8-byte kernel pointer
        minus the nfulnl_logger image offset → _stext
        checks: aligned to CM_KASLR_ALIGN, within CM_KASLR_MAX_SLIDE

fallback  pipe_buffer ops path
          the ops field of a pipe_buffer entry on a reclaimed page
          the read value minus CM_STOCK_ANON_PIPE_BUF_OPS
```

Either path entering stage two is enough.

### Finish

A stage-one hit finishes on its own, without waiting for stage two:

```
with fsuid=0 write /sys/kernel/uevent_helper (root-owned, 0644, DAC matches on owner)
        │
        ▼  write "|<absolute path to self>"
/sys/class/net/lo/uevent  write "add"
        │
        ▼
kernel invokes the helper in its own context
        │
        ▼
helper reads self → writes <self>.real → chmod 04711 → chown 0:0
        │
        ▼
main polls .real, owner root and mode matching → execve
```

Stage two additionally supplies the valid blob behind `CM_STOCK_SECURITY` and the sid rewrite, covering fields stage one cannot set on its own.

### Files

| File | Purpose |
|---|---|
| `uar_composite_lpe.c` | single-file implementation, one entry point |
| `combo_target.h` | target parameters, stripped placeholders |

### Build

```sh
$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang \
  -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -no-pie \
  -I. uar_composite_lpe.c -o uarcombo -pthread
```

Same flags, AArch64 clang 18 on this host: 71424 bytes, zero warnings.

### Parameters to fill

All in `combo_target.h`. Values are stripped; names and meanings are unchanged.

**Symbol bases**

| Macro | Meaning |
|---|---|
| `CM_STOCK_NFULNL_LOGGER` | link address of `nfulnl_logger` |
| `CM_NFULNL_LOGGER_IMAGE_OFF` | that symbol's image offset from `_stext` |
| `CM_STOCK_ANON_PIPE_BUF_OPS` | link address of `anon_pipe_buf_ops` |
| `CM_STOCK_COMMIT_CREDS` | link address of `commit_creds` |
| `CM_STOCK_ROOT_USER` | link address of `root_user` |
| `CM_STOCK_INIT_USER_NS` | link address of `init_user_ns` |
| `CM_STOCK_INIT_UCOUNTS` | link address of `init_ucounts` |
| `CM_STOCK_INIT_GROUPS` | link address of `init_groups` |
| `CM_STOCK_SECURITY` | link address of the init credential's security blob |

**TCP geometry**

| Macro | Meaning |
|---|---|
| `CM_OFF_TCP6_PINET6` | `ipv6_pinfo` pointer offset inside `tcp6_sock` |
| `CM_OFF_IPV6_PINFO_PKTOPTIONS` | `pktoptions` offset inside `ipv6_pinfo` |
| `CM_TCPV6_OBJECT_BYTES` | `sizeof(struct tcp6_sock)` |
| `CM_TCPV6_OBJECTS_PER_SLAB` | objects per slab page |
| `CM_CRED_OBJECT_BYTES` | `sizeof(struct cred)` |

**sk_buff layout**

| Macro | Meaning |
|---|---|
| `CM_OFF_SKB_DESTRUCTOR` | `skb->destructor` |
| `CM_OFF_SKB_SK` | `skb->sk` |
| `CM_OFF_SKB_HEAD` / `DATA` / `TRUESIZE` / `USERS` | data and accounting fields |
| `CM_SKB_FCLONE_BYTES` | fclone accounting size |

**Credential fields**

| Macro | Meaning |
|---|---|
| `CM_OFF_CRED_USAGE` | `cred->usage` |
| `CM_OFF_CRED_UID` / `GID` / `EUID` / `EGID` | ID set |
| `CM_OFF_CRED_FSUID` / `FSGID` | filesystem IDs |
| `CM_OFF_CRED_CAP_INH` / `PRM` / `EFF` / `BSET` | capability sets |
| `CM_OFF_CRED_SECURITY` | `cred->security` |
| `CM_OFF_CRED_USER` / `USER_NS` / `UCOUNTS` / `GROUP_INFO` | ownership pointers |
| `CM_SIZEOF_CRED` | `sizeof(struct cred)` |

**SELinux**

| Macro | Meaning |
|---|---|
| `CM_OFF_SELINUX_SID` / `OSID` | sid fields inside the blob |
| `CM_SELINUX_SID_KERNEL` | sid value for the kernel domain |

**Message layout**

| Macro | Meaning |
|---|---|
| `CM_MSG_MSG_HEADER` | `msg_msg` header length |
| `CM_MSG_MSG_TYPE_OFFSET` | offset of `mtype` inside `msg_msg` |
| `CM_FAKE_OBJECT_OFFSET` | start of the forged object inside the body |

`CM_KERNEL_TAG` / `CM_KASLR_ALIGN` / `CM_KASLR_MAX_SLIDE` / `CM_CAP_FULLSET` are AArch64-wide values. `CM_TEXT_BASE` is the `_stext` base constant and must match the image.

**Where the values come from**

Symbol addresses come from the target kernel image or `kallsyms`; structure offsets come from a matching `BTF` or `pahole` dump. Values do not carry across kernel builds.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | shell reached |
| 1 | init failure |
| 2 | stage one not hit |
| 3 | stage one hit but finish incomplete |
| 127 | placeholders unfilled, exited early at the leak stage |