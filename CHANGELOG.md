# 变更记录（PD2366G / 6.1.172 分支）

本分支基于上游 `kzktor/ic-timer-lpe`（酷安 @散花神木，GPL-3.0）二次开发，
针对 vivo/iQOO PD2366G（Android 17 / kernel 6.1.172）适配，并把终局从
KernelSU late-load 改为「内置 su + MT 管理器」方案。

上游完整变更见 `README.md` 与 Git 历史；以下只记录本分支新增内容。

## 0.38-dual（当前）
- **修复 0.37 回归**：无参数 `su` 按 `isatty(0)` 分流——
  终端模拟器（stdin 是 PTY）走真 PTY；libsu / MT 文件管理（stdin 是管道）
  走普通 shell，避免 PTY 回显污染 libsu 的命令输出解析。
- su 请求日志区分 `interactive shell (pty)` / `pipe shell (libsu)`。

## 0.37-pty
- su daemon 为交互式 shell 分配真正的 PTY（`/dev/ptmx` + `TIOCSCTTY`），
  修复 MT 内置终端无提示符、无回显、死锁的问题。
- 客户端对 tty 设 raw termios，回显/行编辑由 daemon 侧单一 PTY 提供。
- 兼容 `su -`、`su -c sh` 等交互式变体。

## 0.36-superuser
- su daemon 增加 per-UID 白名单授权（`SO_PEERCRED` + `/proc/<pid>/status`
  取 real uid）与请求日志，App 新增「ROOT 授权管理」页面。
- 白名单文件缺失 = 允许所有（兼容默认行为）；存在 = 仅表内 UID + root/shell。

## 0.35-daemon
- 修复 `/data` 为 `nosuid` 导致 setuid 位失效的「假成功」：
  引入常驻 root daemon（Magisk 同款 socket 提权），绕过 setuid/nosuid。
- 增加 `su --probe`：降到 uid 2000 真实自检，只有普通 UID 能提权才报成功。

## 0.34-bind
- su 落地方式从 overlayfs 改为 `mount --bind` 覆盖 `/system/bin`
  （该 vivo 内核禁用 overlayfs，且 /system 为只读 erofs）。
- 保留 mount 错误输出用于诊断。

## 0.33b / 0.33
- 终局改为「内置 setuid su + MT 管理器」，不再加载 kernelsu.ko。
- 修复脚本中 `:` special-builtin 重定向失败导致 mksh 提前退出的问题。
- core 收尾判定从「等待 kernelsu 模块」改为「检测 /system/bin/su」。

## 0.32-early / 0.31 / 0.30
- 尝试 ring0 摘除 `security_hook_heads.kernel_load_data`（hks-dfd 的 LSM hook）
  以允许 late-load ko。0.31 的 8 次重试 + hold zombie 会导致整机重启；
  0.32 回退重试并把 unhook 提前到干净页池、作为最后一发。
- 真机表明第 6 发 plant 仍不稳定，最终放弃该路线（见 0.33）。

## 0.23 – 0.29
- 0.23：修复 `kptr_restrict` / `perf_event_paranoid` 前置。
- 0.24：证伪进程名假设。
- 0.25：证明 CapEff 完整。
- 0.26–0.29：修复 su shellcode——stdout 污染、PIE 返回绝对跳转崩溃、
  syscall 号 106→273（finit_module）。确认 finit_module 同样被 hks-dfd
  的公共 `kernel_load_data` hook 拦截。

## 许可证
本分支整体沿用上游 GPL-3.0。保留 `LICENSE`、`NOTICE`、`core/LICENSE.molanp`
及各上游项目署名。详见 `NOTICE`。
