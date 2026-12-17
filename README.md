# ovonas-pam

ovoNAS 的 PAM 密码校验实现（ADR-0002）。Root Helper 用它验证宿主机管理员/sudo 密码；只做“用户名 + 密码 → 是否通过”，不打开会话、不写文件、不记录密码。

## 要求

- 系统 `libpam` 开发库（Debian/Ubuntu：`libpam0g-dev`；Arch：`pam`）。
- 生产环境必须安装专用 `/etc/pam.d/ovonas`（由超项目 `deploy/install.sh` 安装），不复用 `sudo` 配置。
- 未启用 `pam` feature 的构建 fail-closed：所有二次认证都会被拒绝。

## 行为

- PAM 非成功返回映射为 `Rejected` / `Locked`，对外不区分“用户不存在”与“密码错误”。
- service 配置错误等映射为 `Internal`，不会被当作认证成功。
- 密码仅在调用栈与 `SecretString` 中存在，用后零化。
- Helper 侧另有独立失败限流，避免 Core 被利用做密码猜测代理。

## 构建

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test -- --ignored     # 真实 PAM 冒烟测试（只验证错误密码被拒绝）
```

## 版本与许可

当前 `0.1.0`（Demo 基线）。AGPL-3.0-or-later，见 [LICENSE](LICENSE)。
