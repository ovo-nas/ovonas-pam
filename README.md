# ovonas-pam

ovoNAS 的 PAM 密码校验实现（ADR-0002）。属于 [ovoNAS](https://github.com/ovo-nas/ovonas) 多仓库布局。

Root Helper 用它校验 sudo 密码；校验通过后由 Helper 在进程内签发一次性授权票据。
本仓库只做"用户名 + 密码 → 是否通过"，不打开会话、不写文件、不记录密码。

## 依赖

- 系统 `libpam`（Debian/Ubuntu：`libpam0g-dev`；Arch：`pam`）；
- 生产环境必须在 `/etc/pam.d/ovonas` 提供专用 service（由超项目 `deploy/pam.d/ovonas` 安装），
  不复用 `sudo` 的 PAM 配置。

## 构建

内部依赖以并列目录的 `path` 形式声明：

```text
work/
├── ovonas-pam/
├── ovonas-rpc/
└── ovonas-common/
```

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
# 真实 PAM 冒烟测试（只验证错误密码被拒绝，不需要真实密码）：
cargo test -- --ignored
```

## 安全说明

- 任何 PAM 非成功返回都映射为 `Rejected` / `Locked`，对外不区分"用户不存在"与"密码错误"；
- `service` 不存在等部署错误映射为 `Internal`，不会被当成认证成功；
- 密码仅在本调用栈与 `SecretString` 中存在，调用结束即零化。

## 许可

AGPL-3.0-or-later，见 [LICENSE](LICENSE)。
