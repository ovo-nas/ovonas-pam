#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! ovoNAS 的 PAM 密码校验实现（ADR-0002）。
//!
//! 只做一件事：把「用户名 + 密码」交给 PAM service 校验。它**不**打开会话、
//! **不**设置凭据、**不**读写任何文件；校验结束立即释放 PAM 句柄。
//!
//! 安全约定：
//! - 必须使用专用 service（安装脚本写入 `/etc/pam.d/ovonas`），不复用 `sudo` 的配置；
//! - 调用方（Helper）负责限流、审计、零化密码；本 crate 不记录密码；
//! - 任何非成功返回都视为失败（fail-closed），不区分"用户不存在"与"密码错误"
//!   对外表现，避免用户名枚举。
//!
//! 为什么单独成 crate：PAM 是 C 库，绑定层依赖系统 `libpam`；把它与传输层、业务层隔开，
//! 便于审计、单独发版，也避免 `pam` 依赖泄漏到 Core 与 CLI。

use ovonas_common::secret::SecretString;
use ovonas_rpc::pam::{PasswordVerifier, VerifyError};

/// 基于 Linux-PAM 的密码校验器。
#[derive(Debug, Clone)]
pub struct PamVerifier {
    service: String,
}

impl PamVerifier {
    /// `service` 对应 `/etc/pam.d/<service>`，生产环境为 `ovonas`。
    #[must_use]
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }
}

impl PasswordVerifier for PamVerifier {
    fn verify(&self, user: &str, password: &SecretString) -> Result<(), VerifyError> {
        if user.is_empty() || password.is_empty() {
            return Err(VerifyError::Rejected);
        }

        let mut client = pam::Client::with_password(&self.service).map_err(|error| {
            // service 不存在、PAM 未初始化等属于部署错误，不是"密码错误"。
            VerifyError::Internal(format!("pam_start({}): {error}", self.service))
        })?;

        client
            .conversation_mut()
            .set_credentials(user, password.expose());

        // `authenticate` 内部会依次执行 pam_authenticate 与 pam_acct_mgmt；
        // Client 在 drop 时调用 pam_end，句柄不跨调用保留。
        client.authenticate().map_err(map_pam_error)
    }
}

/// PAM 返回码到 [`VerifyError`] 的映射。
///
/// 对外只暴露"被拒绝 / 被锁定 / 内部错误"三种，避免通过错误差异枚举用户。
fn map_pam_error(error: pam::PamError) -> VerifyError {
    use pam::PamReturnCode as Code;

    match error.0 {
        Code::Auth_Err | Code::Cred_Insufficient | Code::Cred_Unavail | Code::User_Unknown => {
            VerifyError::Rejected
        }
        Code::MaxTries | Code::Acct_Expired | Code::Cred_Expired | Code::Perm_Denied => {
            VerifyError::Locked
        }
        _ => VerifyError::Internal(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_credentials_without_calling_pam() {
        let verifier = PamVerifier::new("ovonas");
        assert!(matches!(
            verifier.verify("", &SecretString::new("x")),
            Err(VerifyError::Rejected)
        ));
        assert!(matches!(
            verifier.verify("alice", &SecretString::new("")),
            Err(VerifyError::Rejected)
        ));
    }

    #[test]
    fn maps_authentication_failure_to_rejected() {
        let error = pam::PamError(pam::PamReturnCode::Auth_Err);
        assert!(matches!(map_pam_error(error), VerifyError::Rejected));
    }

    #[test]
    fn maps_retry_exhaustion_to_locked() {
        let error = pam::PamError(pam::PamReturnCode::MaxTries);
        assert!(matches!(map_pam_error(error), VerifyError::Locked));
    }

    #[test]
    fn maps_system_error_to_internal() {
        let error = pam::PamError(pam::PamReturnCode::System_Err);
        assert!(matches!(map_pam_error(error), VerifyError::Internal(_)));
    }

    /// 真实 PAM 校验：默认忽略（需要本机存在 `/etc/pam.d/login`）。
    ///
    /// 手动执行：`cargo test -- --ignored --nocapture`。
    /// 它只验证"错误密码被拒绝"这条路径，不需要知道真实密码。
    #[test]
    #[ignore = "依赖本机 PAM 配置，手动执行"]
    fn wrong_password_is_rejected_by_real_pam() {
        let user = std::env::var("USER").unwrap_or_else(|_| "nobody".to_owned());
        let verifier = PamVerifier::new("login");
        let result = verifier.verify(&user, &SecretString::new("ovonas-not-the-password"));
        assert!(
            matches!(
                result,
                Err(VerifyError::Rejected) | Err(VerifyError::Locked)
            ),
            "错误密码必须被拒绝，实际 {result:?}"
        );
    }
}
