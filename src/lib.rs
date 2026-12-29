#[cfg(not(target_os = "linux"))]
compile_error!("pam_bacchus is a Linux-PAM module, hence not compatible with non-Linux targets");

#[macro_use]
extern crate log;

use nonstick::{pam_export, AuthnFlags, BaseFlags, CredAction, ErrorCode, ModuleClient, PamModule};
use std::ffi::CStr;
use std::io::Read;
use std::os::unix::ffi::OsStringExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Duration;
use zeroize::Zeroizing;

mod home;
mod params;
mod policy;
mod signing;

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER_BYTES: usize = 64 * 1024;

#[derive(serde::Serialize)]
struct AuthPayload<'a> {
    username: &'a str,
    password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization: Option<&'static str>,
}

#[derive(serde::Deserialize)]
struct AuthAnswer {
    groups: Vec<String>,
}

struct BacchusPam;
pam_export!(BacchusPam);

impl<T: ModuleClient> PamModule<T> for BacchusPam {
    fn authenticate(handle: &mut T, args: Vec<&CStr>, flags: AuthnFlags) -> nonstick::Result<()> {
        catch_unwind(AssertUnwindSafe(|| {
            if !flags.contains(AuthnFlags::SILENT) {
                let formatter = syslog::Formatter3164 {
                    facility: syslog::Facility::LOG_AUTH,
                    hostname: None,
                    process: String::from("pam_bacchus"),
                    pid: 0,
                };
                if let Ok(logger) = syslog::unix(formatter) {
                    if log::set_boxed_logger(Box::new(syslog::BasicLogger::new(logger))).is_ok() {
                        log::set_max_level(log::LevelFilter::Info);
                    }
                }
            }
            authenticate(handle, flags, &args)
        }))
        .unwrap_or_else(|_| {
            error!("pam_sm_authenticate panicked");
            Err(ErrorCode::AuthenticationError)
        })
    }

    fn account_management(_: &mut T, _: Vec<&CStr>, _: AuthnFlags) -> nonstick::Result<()> {
        Ok(())
    }

    fn set_credentials(_: &mut T, _: Vec<&CStr>, _: CredAction, _: BaseFlags) -> nonstick::Result<()> {
        Ok(())
    }
}

fn authenticate(
    handle: &mut impl ModuleClient,
    flags: AuthnFlags,
    args: &[&CStr],
) -> nonstick::Result<()> {
    let params = params::Params::from_args(args)?;
    let policy = policy::Policy::load(params.policy_path()).map_err(|e| {
        error!("Failed to read {}: {}", params.policy_path().display(), e);
        ErrorCode::AuthInfoUnavailable
    })?;
    let username = handle.username(None).map_err(|e| {
        error!("Failed to get username: {}", e);
        ErrorCode::AuthenticationError
    })?;
    let username = username.to_str().ok_or_else(|| {
        error!("Failed to parse username: not in UTF-8");
        ErrorCode::AuthenticationError
    })?;
    let password = handle.authtok(None).map_err(|e| {
        error!("Failed to get token: {}", e);
        ErrorCode::AuthenticationError
    })?;
    let password_bytes = Zeroizing::new(password.into_vec());
    let password = std::str::from_utf8(&password_bytes).map_err(|_| {
        error!("Failed to parse token: not in UTF-8");
        ErrorCode::AuthenticationError
    })?;

    if flags.contains(AuthnFlags::DISALLOW_NULL_AUTHTOK) && password.is_empty() {
        error!("Authentication failed: null tokens are not allowed");
        return Err(ErrorCode::AuthenticationError);
    }

    let payload = AuthPayload {
        username,
        password,
        authorization: policy.host_decides().then_some("host"),
    };
    // A JSON escape uses at most six bytes per input byte.
    let capacity = (username.len() + password.len()) * 6 + 64;
    let mut body = Zeroizing::new(Vec::with_capacity(capacity));
    serde_json::to_writer(&mut *body, &payload).map_err(|e| {
        error!("Failed to serialize auth payload: {}", e);
        ErrorCode::AuthenticationError
    })?;
    drop(password_bytes);

    let sock = signing::connect(params.socket_path())
        .map_err(|e| error!("Failed to connect signing socket: {}", e))
        .ok();
    if sock.is_none() && params.publickey_only() {
        error!("Public key auth enforced, aborting");
        return Err(ErrorCode::AuthInfoUnavailable);
    } else if sock.is_none() {
        warn!("Falling back to IP address auth");
    }

    let signature = sock
        .map(|socket| signing::sign(socket, &body))
        .transpose()
        .map_err(|e| {
            error!("Signing request failed: {}", e);
            ErrorCode::AuthenticationError
        })?;

    let mut curl_handle = curl::easy::Easy::new();
    curl_handle.url(params.login_endpoint()).map_err(|e| {
        error!("Invalid endpoint URL: {}", e);
        ErrorCode::AuthInfoUnavailable
    })?;
    curl_handle
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .and_then(|_| curl_handle.timeout(HTTP_TIMEOUT))
        .and_then(|_| curl_handle.post(true))
        .and_then(|_| curl_handle.post_field_size(body.len() as u64))
        .map_err(|e| {
            error!("Failed to configure authentication request: {}", e);
            ErrorCode::AuthenticationError
        })?;

    let mut headers = curl::easy::List::new();
    headers
        .append(concat!(
            "user-agent: ",
            env!("CARGO_CRATE_NAME"),
            "/",
            env!("CARGO_PKG_VERSION")
        ))
        .unwrap();
    headers.append("content-type: application/json").unwrap();
    headers.append("accept: application/json").unwrap();

    if let Some([pubkey, timestamp, signature]) = signature {
        headers.append(&format!("x-bacchus-id-pubkey: {pubkey}")).unwrap();
        headers.append(&format!("x-bacchus-id-timestamp: {timestamp}")).unwrap();
        headers.append(&format!("x-bacchus-id-signature: {signature}")).unwrap();
    }
    curl_handle.http_headers(headers).unwrap();

    let mut answer = Vec::new();
    {
        let mut body = body.as_slice();
        let mut transfer = curl_handle.transfer();
        transfer
            .read_function(|buffer| body.read(buffer).map_err(|_| curl::easy::ReadError::Abort))
            .and_then(|_| {
                // Taking fewer bytes than offered ends the transfer with an error.
                transfer.write_function(|data| {
                    if answer.len() + data.len() > MAX_ANSWER_BYTES {
                        return Ok(0);
                    }
                    answer.extend_from_slice(data);
                    Ok(data.len())
                })
            })
            .and_then(|_| transfer.perform())
            .map_err(|e| {
                error!("Failed to send request: {}", e);
                ErrorCode::AuthenticationError
            })?;
    }

    let status = curl_handle.response_code().unwrap();
    if status != 200 {
        warn!(
            "Authentication failed for user {}: status code {}",
            username, status
        );
        return Err(ErrorCode::AuthenticationError);
    }

    if policy.host_decides() {
        let groups = serde_json::from_slice::<AuthAnswer>(&answer)
            .ok()
            .map(|answer| answer.groups);
        if !policy.admits(home::exists(username), groups.as_deref()) {
            warn!(
                "Refusing user {}: no home directory on this host and no group for new accounts",
                username
            );
            return Err(ErrorCode::PermissionDenied);
        }
    }
    Ok(())
}
