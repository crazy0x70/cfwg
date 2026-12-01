use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::WarpError;

pub const DEFAULT_WARP_API_BASE_URL: &str = "https://api.cloudflareclient.com";

const REGISTRATION_BASE_PATH: &str = "/v0a1922/reg";
const DEFAULT_USER_AGENT: &str = "okhttp/3.12.1";
const CF_CLIENT_VERSION_HEADER: &str = "CF-Client-Version";
const DEFAULT_CF_CLIENT_VERSION: &str = "a-6.3-1922";
const DEFAULT_TIMEOUT_SECS: u64 = 15;

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationInput {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub fcm_token: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub install_id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub key: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub locale: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub model: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tos: String,
    #[serde(
        rename = "type",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub device_type: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LicenseUpdateInput {
    pub device_id: String,
    pub token: String,
    pub license: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub license: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub host: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub v4: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub v6: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub ports: Vec<u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub endpoint: Endpoint,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub public_key: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceAddresses {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub v4: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub v6: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub addresses: InterfaceAddresses,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceConfig {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub client_id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub interface: Interface,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub peers: Vec<Peer>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tunnel_protocol: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub token: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub key: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub key_type: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tunnel_type: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub created: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub updated: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub warp_enabled: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub policy: Policy,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub account: Account,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub config: DeviceConfig,
}

#[async_trait]
pub trait WarpApi: Send + Sync {
    async fn register(&self, input: RegistrationInput) -> Result<Device, WarpError>;
    async fn get_source_device(&self, device_id: &str, token: &str) -> Result<Device, WarpError>;
    async fn update_license(&self, input: LicenseUpdateInput) -> Result<(), WarpError>;
    async fn set_warp_enabled(
        &self,
        device_id: &str,
        token: &str,
        enabled: bool,
    ) -> Result<(), WarpError>;
}

#[async_trait]
impl<T: WarpApi + ?Sized> WarpApi for Arc<T> {
    async fn register(&self, input: RegistrationInput) -> Result<Device, WarpError> {
        (**self).register(input).await
    }

    async fn get_source_device(&self, device_id: &str, token: &str) -> Result<Device, WarpError> {
        (**self).get_source_device(device_id, token).await
    }

    async fn update_license(&self, input: LicenseUpdateInput) -> Result<(), WarpError> {
        (**self).update_license(input).await
    }

    async fn set_warp_enabled(
        &self,
        device_id: &str,
        token: &str,
        enabled: bool,
    ) -> Result<(), WarpError> {
        (**self).set_warp_enabled(device_id, token, enabled).await
    }
}

#[derive(Clone, Debug)]
pub struct Client {
    base_url: String,
    http: reqwest::Client,
}

impl Client {
    pub fn new(
        base_url: impl Into<String>,
        http_client: Option<reqwest::Client>,
    ) -> Result<Self, WarpError> {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let http = match http_client {
            Some(client) => client,
            None => reqwest::Client::builder()
                .tls_backend_rustls()
                .http1_only()
                .tls_version_min(reqwest::tls::Version::TLS_1_2)
                .tls_version_max(reqwest::tls::Version::TLS_1_2)
                .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
                .build()
                .map_err(|source| WarpError::Http {
                    context: "build warp api http client".to_string(),
                    source,
                })?,
        };

        Ok(Self { base_url, http })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn apply_default_headers(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        builder
            .header(USER_AGENT, DEFAULT_USER_AGENT)
            .header(CF_CLIENT_VERSION_HEADER, DEFAULT_CF_CLIENT_VERSION)
    }

    async fn send_json<T: Serialize>(
        &self,
        builder: reqwest::RequestBuilder,
        body: &T,
    ) -> Result<reqwest::Response, WarpError> {
        let payload = serde_json::to_vec(body).map_err(|source| WarpError::Json {
            context: "marshal request body".to_string(),
            source,
        })?;

        let response = self
            .apply_default_headers(builder)
            .header(CONTENT_TYPE, "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|source| WarpError::Http {
                context: "perform request".to_string(),
                source,
            })?;

        let status = response.status().as_u16();
        if status >= 400 {
            return Err(WarpError::HttpStatus { status });
        }

        Ok(response)
    }

    async fn decode_device(response: reqwest::Response) -> Result<Device, WarpError> {
        let body = response.bytes().await.map_err(|source| WarpError::Http {
            context: "read response body".to_string(),
            source,
        })?;

        serde_json::from_slice(&body).map_err(|source| WarpError::Json {
            context: "decode response".to_string(),
            source,
        })
    }
}

#[derive(Serialize)]
struct LicenseBody<'a> {
    license: &'a str,
}

#[derive(Serialize)]
struct WarpEnabledBody {
    warp_enabled: bool,
}

#[async_trait]
impl WarpApi for Client {
    async fn register(&self, input: RegistrationInput) -> Result<Device, WarpError> {
        let builder = self.http.post(self.url(REGISTRATION_BASE_PATH));
        let response = self.send_json(builder, &input).await?;
        Self::decode_device(response).await
    }

    async fn get_source_device(&self, device_id: &str, token: &str) -> Result<Device, WarpError> {
        let path = format!("{REGISTRATION_BASE_PATH}/{device_id}");
        let builder = self
            .apply_default_headers(self.http.get(self.url(&path)))
            .header(AUTHORIZATION, format!("Bearer {token}"));

        let response = builder.send().await.map_err(|source| WarpError::Http {
            context: "perform request".to_string(),
            source,
        })?;

        let status = response.status().as_u16();
        if status >= 400 {
            return Err(WarpError::HttpStatus { status });
        }

        Self::decode_device(response).await
    }

    async fn update_license(&self, input: LicenseUpdateInput) -> Result<(), WarpError> {
        let path = format!("{REGISTRATION_BASE_PATH}/{}/account", input.device_id);
        let builder = self
            .http
            .put(self.url(&path))
            .header(AUTHORIZATION, format!("Bearer {}", input.token));

        let body = LicenseBody {
            license: &input.license,
        };
        self.send_json(builder, &body).await?;
        Ok(())
    }

    async fn set_warp_enabled(
        &self,
        device_id: &str,
        token: &str,
        enabled: bool,
    ) -> Result<(), WarpError> {
        let path = format!("{REGISTRATION_BASE_PATH}/{device_id}");
        let builder = self
            .http
            .patch(self.url(&path))
            .header(AUTHORIZATION, format!("Bearer {token}"));

        let body = WarpEnabledBody {
            warp_enabled: enabled,
        };
        self.send_json(builder, &body).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    use super::*;

    #[derive(Debug)]
    struct RecordedRequest {
        method: String,
        path: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    async fn spawn_mock_http_server(
        status_line: &'static str,
        response_body: &'static str,
    ) -> (String, oneshot::Receiver<RecordedRequest>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local mock http listener");
        let addr = listener.local_addr().expect("local addr");
        let (tx, rx) = oneshot::channel();

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept mock connection");
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let header_end;
            loop {
                let n = stream.read(&mut chunk).await.expect("read request");
                assert!(n > 0, "unexpected EOF before request headers");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
            }

            let header_text = String::from_utf8_lossy(&buf[..header_end - 4]);
            let mut lines = header_text.split("\r\n");
            let request_line = lines.next().expect("request line");
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or_default().to_string();
            let path = parts.next().unwrap_or_default().to_string();

            let mut headers = HashMap::new();
            for line in lines {
                if let Some((name, value)) = line.split_once(':') {
                    headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
                }
            }

            let content_length: usize = headers
                .get("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);

            while buf.len() < header_end + content_length {
                let n = stream.read(&mut chunk).await.expect("read request body");
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }

            let body = buf[header_end..header_end + content_length].to_vec();
            let _ = tx.send(RecordedRequest {
                method,
                path,
                headers,
                body,
            });

            let response = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write mock response");
            let _ = stream.shutdown().await;
        });

        (format!("http://{addr}"), rx)
    }

    fn test_http_client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .build()
            .expect("build local test http client")
    }

    #[test]
    fn client_new_builds_default_tls12_client() {
        let client = Client::new(DEFAULT_WARP_API_BASE_URL, None)
            .expect("default TLS 1.2 rustls client should build");
        assert_eq!(client.base_url(), DEFAULT_WARP_API_BASE_URL);

        let trimmed = Client::new("https://api.cloudflareclient.com///", None)
            .expect("trailing slash trimming should succeed");
        assert_eq!(trimmed.base_url(), DEFAULT_WARP_API_BASE_URL);
    }

    #[tokio::test]
    async fn client_register_builds_expected_request() {
        let (base_url, rx) = spawn_mock_http_server(
            "200 OK",
            r#"{"id":"dev-1","token":"access-1","account":{"license":"LIC-1"}}"#,
        )
        .await;

        let input = RegistrationInput {
            fcm_token: "fcm-token".to_string(),
            install_id: "install-1".to_string(),
            key: "public-key".to_string(),
            locale: "en_US".to_string(),
            model: "PC".to_string(),
            tos: "2026-04-07T08:00:00Z".to_string(),
            device_type: "Android".to_string(),
        };

        let client = Client::new(base_url, Some(test_http_client())).expect("build client");
        let device = client
            .register(input.clone())
            .await
            .expect("register request should succeed");

        let recorded = rx.await.expect("receive recorded request");
        assert_eq!(recorded.method, "POST");
        assert_eq!(recorded.path, "/v0a1922/reg");
        assert!(
            recorded
                .headers
                .get("content-type")
                .is_some_and(|v| v.contains("application/json"))
        );
        assert_eq!(
            recorded.headers.get("user-agent").map(String::as_str),
            Some("okhttp/3.12.1")
        );
        assert_eq!(
            recorded
                .headers
                .get("cf-client-version")
                .map(String::as_str),
            Some("a-6.3-1922")
        );

        let decoded_payload: RegistrationInput =
            serde_json::from_slice(&recorded.body).expect("decode sent payload");
        assert_eq!(decoded_payload, input);
        let raw_json: serde_json::Value =
            serde_json::from_slice(&recorded.body).expect("parse raw json");
        assert_eq!(raw_json["type"], "Android");

        assert_eq!(device.id, "dev-1");
        assert_eq!(device.token, "access-1");
        assert_eq!(device.account.license, "LIC-1");
    }

    #[tokio::test]
    async fn client_update_license_builds_expected_request() {
        let (base_url, rx) = spawn_mock_http_server("200 OK", "").await;

        let input = LicenseUpdateInput {
            device_id: "dev-1".to_string(),
            token: "access-1".to_string(),
            license: "LIC-NEW".to_string(),
        };

        let client = Client::new(base_url, Some(test_http_client())).expect("build client");
        client
            .update_license(input)
            .await
            .expect("update_license should succeed");

        let recorded = rx.await.expect("receive recorded request");
        assert_eq!(recorded.method, "PUT");
        assert_eq!(recorded.path, "/v0a1922/reg/dev-1/account");
        assert_eq!(
            recorded.headers.get("authorization").map(String::as_str),
            Some("Bearer access-1")
        );
        assert_eq!(
            recorded.headers.get("user-agent").map(String::as_str),
            Some("okhttp/3.12.1")
        );
        assert_eq!(
            recorded
                .headers
                .get("cf-client-version")
                .map(String::as_str),
            Some("a-6.3-1922")
        );

        let raw_json: serde_json::Value =
            serde_json::from_slice(&recorded.body).expect("parse body json");
        assert_eq!(raw_json["license"], "LIC-NEW");
    }

    #[tokio::test]
    async fn client_get_source_device_builds_expected_request() {
        let response_json = r#"{
            "id":"dev-1",
            "token":"ignored",
            "key":"pubkey",
            "key_type":"curve25519",
            "tunnel_type":"wireguard",
            "created":"2026-04-07T08:00:00Z",
            "updated":"2026-04-07T08:01:00Z",
            "warp_enabled": true,
            "policy": {"tunnel_protocol":"wireguard"},
            "account":{"license":"LIC-1"},
            "config":{
                "client_id":"client-1",
                "interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8765::2"}},
                "peers":[{"public_key":"peer-pub","endpoint":{"host":"engage.cloudflareclient.com:2408","v4":"162.159.193.10","v6":"2606:4700:d0::a29f:c00a","ports":[2408,500,1701,4500]}}]
            }
        }"#;
        let (base_url, rx) = spawn_mock_http_server("200 OK", response_json).await;

        let client =
            Arc::new(Client::new(base_url, Some(test_http_client())).expect("build client"));
        let device = client
            .get_source_device("dev-1", "access-1")
            .await
            .expect("get_source_device should succeed");

        let recorded = rx.await.expect("receive recorded request");
        assert_eq!(recorded.method, "GET");
        assert_eq!(recorded.path, "/v0a1922/reg/dev-1");
        assert_eq!(
            recorded.headers.get("authorization").map(String::as_str),
            Some("Bearer access-1")
        );
        assert_eq!(
            recorded.headers.get("user-agent").map(String::as_str),
            Some("okhttp/3.12.1")
        );
        assert_eq!(
            recorded
                .headers
                .get("cf-client-version")
                .map(String::as_str),
            Some("a-6.3-1922")
        );

        assert_eq!(device.config.client_id, "client-1");
        assert_eq!(device.config.interface.addresses.v4, "172.16.0.2");
        assert_eq!(device.config.peers.len(), 1);
        assert_eq!(
            device.config.peers[0].endpoint.host,
            "engage.cloudflareclient.com:2408"
        );
        assert_eq!(device.key_type, "curve25519");
        assert_eq!(device.tunnel_type, "wireguard");
        assert_eq!(
            device.config.peers[0].endpoint.ports,
            vec![2408, 500, 1701, 4500]
        );
        assert!(device.warp_enabled);
        assert_eq!(device.policy.tunnel_protocol, "wireguard");
    }

    #[tokio::test]
    async fn client_set_warp_enabled_builds_expected_patch_request() {
        let (base_url, rx) = spawn_mock_http_server("200 OK", "").await;

        let client = Client::new(base_url, Some(test_http_client())).expect("build client");
        client
            .set_warp_enabled("dev-1", "access-1", true)
            .await
            .expect("set_warp_enabled should succeed");

        let recorded = rx.await.expect("receive recorded request");
        assert_eq!(recorded.method, "PATCH");
        assert_eq!(recorded.path, "/v0a1922/reg/dev-1");
        assert_eq!(
            recorded.headers.get("authorization").map(String::as_str),
            Some("Bearer access-1")
        );

        let raw_json: serde_json::Value =
            serde_json::from_slice(&recorded.body).expect("parse patch body");
        assert_eq!(raw_json["warp_enabled"], true);
    }

    #[tokio::test]
    async fn client_returns_http_status_error_on_4xx_and_5xx() {
        let (base_url, _rx) =
            spawn_mock_http_server("403 Forbidden", r#"{"error":"denied"}"#).await;

        let client = Client::new(base_url, Some(test_http_client())).expect("build client");
        let err = client
            .get_source_device("dev-1", "bad-token")
            .await
            .expect_err("expected 403 to error");
        assert_eq!(err.to_string(), "unexpected status code: 403");
    }

    #[test]
    fn device_deserializes_omitted_and_null_fields() {
        let device: Device = serde_json::from_str(
            r#"{"id":"dev-1","token":null,"policy":null,"account":{"license":null},"config":{"peers":[{"endpoint":{"ports":null}}]}}"#,
        )
        .expect("omitted and null fields should deserialize cleanly");

        assert_eq!(device.id, "dev-1");
        assert!(device.token.is_empty());
        assert!(device.policy.tunnel_protocol.is_empty());
        assert!(device.account.license.is_empty());
        assert_eq!(device.config.peers.len(), 1);
        assert!(device.config.peers[0].endpoint.ports.is_empty());
    }
}
