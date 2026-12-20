use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use fabric_core::{Catalog, FabricError, Result, ToolExecutor, ToolProgressReporter};
use fabric_protocol::{
    PROTOCOL_VERSION, ProviderLease, ToolCall, ToolProgressEvent, ToolResult, digest_json,
};
use openrtc::{
    application_crypto_streams::{PeerRecvStream, PeerSendStream},
    client::Client,
    native::{ControlPlane, CredentialRelay, DeviceOptions, Devices, SignalingSlot},
    native_node::{IncomingStream, IncomingStreamType},
    stream_metadata::{DecodeDecision, decode_prefix, encode_envelope},
};
use serde::{Deserialize, Serialize};
use tokio::{sync::Mutex, task::JoinHandle};
use uuid::Uuid;

pub const FABRIC_CHANNEL_ID: &str = "fabric.capability.v1";
const FRAME_MAGIC: &[u8; 4] = b"FAB1";
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_CHANNEL_ENVELOPE_BYTES: usize = 4 * 1024;

#[derive(Debug, Clone)]
pub struct OpenRtcFabricConfig {
    pub api_key: String,
    pub device_id: String,
    pub device_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionAck {
    pub protocol_version: String,
    pub message_id: Uuid,
    pub request_id: Option<Uuid>,
    pub action: String,
    pub subject_digest: String,
    pub provider_id: Option<String>,
    pub runtime_instance_id: Option<Uuid>,
    pub lease_revision: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FabricFrame {
    Lease {
        message_id: Uuid,
        lease: ProviderLease,
    },
    Call {
        message_id: Uuid,
        call: ToolCall,
    },
    Result {
        message_id: Uuid,
        result: ToolResult,
    },
    Progress {
        message_id: Uuid,
        event: ToolProgressEvent,
    },
    Cancel {
        message_id: Uuid,
        request_id: Uuid,
    },
    Ack {
        ack: ActionAck,
    },
    Error {
        message_id: Uuid,
        request_id: Option<Uuid>,
        code: String,
        message: String,
    },
}

#[async_trait]
pub trait LocalToolProvider: Send + Sync {
    async fn execute(&self, call: &ToolCall) -> Result<ToolResult>;
    async fn execute_with_progress(
        &self,
        call: &ToolCall,
        reporter: Arc<dyn ToolProgressReporter>,
    ) -> Result<ToolResult> {
        let _ = reporter;
        self.execute(call).await
    }
    async fn cancel(&self, request_id: Uuid) -> Result<()>;
}

pub struct ToolExecutorLocalProvider {
    executor: Arc<dyn ToolExecutor>,
}

impl ToolExecutorLocalProvider {
    #[must_use]
    pub fn new(executor: Arc<dyn ToolExecutor>) -> Self {
        Self { executor }
    }
}

#[async_trait]
impl LocalToolProvider for ToolExecutorLocalProvider {
    async fn execute(&self, call: &ToolCall) -> Result<ToolResult> {
        self.executor.execute(call).await
    }

    async fn execute_with_progress(
        &self,
        call: &ToolCall,
        reporter: Arc<dyn ToolProgressReporter>,
    ) -> Result<ToolResult> {
        self.executor.execute_with_progress(call, reporter).await
    }

    async fn cancel(&self, request_id: Uuid) -> Result<()> {
        self.executor.cancel(request_id).await
    }
}

pub struct OpenRtcFabricRuntime {
    client: Arc<Client>,
    catalog: Catalog,
    config: OpenRtcFabricConfig,
    presence: JoinHandle<()>,
    devices: Devices,
    incoming: Mutex<Option<JoinHandle<()>>>,
}

impl OpenRtcFabricRuntime {
    pub async fn connect(
        config: OpenRtcFabricConfig,
        control_plane: ControlPlane,
        catalog: Catalog,
    ) -> Result<Arc<Self>> {
        openrtc::ensure_rustls();
        let identity_relay = CredentialRelay::default();
        let signaling_slot = Arc::new(SignalingSlot::default());
        let client = Arc::new(
            Client::builder(config.api_key.clone(), identity_relay.provider())
                .map_err(executor_error)?
                .signaling_backend(signaling_slot.clone())
                .build(),
        );
        client.require_app_crypto(true);
        client
            .init_iroh(None, vec![])
            .await
            .map_err(executor_error)?;
        let devices = control_plane
            .devices(
                config.device_id.clone(),
                std::env::consts::OS,
                DeviceOptions {
                    identity_relay: Some(identity_relay),
                    ..DeviceOptions::default()
                },
            )
            .await
            .map_err(executor_error)?;
        signaling_slot
            .install(devices.signaling())
            .await
            .map_err(executor_error)?;
        let principal_id = devices.principal_id.clone();
        let metadata = serde_json::to_string(&serde_json::json!({
            "deviceId": config.device_id,
            "kind": "fabric",
            "fabricProtocolVersion": PROTOCOL_VERSION,
        }))
        .map_err(invalid_json)?;
        let ticket = client.endpoint_ticket().await.map_err(executor_error)?;
        let presence = client.clone().start_signaling_loop(
            principal_id.clone(),
            config.device_name.clone(),
            ticket,
            Some(metadata),
        );
        client
            .clone()
            .start_auto_connect(principal_id, config.device_id.clone());
        Ok(Arc::new(Self {
            client,
            catalog,
            config,
            presence,
            devices,
            incoming: Mutex::new(None),
        }))
    }

    pub async fn start(
        self: &Arc<Self>,
        provider: Option<Arc<dyn LocalToolProvider>>,
    ) -> Result<()> {
        let mut guard = self.incoming.lock().await;
        if guard.is_some() {
            return Ok(());
        }
        let incoming = self
            .client
            .incoming_streams()
            .await
            .map_err(executor_error)?;
        let runtime = self.clone();
        *guard = Some(tokio::spawn(async move {
            while let Ok(stream) = incoming.recv().await {
                let runtime = runtime.clone();
                let provider = provider.clone();
                tokio::spawn(async move {
                    if let Err(error) = runtime.handle_incoming(stream, provider.as_deref()).await {
                        tracing::warn!(%error, "rejected Fabric OpenRTC stream");
                    }
                });
            }
        }));
        Ok(())
    }

    /// Stops Fabric-owned receive/presence work and closes the native endpoint.
    ///
    /// `OpenRTC` remains the connection lifecycle owner; this method only asks
    /// that owner to stop the activity started by this runtime. It is useful for
    /// deterministic daemon shutdown and prevents test processes from dropping
    /// live Iroh endpoints ungracefully.
    pub async fn shutdown(&self) -> Result<()> {
        if let Some(incoming) = self.incoming.lock().await.take() {
            incoming.abort();
        }
        self.client.stop_auth_scoped_activity();
        self.presence.abort();
        self.devices.close().await;
        self.client
            .get_endpoint()
            .await
            .map_err(executor_error)?
            .close()
            .await;
        Ok(())
    }

    pub async fn announce_lease(&self, lease: &ProviderLease) -> Result<usize> {
        let devices = self
            .client
            .search_devices(&self.devices.principal_id)
            .await
            .map_err(executor_error)?;
        let mut delivered = 0_usize;
        for device in devices
            .into_iter()
            .filter(|device| device.online && device.device_id != self.config.device_id)
        {
            let message_id = Uuid::new_v4();
            let frame = FabricFrame::Lease {
                message_id,
                lease: lease.clone(),
            };
            match self.exchange(&device.device_id, &frame).await {
                Ok(FabricFrame::Ack { ack })
                    if validate_ack(
                        &ack,
                        message_id,
                        None,
                        "lease.accepted",
                        &digest_json(lease),
                    ) =>
                {
                    delivered += 1;
                }
                Ok(_) => {
                    tracing::warn!(device_id = %device.device_id, "Fabric lease acknowledgement did not match");
                }
                Err(error) => {
                    tracing::debug!(device_id = %device.device_id, %error, "Fabric lease announcement deferred");
                }
            }
        }
        Ok(delivered)
    }

    async fn exchange(&self, device_id: &str, frame: &FabricFrame) -> Result<FabricFrame> {
        let (_, _, mut send, mut recv) = self
            .client
            .open_peer_protected_bi(device_id, Some(15_000))
            .await
            .map_err(executor_error)?;
        require_protected_stream(&send, &recv)?;
        write_fabric_channel(&mut send).await?;
        write_peer_frame(&mut send, frame).await?;
        let response = read_peer_frame(&mut recv).await?;
        send.finish().map_err(executor_error)?;
        Ok(response)
    }

    async fn execute_call(
        &self,
        call: &ToolCall,
        reporter: Arc<dyn ToolProgressReporter>,
    ) -> Result<ToolResult> {
        let route = call
            .route
            .as_ref()
            .ok_or_else(|| FabricError::Invalid("routed call is missing its route".into()))?;
        let device_id = self
            .catalog
            .current_leases()?
            .into_iter()
            .find(|lease| {
                lease.provider_id == route.provider_id
                    && lease.runtime_instance_id == route.runtime_instance_id
                    && lease.revision == route.lease_revision
            })
            .map(|lease| lease.device_id)
            .ok_or_else(|| FabricError::NoRoute("provider lease changed before carriage".into()))?;
        let message_id = Uuid::new_v4();
        let (_, _, mut send, mut recv) = self
            .client
            .open_peer_protected_bi(&device_id, Some(15_000))
            .await
            .map_err(executor_error)?;
        require_protected_stream(&send, &recv)?;
        write_fabric_channel(&mut send).await?;
        write_peer_frame(
            &mut send,
            &FabricFrame::Call {
                message_id,
                call: call.clone(),
            },
        )
        .await?;
        let (result_message_id, result) = loop {
            match read_peer_frame(&mut recv).await? {
                FabricFrame::Progress { event, .. } if event.request_id == call.request_id => {
                    reporter.report(event).await;
                }
                FabricFrame::Result { message_id, result } => break (message_id, result),
                _ => {
                    return Err(FabricError::Executor(
                        "provider returned an unexpected Fabric frame".into(),
                    ));
                }
            }
        };
        if result.request_id != call.request_id {
            return Err(FabricError::Executor(
                "provider result request ID mismatch".into(),
            ));
        }
        let ack = ActionAck {
            protocol_version: PROTOCOL_VERSION.into(),
            message_id: result_message_id,
            request_id: Some(call.request_id),
            action: "tool.result.accepted".into(),
            subject_digest: digest_json(&result),
            provider_id: Some(route.provider_id.clone()),
            runtime_instance_id: Some(route.runtime_instance_id),
            lease_revision: Some(route.lease_revision),
        };
        write_peer_frame(&mut send, &FabricFrame::Ack { ack }).await?;
        send.finish().map_err(executor_error)?;
        Ok(result)
    }

    async fn handle_incoming_call(
        &self,
        send: &mut PeerSendStream,
        recv: &mut PeerRecvStream,
        call: ToolCall,
        provider: &dyn LocalToolProvider,
    ) -> Result<()> {
        let (progress_tx, mut progress_rx) = tokio::sync::mpsc::channel(32);
        let reporter = Arc::new(ChannelProgressReporter(progress_tx));
        let execution = provider.execute_with_progress(&call, reporter);
        tokio::pin!(execution);
        let result = loop {
            tokio::select! {
                result = &mut execution => break result?,
                event = progress_rx.recv() => {
                    if let Some(event) = event {
                        write_peer_frame(send, &FabricFrame::Progress {
                            message_id: Uuid::new_v4(),
                            event,
                        }).await?;
                    }
                }
            }
        };
        // The execution and its final progress report can become ready in the
        // same scheduler turn. Flush buffered progress before the terminal
        // result, which is the boundary after which callers stop reading.
        while let Ok(event) = progress_rx.try_recv() {
            write_peer_frame(
                send,
                &FabricFrame::Progress {
                    message_id: Uuid::new_v4(),
                    event,
                },
            )
            .await?;
        }
        let result_message_id = Uuid::new_v4();
        write_peer_frame(
            send,
            &FabricFrame::Result {
                message_id: result_message_id,
                result: result.clone(),
            },
        )
        .await?;
        let FabricFrame::Ack { ack } = read_peer_frame(recv).await? else {
            return Err(FabricError::Executor(
                "consumer did not acknowledge the result".into(),
            ));
        };
        let route = call.route.as_ref();
        if !validate_ack(
            &ack,
            result_message_id,
            Some(call.request_id),
            "tool.result.accepted",
            &digest_json(&result),
        ) || route.is_some_and(|route| {
            ack.runtime_instance_id != Some(route.runtime_instance_id)
                || ack.lease_revision != Some(route.lease_revision)
        }) {
            return Err(FabricError::Executor(
                "consumer returned an invalid action-bound ACK".into(),
            ));
        }
        Ok(())
    }

    async fn handle_incoming(
        &self,
        stream: IncomingStream,
        provider: Option<&dyn LocalToolProvider>,
    ) -> Result<()> {
        let endpoint_id = stream.endpoint_id;
        let IncomingStreamType::Bi(send, recv) = stream.stream else {
            return Ok(());
        };
        let (mut send, mut recv) = self
            .client
            .secure_incoming_bi(&endpoint_id, send, recv)
            .await
            .map_err(executor_error)?;
        require_protected_stream(&send, &recv)?;
        read_fabric_channel(&mut recv).await?;
        match read_peer_frame(&mut recv).await? {
            FabricFrame::Lease { message_id, lease } => {
                self.catalog.upsert_lease(&lease)?;
                let ack = ActionAck {
                    protocol_version: PROTOCOL_VERSION.into(),
                    message_id,
                    request_id: None,
                    action: "lease.accepted".into(),
                    subject_digest: digest_json(&lease),
                    provider_id: Some(lease.provider_id),
                    runtime_instance_id: Some(lease.runtime_instance_id),
                    lease_revision: Some(lease.revision),
                };
                write_peer_frame(&mut send, &FabricFrame::Ack { ack }).await?;
            }
            FabricFrame::Call {
                message_id: _,
                call,
            } => {
                let provider = provider.ok_or_else(|| {
                    FabricError::PolicyDenied("this Fabric runtime does not provide tools".into())
                })?;
                self.handle_incoming_call(&mut send, &mut recv, call, provider)
                    .await?;
            }
            FabricFrame::Cancel {
                message_id,
                request_id,
            } => {
                let provider = provider.ok_or_else(|| {
                    FabricError::PolicyDenied("this Fabric runtime does not provide tools".into())
                })?;
                provider.cancel(request_id).await?;
                let ack = ActionAck {
                    protocol_version: PROTOCOL_VERSION.into(),
                    message_id,
                    request_id: Some(request_id),
                    action: "tool.cancel.accepted".into(),
                    subject_digest: digest_json(&request_id),
                    provider_id: None,
                    runtime_instance_id: None,
                    lease_revision: None,
                };
                write_peer_frame(&mut send, &FabricFrame::Ack { ack }).await?;
            }
            other => {
                return Err(FabricError::Invalid(format!(
                    "unexpected inbound Fabric frame: {other:?}"
                )));
            }
        }
        send.finish().map_err(executor_error)?;
        Ok(())
    }

    async fn cancel_call(&self, request_id: Uuid, device_id: &str) -> Result<()> {
        let message_id = Uuid::new_v4();
        let response = self
            .exchange(
                device_id,
                &FabricFrame::Cancel {
                    message_id,
                    request_id,
                },
            )
            .await?;
        match response {
            FabricFrame::Ack { ack }
                if validate_ack(
                    &ack,
                    message_id,
                    Some(request_id),
                    "tool.cancel.accepted",
                    &digest_json(&request_id),
                ) =>
            {
                Ok(())
            }
            _ => Err(FabricError::Executor(
                "provider returned an invalid cancellation ACK".into(),
            )),
        }
    }
}

#[derive(Clone)]
pub struct OpenRtcToolExecutor {
    runtime: Arc<OpenRtcFabricRuntime>,
    inflight: Arc<Mutex<HashMap<Uuid, String>>>,
}

impl OpenRtcToolExecutor {
    #[must_use]
    pub fn new(runtime: Arc<OpenRtcFabricRuntime>) -> Self {
        Self {
            runtime,
            inflight: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

#[async_trait]
impl ToolExecutor for OpenRtcToolExecutor {
    async fn execute(&self, call: &ToolCall) -> Result<ToolResult> {
        self.execute_with_progress(call, Arc::new(SilentProgressReporter))
            .await
    }

    async fn execute_with_progress(
        &self,
        call: &ToolCall,
        reporter: Arc<dyn ToolProgressReporter>,
    ) -> Result<ToolResult> {
        let route = call
            .route
            .as_ref()
            .ok_or_else(|| FabricError::Invalid("call route is missing".into()))?;
        let device_id = self
            .runtime
            .catalog
            .current_leases()?
            .into_iter()
            .find(|lease| {
                lease.provider_id == route.provider_id
                    && lease.runtime_instance_id == route.runtime_instance_id
                    && lease.revision == route.lease_revision
            })
            .map(|lease| lease.device_id)
            .ok_or_else(|| FabricError::NoRoute(call.tool_id.clone()))?;
        self.inflight
            .lock()
            .await
            .insert(call.request_id, device_id);
        let result = self.runtime.execute_call(call, reporter).await;
        self.inflight.lock().await.remove(&call.request_id);
        result
    }

    async fn cancel(&self, request_id: Uuid) -> Result<()> {
        let device_id = self
            .inflight
            .lock()
            .await
            .get(&request_id)
            .cloned()
            .ok_or_else(|| FabricError::Invalid("request is not in flight".into()))?;
        self.runtime.cancel_call(request_id, &device_id).await
    }
}

struct ChannelProgressReporter(tokio::sync::mpsc::Sender<ToolProgressEvent>);

#[async_trait]
impl ToolProgressReporter for ChannelProgressReporter {
    async fn report(&self, event: ToolProgressEvent) {
        let _ = self.0.send(event).await;
    }
}

struct SilentProgressReporter;

#[async_trait]
impl ToolProgressReporter for SilentProgressReporter {
    async fn report(&self, _event: ToolProgressEvent) {}
}

fn validate_ack(
    ack: &ActionAck,
    message_id: Uuid,
    request_id: Option<Uuid>,
    action: &str,
    digest: &str,
) -> bool {
    ack.protocol_version == PROTOCOL_VERSION
        && ack.message_id == message_id
        && ack.request_id == request_id
        && ack.action == action
        && ack.subject_digest == digest
}

async fn write_peer_frame(send: &mut PeerSendStream, frame: &FabricFrame) -> Result<()> {
    let bytes = encode_frame(frame)?;
    send.write_all(&bytes).await.map_err(executor_error)
}

async fn read_peer_frame(recv: &mut PeerRecvStream) -> Result<FabricFrame> {
    let mut header = [0_u8; 8];
    read_peer_exact(recv, &mut header).await?;
    let length = decode_header(header)?;
    let mut body = vec![0; length];
    read_peer_exact(recv, &mut body).await?;
    serde_json::from_slice(&body).map_err(invalid_json)
}

async fn read_peer_exact(recv: &mut PeerRecvStream, buffer: &mut [u8]) -> Result<()> {
    let mut offset = 0;
    while offset < buffer.len() {
        let read = recv
            .read(&mut buffer[offset..])
            .await
            .map_err(executor_error)?;
        if read == 0 {
            return Err(FabricError::Executor(
                "OpenRTC stream ended before the Fabric frame completed".into(),
            ));
        }
        offset += read;
    }
    Ok(())
}

fn require_protected_stream(send: &PeerSendStream, recv: &PeerRecvStream) -> Result<()> {
    if send.is_encrypted() && recv.is_encrypted() {
        return Ok(());
    }
    Err(FabricError::Executor(
        "Fabric capability streams require OpenRTC application protection".into(),
    ))
}

async fn write_fabric_channel(send: &mut PeerSendStream) -> Result<()> {
    let envelope = encode_envelope(FABRIC_CHANNEL_ID, None).map_err(|error| {
        FabricError::Invalid(format!("encode Fabric channel envelope: {error}"))
    })?;
    send.write_all(&envelope).await.map_err(executor_error)
}

async fn read_fabric_channel(recv: &mut PeerRecvStream) -> Result<()> {
    let mut prefix = Vec::new();
    loop {
        match decode_prefix(&prefix) {
            DecodeDecision::NeedMore(required) => {
                if required > MAX_CHANNEL_ENVELOPE_BYTES {
                    return Err(FabricError::Invalid(
                        "Fabric channel envelope exceeds the size limit".into(),
                    ));
                }
                let current = prefix.len();
                prefix.resize(required, 0);
                read_peer_exact(recv, &mut prefix[current..]).await?;
            }
            DecodeDecision::NotMatched => {
                return Err(FabricError::Invalid(
                    "Fabric stream is missing its named channel envelope".into(),
                ));
            }
            DecodeDecision::Decoded(envelope) => {
                if envelope.channel.channel_id != FABRIC_CHANNEL_ID {
                    return Err(FabricError::Invalid(format!(
                        "wrong OpenRTC channel for Fabric: {}",
                        envelope.channel.channel_id
                    )));
                }
                if envelope.channel.metadata.is_some() {
                    return Err(FabricError::Invalid(
                        "Fabric channel metadata is not supported".into(),
                    ));
                }
                return Ok(());
            }
        }
    }
}

fn encode_frame(frame: &FabricFrame) -> Result<Vec<u8>> {
    let body = serde_json::to_vec(frame).map_err(invalid_json)?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(FabricError::Invalid(
            "Fabric frame exceeds the size limit".into(),
        ));
    }
    let length = u32::try_from(body.len())
        .map_err(|_| FabricError::Invalid("Fabric frame length overflow".into()))?;
    let mut frame = Vec::with_capacity(body.len() + 8);
    frame.extend_from_slice(FRAME_MAGIC);
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

fn decode_header(header: [u8; 8]) -> Result<usize> {
    if &header[..4] != FRAME_MAGIC {
        return Err(FabricError::Invalid(
            "OpenRTC stream is not a Fabric protocol stream".into(),
        ));
    }
    let length = u32::from_be_bytes(header[4..].try_into().expect("four-byte length")) as usize;
    if length > MAX_FRAME_BYTES {
        return Err(FabricError::Invalid(
            "Fabric frame exceeds the size limit".into(),
        ));
    }
    Ok(length)
}

fn executor_error(error: impl std::fmt::Display) -> FabricError {
    FabricError::Executor(error.to_string())
}
#[allow(clippy::needless_pass_by_value)]
fn invalid_json(error: serde_json::Error) -> FabricError {
    FabricError::Invalid(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_size_guard() {
        let frame = FabricFrame::Cancel {
            message_id: Uuid::nil(),
            request_id: Uuid::nil(),
        };
        let encoded = encode_frame(&frame).unwrap();
        assert_eq!(&encoded[..4], FRAME_MAGIC);
        assert!(decode_header(encoded[..8].try_into().unwrap()).unwrap() > 0);

        let progress = FabricFrame::Progress {
            message_id: Uuid::new_v4(),
            event: ToolProgressEvent {
                protocol_version: PROTOCOL_VERSION.into(),
                request_id: Uuid::new_v4(),
                sequence: 2,
                stage: "child_completed".into(),
                message: "Delegated run completed".into(),
                progress: Some(1.0),
                total: Some(1.0),
                structured_content: Some(serde_json::json!({"childRunId": "child-1"})),
            },
        };
        let encoded = encode_frame(&progress).unwrap();
        let decoded: FabricFrame = serde_json::from_slice(&encoded[8..]).unwrap();
        let FabricFrame::Progress { event, .. } = decoded else {
            panic!("expected a progress frame");
        };
        assert_eq!(event.stage, "child_completed");
        assert_eq!(event.sequence, 2);
        assert_eq!(event.structured_content.unwrap()["childRunId"], "child-1");
    }

    #[test]
    fn ack_is_bound_to_action_and_digest() {
        let message_id = Uuid::new_v4();
        let ack = ActionAck {
            protocol_version: PROTOCOL_VERSION.into(),
            message_id,
            request_id: None,
            action: "lease.accepted".into(),
            subject_digest: "digest".into(),
            provider_id: None,
            runtime_instance_id: None,
            lease_revision: None,
        };
        assert!(validate_ack(
            &ack,
            message_id,
            None,
            "lease.accepted",
            "digest"
        ));
        assert!(!validate_ack(
            &ack,
            message_id,
            None,
            "tool.result.accepted",
            "digest"
        ));
    }

    #[test]
    fn fabric_channel_envelope_is_exact_and_rejects_other_channels() {
        let encoded = encode_envelope(FABRIC_CHANNEL_ID, None).unwrap();
        let DecodeDecision::Decoded(decoded) = decode_prefix(&encoded) else {
            panic!("expected a decoded Fabric channel envelope");
        };
        assert_eq!(decoded.channel.channel_id, FABRIC_CHANNEL_ID);
        assert_eq!(decoded.consumed_len, encoded.len());

        let wrong = encode_envelope("assistant.conversation.v1", None).unwrap();
        let DecodeDecision::Decoded(decoded) = decode_prefix(&wrong) else {
            panic!("expected a decoded wrong-channel envelope");
        };
        assert_ne!(decoded.channel.channel_id, FABRIC_CHANNEL_ID);
    }
}
