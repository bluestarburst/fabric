use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey};
use fabric_core::caller::CallerVerifier;
use rmcp::model::{CallToolRequestParams, Meta};

struct Ephemeral;
impl SecretStore for Ephemeral {
    fn get(&self, _: &str) -> fabric_core::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn set(&self, _: &str, _: &[u8]) -> fabric_core::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn native_provider_receives_only_verified_scoped_metadata() {
    let node = std::process::Command::new("node")
        .args(["-p", "process.execPath"])
        .output()
        .unwrap();
    let config = UpstreamMcpConfig {
        provider_id: "avatar-native-presentation".into(),
        executable: String::from_utf8(node.stdout).unwrap().trim().into(),
        args: vec![
            format!(
                "{}/../../scripts/e2e-stdio-mcp-provider.mjs",
                env!("CARGO_MANIFEST_DIR")
            ),
            "--check-test-caller".into(),
        ],
        env_secret_refs: std::collections::BTreeMap::new(),
        call_timeout_secs: 5,
    };
    let executor = UpstreamMcpExecutor::connect(config, |_| panic!("no credentials"))
        .await
        .unwrap();
    let catalog = Catalog::in_memory().unwrap();
    let identity = FabricIdentity::load_or_create(&Ephemeral).unwrap();
    let lease = register_upstream_provider(&catalog, &identity, &executor).unwrap();
    let service = FabricService::new(
        catalog,
        PolicyEngine::new(PolicyProfile::default()),
        identity,
        Arc::new(executor),
    );
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let server = FabricMcp::new(
        service,
        ArtifactValidator::new(ValidationPolicy::default()),
        ProjectionConfig::default(),
    )
    .with_verifier(CallerVerifier::new(&B64.encode(key.verifying_key().as_bytes())).unwrap());
    let (a, b) = tokio::io::duplex(65536);
    let task = tokio::spawn(async move { server.serve(a).await.unwrap().waiting().await.unwrap() });
    let client = ().serve(b).await.unwrap();
    let args = json!({"toolId":"e2e.echo","descriptorDigest":lease.tools[0].descriptor_digest,
        "input":{"message":"test"},"idempotencyKey":"example-one"});
    let name = "fabric_call_tool";
    let mut request =
        CallToolRequestParams::new(name).with_arguments(args.as_object().unwrap().clone());
    let mut meta = Meta::default();
    meta.insert(
        "app.openrtc.fabric/callerIdentity".into(),
        json!("synthetic-session"),
    );
    request.meta = Some(meta);
    assert_eq!(
        client.call_tool(request.clone()).await.unwrap().is_error,
        Some(true)
    );
    let now = chrono::Utc::now().timestamp_millis();
    let payload=serde_json::to_vec(&json!({"version":1,"audience":"fabric.mcp.caller.v1","toolName":name,"arguments":args,
        "callerIdentity":"synthetic-session","issuedAtMs":now,"expiresAtMs":now+30000,"nonce":Uuid::new_v4()})).unwrap();
    let mut meta = Meta::default();
    meta.insert("app.openrtc.fabric/caller.v1".into(),json!({"payload":B64.encode(&payload),"signature":B64.encode(key.sign(&payload).to_bytes())}));
    request.meta = Some(meta);
    let response = client.call_tool(request.clone()).await.unwrap();
    assert_eq!(response.is_error, Some(false), "{response:?}");
    assert_eq!(
        response.structured_content.unwrap()["structuredContent"]["echo"]["message"],
        "test"
    );
    assert_eq!(
        client.call_tool(request).await.unwrap().is_error,
        Some(true)
    );
    client.cancel().await.unwrap();
    task.await.unwrap();
}
