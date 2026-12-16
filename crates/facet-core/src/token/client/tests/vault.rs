//  Copyright (c) 2026 Metaform Systems, Inc
//
//  This program and the accompanying materials are made available under the
//  terms of the Apache License, Version 2.0 which is available at
//  https://www.apache.org/licenses/LICENSE-2.0
//
//  SPDX-License-Identifier: Apache-2.0
//
//  Contributors:
//       Metaform Systems, Inc. - initial API and implementation
//

use crate::context::ParticipantContext;
use crate::token::TokenError;
use crate::token::client::{RefreshedTokenData, TokenData, TokenStore, VaultTokenStore};
use crate::vault::{MemoryVaultClient, VaultClient};
use chrono::{TimeDelta, Utc};
use std::sync::Arc;

fn make_store() -> VaultTokenStore {
    VaultTokenStore::new(Arc::new(MemoryVaultClient::new()))
}

fn sample_token(participant_context: &str, identifier: &str, token: &str) -> TokenData {
    TokenData::builder()
        .participant_context(participant_context)
        .participant_id("participant-1")
        .counter_party_id("counter-party-1")
        .identifier(identifier)
        .token(token)
        .refresh_token(format!("refresh-{}", token))
        .expires_at(Utc::now() + TimeDelta::seconds(3600))
        .refresh_endpoint("https://provider.example.com/token")
        .endpoint("https://provider.example.com/data")
        .build()
}

#[tokio::test]
async fn test_get_nonexistent_returns_not_found() {
    let store = make_store();
    let pc = ParticipantContext::builder().id("pc1").build();
    let result = store.get_token(&pc, "missing").await;
    assert!(matches!(result.unwrap_err(), TokenError::TokenNotFound { .. }));
}

#[tokio::test]
async fn test_save_and_get_round_trip() {
    let store = make_store();
    let expiration = Utc::now() + TimeDelta::seconds(3600);

    store
        .save_token(
            TokenData::builder()
                .participant_context("pc1")
                .participant_id("participant-1")
                .counter_party_id("counter-party-1")
                .identifier("id1")
                .token("access")
                .refresh_token("refresh")
                .expires_at(expiration)
                .refresh_endpoint("https://example.com/refresh")
                .endpoint("https://example.com/data")
                .build(),
        )
        .await
        .unwrap();

    let pc = ParticipantContext::builder().id("pc1").build();
    let got = store.get_token(&pc, "id1").await.unwrap();

    assert_eq!(got.identifier, "id1");
    assert_eq!(got.participant_context, "pc1");
    assert_eq!(got.token, "access");
    assert_eq!(got.refresh_token.as_deref(), Some("refresh"));
    assert_eq!(got.expires_at, Some(expiration));
    assert_eq!(got.refresh_endpoint.as_deref(), Some("https://example.com/refresh"));
    assert_eq!(got.endpoint, "https://example.com/data");
}

#[tokio::test]
async fn test_save_upserts_on_duplicate() {
    let store = make_store();
    let t1 = Utc::now() + TimeDelta::seconds(1000);
    let t2 = Utc::now() + TimeDelta::seconds(2000);

    store
        .save_token(
            TokenData::builder()
                .participant_context("pc1")
                .participant_id("participant-1")
                .counter_party_id("counter-party-1")
                .identifier("id1")
                .token("old")
                .refresh_token("old-refresh")
                .expires_at(t1)
                .refresh_endpoint("https://old.example.com/refresh")
                .endpoint("https://old.example.com/data")
                .build(),
        )
        .await
        .unwrap();

    store
        .save_token(
            TokenData::builder()
                .participant_context("pc1")
                .participant_id("participant-1")
                .counter_party_id("counter-party-1")
                .identifier("id1")
                .token("new")
                .refresh_token("new-refresh")
                .expires_at(t2)
                .refresh_endpoint("https://new.example.com/refresh")
                .endpoint("https://new.example.com/data")
                .build(),
        )
        .await
        .unwrap();

    let pc = ParticipantContext::builder().id("pc1").build();
    let got = store.get_token(&pc, "id1").await.unwrap();

    assert_eq!(got.token, "new");
    assert_eq!(got.refresh_token.as_deref(), Some("new-refresh"));
    assert_eq!(got.expires_at, Some(t2));
    assert_eq!(got.endpoint, "https://new.example.com/data");
}

#[tokio::test]
async fn test_update_token_preserves_endpoint() {
    let store = make_store();
    let expiration = Utc::now() + TimeDelta::seconds(3600);
    let original_endpoint = "https://provider.example.com/data/asset-1";

    store
        .save_token(
            TokenData::builder()
                .participant_context("pc1")
                .participant_id("participant-1")
                .counter_party_id("counter-party-1")
                .identifier("flow-1")
                .token("old-token")
                .refresh_token("old-refresh")
                .expires_at(expiration)
                .refresh_endpoint("https://provider.example.com/refresh")
                .endpoint(original_endpoint)
                .build(),
        )
        .await
        .unwrap();

    store
        .update_token(
            "pc1",
            "flow-1",
            RefreshedTokenData {
                token: "new-token".to_string(),
                refresh_token: "new-refresh".to_string(),
                expires_at: expiration + TimeDelta::hours(1),
                refresh_endpoint: "https://provider.example.com/refresh".to_string(),
            },
        )
        .await
        .unwrap();

    let pc = ParticipantContext::builder().id("pc1").build();
    let got = store.get_token(&pc, "flow-1").await.unwrap();

    assert_eq!(got.token, "new-token");
    assert_eq!(got.refresh_token.as_deref(), Some("new-refresh"));
    assert_eq!(got.endpoint, original_endpoint, "endpoint must not change on update");
}

#[tokio::test]
async fn test_update_token_nonexistent_returns_not_found() {
    let store = make_store();
    let result = store
        .update_token(
            "pc1",
            "nonexistent",
            RefreshedTokenData {
                token: "t".to_string(),
                refresh_token: "r".to_string(),
                expires_at: Utc::now() + TimeDelta::seconds(3600),
                refresh_endpoint: "https://example.com/refresh".to_string(),
            },
        )
        .await;
    assert!(matches!(result.unwrap_err(), TokenError::TokenNotFound { .. }));
}

#[tokio::test]
async fn test_remove_token_deletes_entry() {
    let store = make_store();
    store.save_token(sample_token("pc1", "id1", "tok")).await.unwrap();

    store.remove_token("pc1", "id1").await.unwrap();

    let pc = ParticipantContext::builder().id("pc1").build();
    assert!(matches!(
        store.get_token(&pc, "id1").await.unwrap_err(),
        TokenError::TokenNotFound { .. }
    ));
}

#[tokio::test]
async fn test_context_isolation_different_participants_same_identifier() {
    let store = make_store();
    store
        .save_token(sample_token("pc1", "provider", "token-p1"))
        .await
        .unwrap();
    store
        .save_token(sample_token("pc2", "provider", "token-p2"))
        .await
        .unwrap();

    let pc1 = ParticipantContext::builder().id("pc1").build();
    let pc2 = ParticipantContext::builder().id("pc2").build();

    assert_eq!(store.get_token(&pc1, "provider").await.unwrap().token, "token-p1");
    assert_eq!(store.get_token(&pc2, "provider").await.unwrap().token, "token-p2");
}

#[tokio::test]
async fn test_context_isolation_get_wrong_participant_returns_not_found() {
    let store = make_store();
    store.save_token(sample_token("pc1", "provider", "tok")).await.unwrap();

    let pc_other = ParticipantContext::builder().id("pc-other").build();
    assert!(matches!(
        store.get_token(&pc_other, "provider").await.unwrap_err(),
        TokenError::TokenNotFound { .. }
    ));
}

#[tokio::test]
async fn test_context_isolation_update_does_not_affect_other_participant() {
    let store = make_store();
    store
        .save_token(sample_token("pc1", "provider", "token-p1"))
        .await
        .unwrap();
    store
        .save_token(sample_token("pc2", "provider", "token-p2"))
        .await
        .unwrap();

    store
        .update_token(
            "pc1",
            "provider",
            RefreshedTokenData {
                token: "token-p1-updated".to_string(),
                refresh_token: "refresh-p1-updated".to_string(),
                expires_at: Utc::now() + TimeDelta::hours(2),
                refresh_endpoint: "https://provider.example.com/refresh".to_string(),
            },
        )
        .await
        .unwrap();

    let pc1 = ParticipantContext::builder().id("pc1").build();
    let pc2 = ParticipantContext::builder().id("pc2").build();

    assert_eq!(
        store.get_token(&pc1, "provider").await.unwrap().token,
        "token-p1-updated"
    );
    assert_eq!(store.get_token(&pc2, "provider").await.unwrap().token, "token-p2");
}

#[tokio::test]
async fn test_subpath_stores_under_prefixed_key() {
    // Share the underlying client so we can inspect the raw storage key.
    let client = Arc::new(MemoryVaultClient::new());
    let store = VaultTokenStore::with_subpath(client.clone(), Some("destination".to_string()));

    store.save_token(sample_token("pc1", "id1", "tok")).await.unwrap();

    let pc = ParticipantContext::builder().id("pc1").build();

    // The token is physically stored under `{subpath}/{identifier}` ...
    assert!(client.resolve_secret(&pc, "destination/id1").await.is_ok());
    // ... and NOT under the bare identifier.
    assert!(client.resolve_secret(&pc, "id1").await.is_err());

    // The store round-trips transparently, and the returned identifier stays bare.
    let got = store.get_token(&pc, "id1").await.unwrap();
    assert_eq!(got.identifier, "id1");
    assert_eq!(got.token, "tok");
}

#[tokio::test]
async fn test_subpath_full_lifecycle_round_trip() {
    let store = VaultTokenStore::with_subpath(Arc::new(MemoryVaultClient::new()), Some("dest".to_string()));
    let expiration = Utc::now() + TimeDelta::seconds(3600);

    store.save_token(sample_token("pc1", "flow-1", "old")).await.unwrap();

    store
        .update_token(
            "pc1",
            "flow-1",
            RefreshedTokenData {
                token: "new".to_string(),
                refresh_token: "new-refresh".to_string(),
                expires_at: expiration,
                refresh_endpoint: "https://provider.example.com/refresh".to_string(),
            },
        )
        .await
        .unwrap();

    let pc = ParticipantContext::builder().id("pc1").build();
    assert_eq!(store.get_token(&pc, "flow-1").await.unwrap().token, "new");

    store.remove_token("pc1", "flow-1").await.unwrap();
    assert!(matches!(
        store.get_token(&pc, "flow-1").await.unwrap_err(),
        TokenError::TokenNotFound { .. }
    ));
}

#[tokio::test]
async fn test_no_subpath_uses_bare_identifier_key() {
    // Backward compatibility: `new` (and blank/slash-only subpaths) store under the bare key.
    let client = Arc::new(MemoryVaultClient::new());
    let store = VaultTokenStore::with_subpath(client.clone(), Some("  /  ".to_string()));

    store.save_token(sample_token("pc1", "id1", "tok")).await.unwrap();

    let pc = ParticipantContext::builder().id("pc1").build();
    assert!(client.resolve_secret(&pc, "id1").await.is_ok());
}

#[tokio::test]
async fn test_context_isolation_remove_does_not_affect_other_participant() {
    let store = make_store();
    store
        .save_token(sample_token("pc1", "provider", "token-p1"))
        .await
        .unwrap();
    store
        .save_token(sample_token("pc2", "provider", "token-p2"))
        .await
        .unwrap();

    store.remove_token("pc1", "provider").await.unwrap();

    let pc1 = ParticipantContext::builder().id("pc1").build();
    let pc2 = ParticipantContext::builder().id("pc2").build();

    assert!(matches!(
        store.get_token(&pc1, "provider").await.unwrap_err(),
        TokenError::TokenNotFound { .. }
    ));
    assert_eq!(store.get_token(&pc2, "provider").await.unwrap().token, "token-p2");
}

/// A token without renewal data round-trips, and the record omits the renewal fields.
#[tokio::test]
async fn test_save_and_get_without_renewal_data() {
    let vault_client = Arc::new(MemoryVaultClient::new());
    let store = VaultTokenStore::new(vault_client.clone());

    store
        .save_token(
            TokenData::builder()
                .participant_context("pc1")
                .participant_id("participant-1")
                .counter_party_id("counter-party-1")
                .identifier("id1")
                .token("access")
                .endpoint("https://example.com/data")
                .build(),
        )
        .await
        .unwrap();

    let pc = ParticipantContext::builder().id("pc1").build();
    let got = store.get_token(&pc, "id1").await.unwrap();
    assert_eq!(got.token, "access");
    assert_eq!(got.refresh_token, None);
    assert_eq!(got.expires_at, None);
    assert_eq!(got.refresh_endpoint, None);
    assert_eq!(got.endpoint, "https://example.com/data");

    let json: serde_json::Value =
        serde_json::from_str(&vault_client.resolve_secret(&pc, "id1").await.unwrap()).unwrap();
    for field in ["refresh_token", "expires_at", "refresh_endpoint"] {
        assert!(json.get(field).is_none(), "{field} must be omitted: {json}");
    }
}

/// Records written before the renewal fields became optional still deserialize.
#[tokio::test]
async fn test_get_record_written_with_all_renewal_fields() {
    let vault_client = Arc::new(MemoryVaultClient::new());
    let store = VaultTokenStore::new(vault_client.clone());
    let pc = ParticipantContext::builder().id("pc1").build();

    let record = serde_json::json!({
        "participant_id": "participant-1",
        "counter_party_id": "counter-party-1",
        "token": "access",
        "refresh_token": "refresh",
        "expires_at": "2030-01-01T00:00:00Z",
        "refresh_endpoint": "https://example.com/refresh",
        "endpoint": "https://example.com/data"
    });
    vault_client
        .store_secret(&pc, "id1", &record.to_string())
        .await
        .unwrap();

    let got = store.get_token(&pc, "id1").await.unwrap();
    assert_eq!(got.refresh_token.as_deref(), Some("refresh"));
    assert_eq!(
        got.expires_at.map(|t| t.to_rfc3339()),
        Some("2030-01-01T00:00:00+00:00".to_string())
    );
    assert_eq!(got.refresh_endpoint.as_deref(), Some("https://example.com/refresh"));
}
