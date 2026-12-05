//! SCIM 2.0 provisioning (step 9b) with the request shapes Okta and Entra
//! send. SCIM reads its environment once per process, so the configured case
//! runs in a child process.

#[path = "common/mcp.rs"]
mod mcp_common;

use axum::Router;
use http::{Method, StatusCode, header};
use mcp_common::*;
use serde_json::{Value, json};
use tower::ServiceExt;

const TOKEN: &str = "scim-token-for-tests-0123456789abcdef";

async fn scim(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, http::HeaderMap) {
    let mut builder = http::Request::builder()
        .method(method)
        .uri(uri.replace(' ', "%20").replace('"', "%22"));
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = match body {
        Some(body) => {
            builder = builder.header(header::CONTENT_TYPE, "application/scim+json");
            axum::body::Body::from(body.to_string())
        }
        None => axum::body::Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = bytes(response).await;
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, value, headers)
}

async fn ok(app: &Router, method: Method, uri: &str, body: Option<Value>) -> Value {
    let (status, value, _) = scim(app, method, uri, Some(TOKEN), body).await;
    assert!(status.is_success(), "{uri}: {status} {value}");
    value
}

fn patch(operations: Value) -> Option<Value> {
    Some(
        json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": operations}),
    )
}

async fn doorman_user(setup: &Setup, filter: Value) -> Value {
    setup
        .storage
        .find_one("users", &filter)
        .await
        .unwrap()
        .unwrap()
}

fn initialize() -> Value {
    rpc(
        1,
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}),
    )
}

#[tokio::test]
async fn scim_provisioning_end_to_end() {
    if run_in_child(
        "scim_provisioning_end_to_end",
        &[
            ("DOORMAN_PUBLIC_URL", "http://127.0.0.1:3001"),
            ("SCIM_TOKEN", TOKEN),
            ("SSO_GROUP_MAP", r#"{"Engineering":["eng-team"]}"#),
            (
                "SSO_ROLE_MAP",
                r#"[{"idp_group":"Doorman Admins","role":"admin"}]"#,
            ),
        ],
    ) {
        return;
    }
    let setup = setup(json!({"require_subscription": false})).await;
    let app = &setup.app;

    // Bearer SCIM_TOKEN only.
    for token in [None, Some("wrong-token")] {
        let (status, body, headers) = scim(app, Method::GET, "/scim/v2/Users", token, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(headers[header::WWW_AUTHENTICATE], "Bearer");
        assert_eq!(
            body["schemas"][0],
            "urn:ietf:params:scim:api:messages:2.0:Error"
        );
    }
    let config = ok(app, Method::GET, "/scim/v2/ServiceProviderConfig", None).await;
    assert_eq!(config["patch"]["supported"], true);
    assert_eq!(
        ok(app, Method::GET, "/scim/v2/ResourceTypes", None).await["totalResults"],
        2
    );
    assert_eq!(
        ok(app, Method::GET, "/scim/v2/Schemas", None).await["totalResults"],
        2
    );

    // Okta probes before creating: an unmatched filter is an empty 200 list.
    let list = ok(
        app,
        Method::GET,
        r#"/scim/v2/Users?filter=userName eq "dana@example.com"&startIndex=1&count=100"#,
        None,
    )
    .await;
    assert_eq!(
        (list["totalResults"].clone(), list["Resources"].clone()),
        (json!(0), json!([]))
    );

    // Okta create (with its placeholder password, which is ignored).
    let (status, dana, headers) = scim(
        app,
        Method::POST,
        "/scim/v2/Users",
        Some(TOKEN),
        Some(json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "dana@example.com",
        "name": {"givenName": "Dana", "familyName": "Lee"},
        "emails": [{"primary": true, "value": "dana@example.com", "type": "work"}],
        "displayName": "Dana Lee", "active": true, "password": "Placeholder1!", "groups": []})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dana}");
    let dana_id = dana["id"].as_str().unwrap().to_owned();
    assert_eq!(
        headers[header::LOCATION],
        format!("http://127.0.0.1:3001/scim/v2/Users/{dana_id}")
    );
    assert_eq!(headers[header::CONTENT_TYPE], "application/scim+json");
    assert_eq!(dana["active"], true);
    assert_eq!(dana["name"]["givenName"], "Dana");
    let stored = doorman_user(&setup, json!({"scim_id": dana_id})).await;
    assert_eq!(stored["username"], "dana");
    assert_eq!(stored["managed_by"], "scim");
    assert_eq!(stored["role"], "user");
    assert!(
        stored.get("password").is_none_or(Value::is_null),
        "{stored}"
    );

    // userName is unique regardless of case; the filter matches regardless of case.
    let (status, body, _) = scim(
        app,
        Method::POST,
        "/scim/v2/Users",
        Some(TOKEN),
        Some(json!({"userName": "DANA@example.com", "emails": [{"value": "dana2@example.com"}]})),
    )
    .await;
    assert_eq!(
        (status, body["scimType"].clone()),
        (StatusCode::CONFLICT, json!("uniqueness"))
    );
    let list = ok(
        app,
        Method::GET,
        r#"/scim/v2/Users?filter=userName eq "Dana@Example.com""#,
        None,
    )
    .await;
    assert_eq!(list["Resources"][0]["id"], dana_id.as_str());

    // Entra create and externalId lookup.
    let erin = ok(app, Method::POST, "/scim/v2/Users", Some(json!({"userName": "erin@example.com",
        "externalId": "ext-erin", "active": true, "emails": [{"type": "work", "value": "erin@example.com"}]}))).await;
    let erin_id = erin["id"].as_str().unwrap().to_owned();
    let list = ok(
        app,
        Method::GET,
        r#"/scim/v2/Users?filter=externalId eq "ext-erin""#,
        None,
    )
    .await;
    assert_eq!(list["Resources"][0]["id"], erin_id.as_str());
    let (status, body, _) = scim(
        app,
        Method::GET,
        r#"/scim/v2/Users?filter=userName co "d""#,
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(
        (status, body["scimType"].clone()),
        (StatusCode::BAD_REQUEST, json!("invalidFilter"))
    );
    // 1-based paging.
    let list = ok(
        app,
        Method::GET,
        "/scim/v2/Users?startIndex=2&count=1",
        None,
    )
    .await;
    assert_eq!(
        (list["totalResults"].clone(), list["itemsPerPage"].clone()),
        (json!(2), json!(1))
    );
    assert_eq!(list["Resources"][0]["id"], erin_id.as_str());

    // Groups map through SSO_GROUP_MAP by display name.
    let engineering = ok(
        app,
        Method::POST,
        "/scim/v2/Groups",
        Some(json!({"displayName": "Engineering",
        "members": [{"value": dana_id}]})),
    )
    .await;
    let eng_id = engineering["id"].as_str().unwrap().to_owned();
    assert_eq!(
        doorman_user(&setup, json!({"username": "dana"})).await["groups"],
        json!(["eng-team"])
    );
    let (status, _, _) = scim(
        app,
        Method::POST,
        "/scim/v2/Groups",
        Some(TOKEN),
        Some(json!({"displayName": "engineering"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let list = ok(
        app,
        Method::GET,
        r#"/scim/v2/Groups?filter=displayName eq "engineering"&excludedAttributes=members"#,
        None,
    )
    .await;
    assert_eq!(list["Resources"][0]["id"], eng_id.as_str());
    assert!(list["Resources"][0].get("members").is_none());
    assert_eq!(
        ok(app, Method::GET, &format!("/scim/v2/Users/{dana_id}"), None).await["groups"][0]["display"],
        "Engineering"
    );

    // Okta add member, Okta member-filter remove, Entra array remove.
    let group_uri = format!("/scim/v2/Groups/{eng_id}");
    ok(
        app,
        Method::PATCH,
        &group_uri,
        patch(json!([{"op": "add", "path": "members", "value": [{"value": erin_id}]}])),
    )
    .await;
    assert_eq!(
        doorman_user(&setup, json!({"username": "erin"})).await["groups"],
        json!(["eng-team"])
    );
    ok(
        app,
        Method::PATCH,
        &group_uri,
        patch(json!([{"op": "remove", "path": format!("members[value eq \"{dana_id}\"]")}])),
    )
    .await;
    assert_eq!(
        doorman_user(&setup, json!({"username": "dana"})).await["groups"],
        json!([])
    );
    ok(
        app,
        Method::PATCH,
        &group_uri,
        patch(json!([{"op": "Remove", "path": "members", "value": [{"value": erin_id}]}])),
    )
    .await;
    assert_eq!(
        doorman_user(&setup, json!({"username": "erin"})).await["groups"],
        json!([])
    );
    // PATCH is all or nothing: an unknown member fails the whole request.
    let (status, body, _) = scim(
        app,
        Method::PATCH,
        &group_uri,
        Some(TOKEN),
        patch(json!([
        {"op": "add", "path": "members", "value": [{"value": dana_id}]},
        {"op": "add", "path": "members", "value": [{"value": "no-such-user"}]}])),
    )
    .await;
    assert_eq!(
        (status, body["scimType"].clone()),
        (StatusCode::BAD_REQUEST, json!("invalidValue"))
    );
    assert_eq!(
        ok(app, Method::GET, &group_uri, None).await["members"],
        json!([])
    );
    let (status, _, _) = scim(
        app,
        Method::PATCH,
        &group_uri,
        Some(TOKEN),
        patch(json!([{"op": "move", "path": "members"}])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Admin only through SSO_ROLE_MAP; leaving the group takes it away.
    let admins = ok(
        app,
        Method::POST,
        "/scim/v2/Groups",
        Some(json!({"displayName": "Doorman Admins",
        "members": [{"value": dana_id}]})),
    )
    .await;
    assert_eq!(
        doorman_user(&setup, json!({"username": "dana"})).await["role"],
        "admin"
    );
    let (status, _, _) = scim(
        app,
        Method::DELETE,
        &format!("/scim/v2/Groups/{}", admins["id"].as_str().unwrap()),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        doorman_user(&setup, json!({"username": "dana"})).await["role"],
        "user"
    );

    // A userName change keeps the id and the Doorman account.
    let renamed = ok(
        app,
        Method::PATCH,
        &format!("/scim/v2/Users/{dana_id}"),
        patch(json!([{"op": "replace", "value": {"userName": "dana.lee@example.com"}}])),
    )
    .await;
    assert_eq!(
        (renamed["id"].clone(), renamed["userName"].clone()),
        (json!(dana_id), json!("dana.lee@example.com"))
    );
    assert_eq!(
        doorman_user(&setup, json!({"scim_id": dana_id})).await["username"],
        "dana"
    );

    // An account the IdP does not manage is never taken over by email.
    let (status, _, _) = scim(
        app,
        Method::POST,
        "/scim/v2/Users",
        Some(TOKEN),
        Some(json!({"userName": "alice@example.com"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // An SSO-created account is adopted. Deactivation (Entra shape) ends its
    // console session and stops its dk_ key; reactivation (Okta shape) restores access.
    setup
        .storage
        .update_one(
            "users",
            &json!({"username": "carol"}),
            &json!({"managed_by": "sso", "groups": ["eng"]}),
        )
        .await
        .unwrap();
    setup
        .storage
        .insert_one(
            "oauth_connections",
            json!({"connection_id": "conn-carol", "username": "carol", "revoked": false}),
        )
        .await
        .unwrap();
    let carol_session = console_session(app, "carol@example.com").await;
    let me = |session: (String, String)| async move {
        call(
            app,
            Method::GET,
            "/platform/user/me",
            Some(&session),
            &[],
            None,
        )
        .await
        .status()
    };
    assert_eq!(me(carol_session.clone()).await, StatusCode::OK);
    assert_eq!(
        post(app, Some(&setup.carol), None, &[], initialize())
            .await
            .status(),
        StatusCode::OK
    );
    let carol = ok(
        app,
        Method::POST,
        "/scim/v2/Users",
        Some(json!({"userName": "carol@example.com", "active": true})),
    )
    .await;
    let carol_uri = format!("/scim/v2/Users/{}", carol["id"].as_str().unwrap());
    assert_eq!(
        doorman_user(&setup, json!({"username": "carol"})).await["managed_by"],
        "scim"
    );
    let carol = ok(
        app,
        Method::PATCH,
        &carol_uri,
        patch(json!([{"op": "Replace", "path": "active", "value": "False"}])),
    )
    .await;
    assert_eq!(carol["active"], false);
    assert_eq!(me(carol_session.clone()).await, StatusCode::UNAUTHORIZED);
    let connection = setup
        .storage
        .find_one("oauth_connections", &json!({"connection_id": "conn-carol"}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        connection["revoked"], true,
        "OAuth connections end on deactivation"
    );
    let status = post(app, Some(&setup.carol), None, &[], initialize())
        .await
        .status();
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
        "{status}"
    );
    let list = ok(
        app,
        Method::GET,
        r#"/scim/v2/Users?filter=userName eq "carol@example.com""#,
        None,
    )
    .await;
    assert_eq!(list["Resources"][0]["active"], false);

    // The console cannot change what SCIM owns.
    let admin = admin_session(app).await;
    let response = call(
        app,
        Method::PUT,
        "/platform/user/carol",
        Some(&admin),
        &[],
        Some((
            "application/json",
            json!({"email": "carol2@example.com"}).to_string(),
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(json_of(response).await.to_string().contains("USR007"));
    let response = call(
        app,
        Method::PUT,
        "/platform/user/carol",
        Some(&admin),
        &[],
        Some((
            "application/json",
            json!({"email": "carol@example.com", "ui_access": true}).to_string(),
        )),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "unchanged SCIM fields are allowed"
    );
    let response = call(
        app,
        Method::POST,
        "/platform/authorization/admin/enable/carol",
        Some(&admin),
        &[],
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    ok(
        app,
        Method::PATCH,
        &carol_uri,
        patch(json!([{"op": "replace", "value": {"active": true}}])),
    )
    .await;
    assert_eq!(
        post(app, Some(&setup.carol), None, &[], initialize())
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        me(console_session(app, "carol@example.com").await).await,
        StatusCode::OK
    );

    // DELETE disables and detaches; the SCIM id is gone.
    let (status, _, _) = scim(
        app,
        Method::DELETE,
        &format!("/scim/v2/Users/{erin_id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = scim(
        app,
        Method::GET,
        &format!("/scim/v2/Users/{erin_id}"),
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let erin = doorman_user(&setup, json!({"username": "erin"})).await;
    assert_eq!(
        (erin["active"].clone(), erin["scim_id"].clone()),
        (json!(false), Value::Null)
    );
}

#[tokio::test]
async fn scim_is_off_without_a_token() {
    let setup = setup(json!({})).await;
    let (status, _, _) = scim(&setup.app, Method::GET, "/scim/v2/Users", Some(TOKEN), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
